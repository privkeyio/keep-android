package io.privkey.keep.nip55

import android.os.SystemClock
import android.util.Log
import androidx.room.withTransaction
import io.privkey.keep.BuildConfig
import io.privkey.keep.storage.SignPolicy
import io.privkey.keep.uniffi.Nip55AuditEntry
import io.privkey.keep.uniffi.Nip55ChainStatus
import io.privkey.keep.uniffi.Nip55PermissionDecision
import io.privkey.keep.uniffi.Nip55PermissionDuration
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.Nip55StoredPermission
import io.privkey.keep.uniffi.Nip55VelocityResult
import io.privkey.keep.uniffi.SignPolicyStore
import io.privkey.keep.uniffi.nip55AuditEntryHash
import io.privkey.keep.uniffi.nip55CheckVelocity
import io.privkey.keep.uniffi.nip55EffectiveGrantDuration
import io.privkey.keep.uniffi.nip55ResolveDecision
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

private const val MINUTE_MS = 60 * 1000L
private const val HOUR_MS = 60 * MINUTE_MS
private const val DAY_MS = 24 * HOUR_MS
private const val WEEK_MS = 7 * DAY_MS
private const val FAMILIARITY_BUDGET_MS = 2_000L

class PermissionStore(private val database: Nip55Database) {
    private val dao = database.permissionDao()
    private val auditDao = database.auditLogDao()
    private val appSettingsDao = database.appSettingsDao()
    private val velocityDao = database.velocityDao()
    private val auditWriter = AuditLogWriter(database)

    val riskAssessor: RiskAssessor by lazy { RiskAssessor(auditDao, appSettingsDao, ::hasSignedKindBefore) }

    /**
     * Retires what an expired app-settings window granted, so the app has to be approved
     * again rather than dropping back to the global policy.
     *
     * Expiry used to LOOSEN. The sweep deleted every permission row for the caller, which
     * took the user's explicit DENY with it, left the per-package auto-signing opt-in
     * intact, and removed the settings row, so `isAppExpired` then reported false and the
     * app resolved to the global policy. Under a global of Auto or Basic that is silent
     * auto-approval for an app whose window had just closed, and for one the user had
     * explicitly refused. A time box must not end in broader access than it granted.
     *
     * So the per-caller delete now spares a DENY and an explicit ASK, both of which are
     * standing instructions about the app written only by the user's own toggle. What the
     * window granted still goes,
     * because an ALLOW may be [PermissionDuration.FOREVER] and would otherwise outlive
     * the window and auto-approve at the stored-permission gate the moment this sweep
     * drops the settings row. A refusal is not part of what was granted, and it carries
     * its own expiry, so it lives exactly as long as the user asked. [autoSigning] clears
     * the opt-in for each expired package, which is what makes re-approval necessary
     * instead of optional.
     *
     * [signPolicyStore] lets the sweep take the core-owned sign-policy override down
     * with the expiring row. Without it a per-app override would outlive its expiry
     * window, since the core store has no expiry of its own.
     *
     * The app-settings rows are deleted one package at a time after the transaction
     * commits, replacing the bulk `deleteExpired`, because a row must not be dropped
     * unless that package's core override is confirmed gone: the row is the only
     * index Kotlin has for it, so deleting it first would orphan the override
     * permanently and invisibly. Each delete re-checks `isExpired` first, which is the
     * predicate the bulk statement applied at delete time, so a row refreshed between
     * the enumeration and the delete is still spared.
     *
     * The clears run outside the transaction: they are blocking keystore and disk
     * commits, and the transaction holds the process-wide audit mutex.
     */
    suspend fun cleanupExpired(
        signPolicyStore: SignPolicyStore? = null,
        autoSigning: AutoSigningSafeguards? = null
    ) {
        val now = System.currentTimeMillis()
        val nowElapsed = SystemClock.elapsedRealtime()
        var expiredPackages = emptyList<String>()
        auditWriter.prune(now - 30 * DAY_MS) {
            boundUnboundedSensitiveAllows()
            dao.deleteExpired(now, nowElapsed)
            deleteAllowsPastTheirCap(now, nowElapsed)
            dao.deleteNip46Permissions()
            expiredPackages = appSettingsDao.getExpiredPackages(now, nowElapsed)
            expiredPackages.forEach { pkg ->
                // Grants only. An ALLOW can be PermissionDuration.FOREVER, so per-row
                // expiry would never retire it, and once this sweep drops the settings row
                // the app stops being expired and that ALLOW auto-approves at the stored
                // permission gate. A DENY is left alone: it is not part of what the window
                // granted, and it has its own expiry. Nor is an explicit "always ask".
                markRevoked(pkg)
                dao.deleteGrantsForCaller(pkg)
            }
        }
        for (pkg in expiredPackages) retireSettingsRow(pkg, signPolicyStore, autoSigning)
    }

    // The clamp is applied when a grant is written, so an allow written before its kind
    // was sensitive, or before the clamp existed, would auto-approve forever. Its window
    // runs from when it was granted, as the clamp would have set it, so one already past
    // it is dropped by the expiry sweep that follows.
    private suspend fun boundUnboundedSensitiveAllows() {
        for (row in dao.getUnboundedAllows()) {
            val millis = clampOnAllow(row)?.millis ?: continue
            val _ = dao.boundUnboundedAllow(row.id, row.createdAt + millis, millis)
        }
    }

    // deleteExpired sees only each row's own bound, so an allow for a sensitive kind stored
    // with a longer one than the core's cap now permits stays until this drops it.
    private suspend fun deleteAllowsPastTheirCap(now: Long, nowElapsed: Long) {
        for (row in dao.getAllows()) {
            if (row.isExpired(nowElapsed, now)) dao.deleteById(row.id)
        }
    }

    private suspend fun retireSettingsRow(
        pkg: String,
        signPolicyStore: SignPolicyStore?,
        autoSigning: AutoSigningSafeguards?
    ) {
        val settings = appSettingsDao.getSettings(pkg) ?: return
        if (!settings.isExpired()) return
        val cleared = if (signPolicyStore == null) {
            // Nothing can be cleared or confirmed this session. A row carrying no
            // override has no core counterpart to orphan, so it expires as it
            // always did; one that does is left for a sweep that can confirm it.
            settings.signPolicyOverride == null
        } else {
            coreOverrideCleared(signPolicyStore, pkg)
        }
        // Gated the same way as the core clear, and for the same reason: once the row
        // is gone this package never comes back from getExpiredPackages, so neither
        // can be retried. An opt-in left behind is what lets the policy gate
        // auto-approve the app again, which is the whole point of the sweep.
        if (!cleared || !optInCleared(autoSigning, pkg)) return
        // Re-read before deleting. Both clears above are blocking keystore and disk
        // commits, so the user can refresh this app's window while they run, and the
        // isExpired check at the top does not cover the delete. The delete only matches
        // a row created when this one was, so a renewal landing after it is not lost.
        val current = appSettingsDao.getSettings(pkg) ?: return
        if (current.isExpired()) appSettingsDao.deleteIfUnchanged(pkg, current.createdAt, current.createdAtElapsed)
    }

    /**
     * What [cleanupExpired] does for one package, run for a caller a request just refused
     * for expiry: its grants, its core override and opt-in, then its settings row.
     *
     * Only the caller. The full sweep visits every expired package and makes keystore
     * commits for each, which on the request path let any caller make every request pay
     * for every other app. Leaving the caller's own override and opt-in for a later sweep
     * would not do either: a user renewing the window before that sweep would carry them
     * into the live row and the app would auto-sign again without being re-approved.
     * Once the row is gone the app is no longer expired, so this runs once per expiry
     * unless a clear cannot be confirmed.
     */
    suspend fun retireExpiredApp(
        callerPackage: String,
        signPolicyStore: SignPolicyStore?,
        autoSigning: AutoSigningSafeguards?
    ) {
        val expired = database.withTransaction {
            (appSettingsDao.getSettings(callerPackage)?.isExpired() == true).also {
                if (it) {
                    markRevoked(callerPackage)
                    dao.deleteGrantsForCaller(callerPackage)
                }
            }
        }
        if (expired) retireSettingsRow(callerPackage, signPolicyStore, autoSigning)
    }

    /**
     * Whether [callerPackage]'s auto-signing opt-in is durably gone.
     *
     * Re-approval, not reset-to-global: an app that keeps its opt-in is auto-approved by
     * whatever the global policy happens to be on its next request. The clear has to be
     * durable rather than fire-and-forget, because the caller drops the settings row on
     * the strength of it and the package cannot be enumerated as expired again afterwards.
     * No safeguards store this session means it cannot be established, which keeps the row
     * for a sweep that can.
     *
     * Deliberately no `isOptedIn` short-circuit. The encrypted prefs return the default
     * when a value cannot be decrypted, so a false read is indistinguishable from an
     * opt-in that is still on disk, and skipping the write on that basis would drop the
     * row while leaving the opt-in to come back when the read recovers. The cost is one
     * removal per expired package.
     */
    private fun optInCleared(autoSigning: AutoSigningSafeguards?, callerPackage: String): Boolean =
        runCatching { autoSigning?.clearOptIn(callerPackage) }.getOrNull() ?: false

    /**
     * Clears [callerPackage]'s core-owned sign-policy override and reports whether that
     * clear durably persisted.
     *
     * `setAppOverride` returns the backing store's own `commit()` result, which is the
     * only signal that separates "gone from disk" from "gone from the in-memory map a
     * failed commit left behind". A read-back cannot tell those apart, because the
     * encrypted prefs serve the cached value. Nor can an absent read stand in for
     * proof: a decrypt fault reads identically to absence, so skipping the write on an
     * absent read would declare a live override cleared and drop the row that indexes
     * it. The clear is therefore issued unconditionally, and anything short of a
     * durable `true` leaves the override in place and the caller keeps that row.
     */
    private fun coreOverrideCleared(signPolicyStore: SignPolicyStore, callerPackage: String): Boolean =
        runCatching { AppSignPolicyOverrides.setCoreOverride(signPolicyStore, callerPackage, null) }.getOrDefault(false)

    // Decision resolution (incl. the rule that sensitive kinds never fall back
    // to a generic grant) lives in Rust; Android fetches the candidate rows and
    // supplies the clock readings.
    /**
     * The raw standing-permission candidate rows (exact, generic) for a request,
     * with the relay-scoped specific-then-wildcard selection applied. The
     * allow/deny/ask resolution over these rows lives in Rust
     * (`nip55_resolve_decision`); this only loads the candidates.
     */
    suspend fun getPermissionCandidates(
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int? = null,
        relay: String = RELAY_NONE
    ): Pair<Nip55StoredPermission?, Nip55StoredPermission?> {
        val storedKind = eventKind ?: EVENT_KIND_GENERIC
        val nowElapsed = SystemClock.elapsedRealtime()
        val now = System.currentTimeMillis()
        val exact = if (relay.isNotEmpty()) {
            // Relay-scoped (kind 22242): the specific relay first, then the all-relays
            // wildcard. An expired specific row must NOT shadow a still-valid wildcard,
            // so fall back to the wildcard when the specific row is absent or expired.
            dao.getPermission(callerPackage, requestType.name, storedKind, relay)
                ?.takeUnless { it.isExpired(nowElapsed, now) }
                ?: dao.getPermission(callerPackage, requestType.name, storedKind, RELAY_WILDCARD)
        } else {
            dao.getPermission(callerPackage, requestType.name, storedKind, RELAY_NONE)
        }
        val generic = if (eventKind != null) {
            dao.getPermission(callerPackage, requestType.name, EVENT_KIND_GENERIC, RELAY_NONE)
        } else {
            null
        }
        return exact?.toStoredPermission() to generic?.toStoredPermission()
    }

    suspend fun getPermissionDecision(callerPackage: String, requestType: Nip55RequestType, eventKind: Int? = null, relay: String = RELAY_NONE): PermissionDecision? {
        val (exact, generic) = getPermissionCandidates(callerPackage, requestType, eventKind, relay)
        return nip55ResolveDecision(
            exact,
            generic,
            eventKind,
            SystemClock.elapsedRealtime(),
            System.currentTimeMillis()
        )?.toPermissionDecision()
    }

    private val revokedAll = AtomicLong()
    private val revocations = ConcurrentHashMap<String, Long>()

    /**
     * Changes whenever something [callerPackage] was allowed is withdrawn: a disconnect, an
     * expired window, an account switch, or one permission removed or refused. In memory
     * only, since an approval still being signed does not outlive the process either.
     */
    fun revocationMark(callerPackage: String): Long =
        revokedAll.get() + (revocations[callerPackage] ?: 0L)

    private fun markRevoked(callerPackage: String) {
        revocations.merge(callerPackage, 1L, Long::plus)
    }

    /**
     * Saves an allow. An approval can wait minutes on co-signers, so it passes the
     * [revocationMark] it was given under as [approvedAt], and nothing is saved if that has
     * changed since. Every revocation marks before it writes, so one this check misses still
     * lands after the row.
     */
    suspend fun grantPermission(
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int?,
        duration: PermissionDuration,
        relay: String = RELAY_NONE,
        approvedAt: Long = revocationMark(callerPackage)
    ) {
        require(callerPackage.isNotBlank()) { "callerPackage must not be blank" }
        // Sensitive-kind FOREVER -> ONE_DAY clamp lives in Rust.
        val effectiveDuration = nip55EffectiveGrantDuration(eventKind, duration.toUniffi()).toDomain()
        database.withTransaction {
            if (revocationMark(callerPackage) == approvedAt) {
                savePermission(callerPackage, requestType, eventKind, effectiveDuration, "allow", relay)
            }
        }
    }

    suspend fun denyPermission(
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int?,
        duration: PermissionDuration,
        relay: String = RELAY_NONE
    ) {
        require(callerPackage.isNotBlank()) { "callerPackage must not be blank" }
        if (duration.shouldPersist) markRevoked(callerPackage)
        savePermission(callerPackage, requestType, eventKind, duration, "deny", relay)
    }

    private suspend fun savePermission(
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int?,
        duration: PermissionDuration,
        decision: String,
        relay: String = RELAY_NONE
    ) {
        if (!duration.shouldPersist) return
        val now = System.currentTimeMillis()
        val nowElapsed = SystemClock.elapsedRealtime()
        @Suppress("DEPRECATION")
        dao.insertPermission(
            Nip55Permission(
                callerPackage = callerPackage,
                requestType = requestType.name,
                eventKind = eventKind ?: EVENT_KIND_GENERIC,
                relay = relay,
                decision = decision,
                expiresAt = duration.expiresAt(),
                createdAt = now,
                createdAtElapsed = nowElapsed,
                durationMs = duration.millis
            )
        )
    }

    suspend fun revokePermission(callerPackage: String, requestType: Nip55RequestType? = null, eventKind: Int? = null) {
        when {
            requestType == null -> revokeAllForApp(callerPackage)
            else -> dao.deleteForCallerAndTypeAndEventKind(callerPackage, requestType.name, eventKind ?: EVENT_KIND_GENERIC)
        }
    }

    /**
     * Removes everything kept for [callerPackage]: its grants, then its core override and
     * opt-in, then its refusals and its settings row with the auto-disconnect window.
     *
     * Returns false when either clear could not be confirmed, keeping the refusals and the
     * row. A policy that is still stored must not outlive the refusals that bound it, and
     * the row is what lists the app.
     */
    suspend fun disconnectApp(
        callerPackage: String,
        signPolicyStore: SignPolicyStore?,
        autoSigning: AutoSigningSafeguards?
    ): Boolean {
        markRevoked(callerPackage)
        dao.deleteGrantsForCaller(callerPackage)
        val hasOverride = appSettingsDao.getSettings(callerPackage)?.signPolicyOverride != null
        val optedOut = optInCleared(autoSigning, callerPackage)
        val cleared = signPolicyStore?.let { coreOverrideCleared(it, callerPackage) } ?: !hasOverride
        if (!cleared || !optedOut) return false
        database.withTransaction {
            dao.deleteForCaller(callerPackage)
            appSettingsDao.delete(callerPackage)
        }
        return true
    }

    suspend fun logOperation(
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int?,
        decision: String,
        wasAutomatic: Boolean
    ) {
        logOperation(callerPackage, requestType, eventKind, decision, wasAutomatic, extraInTransaction = null)
    }

    // An automatic decision's row, written only if [claim] still holds once the
    // writer's lock is taken. Returns whether it was written.
    suspend fun logAutomaticOperationIfClaimed(
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int?,
        decision: String,
        requestId: String?,
        claim: () -> Boolean
    ): Boolean = logOperation(callerPackage, requestType, eventKind, decision, true, claim, requestId, null)

    // Names the automatic approval written with [requestId] as one its caller was told
    // was refused, so [hasSignedKindBefore] does not count it.
    suspend fun logAbandoned(
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int?,
        requestId: String
    ) {
        logOperation(callerPackage, requestType, eventKind, AUDIT_DECISION_ABANDONED, true, requestId = requestId, extraInTransaction = null)
    }

    // [extraInTransaction] lets a related permission write commit atomically with the
    // audit row in a single Room transaction; the anchor is advanced only once that
    // transaction durably commits.
    private suspend fun logOperation(
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int?,
        decision: String,
        wasAutomatic: Boolean,
        claim: () -> Boolean = { true },
        requestId: String? = null,
        extraInTransaction: (suspend () -> Unit)?
    ): Boolean {
        val normalizedEventKind = eventKind ?: EVENT_KIND_GENERIC
        val timestamp = System.currentTimeMillis()
        return auditWriter.append({ previousHash ->
            Nip55AuditLog(
                timestamp = timestamp,
                callerPackage = callerPackage,
                requestType = requestType.name,
                eventKind = normalizedEventKind,
                decision = decision,
                wasAutomatic = wasAutomatic,
                previousHash = previousHash,
                entryHash = calculateEntryHash(
                    previousHash = previousHash,
                    callerPackage = callerPackage,
                    requestType = requestType.name,
                    eventKind = normalizedEventKind,
                    decision = decision,
                    timestamp = timestamp,
                    wasAutomatic = wasAutomatic,
                    requestId = requestId
                ),
                requestId = requestId
            )
        }, extraInTransaction, claim)
    }

    /**
     * Record a self-initiated key-management operation (e.g. a private-key export)
     * in the tamper-evident activity log. Unlike [logOperation] this is not an
     * external NIP-55 request, so it uses the reserved [SELF_CALLER] sentinel (not
     * a real package name) and a fixed "allow" decision. Exporting a private key is
     * a high-sensitivity action that must always be audited.
     */
    suspend fun logKeyExport(operation: String) = logSelfEvent(operation)

    /**
     * Record a self-initiated, security-sensitive event (not an external NIP-55
     * request) in the tamper-evident activity log, using the reserved [SELF_CALLER]
     * sentinel and a fixed "allow" decision. [operation] names the event (see the
     * AUDIT_OP_* constants). Used for key exports and for account-lifecycle events
     * (switch, delete) so that operations leaving no NIP-55 request still leave an
     * audit trail.
     */
    suspend fun logSelfEvent(operation: String) {
        val timestamp = System.currentTimeMillis()
        auditWriter.append({ previousHash ->
            Nip55AuditLog(
                timestamp = timestamp,
                callerPackage = SELF_CALLER,
                requestType = operation,
                eventKind = EVENT_KIND_GENERIC,
                decision = "allow",
                wasAutomatic = false,
                previousHash = previousHash,
                entryHash = calculateEntryHash(
                    previousHash = previousHash,
                    callerPackage = SELF_CALLER,
                    requestType = operation,
                    eventKind = EVENT_KIND_GENERIC,
                    decision = "allow",
                    timestamp = timestamp,
                    wasAutomatic = false
                )
            )
        }, null)
    }

    // The hourly/daily/weekly limit thresholds + block decision live in Rust;
    // Android keeps the per-request velocity event log (Room) and feeds the
    // window counts in.
    suspend fun checkAndRecordVelocity(packageName: String, eventKind: Int?, enabled: Boolean = true): VelocityResult {
        if (!enabled) return VelocityResult.Allowed

        return database.withTransaction {
            val now = System.currentTimeMillis()
            val hourly = velocityDao.countSince(packageName, now - HOUR_MS)
            val daily = velocityDao.countSince(packageName, now - DAY_MS)
            val weekly = velocityDao.countSince(packageName, now - WEEK_MS)

            when (val decision = nip55CheckVelocity(hourly.toUInt(), daily.toUInt(), weekly.toUInt())) {
                is Nip55VelocityResult.Blocked -> {
                    val oldest = velocityDao.getOldestInWindow(packageName, now - decision.windowMs)
                    VelocityResult.Blocked(decision.reason, (oldest ?: now) + decision.windowMs)
                }
                Nip55VelocityResult.Allowed -> {
                    velocityDao.insert(VelocityEntry(packageName = packageName, timestamp = now, eventKind = eventKind))
                    velocityDao.deleteOlderThan(now - WEEK_MS)
                    VelocityResult.Allowed
                }
            }
        }
    }

    suspend fun getVelocityUsage(packageName: String): Triple<Int, Int, Int> {
        val now = System.currentTimeMillis()
        return Triple(
            velocityDao.countSince(packageName, now - HOUR_MS),
            velocityDao.countSince(packageName, now - DAY_MS),
            velocityDao.countSince(packageName, now - WEEK_MS)
        )
    }

    // Chain verification (keyed-HMAC walk: legacy/truncated/broken/tampered) lives
    // in Rust; Android supplies the ordered rows and the keystore HMAC key.
    suspend fun verifyAuditChain(): ChainVerificationResult =
        verifyAuditChainOnce().also {
            if (it !is ChainVerificationResult.Valid && it !is ChainVerificationResult.PartiallyVerified) {
                auditWriter.distrust()
            }
        }

    private suspend fun verifyAuditChainOnce(): ChainVerificationResult {
        val hmacKey = Nip55Database.getHmacKey()
            ?: throw IllegalStateException("HMAC key not initialized - cannot verify audit chain")
        // Walk rows + anchor + tamper flag atomically under the audit write lock so no
        // concurrent append/prune/clear can interleave between the reads. All
        // reconciliation then runs outside the lock on this consistent snapshot.
        val (scan, anchor, tamperDetected) = auditWriter.snapshot(hmacKey)
        val rustResult = scan.result
        val count = scan.count
        val latestHash = scan.latestHash
        val latestId = scan.latestId
        if (anchor == null) {
            return resolveChainVerification(tamperDetected, null, count, latestHash, latestId, rustResult)
        }
        val rustIntact = rustResult is ChainVerificationResult.Valid ||
            rustResult is ChainVerificationResult.PartiallyVerified
        // A crash between the row insert and the post-commit anchor advance leaves a legit
        // row durable with the anchor trailing by one; heal it rather than report Tampered.
        if (!tamperDetected &&
            isResumableAppend(anchor, count, scan.latestPreviousHash, latestHash, rustIntact)
        ) {
            auditWriter.reconcileAnchor(count, latestHash)
            return rustResult
        }
        // A crash between a head prune commit and its anchor advance leaves fewer rows with
        // the tail unchanged; re-pin to the lower count. Tail truncation changes the tail
        // hash, so it falls through to resolveChainVerification and is still flagged.
        if (!tamperDetected && isResumablePrune(anchor, count, latestHash, rustIntact)) {
            auditWriter.reconcileAnchor(count, latestHash)
            return rustResult
        }
        return resolveChainVerification(
            tamperDetected,
            anchor,
            count,
            latestHash,
            latestId,
            rustResult
        )
    }

    suspend fun getAuditLogCount(): Int = auditDao.getCount()

    suspend fun getAllPermissions(): List<Nip55Permission> = dao.getAll()

    suspend fun getAuditLog(limit: Int = 100): List<Nip55AuditLog> = auditDao.getRecent(limit)

    suspend fun getConnectedApps(): List<ConnectedAppInfo> {
        val now = System.currentTimeMillis()
        val nowElapsed = SystemClock.elapsedRealtime()
        // An app's own signing policy outlasts its grants and applies to its next request, so
        // the app stays listed while one is in force. Bunker clients are listed from the bunker.
        val pinned = appSettingsDao.getAll()
            .filter { it.signPolicyOverride != null && !it.isExpired(nowElapsed, now) }
            .map { it.callerPackage }
            .filterNot { it.startsWith("nip46:") }
            .toSet()
        return (dao.getAllCallerPackages(now, nowElapsed) + pinned).distinct().mapNotNull { pkg ->
            val live = liveRows(dao.getForCaller(pkg, now, nowElapsed), now, nowElapsed)
            if (live.isEmpty() && pkg !in pinned) return@mapNotNull null
            val appSettings = appSettingsDao.getSettings(pkg)
            ConnectedAppInfo(
                packageName = pkg,
                permissionCount = live.size,
                lastUsedTime = auditDao.getLastUsedTime(pkg),
                expiresAt = appSettings?.expiresAt
            )
        }.sortedByDescending { it.lastUsedTime ?: 0L }
    }

    suspend fun getAppSettings(callerPackage: String): Nip55AppSettings? =
        appSettingsDao.getSettings(callerPackage)

    /**
     * Sets [callerPackage]'s auto-disconnect window, returning false if it was refused.
     *
     * A window that already lapsed is retired first, as a refused request would retire it.
     * Renewing it in place would carry its grants, core override and opt-in into the live
     * row, and the app would auto-sign again without being re-approved. If the retirement
     * cannot be confirmed the renewal is refused, leaving the row expired.
     */
    suspend fun setAppExpiry(
        callerPackage: String,
        duration: AppExpiryDuration,
        signPolicyStore: SignPolicyStore?,
        autoSigning: AutoSigningSafeguards?
    ): Boolean {
        retireExpiredApp(callerPackage, signPolicyStore, autoSigning)
        @Suppress("DEPRECATION")
        val expiresAt = duration.expiresAt()
        return database.withTransaction {
            val existing = appSettingsDao.getSettings(callerPackage)
            if (existing?.isExpired() == true) return@withTransaction false
            if (expiresAt == null && existing?.signPolicyOverride == null) {
                appSettingsDao.delete(callerPackage)
            } else {
                val now = System.currentTimeMillis()
                val nowElapsed = SystemClock.elapsedRealtime()
                appSettingsDao.insertOrUpdate(
                    Nip55AppSettings(
                        callerPackage = callerPackage,
                        expiresAt = expiresAt,
                        signPolicyOverride = existing?.signPolicyOverride,
                        createdAt = now,
                        createdAtElapsed = nowElapsed,
                        durationMs = duration.millis
                    )
                )
            }
            true
        }
    }

    suspend fun isAppExpired(callerPackage: String): Boolean {
        val settings = appSettingsDao.getSettings(callerPackage) ?: return false
        return settings.isExpired()
    }

    suspend fun getPermissionsForCaller(callerPackage: String): List<Nip55Permission> {
        val now = System.currentTimeMillis()
        val nowElapsed = SystemClock.elapsedRealtime()
        return liveRows(dao.getForCaller(callerPackage, now, nowElapsed), now, nowElapsed)
    }

    // The SQL filters see only each row's own bound, not the core's cap on a sensitive
    // allow, so a capped row would be listed as active until the next launch cleanup.
    private fun liveRows(rows: List<Nip55Permission>, now: Long, nowElapsed: Long) =
        rows.filterNot { it.isExpired(nowElapsed, now) }

    suspend fun deletePermission(id: Long) = database.withTransaction {
        dao.getById(id)?.let { markRevoked(it.callerPackage) }
        dao.deleteById(id)
    }

    suspend fun updatePermissionDecision(
        id: Long,
        decision: PermissionDecision,
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int?
    ) {
        val kind = eventKind ?: EVENT_KIND_GENERIC
        // The row is read, checked and clamped inside the audit transaction, under the
        // writer's lock, so a change landing between the read and the update cannot leave
        // an allow on a lifetime the clamp never saw. Anything thrown here rolls back the
        // audit row with the update.
        logOperation(callerPackage, requestType, kind, decision.toString(), wasAutomatic = false) {
            val permission = dao.getById(id) ?: throw IllegalArgumentException("Permission not found: $id")
            if (permission.callerPackage != callerPackage) {
                throw IllegalArgumentException("CallerPackage mismatch for permission $id")
            }
            if (permission.requestType != requestType.name) {
                throw IllegalArgumentException("RequestType mismatch for permission $id: expected ${permission.requestType}, got ${requestType.name}")
            }
            if (permission.eventKind != kind) {
                throw IllegalArgumentException("EventKind mismatch for permission $id")
            }
            if (decision != PermissionDecision.ALLOW) markRevoked(callerPackage)
            val clamped = if (decision == PermissionDecision.ALLOW) clampOnAllow(permission) else null
            val updated = if (decision != PermissionDecision.ALLOW) {
                dao.updateDecisionClearingLifetime(id, decision.toString())
            } else if (clamped == null) {
                dao.updateDecision(id, decision.toString())
            } else {
                @Suppress("DEPRECATION")
                dao.updateDecisionWithLifetime(
                    id = id,
                    decision = decision.toString(),
                    expiresAt = clamped.expiresAt(),
                    createdAt = System.currentTimeMillis(),
                    createdAtElapsed = SystemClock.elapsedRealtime(),
                    durationMs = clamped.millis
                )
            }
            if (updated != 1) throw IllegalStateException("Permission $id changed before its decision was saved")
        }
    }

    /**
     * The lifetime an unbounded row has to be rewritten with when it is moved to
     * allow, or null when the row's stored lifetime stands as it is.
     *
     * A grant gets the sensitive-kind clamp applied at grant time, but a row stores
     * the lifetime it was given rather than the duration it was asked for, so flipping
     * only the decision would carry an unclamped lifetime into an allow. A deny is
     * never clamped, and rightly so, which is exactly how an unbounded row for a
     * sensitive kind comes to exist. Only an unbounded row is re-derived: every other
     * lifetime is already no looser than what a fresh grant of it would get, and
     * re-deriving one would hand back time the row had already spent.
     *
     * A flip carries no duration, so the duration asked for here is forever, which
     * is what a grant with no time box requests. The clamp itself stays in Rust.
     *
     * Tested on the millis rather than on forever: forever and just-this-time are both
     * unbounded as a [PermissionDuration], so naming the constant would let a future
     * clamp target of just-this-time through as the unbounded allow this exists to
     * prevent.
     */
    private fun clampOnAllow(permission: Nip55Permission): PermissionDuration? {
        // A bound the cap has already expired would keep the new allow expired, so that
        // row restarts on the clamp like an unbounded one.
        val bounded = permission.expiresAt != null || permission.durationMs != null
        if (bounded && !permission.isExpired()) return null
        val effective = nip55EffectiveGrantDuration(
            permission.eventKindOrNull,
            PermissionDuration.FOREVER.toUniffi()
        ).toDomain()
        return effective.takeIf { it.millis != null }
    }

    suspend fun setPermissionToAsk(
        callerPackage: String,
        requestType: Nip55RequestType,
        eventKind: Int?
    ) {
        val now = System.currentTimeMillis()
        val nowElapsed = SystemClock.elapsedRealtime()
        logOperation(callerPackage, requestType, eventKind, PermissionDecision.ASK.toString(), wasAutomatic = false) {
            dao.insertPermission(
                Nip55Permission(
                    callerPackage = callerPackage,
                    requestType = requestType.name,
                    eventKind = eventKind ?: EVENT_KIND_GENERIC,
                    decision = PermissionDecision.ASK.toString(),
                    expiresAt = null,
                    createdAt = now,
                    createdAtElapsed = nowElapsed,
                    durationMs = null
                )
            )
        }
    }

    suspend fun revokeAllForApp(callerPackage: String) {
        markRevoked(callerPackage)
        dao.deleteForCaller(callerPackage)
    }

    suspend fun revokeAllPermissions() {
        val _ = revokedAll.incrementAndGet()
        dao.deleteAll()
    }

    /**
     * Whether the saved permissions and trusted callers were given for [account]. With no
     * owner recorded, which is an install from before this was tracked or one whose
     * approvals were wiped with no account left, [account] becomes the owner.
     */
    suspend fun approvalsBelongTo(account: String?): Boolean = database.withTransaction {
        val owner = dao.getOwner()
        if (owner == null && account != null) dao.setOwner(Nip55ApprovalOwner(account = account))
        owner == null || owner == account
    }

    /**
     * Revokes every permission and makes [account] the owner of what is saved from here on.
     * One transaction, so no crash or power loss can leave the old rows under the new owner.
     */
    suspend fun handOverTo(account: String?) {
        val _ = revokedAll.incrementAndGet()
        database.withTransaction {
            dao.deleteAll()
            if (account == null) dao.deleteOwner() else dao.setOwner(Nip55ApprovalOwner(account = account))
        }
    }

    /**
     * Wipe every app settings row on an account switch.
     *
     * The core tiers stay. They are scoped to the account that set them, so the next
     * account cannot read them, and clearing one would store a "follows global" marker
     * that is looser than an unscoped legacy tier the core still applies as a floor
     * until an account adopts it.
     * Without its row a tier resolves to Manual, so returning to that account cannot
     * widen anything either. A row that cannot be deleted is rewritten to the strictest
     * tier with no window instead, so it cannot hand the next account the previous one's
     * choice.
     */
    suspend fun clearAllAppSettings() {
        wipeStep("enumerate rows") { appSettingsDao.getAll() }.orEmpty().forEach { row ->
            val deleted = wipeStep("clear ${row.callerPackage}") { appSettingsDao.delete(row.callerPackage) } != null
            if (!deleted) wipeStep("tombstone ${row.callerPackage}") { strictestTombstone(row.callerPackage) }
        }
    }

    private suspend fun strictestTombstone(callerPackage: String) {
        appSettingsDao.insertOrUpdate(
            Nip55AppSettings(
                callerPackage = callerPackage,
                expiresAt = null,
                signPolicyOverride = SignPolicy.MANUAL.ordinal,
                createdAt = System.currentTimeMillis(),
                createdAtElapsed = SystemClock.elapsedRealtime(),
                durationMs = null
            )
        )
    }

    /**
     * One best-effort step of the account-switch wipe.
     *
     * Each step is isolated so a single failure cannot leave the rest of the previous
     * account's tiers in place. Cancellation is rethrown rather than swallowed, so a
     * cancelled switch stops instead of wiping on, and a real failure is logged under
     * DEBUG, because a wipe that silently touched nothing is indistinguishable from a
     * clean one otherwise.
     */
    private inline fun <T> wipeStep(what: String, block: () -> T): T? =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) Log.e("PermissionStore", "account-switch wipe: $what", e)
            null
        }

    suspend fun clearAllVelocity() = velocityDao.deleteAll()

    suspend fun clearAuditLog() = auditWriter.clear()

    suspend fun getDistinctPermissionCallers(): List<String> = dao.getDistinctCallers()

    suspend fun getAuditLogPage(
        limit: Int,
        offset: Int,
        callerPackage: String? = null
    ): List<Nip55AuditLog> {
        val safeLimit = limit.coerceIn(1, 100)
        val safeOffset = offset.coerceAtLeast(0)
        return if (callerPackage != null) {
            auditDao.getPageForCaller(callerPackage, safeLimit, safeOffset)
        } else {
            auditDao.getPage(safeLimit, safeOffset)
        }
    }

    suspend fun getDistinctAuditCallers(): List<String> = auditDao.getDistinctCallers()

    suspend fun getLastUsedTimeForPermission(
        callerPackage: String,
        requestType: String,
        eventKind: Int?
    ): Long? = auditDao.getLastUsedTimeForPermission(callerPackage, requestType, eventKind ?: EVENT_KIND_GENERIC)

    suspend fun getAllAppSettings(): List<Nip55AppSettings> = appSettingsDao.getAll()

    // The row's copy of the tier. AppSignPolicyOverrides resolves the policy from the
    // core floored by this value, so it is not the policy on its own. Test-only; no
    // main-source caller reads it.
    suspend fun getAppSignPolicyOverride(callerPackage: String): Int? =
        appSettingsDao.getSettings(callerPackage)?.signPolicyOverride

    suspend fun setAppSignPolicyOverride(callerPackage: String, signPolicyOrdinal: Int?) {
        val existing = appSettingsDao.getSettings(callerPackage)
        // Writing over a lapsed row would end its expiry without retiring its grants and
        // opt-in. The caller retires it first, so this only fires on a window that lapsed
        // since that check.
        check(existing?.isExpired() != true) { "App window lapsed" }
        if (signPolicyOrdinal == null && existing?.expiresAt == null) {
            appSettingsDao.delete(callerPackage)
        } else {
            val now = System.currentTimeMillis()
            val nowElapsed = SystemClock.elapsedRealtime()
            appSettingsDao.insertOrUpdate(
                Nip55AppSettings(
                    callerPackage = callerPackage,
                    expiresAt = existing?.expiresAt,
                    signPolicyOverride = signPolicyOrdinal,
                    createdAt = existing?.createdAt ?: now,
                    createdAtElapsed = existing?.createdAtElapsed ?: nowElapsed,
                    durationMs = existing?.durationMs
                )
            )
        }
    }

    /**
     * Drops the settings row only. The row is the index for the package's core
     * sign-policy tier, so a caller that wants the override gone has to clear the tier
     * too, as [cleanupExpired] does; otherwise the tier is left
     * in the core where nothing can reach it. Safe as it stands because every caller is
     * test teardown.
     */
    suspend fun clearAppSettings(callerPackage: String) {
        appSettingsDao.delete(callerPackage)
    }

    // Answered from the writer's familiarity, which counts only rows of a chain that
    // verified, since a row written without the key could otherwise lift the first-kind
    // risk factor. Bounded because the writer's lock can be held by a stalled append, and
    // an unknown history reads as never signed, which keeps the factor.
    suspend fun hasSignedKindBefore(callerPackage: String, eventKind: Int): Boolean =
        withContext(Dispatchers.IO) {
            withTimeoutOrNull(FAMILIARITY_BUDGET_MS) {
                auditWriter.familiar(callerPackage, eventKind, ::chainIntact)
            } ?: false
        }

    // The verdict [verifyAuditChain] reaches on the same rows, without its anchor heals,
    // which a calling app must not be able to trigger.
    private fun chainIntact(scan: AuditChainScan, anchor: AuditAnchor?, tamperDetected: Boolean): Boolean {
        val rustResult = scan.result
        val rustIntact = rustResult is ChainVerificationResult.Valid ||
            rustResult is ChainVerificationResult.PartiallyVerified
        if (tamperDetected) return false
        if (anchor == null) return rustIntact && scan.count == 0L
        val count = scan.count
        val latestHash = scan.latestHash
        if (isResumableAppend(anchor, count, scan.latestPreviousHash, latestHash, rustIntact) ||
            isResumablePrune(anchor, count, latestHash, rustIntact)
        ) {
            return true
        }
        val result = resolveChainVerification(false, anchor, count, latestHash, scan.latestId, rustResult)
        return result is ChainVerificationResult.Valid || result is ChainVerificationResult.PartiallyVerified
    }

    suspend fun getAppAgeMs(callerPackage: String): Long? =
        riskAssessor.getAppAgeMs(callerPackage)
}

fun formatRequestType(type: String): String =
    type.replace("_", " ").lowercase().replaceFirstChar { it.uppercase() }

fun formatRelativeTime(timestamp: Long): String {
    val diff = System.currentTimeMillis() - timestamp
    return when {
        diff < MINUTE_MS -> "just now"
        diff < HOUR_MS -> "${diff / MINUTE_MS}m ago"
        diff < DAY_MS -> "${diff / HOUR_MS}h ago"
        diff < WEEK_MS -> "${diff / DAY_MS}d ago"
        else -> java.text.SimpleDateFormat("MMM d", java.util.Locale.getDefault()).format(java.util.Date(timestamp))
    }
}

fun findRequestType(name: String): Nip55RequestType? =
    Nip55RequestType.entries.find { it.name == name }

fun formatExpiry(timestamp: Long): String {
    val remaining = timestamp - System.currentTimeMillis()
    return when {
        remaining <= 0 -> "expired"
        remaining < MINUTE_MS -> "<1m"
        remaining < HOUR_MS -> "in ${remaining / MINUTE_MS}m"
        remaining < DAY_MS -> "in ${remaining / HOUR_MS}h"
        remaining < WEEK_MS -> "in ${remaining / DAY_MS}d"
        else -> java.text.SimpleDateFormat("MMM d", java.util.Locale.getDefault()).format(java.util.Date(timestamp))
    }
}

private fun calculateEntryHash(
    previousHash: String?,
    callerPackage: String,
    requestType: String,
    eventKind: Int?,
    decision: String,
    timestamp: Long,
    wasAutomatic: Boolean,
    requestId: String? = null
): String {
    val hmacKey = Nip55Database.getHmacKey()
        ?: throw IllegalStateException("HMAC key not initialized - cannot compute audit entry hash")
    return nip55AuditEntryHash(
        previousHash,
        callerPackage,
        requestType,
        eventKind,
        decision,
        timestamp,
        wasAutomatic,
        requestId,
        hmacKey
    )
}

internal fun signedKindBefore(entries: List<Nip55AuditLog>, callerPackage: String, eventKind: Int): Boolean =
    AuditFamiliarity(trusted = true).apply { entries.forEach(::add) }.signed(callerPackage, eventKind)

internal fun Nip55AuditLog.toRustAuditEntry(): Nip55AuditEntry =
    Nip55AuditEntry(
        id = id,
        timestamp = timestamp,
        caller = callerPackage,
        requestType = requestType,
        eventKind = eventKind,
        decision = decision,
        wasAutomatic = wasAutomatic,
        requestId = requestId,
        previousHash = previousHash,
        entryHash = entryHash
    )

internal fun Nip55ChainStatus.toChainVerificationResult(): ChainVerificationResult =
    when (this) {
        is Nip55ChainStatus.Valid -> ChainVerificationResult.Valid
        is Nip55ChainStatus.PartiallyVerified ->
            ChainVerificationResult.PartiallyVerified(legacyEntriesSkipped.toInt())
        is Nip55ChainStatus.Truncated -> ChainVerificationResult.Truncated(entryId)
        is Nip55ChainStatus.Broken -> ChainVerificationResult.Broken(entryId)
        is Nip55ChainStatus.Tampered -> ChainVerificationResult.Tampered(entryId)
    }

internal fun Nip55Permission.toStoredPermission(): Nip55StoredPermission =
    Nip55StoredPermission(
        decision = decision,
        expiresAt = expiresAt,
        createdAt = createdAt,
        createdAtElapsed = createdAtElapsed,
        durationMs = durationMs
    )

private fun Nip55PermissionDecision.toPermissionDecision(): PermissionDecision =
    when (this) {
        Nip55PermissionDecision.ALLOW -> PermissionDecision.ALLOW
        Nip55PermissionDecision.DENY -> PermissionDecision.DENY
        Nip55PermissionDecision.ASK -> PermissionDecision.ASK
    }

private fun PermissionDuration.toUniffi(): Nip55PermissionDuration =
    when (this) {
        PermissionDuration.JUST_THIS_TIME -> Nip55PermissionDuration.JUST_THIS_TIME
        PermissionDuration.ONE_MINUTE -> Nip55PermissionDuration.ONE_MINUTE
        PermissionDuration.FIVE_MINUTES -> Nip55PermissionDuration.FIVE_MINUTES
        PermissionDuration.TEN_MINUTES -> Nip55PermissionDuration.TEN_MINUTES
        PermissionDuration.ONE_HOUR -> Nip55PermissionDuration.ONE_HOUR
        PermissionDuration.ONE_DAY -> Nip55PermissionDuration.ONE_DAY
        PermissionDuration.FOREVER -> Nip55PermissionDuration.FOREVER
    }

private fun Nip55PermissionDuration.toDomain(): PermissionDuration =
    when (this) {
        Nip55PermissionDuration.JUST_THIS_TIME -> PermissionDuration.JUST_THIS_TIME
        Nip55PermissionDuration.ONE_MINUTE -> PermissionDuration.ONE_MINUTE
        Nip55PermissionDuration.FIVE_MINUTES -> PermissionDuration.FIVE_MINUTES
        Nip55PermissionDuration.TEN_MINUTES -> PermissionDuration.TEN_MINUTES
        Nip55PermissionDuration.ONE_HOUR -> PermissionDuration.ONE_HOUR
        Nip55PermissionDuration.ONE_DAY -> PermissionDuration.ONE_DAY
        Nip55PermissionDuration.FOREVER -> PermissionDuration.FOREVER
    }
