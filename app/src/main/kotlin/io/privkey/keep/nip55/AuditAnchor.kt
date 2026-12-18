package io.privkey.keep.nip55

import io.privkey.keep.storage.PrefRead

/**
 * Tamper-resistant tail marker for the NIP-55 audit chain, persisted OUTSIDE Room
 * (in the Keystore-backed encrypted prefs that also hold the HMAC key) so an
 * attacker with on-device Room write access cannot forge it.
 */
data class AuditAnchor(val latestEntryHash: String, val entryCount: Long)

/**
 * The four stored values that carry the anchor, as one read of them leaves it.
 *
 * [unreadable] is the case the ordinary getters cannot report. A value that is on disk
 * and will not decrypt reads as the caller's default, which here means "nothing is
 * pinned" for the anchor and "nothing seen" for the two markers, and those are the
 * answer an attacker with write access to the preferences file wants: an unpinned anchor
 * is re-pinned to whatever the audit table now holds, and a cleared flag drops the
 * evidence that the table was ever mutated out of band. Corrupting one entry takes the
 * same access as deleting it, so neither may be read as an absence.
 *
 * [flagged] is the stored flag alone, so the append path can tell evidence it has
 * already recorded from evidence it still has to write down.
 *
 * The four values are held in one entry ([encodeAuditAnchorState]), so none of them can
 * be deleted alone: deleting the entry deletes the whole anchor. Four separate entries,
 * as an earlier version wrote them, are read until the first write replaces them, and
 * there the rule is not applied to an absent tamper flag, since a pinned anchor beside
 * none was that version's steady state. Ceiling: deleting the flag entry of such an
 * install before that first write reads as no tamper.
 */
internal data class AuditAnchorState(
    val anchor: AuditAnchor?,
    val flagged: Boolean,
    val clearPending: Boolean,
    val unreadable: Boolean
) {
    val tamperDetected: Boolean get() = flagged || unreadable
}

private const val ANCHOR_STATE_VERSION = "1"
private const val ANCHOR_STATE_SEPARATOR = "|"

/**
 * The one entry holding all four values: version, count, tamper flag, clear marker, then
 * the tail hash, last so nothing it contains can shift the fields before it. An absent
 * anchor is an empty count and hash, which a write over an unreadable read leaves.
 */
internal fun encodeAuditAnchorState(anchor: AuditAnchor?, flagged: Boolean, clearPending: Boolean): String =
    listOf(
        ANCHOR_STATE_VERSION,
        anchor?.entryCount?.toString() ?: "",
        if (flagged) "1" else "0",
        if (clearPending) "1" else "0",
        anchor?.latestEntryHash ?: "",
    ).joinToString(ANCHOR_STATE_SEPARATOR)

/**
 * Decides the anchor from the one entry, or from the four an earlier version wrote,
 * [legacy], when it is absent. An entry that will not decrypt or does not parse is tamper,
 * and its clear marker is not acted on, as with a marker of its own.
 *
 * Pure function: no storage, no native calls, fully unit-testable.
 */
internal fun resolveStoredAuditAnchorState(
    stored: PrefRead<String>,
    legacy: () -> AuditAnchorState
): AuditAnchorState = when (stored) {
    PrefRead.Absent -> legacy()
    PrefRead.Unreadable -> UNREADABLE_ANCHOR_STATE
    is PrefRead.Found -> decodeAuditAnchorState(stored.value)
}

private val UNREADABLE_ANCHOR_STATE = AuditAnchorState(null, flagged = false, clearPending = false, unreadable = true)

private fun decodeAuditAnchorState(value: String): AuditAnchorState {
    val fields = value.split(ANCHOR_STATE_SEPARATOR, limit = 5)
    if (fields.size != 5 || fields[0] != ANCHOR_STATE_VERSION) return UNREADABLE_ANCHOR_STATE
    val flagged = bit(fields[2]) ?: return UNREADABLE_ANCHOR_STATE
    val clearPending = bit(fields[3]) ?: return UNREADABLE_ANCHOR_STATE
    val count: PrefRead<Long>
    val hash: PrefRead<String>
    if (fields[1].isEmpty()) {
        if (fields[4].isNotEmpty()) return UNREADABLE_ANCHOR_STATE
        count = PrefRead.Absent
        hash = PrefRead.Absent
    } else {
        count = PrefRead.Found(fields[1].toLongOrNull() ?: return UNREADABLE_ANCHOR_STATE)
        hash = PrefRead.Found(fields[4])
    }
    val state = resolveAuditAnchorState(count, hash, PrefRead.Found(flagged), PrefRead.Found(clearPending))
    return if (state.unreadable) UNREADABLE_ANCHOR_STATE else state
}

private fun bit(field: String): Boolean? = when (field) {
    "1" -> true
    "0" -> false
    else -> null
}

/**
 * What one read of the two anchor halves found. Both the verdict and the mint refusal
 * decide over this, and they held a copy of the rule each until the copies disagreed on a
 * zero count beside a non-empty tail hash.
 */
private sealed interface AnchorPair {
    /** Neither half is stored: the first launch on an install that predates the anchor. */
    object Absent : AnchorPair

    /** Both halves read, and together they are a pair a writer here produces. */
    data class Pinned(val anchor: AuditAnchor) : AnchorPair

    /** A pair nothing here wrote, which is the access an attacker needs to forge one. */
    object Unusable : AnchorPair
}

/**
 * Reads the pair under the one rule both callers need: the halves are written in a single
 * commit out of a single table read, so the only pairs a writer here produces are both
 * absent, a positive count beside the tail hash it was counted with, and the zero count
 * beside the empty hash the reset writes.
 *
 * Everything else is a pair nothing here wrote, and deleting or corrupting an entry takes
 * the same access as replacing it: a half-present pair, an unreadable half, a negative
 * count, and a zero count beside a non-empty hash, which is what restoring one half from
 * an older copy of the file produces.
 */
private fun anchorPair(count: PrefRead<Long>, hash: PrefRead<String>): AnchorPair {
    if (count is PrefRead.Absent && hash is PrefRead.Absent) return AnchorPair.Absent
    if (count !is PrefRead.Found || hash !is PrefRead.Found) return AnchorPair.Unusable
    if (count.value < 0L) return AnchorPair.Unusable
    if (count.value == 0L && hash.value.isNotEmpty()) return AnchorPair.Unusable
    return AnchorPair.Pinned(AuditAnchor(hash.value, count.value))
}

/**
 * Decides the anchor from the four reads, treating one that produced no value as tamper
 * rather than as a fresh install.
 *
 * Only [AnchorPair.Absent] is a genuine absence: the first launch on an install that
 * predates the anchor, which the caller trust-on-first-use seeds.
 *
 * [clearMarker] is the one value whose fault does not change what the caller does with
 * it: only a stored true is a pending clear. Acting on a marker that will not decrypt
 * sends the reconcile into resetAuditAnchor against a table nobody emptied, which
 * completes a clear nobody asked for and destroys the anchor evidence of the truncation
 * that left the table empty, and an emptied table against a pinned anchor is caught by
 * the next write anyway, since neither resumable case covers an empty tail against a
 * non-empty anchor hash. It is still evidence, so it counts toward [unreadable]: not
 * acting on a fault and not recording it are separate decisions, and nothing else in the
 * file ever rewrites that entry.
 *
 * Pure function: no storage, no native calls, fully unit-testable.
 */
internal fun resolveAuditAnchorState(
    count: PrefRead<Long>,
    hash: PrefRead<String>,
    tamperFlag: PrefRead<Boolean>,
    clearMarker: PrefRead<Boolean>
): AuditAnchorState {
    val flagged = tamperFlag is PrefRead.Found && tamperFlag.value
    val clearPending = clearMarker is PrefRead.Found && clearMarker.value
    val markerFault = tamperFlag is PrefRead.Unreadable || clearMarker is PrefRead.Unreadable
    return when (val pair = anchorPair(count, hash)) {
        AnchorPair.Absent -> AuditAnchorState(null, flagged, clearPending, markerFault)
        is AnchorPair.Pinned -> AuditAnchorState(pair.anchor, flagged, clearPending, markerFault)
        AnchorPair.Unusable -> AuditAnchorState(null, flagged, clearPending, unreadable = true)
    }
}

/**
 * Whether rows are chained under the audit HMAC secret, which is what refuses to mint a
 * replacement over an absent one.
 *
 * Minting restarts the chain: every row written under the old secret stops verifying, and
 * nothing records that the secret changed. The Rust walk does report the first old-secret
 * row as tampered, but only when something asks it to, and the 30-day prune that runs on
 * every launch deletes those rows, after which the walk reports a dangling head that
 * [resolveChainVerification] trusts the anchor over and calls valid.
 *
 * The anchor count is the signal rather than the database file, which is non-empty from
 * first use onward whether or not an audit row was ever chained, so refusing on it would
 * refuse a lost secret with nothing to lose. The anchor advance follows every append and
 * prune and [resetAuditAnchor] zeroes the count after a sanctioned clear, so a count
 * above zero means rows are chained under the secret being replaced.
 *
 * Both halves absent has to mint, and the state that needs it is a genuine first run, not
 * an upgrade: an install that still holds its secret returns before this is consulted, so
 * an install from before the anchor shipped never reaches it. What the concession leaves
 * open is deleting both halves beside the secret, which reads as that first run. Telling
 * the two apart takes the one signal that is not available here, whether the audit table
 * has rows, since the mint runs before Room is built; the database file is no substitute,
 * being non-empty from first use onward, so keying on it would refuse an install from
 * before the secret shipped (v0.4.0) and never open again. Tracked separately, with the
 * deferral it needs.
 *
 * Every other shape refuses: a count above zero, and every pair nothing here wrote, since
 * the access that produces one is the access that deletes the secret.
 *
 * The anchor is unforgeable without the Keystore, and it is replayable: a stored value is
 * bound to its name and not to a version, so an older authentic pair still decrypts. A
 * pair restored from a snapshot taken while the table was empty mints. Tracked separately
 * with the rest of the rollback exposure.
 *
 * Pure function: no storage, no native calls, fully unit-testable.
 */
internal fun auditChainExists(count: PrefRead<Long>, hash: PrefRead<String>): Boolean =
    when (val pair = anchorPair(count, hash)) {
        AnchorPair.Absent -> false
        is AnchorPair.Pinned -> pair.anchor.entryCount > 0L
        AnchorPair.Unusable -> true
    }

/**
 * [auditChainExists] over the one entry, or over the earlier version's two anchor halves
 * when it is absent. An anchor the entry does not carry is a chain only when the tamper
 * flag says one was there, since a write over an unreadable read is what leaves it out.
 */
internal fun auditChainExists(stored: PrefRead<String>, legacyCount: PrefRead<Long>, legacyHash: PrefRead<String>): Boolean {
    if (stored is PrefRead.Absent) return auditChainExists(legacyCount, legacyHash)
    val state = resolveStoredAuditAnchorState(stored) { UNREADABLE_ANCHOR_STATE }
    if (state.unreadable) return true
    val anchor = state.anchor ?: return state.flagged
    return anchor.entryCount > 0L
}

/**
 * Whether the rows an audit write is about to change disagree with the anchor they were
 * pinned against, which is out-of-band mutation.
 *
 * An unreadable read takes precedence over every healing case below: those re-pin to an
 * anchor they have read, and a fault means there is no anchor to heal toward.
 *
 * Pure function over the row facts the caller supplies: no storage, no DAO.
 */
internal fun anchorMismatchVerdict(
    state: AuditAnchorState,
    entryCount: Long,
    latestEntryHash: String,
    newestPreviousHash: String?
): Boolean {
    if (state.unreadable) return true
    val anchor = state.anchor ?: return false
    if (latestEntryHash == anchor.latestEntryHash && entryCount == anchor.entryCount) return false
    // A legit append whose post-commit anchor advance was lost to a crash leaves the DB
    // one row ahead, chained onto the anchored tail. Re-pin without flagging.
    if (isResumableAppend(anchor, entryCount, newestPreviousHash, latestEntryHash, rustIntact = true)) {
        return false
    }
    // Likewise a crash-interrupted head prune: fewer rows but the same tail. The Rust
    // walk at verify time is authoritative for the rustIntact assumption here.
    if (isResumablePrune(anchor, entryCount, latestEntryHash, rustIntact = true)) return false
    return true
}

/**
 * Reconciles the Rust chain walk against the stored [anchor] to catch attacks the
 * walk alone cannot see: tail truncation (newest rows deleted, leaving an
 * otherwise-valid prefix) and head fabrication (rows prepended, which the walk
 * would excuse as legacy / [ChainVerificationResult.PartiallyVerified]).
 *
 * A Rust integrity failure ([ChainVerificationResult.Broken]/[ChainVerificationResult.Tampered])
 * is never downgraded. A null anchor (first run on an upgraded install) defers to
 * the Rust result so the caller can trust-on-first-use seed it.
 *
 * A set [tamperDetected] sticky flag (out-of-band mutation caught at append/prune
 * time) is authoritative: it overrides any now-consistent chain the walk reports.
 *
 * Pure function: no storage, no native calls, fully unit-testable.
 */
internal fun resolveChainVerification(
    tamperDetected: Boolean,
    anchor: AuditAnchor?,
    entryCount: Long,
    latestEntryHash: String,
    latestEntryId: Long,
    rustResult: ChainVerificationResult
): ChainVerificationResult {
    if (tamperDetected) return ChainVerificationResult.Tampered(latestEntryId)
    if (rustResult is ChainVerificationResult.Broken || rustResult is ChainVerificationResult.Tampered) {
        return rustResult
    }
    if (anchor == null) return rustResult
    if (entryCount > anchor.entryCount) {
        return ChainVerificationResult.Tampered(latestEntryId)
    }
    if (entryCount < anchor.entryCount || latestEntryHash != anchor.latestEntryHash) {
        return ChainVerificationResult.Truncated(latestEntryId)
    }
    // Anchor matches the DB exactly (count + tail). A Rust Truncated here means the head
    // row's previousHash dangles, a sanctioned head prune whose post-commit anchor we
    // already advanced, not an attack: deleting head rows drops count below the anchor
    // (caught above) and altering the tail fails the tail-hash check above. The keystore
    // anchor (which a Room-write attacker cannot forge) vouches that this exact (count,
    // tail) is the pruned state, so trust it over the dangling-head walk.
    if (rustResult is ChainVerificationResult.Truncated) return ChainVerificationResult.Valid
    return rustResult
}

/**
 * Trust-on-first-use seed decision: only seed the anchor when there is none yet
 * (fresh/upgraded install) AND the Rust walk reports an intact chain, so a
 * corrupt chain is never baselined as the source of truth.
 *
 * [ChainVerificationResult.PartiallyVerified] (leading legacy/empty-hash rows) is
 * intentionally seeded, NOT declined. Seeding pins the total count so any LATER
 * prepend or truncation is caught by [resolveChainVerification]; declining would
 * leave the anchor null and forfeit that forward protection. The only residual —
 * legacy rows prepended BEFORE this first seed — is already excused-as-legacy by
 * the Rust walk whether or not we seed, and is bounded to 1024 rows by the Rust
 * leading-legacy cap (keep PR #842). PartiallyVerified is also effectively
 * unreachable in the field: legacy rows are pruned at 30 days on every launch.
 * If a strict chained-count guarantee is ever required, wire the Rust tip MAC
 * (`nip55VerifyAuditChainWithTip`, already chained-count based) rather than
 * reworking this total-count anchor. See keep-android-6mjx.
 */
internal fun shouldSeed(anchor: AuditAnchor?, rustResult: ChainVerificationResult): Boolean =
    anchor == null &&
        (rustResult is ChainVerificationResult.Valid ||
            rustResult is ChainVerificationResult.PartiallyVerified)

/**
 * True when the DB is exactly one append ahead of the [anchor] and that newest row
 * chains onto the anchored tail ([newestPreviousHash] == [AuditAnchor.latestEntryHash]).
 *
 * The anchor advances only after the Room transaction commits, so a crash (or a
 * not-yet-visible concurrent append) can leave a legitimately-appended row durable
 * while the anchor still trails by one. Re-pinning instead of flagging is safe: a
 * forged extra row cannot carry a valid HMAC [Nip55AuditLog.entryHash], so it is
 * still caught by the Rust walk at verify time. Callers that have a Rust result
 * should additionally require [rustIntact] before treating this as benign.
 *
 * A legitimate crash-resumed append always carries a real (non-empty) HMAC
 * [latestEntryHash]; an all-legacy head injection against the empty zero anchor has
 * an empty tail, so requiring [latestEntryHash] non-empty makes that injection fall
 * through to resolveChainVerification → Tampered instead of being anchored as history.
 */
internal fun isResumableAppend(
    anchor: AuditAnchor,
    entryCount: Long,
    newestPreviousHash: String?,
    latestEntryHash: String,
    rustIntact: Boolean
): Boolean =
    rustIntact &&
        latestEntryHash.isNotEmpty() &&
        entryCount == anchor.entryCount + 1L &&
        // The first row after a reset chains onto the empty zero anchor: its
        // previousHash is null, which must read as equal to the "" anchor tail.
        (newestPreviousHash ?: "") == anchor.latestEntryHash

/**
 * True when the DB has fewer rows than the [anchor] but its newest row's hash still
 * matches the anchored tail. That is exactly the footprint of a head prune (oldest
 * rows removed, tail untouched) whose post-commit anchor advance was lost to a crash:
 * safe to re-pin to the lower count. Tail truncation deletes the newest rows, so the
 * tail hash would differ and this stays false. Callers must require [rustIntact].
 */
internal fun isResumablePrune(
    anchor: AuditAnchor,
    entryCount: Long,
    latestEntryHash: String,
    rustIntact: Boolean
): Boolean =
    rustIntact &&
        entryCount < anchor.entryCount &&
        entryCount > 0L &&
        latestEntryHash == anchor.latestEntryHash
