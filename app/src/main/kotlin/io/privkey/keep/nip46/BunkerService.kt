package io.privkey.keep.nip46

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.widget.Toast
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import io.privkey.keep.BuildConfig
import io.privkey.keep.filterRelaysForProxy
import io.privkey.keep.filterRelaysPreConnection
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.MainActivity
import io.privkey.keep.R
import io.privkey.keep.nip55.EventLogCategory
import io.privkey.keep.nip55.EventLogLevel
import io.privkey.keep.nip55.EventLogStore
import io.privkey.keep.nip55.Nip55Database
import io.privkey.keep.nip55.PermissionStore
import io.privkey.keep.service.NetworkConnectivityManager
import io.privkey.keep.uniffi.BunkerApprovalRequest
import io.privkey.keep.uniffi.BunkerApprovalResult
import io.privkey.keep.uniffi.BunkerCallbacks
import io.privkey.keep.uniffi.BunkerClientRecord
import io.privkey.keep.uniffi.BunkerClientState
import io.privkey.keep.uniffi.BunkerHandler
import io.privkey.keep.uniffi.BunkerConfigInfo
import io.privkey.keep.uniffi.BunkerLogEvent
import io.privkey.keep.uniffi.BunkerRememberDuration
import io.privkey.keep.uniffi.BunkerStatus
import io.privkey.keep.uniffi.ConnectAuthorization
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.LegacyBunkerMarks
import io.privkey.keep.uniffi.LegacyMarkAdoption
import io.privkey.keep.uniffi.Nip46BunkerRateLimiter
import io.privkey.keep.uniffi.NostrConnectInfo
import io.privkey.keep.uniffi.Nip55RequestType
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * The clients a revoke covers: [pubkeys], or for Revoke All (null) every client the config,
 * the authorized cache or a connect still being saved knows about. Lowercased, since pubkeys
 * are compared lowercased everywhere else.
 */
internal fun revokedClientSet(
    pubkeys: Collection<String>?,
    configured: Collection<String>,
    cached: Collection<String>,
    pending: Collection<String>,
): Set<String> = (pubkeys ?: (configured + cached + pending)).map { it.lowercase() }.toSet()

/** A core record a bunker start needs that is stored but will not load. */
internal enum class UnreadableBunkerRecord {
    /** The plan of the marks from before per-account bunkers. */
    LEGACY_MARKS,

    /** The revokes the core still owes. */
    OWED_REVOKES,
}

/**
 * Whether a connect to a bunker started at [generation] is reported after a revoke that
 * covers its client: one of that client ([clientRevokedAt], null if never revoked), or one
 * of every client ([everyClientRevokedAt]). A revoke of other clients does not count.
 */
internal fun revokedSince(generation: Long, everyClientRevokedAt: Long, clientRevokedAt: Long?): Boolean =
    maxOf(everyClientRevokedAt, clientRevokedAt ?: 0L) > generation

/**
 * The revoke mark for a client a start at [startGeneration] cut off, given its [current] one.
 * The start's own generation refuses saves from earlier starts and admits a pairing again on
 * this one, which the cut-off client can only make with the credentials this start serves.
 */
internal fun cutOffRevokedAt(startGeneration: Long, current: Long?): Long =
    maxOf(startGeneration, current ?: 0L)

/**
 * Whether a client the core accepted from a `nostrconnect://` link, or readmitted, is let past
 * the request gate: only while the bunker config, read under the lock revokes hold, still lists
 * it and no revoke covering it came after [generation], read before the accept began or the
 * bunker started. A revoke that landed before that does not count; one that landed after it wins.
 */
internal fun admitsListedClient(
    authorizedClients: Collection<String>,
    pubkey: String,
    generation: Long,
    everyClientRevokedAt: Long,
    clientRevokedAt: Long?,
): Boolean =
    authorizedClients.any { it.equals(pubkey, ignoreCase = true) } &&
        !revokedSince(generation, everyClientRevokedAt, clientRevokedAt)

/**
 * Whether the bunker serving now, [service] running [handler], is the one captured as
 * [servedService] and [servedHandler] when the user tapped Connect. A restart in between
 * installs a new handler, and an accept approved on one bunker never runs on its replacement.
 */
internal fun isSameServingBunker(servedService: Any?, servedHandler: Any?, service: Any?, handler: Any?): Boolean =
    servedService != null && servedHandler != null && servedService === service && servedHandler === handler

class BunkerService : Service() {

    companion object {
        private const val TAG = "BunkerService"
        private const val CHANNEL_ID = "keep_bunker_service"
        private const val NOTIFICATION_ID = 2

        private const val MAX_PENDING_APPROVALS = 10
        private const val MAX_CONCURRENT_PER_CLIENT = 3
        private const val MAX_START_RETRIES = 5
        private const val START_RETRY_DELAY_MS = 2_000L
        private const val LEGACY_MARKS_NOT_APPLIED =
            "not started: revokes from an earlier version are not applied yet; turn the bunker on to try again"
        private const val APPROVAL_CHANNEL_ID = "keep_bunker_approvals"
        private const val APPROVAL_NOTIFICATION_ID_BASE = 0x4E46

        // Kept clearly inside the core's own 60 second backstop on this same wait. With
        // equal deadlines an approval landing at the boundary would be shown to the user
        // as given while the core had already denied it, so this side has to be the one
        // that decides.
        internal const val APPROVAL_TIMEOUT_MS = 55_000L
        private const val MAX_TRACKED_CLIENTS = 1000
        internal const val MAX_AUTHORIZED_CLIENTS = 100

        internal fun startBunkerThroughProxy(
            handler: BunkerHandler,
            relays: List<String>,
            callbacks: BunkerCallbacks,
            proxyPort: UShort,
            account: String? = null,
        ) = handler.startBunkerWithProxy(relays, callbacks, "127.0.0.1", proxyPort, account)

        internal fun clientsOverCap(clients: List<String>): List<String> =
            clients.dropLast(MAX_AUTHORIZED_CLIENTS)

        /**
         * Revokes the oldest clients past [MAX_AUTHORIZED_CLIENTS], which a list saved before
         * the cap can hold and the core now refuses to save. They are chosen under the config
         * lock, so a revoke that landed first is counted. Returns how many were chosen.
         */
        internal suspend fun revokeClientsOverCap(
            context: Context,
            keepMobile: io.privkey.keep.uniffi.KeepMobile,
            account: String?,
        ): Int {
            var chosen = 0
            revokeSelected(context, keepMobile, account) { clientsOverCap(it).also { over -> chosen = over.size } }
            return chosen
        }

        internal const val BUNKER_MARKERS_PREFS = "keep_bunker_markers"
        internal const val KEY_ROTATED_FOR_EARLIER_REVOKES = "rotated_for_earlier_revokes"
        internal const val KEY_REVOKE_ALL_ON_START = "revoke_all_on_start"
        internal const val KEY_REVOKE_ALL_ACCOUNTS = "revoke_all_accounts"

        /** The core's `action` for each client a start cut off by revoking every client. */
        internal const val REVOKED_WITH_EVERY_CLIENT = "revoked_with_every_client"

        /**
         * The core's `action` for a pairing it refused or could not finish, which may have
         * changed the client list. They come in no fixed order with [BunkerCallbacks.onConnect].
         */
        private const val PAIRING_REFUSED = "pairing_refused_grants_unread"
        private val UNFINISHED_PAIRING = setOf(PAIRING_REFUSED, "unlisted_by_unfinished_pairing")

        private const val URL_READS = 3
        private const val URL_READ_RETRY_MS = 1_000L
        private const val START_SETTLE_TIMEOUT_MS = 5_000L
        private const val START_SETTLE_POLL_MS = 25L

        private val HEX_PUBKEY_REGEX = Regex("^[a-fA-F0-9]{64}$")

        private val REJECTED = BunkerApprovalResult(
            approved = false,
            remember = BunkerRememberDuration.JUST_THIS_TIME,
        )

        private val _bunkerUrl = MutableStateFlow<String?>(null)
        val bunkerUrl: StateFlow<String?> = _bunkerUrl.asStateFlow()
        private val bunkerUrlLock = Any()

        // Under the lock a read is published under, so a URL read before this is not shown after it.
        private fun hideBunkerUrl() = synchronized(bunkerUrlLock) { _bunkerUrl.value = null }

        private val _status = MutableStateFlow(BunkerStatus.STOPPED)
        val status: StateFlow<BunkerStatus> = _status.asStateFlow()

        private val pendingApprovals = ConcurrentHashMap<String, PendingApproval>()
        private val globalPendingCount = AtomicInteger(0)
        private val clientPendingCounts = ConcurrentHashMap<String, AtomicInteger>()
        // Global + per-client request rate limiting (window + exponential backoff)
        // lives in Rust; the in-flight concurrency cap above stays here (it bounds
        // pending approval UI, not a request rate). The connect limiter is isolated
        // so a connect flood cannot drain the signing budget.
        private val bunkerRateLimiter by lazy { Nip46BunkerRateLimiter() }
        private val connectRateLimiter by lazy { Nip46BunkerRateLimiter() }

        private fun limiterFor(budget: RateLimitBudget): Nip46BunkerRateLimiter =
            when (budget) {
                RateLimitBudget.CONNECT -> connectRateLimiter
                RateLimitBudget.SIGNING -> bunkerRateLimiter
            }

        private val serviceInstanceRef = AtomicReference<BunkerService?>(null)
        // Moved by every revoke, under the bunker config lock, and once more by an account
        // switch before it halts the bunker. [everyClientRevokedAt] only grows. A pairing is
        // let past the request gate only if no revoke of its client came after its bunker
        // started: the core stops that bunker, but one it already accepted can still be
        // reported after the revoke. Revoke All, a failed revoke and an account switch cover
        // every client.
        private val revokeGeneration = AtomicLong()
        private val everyClientRevokedAt = AtomicLong()
        private val clientRevokedAt = ConcurrentHashMap<String, Long>()
        // Clients a nostrconnect accept is admitting, each to the accept that holds it (see
        // acceptNostrconnect). Here rather than on an instance, as [acceptScope] is, so an
        // accept that outlives a service keeps its hold through the next one.
        private val nostrconnectHolds = ConcurrentHashMap<String, Any>()

        private val _clientListVersion = MutableStateFlow(0L)
        /** Moves after every pairing, whatever its outcome, and after every revoke. */
        val clientListVersion: StateFlow<Long> = _clientListVersion.asStateFlow()

        private fun clientListChanged() = _clientListVersion.update { it + 1 }

        fun current(): BunkerService? = serviceInstanceRef.get()

        /** The bunker serving at this moment, which an accept the user then approves is bound to. */
        class ServingBunker internal constructor(
            internal val service: BunkerService?,
            internal val handler: BunkerHandler?,
        )

        internal fun servingBunker(): ServingBunker = current().let { ServingBunker(it, it?.bunkerHandler) }

        /**
         * Accepts a `nostrconnect://` request the user approved, on the running bunker. The core
         * registers, persists and answers the client. This then admits it past the request gate
         * and names it in the client list, but only while the bunker config still lists it,
         * decided under the lock revokes hold, so a revoke that lands after the accept is not
         * undone here. Returns [NostrconnectOutcome.REVOKED] when a revoke covering the client
         * landed first, so it is not connected, and [NostrconnectOutcome.RESTARTED] when a revoke
         * of others or an account switch stopped the bunker under it. Both are told apart here
         * until the core reports why an accept hit BunkerNotRunning: its client revoked, the
         * bunker rotated or torn down (privkeyio/keep follow-up). Throws
         * [KeepMobileException.BunkerNotRunning] with no bunker serving, and whatever else the
         * core fails with.
         *
         * The work runs on [acceptScope], which no screen owns: once asked, the core may accept,
         * so cancelling the caller must not skip the admission that follows. It shows its own
         * result as a toast, exactly once, whether or not the caller is still waiting for it.
         *
         * The client is held in [nostrconnectHolds] from before the core call, since the core
         * answers it before returning and a request it sends at once would otherwise meet the
         * gate before the cache lists it. A map of its own, so a `connect` for the same key
         * cannot end the hold early, and the one chokepoint for an accept in flight: a second
         * accept for the key is refused as [NostrconnectOutcome.ALREADY_ACCEPTING]. A revoke drops
         * it under the lock, so it still wins. A revoke that lands during the accept is reported
         * as such, whatever the core then fails with. That gate goes once the core gates unlisted
         * clients itself (privkeyio/keep follow-up), and with it [authorizedClientsCache]. The
         * holds also do the in-flight dedupe, which that follow-up has to replace: the core's
         * refuse_to_register would then answer a second accept AlreadyAuthorized.
         *
         * Bound to [serving], the bunker the user tapped Connect on, captured before the prompt:
         * one reset or restarted since, an account switch's included, fails it as not running.
         */
        internal suspend fun acceptNostrconnect(
            context: Context,
            serving: ServingBunker,
            uri: String,
            info: NostrConnectInfo,
            approvedPerms: String?,
        ): NostrconnectOutcome {
            val appContext = context.applicationContext
            val service = serving.service
            val handler = serving.handler
            val keepMobile = service?.keepMobileRef
            val stillServing = current().let { isSameServingBunker(service, handler, it, it?.bunkerHandler) }
            return acceptScope.async {
                val result = runCatching {
                    if (!stillServing || service == null || handler == null || keepMobile == null) throw KeepMobileException.BunkerNotRunning()
                    acceptNostrconnectNow(appContext, service, handler, keepMobile, uri, info, approvedPerms)
                }
                val message = result.fold(
                    onSuccess = { outcome ->
                        val name = nostrconnectDisplayName(info.name) ?: appContext.getString(R.string.connections_nostrconnect_unknown_app)
                        appContext.getString(nostrconnectOutcomeMessage(outcome), name)
                    },
                    onFailure = { e ->
                        if (BuildConfig.DEBUG) Log.w(TAG, "nostrconnect accept failed: ${e::class.simpleName}")
                        appContext.getString(acceptErrorMessage(e))
                    },
                )
                clientListChanged()
                withContext(Dispatchers.Main) { Toast.makeText(appContext, message, Toast.LENGTH_LONG).show() }
                result.getOrThrow()
            }.await()
        }

        private suspend fun acceptNostrconnectNow(
            context: Context,
            service: BunkerService,
            handler: BunkerHandler,
            keepMobile: io.privkey.keep.uniffi.KeepMobile,
            uri: String,
            info: NostrConnectInfo,
            approvedPerms: String?,
        ): NostrconnectOutcome {
            val pk = info.clientPubkey.lowercase()
            if (!HEX_PUBKEY_REGEX.matches(pk)) throw KeepMobileException.InvalidInput("Invalid client pubkey")
            return acceptAndAdmit(
                pk = pk,
                holds = nostrconnectHolds,
                cache = service.authorizedClientsCache,
                revokes = NostrconnectRevokeState(revokeGeneration::get, everyClientRevokedAt::get) { clientRevokedAt[it] },
                withLock = { block -> BunkerConfigStore.withLock { block() } },
                accept = {
                    // Failed as the core fails a stopped bunker, so a revoke or switch since is reported as such.
                    if (current() !== service || service.bunkerHandler !== handler) throw KeepMobileException.BunkerNotRunning()
                    withContext(Dispatchers.IO) { handler.acceptNostrconnect(uri, approvedPerms, service.servingAccount) }
                },
                readClients = { withContext(Dispatchers.IO) { keepMobile.getBunkerConfig().authorizedClients } },
            )
        }

        /**
         * The active account and the clients its bunker lists, read through a handler of its own
         * so it works with the bunker stopped. Throws [KeepMobileException.BunkerConfigChanged]
         * when the active account changed during the read, so a list is never shown under the
         * wrong account.
         */
        internal fun listedClients(keepMobile: io.privkey.keep.uniffi.KeepMobile): Pair<String?, List<BunkerClientRecord>> {
            val account = keepMobile.getBunkerConfig().account
            val clients = BunkerHandler(keepMobile).use { it.listBunkerClients(account) }
                .filter { it.state != BunkerClientState.UNAUTHORIZED }
            return account to clients
        }

        /** Whether an accept for [pubkey] is in flight, which reports its own result. */
        internal fun isAcceptingNostrconnect(pubkey: String): Boolean =
            nostrconnectHolds.containsKey(pubkey.lowercase())

        // Outlives every screen and service instance, so an accept the core may have begun
        // always runs to its admission and its result.
        private val acceptScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        internal fun forgetPendingAuth(pubkey: String) {
            nostrconnectHolds.remove(pubkey.lowercase())
        }

        // Through a handler of its own: the core revoke reaches the running engine from any
        // handler, drops persisted grants with no bunker running, and stops whatever bunker
        // is running, which the caller restarts.
        private fun revokeClientInEngine(keepMobile: io.privkey.keep.uniffi.KeepMobile, pubkey: String, account: String?) {
            current()?.authorizedClientsCache?.remove(pubkey.lowercase())
            try {
                BunkerHandler(keepMobile).use { it.revokeClient(pubkey, account) }
            } catch (e: Exception) {
                if (BuildConfig.DEBUG) Log.e(TAG, "Engine client revoke failed: ${e::class.simpleName}")
                throw e
            }
        }

        private fun revokeAllClientsInEngine(keepMobile: io.privkey.keep.uniffi.KeepMobile, account: String?) {
            current()?.authorizedClientsCache?.clear()
            try {
                BunkerHandler(keepMobile).use { it.revokeAllClients(account) }
            } catch (e: Exception) {
                if (BuildConfig.DEBUG) Log.e(TAG, "Engine revoke-all failed: ${e::class.simpleName}")
                throw e
            }
        }

        /**
         * The one revoke path for NIP-46 clients: [pubkeys], or every client when null.
         * The core drops their grants and their `authorized_clients` entries, replaces the
         * connect secret and stops the bunker, which this restarts. The bunker key stays, so
         * other clients keep their remembered grants. Returns the saved bunker config.
         *
         * The core records each revoke as owed before it starts, and when one fails it
         * rotates the credentials, so the old secret stops working. The next start applies
         * what is still owed, and revokes every client if that fails again.
         *
         * Revokes only the clients of [account], the account the caller read the list for.
         * Throws [KeepMobileException.BunkerConfigChanged], revoking nothing, once another
         * account is active.
         */
        internal suspend fun revokeClients(
            context: Context,
            keepMobile: io.privkey.keep.uniffi.KeepMobile,
            account: String?,
            pubkeys: Collection<String>?,
        ): io.privkey.keep.uniffi.BunkerConfigInfo =
            revokeSelected(context, keepMobile, account) { pubkeys }

        private suspend fun revokeSelected(
            context: Context,
            keepMobile: io.privkey.keep.uniffi.KeepMobile,
            account: String?,
            select: (List<String>) -> Collection<String>?,
        ): io.privkey.keep.uniffi.BunkerConfigInfo {
            var revoked = emptySet<String>()
            var nothingChosen = false
            // Under the config lock, which an accept admits its client under.
            val revokeFailure = BunkerConfigStore.withLock {
                val config = keepMobile.getBunkerConfig()
                val configAccount = config.account
                if (account == null || configAccount == null || !configAccount.equals(account, ignoreCase = true)) {
                    throw KeepMobileException.BunkerConfigChanged()
                }
                val pubkeys = select(config.authorizedClients)
                if (pubkeys?.isEmpty() == true) {
                    nothingChosen = true
                    return@withLock null
                }
                val generation = revokeGeneration.incrementAndGet()
                val service = current()
                revoked = revokedClientSet(
                    pubkeys,
                    config.authorizedClients,
                    service?.authorizedClientsCache?.let { synchronized(it) { it.toList() } }.orEmpty(),
                    nostrconnectHolds.keys.toList(),
                )
                revoked.forEach {
                    clientRevokedAt[it] = generation
                    forgetPendingAuth(it)
                }
                val failure = try {
                    if (pubkeys == null) {
                        revokeAllClientsInEngine(keepMobile, configAccount)
                    } else {
                        // Each revoke is tried, so the core records every one as owed.
                        var first: Exception? = null
                        revoked.forEach {
                            try {
                                revokeClientInEngine(keepMobile, it, configAccount)
                            } catch (e: CancellationException) {
                                throw e
                            } catch (e: Exception) {
                                if (first == null) first = e
                            }
                        }
                        first?.let { throw it }
                    }
                    null
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // The core records the revoke as owed first, and rotates the credentials
                    // where the revoke fails. Its record may not have been saved either, so the
                    // account's next start revokes every client unless the core refused the
                    // account, revoking nothing.
                    if (e !is KeepMobileException.BunkerConfigChanged) {
                        runCatching { markRevokeAll(context, configAccount) }
                            .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Revoke-all mark not saved: ${it::class.simpleName}") }
                    }
                    e
                }
                if (pubkeys == null || failure != null) everyClientRevokedAt.accumulateAndGet(generation, ::maxOf)
                failure
            }
            if (nothingChosen) return keepMobile.getBunkerConfig()
            clientListChanged()
            current()?.restartIfServing()
            revokeFailure?.let { throw it }
            return keepMobile.getBunkerConfig()
        }

        /**
         * Called before an account switch, and after a delete of the active account. The core
         * keeps each account's bunker state apart and stops the old account's server when the
         * active account changes; this stops the service with it, so nothing here still serves
         * or saves for the previous account. Every connect a server started before this
         * reports is dropped, and so is every accept in flight. The next account's bunker
         * starts once its node is built, when its own config is enabled (see
         * [startAfterNodeBuilt]).
         */
        internal suspend fun haltForAccountSwitch(context: Context) {
            everyClientRevokedAt.accumulateAndGet(revokeGeneration.incrementAndGet(), ::maxOf)
            current()?.haltServing()
            BunkerConfigStore.withLock {
                current()?.authorizedClientsCache?.clear()
                nostrconnectHolds.clear()
            }
            hideBunkerUrl()
            clientListChanged()
            stop(context)
        }

        private fun markers(context: Context) = context.getSharedPreferences(BUNKER_MARKERS_PREFS, Context.MODE_PRIVATE)

        /**
         * The accounts owed a revoke of every client, saved when a core revoke failed, here and
         * by earlier versions of the app. The core may not have saved what it owed when its
         * storage failed, so this copy is kept outside it. Each is handed to the core at that
         * account's next start, and dropped once that revoke lands. A delete keeps it: an account
         * imported again starts with nothing paired, so a revoke of every client costs nothing.
         */
        internal fun earlierRevokeAllAccounts(context: Context): Set<String> =
            markers(context).getStringSet(KEY_REVOKE_ALL_ACCOUNTS, null).orEmpty().toSet()

        @Synchronized
        private fun markRevokeAll(context: Context, account: String) {
            val all = earlierRevokeAllAccounts(context) + account.lowercase()
            check(markers(context).edit().putStringSet(KEY_REVOKE_ALL_ACCOUNTS, all).commit()) { "could not save the revoke-all mark" }
        }

        @Synchronized
        internal fun dropEarlierRevokeAll(context: Context, account: String) {
            val left = earlierRevokeAllAccounts(context) - account.lowercase()
            check(
                markers(context).edit()
                    .apply { if (left.isEmpty()) remove(KEY_REVOKE_ALL_ACCOUNTS) else putStringSet(KEY_REVOKE_ALL_ACCOUNTS, left) }
                    .commit()
            ) { "could not clear the revoke-all mark" }
        }

        /**
         * Rotate the bunker credentials of [account], the account the caller showed, whether or
         * not the service is running. Throws [KeepMobileException.BunkerConfigChanged], rotating
         * nothing, once another account is active.
         */
        internal suspend fun rotateBunkerCredentials(keepMobile: io.privkey.keep.uniffi.KeepMobile, account: String?) {
            if (account == null) throw KeepMobileException.BunkerConfigChanged()
            current()?.takeIf { it.serving && it.servingAccount.equals(account, ignoreCase = true) }?.let { return it.rotateBunkerUrl() }
            BunkerHandler(keepMobile).use { it.rotateBunkerCredentials(account) }
            // A service that began starting meanwhile was stopped by the rotation.
            current()?.restartIfServing()
        }

        /**
         * Hands the one-shot marks from before the bunker was per account to the core: a
         * revoke-all mark a revoke set when its core revoke failed, and a rotation owed to every
         * client revoked before revokes rotated the URL. The core stores them as a plan over the
         * accounts they apply to and applies it, and they are dropped here once it holds them.
         * Throws, keeping them, while it cannot take them. Can go once no supported upgrade
         * starts from a version before per-account bunkers.
         */
        internal fun adoptLegacyMarks(context: Context, keepMobile: io.privkey.keep.uniffi.KeepMobile) {
            val markers = markers(context.applicationContext)
            val marks = LegacyBunkerMarks(
                revokeAll = markers.getBoolean(KEY_REVOKE_ALL_ON_START, false),
                rotate = !markers.getBoolean(KEY_ROTATED_FOR_EARLIER_REVOKES, false) &&
                    Nip46ClientStore.hasEarlierRevokes(context),
            )
            if (!marks.revokeAll && !marks.rotate) return
            val adopted = BunkerHandler(keepMobile).use { it.adoptLegacyBunkerMarks(marks) }
            logLegacyRotation(context, adopted)
            check(markers.edit().remove(KEY_REVOKE_ALL_ON_START).putBoolean(KEY_ROTATED_FOR_EARLIER_REVOKES, true).commit()) {
                "could not drop the marks from before per-account bunkers"
            }
            Nip46ClientStore.clearDenylist(context)
        }

        // On the app's scope, which the service stopping right after does not cancel.
        private fun logLegacyMarksNotApplied(context: Context) {
            (context.applicationContext as? KeepMobileApp)?.logActivityEvent(
                EventLogCategory.BUNKER, EventLogLevel.ERROR, "bunker", LEGACY_MARKS_NOT_APPLIED,
            )
        }

        /** Every account the marks were applied to has a new bunker URL, so its clients pair again. */
        private fun logLegacyRotation(context: Context, adopted: LegacyMarkAdoption) {
            if (adopted !is LegacyMarkAdoption.Applied || adopted.accounts.isEmpty()) return
            (context.applicationContext as? KeepMobileApp)?.logActivityEvent(
                EventLogCategory.BUNKER, EventLogLevel.WARN, "bunker",
                "URL rotated because a client was revoked before this version; pair clients again",
            )
        }

        /**
         * Set when a record the start needs still would not load after a start's retries,
         * which keeps the bunker off until it loads or the user resets the connections.
         */
        private val _unreadableRecord = MutableStateFlow<UnreadableBunkerRecord?>(null)
        internal val unreadableRecord: StateFlow<UnreadableBunkerRecord?> = _unreadableRecord.asStateFlow()

        private val _pairingRefused = MutableStateFlow(false)
        /** The running bunker could not read the saved pairings, so it refuses every new one until it starts again. */
        internal val pairingRefused: StateFlow<Boolean> = _pairingRefused.asStateFlow()

        internal fun restartForPairing() {
            current()?.restartIfServing()
        }

        /**
         * The user's way out when [record] will not load: every client of every account held is
         * revoked, and each account rotated before it serves. A record that loads again by then,
         * or is gone, is left to the start.
         */
        internal fun resetUnreadableRecord(
            context: Context,
            keepMobile: io.privkey.keep.uniffi.KeepMobile,
            record: UnreadableBunkerRecord,
        ) {
            try {
                when (record) {
                    UnreadableBunkerRecord.LEGACY_MARKS ->
                        logLegacyRotation(context, BunkerHandler(keepMobile).use { it.resetUnreadableLegacyMarks() })
                    UnreadableBunkerRecord.OWED_REVOKES -> {
                        BunkerHandler(keepMobile).use { it.resetUnreadableBunkerRevokes() }
                        (context.applicationContext as? KeepMobileApp)?.logActivityEvent(
                            EventLogCategory.BUNKER, EventLogLevel.WARN, "bunker",
                            "Bunker connections reset; every app is disconnected and needs pairing again",
                        )
                    }
                }
            } catch (_: KeepMobileException.StorageNotFound) {
            } catch (_: KeepMobileException.InvalidInput) {
            }
            retryUnreadableRecord(context, keepMobile)
        }

        internal enum class UnreadableStartStep { RETRY, STUCK, FAIL }

        internal sealed interface ServingAccountStep {
            /** The service still serves the active account's enabled bunker. */
            data object Keep : ServingAccountStep
            /** The config would not read, which may pass, so the start runs again. */
            data object Retry : ServingAccountStep
            /** The config still would not read after the retries. */
            data object Fail : ServingAccountStep
            /** The active account's bunker is off, or no account is active. */
            data object Stop : ServingAccountStep
            /** Another account is active with its bunker on. */
            data class Rebind(val account: String) : ServingAccountStep
        }

        /**
         * What a start bound to [account] does once it reads [active], the active account's
         * bunker config, null when that would not read.
         */
        internal fun servingAccountStep(active: BunkerConfigInfo?, account: String, attempt: Int): ServingAccountStep {
            if (active == null) return if (attempt < MAX_START_RETRIES) ServingAccountStep.Retry else ServingAccountStep.Fail
            if (active.enabled && active.account.equals(account, ignoreCase = true)) return ServingAccountStep.Keep
            val next = active.account
            return if (!active.enabled || next == null) ServingAccountStep.Stop else ServingAccountStep.Rebind(next)
        }

        private fun Exception.unreadableRecord(): UnreadableBunkerRecord? = when (this) {
            is KeepMobileException.BunkerLegacyMarksUnreadable -> UnreadableBunkerRecord.LEGACY_MARKS
            is KeepMobileException.BunkerRevokesUnreadable -> UnreadableBunkerRecord.OWED_REVOKES
            else -> null
        }

        /**
         * What a start refused over a record it needs does next, with [failure] the error left
         * once a pending plan's adopt ran ([adopted] when it returned). A record that will not
         * load can be a passing keystore fault, so it is retried before the user is offered the
         * reset.
         */
        internal fun unreadableStartStep(failure: Exception, adopted: Boolean, attempt: Int): UnreadableStartStep = when {
            attempt < MAX_START_RETRIES && (adopted || failure.unreadableRecord() != null) -> UnreadableStartStep.RETRY
            failure.unreadableRecord() != null -> UnreadableStartStep.STUCK
            else -> UnreadableStartStep.FAIL
        }

        /** Starts the bunker again after [unreadableRecord], which the start sets again if the record still will not load. */
        internal fun retryUnreadableRecord(context: Context, keepMobile: io.privkey.keep.uniffi.KeepMobile) {
            if (startAfterNodeBuilt(context.applicationContext, keepMobile)) _unreadableRecord.value = null
        }

        /**
         * The core stops the bunker whenever it drops its live node, without telling this
         * service, so a service still meant to serve starts it again. The start retries while
         * the node is missing (about a minute) and then gives up; [startAfterNodeBuilt] starts
         * it once a node is built.
         */
        internal fun restartAfterNodeDrop() {
            current()?.restartIfServing()
        }

        /** Starts an enabled bunker that is not running once the core has a node to serve. Returns whether it did. */
        internal fun startAfterNodeBuilt(context: Context, keepMobile: io.privkey.keep.uniffi.KeepMobile): Boolean {
            // A live service's own start, and its retries, own the bunker.
            if (current()?.serving == true) return false
            if (!runCatching { keepMobile.getBunkerConfig().enabled }.getOrDefault(false)) return false
            return runCatching { start(context) }
                .onFailure { if (BuildConfig.DEBUG) Log.w(TAG, "Could not start the bunker after a node build: ${it::class.simpleName}") }
                .isSuccess
        }

        fun start(context: Context) {
            val intent = Intent(context, BunkerService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, BunkerService::class.java))
        }

        fun respondToApproval(
            requestId: String,
            approved: Boolean,
            clientPubkey: String? = null,
            remember: BunkerRememberDuration = BunkerRememberDuration.JUST_THIS_TIME,
        ) {
            pendingApprovals.remove(requestId)?.let { approval ->
                globalPendingCount.decrementAndGet()
                val pubkey = clientPubkey ?: approval.request.appPubkey
                clientPendingCounts[pubkey]?.decrementAndGet()
                if (approved) {
                    limiterFor(rateLimitBudgetFor(approval.isConnectRequest)).resetConsecutive(pubkey.lowercase())
                }
                approval.respond(
                    BunkerApprovalResult(
                        approved = approved,
                        remember = remember,
                    )
                )
            }
        }

        private val approvalLock = Any()

        internal fun addPendingApproval(requestId: String, approval: PendingApproval): Boolean {
            val clientPubkey = approval.request.appPubkey
            synchronized(approvalLock) {
                if (globalPendingCount.get() >= MAX_PENDING_APPROVALS) {
                    if (BuildConfig.DEBUG) Log.w(TAG, "Rejecting request: max pending approvals reached")
                    return false
                }

                val clientCount = clientPendingCounts.computeIfAbsent(clientPubkey) { AtomicInteger(0) }
                if (clientCount.get() >= MAX_CONCURRENT_PER_CLIENT) {
                    if (BuildConfig.DEBUG) Log.w(TAG, "Rejecting request from ${truncatePubkey(clientPubkey)}: max concurrent per client reached")
                    return false
                }

                globalPendingCount.incrementAndGet()
                clientCount.incrementAndGet()
                pendingApprovals[requestId] = approval
                return true
            }
        }

        fun getPendingApproval(requestId: String): PendingApproval? = pendingApprovals[requestId]

        // Global + per-client window + exponential backoff live in Rust; Android
        // supplies the monotonic clock. Key on the lowercased pubkey so case-variant
        // hex can't mint fresh per-client buckets (matches the authorization path).
        internal fun isRateLimited(clientPubkey: String, budget: RateLimitBudget): Boolean {
            val limited = limiterFor(budget).isRateLimited(clientPubkey.lowercase(), SystemClock.elapsedRealtime().toULong())
            // Bounds the concurrency map (clientPendingCounts); rate-limit state is bounded in Rust.
            if (clientPendingCounts.size > MAX_TRACKED_CLIENTS) {
                evictStaleMaps()
            }
            return limited
        }

        private fun truncatePubkey(pubkey: String): String =
            io.privkey.keep.uniffi.truncateStr(pubkey, 8u, 6u)

        internal fun clearRateLimitState() {
            synchronized(approvalLock) {
                globalPendingCount.set(0)
                clientPendingCounts.clear()
            }
            bunkerRateLimiter.clear()
            connectRateLimiter.clear()
        }

        internal fun evictStaleMaps() {
            synchronized(approvalLock) {
                if (clientPendingCounts.size > MAX_TRACKED_CLIENTS) {
                    clientPendingCounts.entries.removeAll { it.value.get() <= 0 }
                }
            }
        }
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val authorizedClientsCache = java.util.Collections.synchronizedSet(mutableSetOf<String>())
    private val startStopMutex = Mutex()
    private val approvalIdCounter = AtomicInteger(0)
    private val approvalIds = ConcurrentHashMap<String, Int>()
    @Volatile private var bunkerHandler: BunkerHandler? = null
    private var networkManager: NetworkConnectivityManager? = null
    @Volatile private var keepMobileRef: io.privkey.keep.uniffi.KeepMobile? = null
    // Set before the first start is launched and cleared first thing in onDestroy.
    @Volatile private var serving = false
    // The account whose bunker config this service read when it started: its starts
    // and rotations go to that account, and the core refuses them once another is active.
    @Volatile private var servingAccount: String? = null
    private var permissionStore: PermissionStore? = null
    private var eventLogStore: EventLogStore? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        synchronized(approvalLock) {
            pendingApprovals.keys.toList().forEach { reqId ->
                pendingApprovals.remove(reqId)?.respond(REJECTED)
            }
        }
        clearRateLimitState()
        serviceInstanceRef.set(this)

        val app = applicationContext as? KeepMobileApp
        val keepMobile = app?.getKeepMobile()
        if (keepMobile == null) {
            if (BuildConfig.DEBUG) Log.e(TAG, "KeepMobile not available")
            _status.value = BunkerStatus.ERROR
            serving = false
            stopSelf()
            return START_NOT_STICKY
        }

        keepMobileRef = keepMobile

        val bunkerConfig = runCatching { keepMobile.getBunkerConfig() }.getOrNull()
        val account = bunkerConfig?.account
        if (bunkerConfig?.enabled != true || account == null) {
            serving = false
            // Settings that will not read are a fault to show, not a bunker turned off.
            if (bunkerConfig == null) _status.value = BunkerStatus.ERROR
            stopSelf()
            return START_NOT_STICKY
        }
        servingAccount = account

        authorizedClientsCache.clear()
        bunkerConfig.authorizedClients.forEach { authorizedClientsCache.add(it.lowercase()) }

        startForeground(NOTIFICATION_ID, createNotification(isActive = false))

        // Stored keys that will not decrypt fail the open rather than being minted over,
        // and this runs on the main thread after startForeground, so an uncaught failure
        // here would take the process down on every launch.
        val db = runCatching { Nip55Database.getInstance(this) }.getOrNull()
        if (db == null) {
            if (BuildConfig.DEBUG) Log.e(TAG, "Permission database not available")
            _status.value = BunkerStatus.ERROR
            serving = false
            stopSelf()
            return START_NOT_STICKY
        }

        permissionStore = PermissionStore(db)
        eventLogStore = EventLogStore.getInstance(db)

        val relays = runCatching { keepMobile.getRelayConfig(null).bunkerRelays }.getOrDefault(emptyList())
        if (relays.isEmpty()) {
            if (BuildConfig.DEBUG) Log.e(TAG, "No bunker relays configured")
            _status.value = BunkerStatus.ERROR
            serving = false
            stopSelf()
            return START_NOT_STICKY
        }

        serving = true
        serviceScope.launch {
            startBunker(keepMobile, relays)
        }

        networkManager?.unregister()
        networkManager = NetworkConnectivityManager(this) {
            serviceScope.launch {
                val shouldRestart = startStopMutex.withLock {
                    val handler = bunkerHandler ?: return@withLock false
                    if (handler.getBunkerStatus() == BunkerStatus.RUNNING) {
                        handler.stopBunker()
                        true
                    } else {
                        false
                    }
                }
                if (shouldRestart) startBunker(keepMobile, relays)
            }
        }
        networkManager?.register()

        return START_STICKY
    }

    private suspend fun startBunker(keepMobile: io.privkey.keep.uniffi.KeepMobile, relays: List<String>, attempt: Int = 0) {
        val retryAfterInit = startStopMutex.withLock {
            startBunkerLocked(keepMobile, relays, attempt)
        }
        if (retryAfterInit) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Bunker start waiting for init, retry ${attempt + 1}/$MAX_START_RETRIES")
            delay(START_RETRY_DELAY_MS shl attempt)
            startBunker(keepMobile, relays, attempt + 1)
        }
    }

    private fun restartIfServing() {
        val keepMobile = keepMobileRef ?: return
        serviceScope.launch {
            val relays = runCatching { keepMobile.getRelayConfig(null).bunkerRelays }.getOrDefault(emptyList())
            val restart = startStopMutex.withLock {
                if (serving && relays.isNotEmpty()) {
                    hideBunkerUrl()
                    _status.value = BunkerStatus.STARTING
                }
                serving && relays.isNotEmpty()
            }
            if (restart) startBunker(keepMobile, relays)
        }
    }

    private suspend fun haltServing() {
        startStopMutex.withLock {
            serving = false
            bunkerHandler?.let { runCatching { it.stopBunker() } }
        }
    }

    /**
     * Rotate the bunker credentials so a previously distributed (possibly leaked)
     * bunker:// URL can no longer pair or sign, then restart the bunker to publish
     * the new URL. Throws if rotation fails; on throw rotation did NOT happen and
     * the old URL is still valid, so callers must not report success.
     */
    suspend fun rotateBunkerUrl() {
        val keepMobile = keepMobileRef
            ?: throw IllegalStateException("Bunker not initialized")
        // Rotate under the start/stop mutex so no concurrent start serves the old
        // keys. rotateBunkerCredentials stops the running handler (if any) and
        // replaces the persisted transport+connect secrets. Clear the displayed
        // URL immediately: it is now invalid and must not linger on screen.
        val restart = startStopMutex.withLock {
            val handler = bunkerHandler ?: BunkerHandler(keepMobile)
            handler.rotateBunkerCredentials(servingAccount ?: throw KeepMobileException.BunkerConfigChanged())
            hideBunkerUrl()
            // A service being destroyed keeps the rotation but must not start again.
            if (serving) _status.value = BunkerStatus.STARTING
            serving
        }
        if (!restart) return
        // Restart so a fresh handler derives and publishes the rotated URL. Run on
        // the service's own scope so publishing completes even if the UI that
        // triggered the rotation is disposed mid-restart.
        val relays = runCatching { keepMobile.getRelayConfig(null).bunkerRelays }
            .getOrDefault(emptyList())
        if (relays.isNotEmpty()) {
            serviceScope.launch { startBunker(keepMobile, relays) }
        } else {
            _status.value = BunkerStatus.STOPPED
        }
    }

    private suspend fun startBunkerLocked(keepMobile: io.privkey.keep.uniffi.KeepMobile, relays: List<String>, attempt: Int): Boolean {
        if (!serving) return false
        try {
            // A config that cannot be read may hold an enabled proxy, so it is not taken
            // as "no proxy": a direct start would leak the user's IP to the relays.
            val proxy = runCatching { keepMobile.getProxyConfig() }.getOrElse {
                if (BuildConfig.DEBUG) Log.e(TAG, "proxy config unreadable; refusing to connect without proxy")
                _status.value = BunkerStatus.ERROR
                stopSelf()
                return false
            }
            val safeRelays = if (proxy.enabled) {
                filterRelaysForProxy(relays)
            } else {
                withContext(Dispatchers.IO) {
                    withTimeoutOrNull(10_000L) { filterRelaysPreConnection(relays) }
                }
            }
            if (safeRelays.isNullOrEmpty()) {
                // The proxied filter does no lookup, so a retry would get the same answer.
                if (!proxy.enabled && attempt < MAX_START_RETRIES) return true
                if (BuildConfig.DEBUG) {
                    Log.e(TAG, if (proxy.enabled) "No relay may be reached through the proxy" else "All relays failed connection-time DNS validation")
                }
                _status.value = BunkerStatus.ERROR
                stopSelf()
                return false
            }

            _status.value = BunkerStatus.STARTING

            bunkerHandler?.let { val _ = runCatching { it.stopBunker() } }
            val account = servingAccount ?: return false
            checkServingAccount(keepMobile, account, attempt)?.let { return it }
            try {
                adoptLegacyMarks(this, keepMobile)
            } catch (e: Exception) {
                // A plan that will not load is retried, and old settings that will not read
                // have their own card.
                if (e !is KeepMobileException.BunkerLegacyMarksUnreadable && e !is KeepMobileException.BunkerLegacyRecordUnreadable) {
                    logLegacyMarksNotApplied(this)
                }
                throw e
            }
            // A revoke of every client an earlier version owed this account, handed to the core
            // before anything serves. One that fails keeps the mark and fails this start.
            if (account.lowercase() in earlierRevokeAllAccounts(this)) {
                BunkerHandler(keepMobile).use { it.revokeAllClients(account) }
                authorizedClientsCache.clear()
                dropEarlierRevokeAll(this, account)
            }
            // Rebuilt rather than narrowed: a paired client missing from the cache is not reported
            // as paired again, so nothing later would let it back in.
            try {
                BunkerConfigStore.withLock {
                    val listed = keepMobile.getBunkerConfig().authorizedClients.map { it.lowercase() }
                    authorizedClientsCache.clear()
                    authorizedClientsCache.addAll(listed)
                }
            } catch (e: KeepMobileException) {
                if (attempt < MAX_START_RETRIES) return true
                throw e
            }
            _pairingRefused.value = false
            val handler = BunkerHandler(keepMobile)
            bunkerHandler = handler
            val generation = revokeGeneration.get()

            val callbacks = object : BunkerCallbacks {
                override fun onLog(event: BunkerLogEvent) {
                    if (BuildConfig.DEBUG) {
                        Log.d(TAG, "Bunker: ${event.app} ${event.action} success=${event.success}")
                    }
                    if (event.isCutOff()) clientCutOff(event.app, generation)
                    if (event.isUnfinishedPairing()) {
                        if (event.action == PAIRING_REFUSED) _pairingRefused.value = true
                        clientListChanged()
                    }
                    logBunkerEvent(event)
                }

                override fun requestApproval(
                    request: BunkerApprovalRequest,
                ): BunkerApprovalResult {
                    return handleApprovalRequest(request)
                }

                override fun onConnect(pubkey: String, name: String, authorization: ConnectAuthorization) {
                    if (BuildConfig.DEBUG) Log.d(TAG, "Bunker: app connected ${pubkey.take(8)}")
                    val safeName = sanitizeDisplayName(name)
                    logActivity(EventLogCategory.BUNKER, EventLogLevel.INFO, safeName.ifBlank { pubkey.take(8) }, "connected")
                    if (isNewPairing(authorization)) {
                        clientPaired(pubkey, generation, handler)
                    } else if (authorization == ConnectAuthorization.READMITTED) {
                        clientReadmitted(pubkey, generation, account)
                    } else if (authorization == ConnectAuthorization.AUTO_APPROVED) {
                        if (BuildConfig.DEBUG) Log.w(TAG, "Bunker: not admitting auto-approved connect ${pubkey.take(8)}")
                        logActivity(EventLogCategory.BUNKER, EventLogLevel.WARN, safeName.ifBlank { pubkey.take(8) }, "connect not admitted (auto-approved)")
                    }
                }
            }

            if (proxy.enabled) {
                // A failed proxied start is handled below like a failed direct one and
                // never falls back to a direct connection, which would leak the user's
                // IP to the relays, defeating the point of the proxy (e.g. Tor).
                startBunkerThroughProxy(handler, safeRelays, callbacks, proxy.port, account)
            } else {
                handler.startBunker(safeRelays, callbacks, account)
            }

            // onDestroy cannot stop a handler whose start was still running.
            if (!serving) {
                val _ = runCatching { handler.stopBunker() }
                return false
            }

            // The core returns from the start before its run task marks the bunker running, so
            // the status is read once it leaves starting. A start that has not settled on running
            // within the timeout is tried again with a fresh handler, since this one still counts
            // as starting. Remove once the core's start returns with the bunker already running.
            val started = awaitStartSettled(handler)
            // onDestroy may have stopped it meanwhile, and reports the stop itself.
            if (!serving) {
                val _ = runCatching { handler.stopBunker() }
                return false
            }
            if (started != BunkerStatus.RUNNING) {
                val _ = runCatching { handler.stopBunker() }
                if (attempt < MAX_START_RETRIES) return true
                if (BuildConfig.DEBUG) Log.e(TAG, "Bunker start did not settle: $started")
                _status.value = BunkerStatus.ERROR
                stopSelf()
                return false
            }
            // The core serves whichever node is live once it starts, which a switch can change
            // after the check above.
            checkServingAccount(keepMobile, account, attempt, stop = { runCatching { handler.stopBunker() } })?.let { return it }
            val _ = showBunkerUrl(handler)
            _status.value = started
            _unreadableRecord.value = null

            updateNotification(isActive = true)

            return false
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            if (e is io.privkey.keep.uniffi.KeepMobileException.NotInitialized && attempt < MAX_START_RETRIES) {
                return true
            }
            // The core refused a start for an account no longer active, or with its bunker off.
            if (e is KeepMobileException.BunkerConfigChanged ||
                e is KeepMobileException.BunkerTurnedOff
            ) {
                servingAccount?.let { checkServingAccount(keepMobile, it, attempt)?.let { result -> return result } }
                if (attempt < MAX_START_RETRIES) return true
            }
            // onDestroy stopped this handler while it started: a stop, not a failure.
            if (e is KeepMobileException.BunkerStoppedWhileStarting && !serving) {
                return false
            }
            var failure: Exception = e
            if (e is KeepMobileException.BunkerLegacyMarksPending ||
                e is KeepMobileException.BunkerLegacyMarksUnreadable ||
                e is KeepMobileException.BunkerRevokesUnreadable
            ) {
                // A plan of the marks from before per-account bunkers still names this account,
                // which the core finishes whatever marks it is given. Or a record the start needs
                // will not load.
                var adopted = false
                if (e is KeepMobileException.BunkerLegacyMarksPending) {
                    try {
                        logLegacyRotation(this, BunkerHandler(keepMobile).use { it.adoptLegacyBunkerMarks(LegacyBunkerMarks(revokeAll = false, rotate = false)) })
                        adopted = true
                    } catch (adoptFailure: Exception) {
                        failure = adoptFailure
                    }
                }
                when (unreadableStartStep(failure, adopted, attempt)) {
                    UnreadableStartStep.RETRY -> return true
                    UnreadableStartStep.STUCK -> _unreadableRecord.value = failure.unreadableRecord()
                    UnreadableStartStep.FAIL -> logLegacyMarksNotApplied(this)
                }
            }
            if (BuildConfig.DEBUG) Log.e(TAG, "Failed to start bunker: ${failure::class.simpleName}")
            _status.value = BunkerStatus.ERROR
            stopSelf()
            return false
        }
    }

    /**
     * A start can bind this service to an account a switch is leaving, so a start checks it
     * still serves the active account's enabled bunker. Null when it does. Otherwise what the
     * start returns: true once bound to the account now active, to start again, or false once
     * stopped because that account's bunker is off. A config that will not read is retried,
     * not taken for a switch.
     */
    private fun checkServingAccount(
        keepMobile: io.privkey.keep.uniffi.KeepMobile,
        account: String,
        attempt: Int,
        stop: () -> Unit = {},
    ): Boolean? {
        var readFailure: Exception? = null
        val active = try {
            keepMobile.getBunkerConfig()
        } catch (e: Exception) {
            readFailure = e
            null
        }
        val step = servingAccountStep(active, account, attempt)
        if (step == ServingAccountStep.Keep) return null
        // Before a retry, and before any state moves to the next account, so the old server
        // never sees it.
        stop()
        if (step == ServingAccountStep.Retry) return true
        if (step == ServingAccountStep.Fail) {
            if (BuildConfig.DEBUG) Log.e(TAG, "Bunker config unreadable at start: ${readFailure?.let { it::class.simpleName }}")
            _status.value = BunkerStatus.ERROR
            stopSelf()
            return false
        }
        // As on an account switch: what the old account's server approved is not saved under
        // the new one, and its clients do not pass the new one's request gate.
        everyClientRevokedAt.accumulateAndGet(revokeGeneration.incrementAndGet(), ::maxOf)
        authorizedClientsCache.clear()
        hideBunkerUrl()
        if (step !is ServingAccountStep.Rebind) {
            serving = false
            _status.value = BunkerStatus.STOPPED
            stopSelf()
            return false
        }
        servingAccount = step.account
        requireNotNull(active).authorizedClients.forEach { authorizedClientsCache.add(it.lowercase()) }
        return true
    }

    private suspend fun awaitStartSettled(handler: BunkerHandler): BunkerStatus =
        withTimeoutOrNull(START_SETTLE_TIMEOUT_MS) {
            var status = handler.getBunkerStatus()
            while (status == BunkerStatus.STARTING) {
                delay(START_SETTLE_POLL_MS)
                status = handler.getBunkerStatus()
            }
            status
        } ?: BunkerStatus.STARTING

    private fun logActivity(category: EventLogCategory, level: EventLogLevel, source: String, message: String) {
        val activityLog = eventLogStore ?: return
        serviceScope.launch {
            val _ = runCatching { activityLog.log(category, level, source, message) }
        }
    }

    // A relay request's event names its client by an 8-character id and its action by the
    // method the client sent, so only the core's own event carries a whole key.
    private fun BunkerLogEvent.isCutOff(): Boolean =
        action == REVOKED_WITH_EVERY_CLIENT && !success && HEX_PUBKEY_REGEX.matches(app)

    private fun BunkerLogEvent.isUnfinishedPairing(): Boolean =
        action in UNFINISHED_PAIRING && !success && HEX_PUBKEY_REGEX.matches(app)

    /**
     * A client a start cut off by revoking every client, when a revoke the core owed failed
     * again. The core has dropped its grants, so nothing it asked before is answered either.
     */
    private fun clientCutOff(pubkey: String, startGeneration: Long) {
        val pk = pubkey.lowercase()
        if (!HEX_PUBKEY_REGEX.matches(pk)) return
        clientRevokedAt.compute(pk) { _, current -> cutOffRevokedAt(startGeneration, current) }
        forgetPendingAuth(pk)
        authorizedClientsCache.remove(pk)
        clientListChanged()
    }

    private fun logBunkerEvent(event: BunkerLogEvent) {
        val message = if (event.isCutOff()) {
            "Disconnected: a revoke still owed could not be applied, so every app was revoked. Pair this app again"
        } else if (event.isUnfinishedPairing()) {
            event.detail ?: event.action
        } else {
            buildString {
                append(event.action)
                event.detail?.takeIf { it.isNotBlank() }?.let { append(": "); append(it) }
            }
        }
        logActivity(
            EventLogCategory.BUNKER,
            if (event.success) EventLogLevel.INFO else EventLogLevel.WARN,
            event.app,
            message
        )

        val store = permissionStore ?: return
        val requestType = mapMethodToNip55RequestType(event.action) ?: return
        serviceScope.launch {
            runCatching {
                store.logOperation(
                    callerPackage = "nip46:${event.app}",
                    requestType = requestType,
                    eventKind = null,
                    decision = if (event.success) "allow" else "deny",
                    wasAutomatic = false
                )
            }.onFailure {
                if (BuildConfig.DEBUG) Log.w(TAG, "Failed to log bunker event: ${it::class.simpleName}")
            }
        }
    }

    /**
     * Lets a client that just paired past the request gate, before the core answers it, and
     * shows the URL with the connect secret that replaced the one it used up. The core has
     * already listed it, with its grant.
     */
    private fun clientPaired(pubkey: String, generation: Long, handler: BunkerHandler) {
        val pk = pubkey.lowercase()
        if (!HEX_PUBKEY_REGEX.matches(pk)) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Invalid pubkey in clientPaired")
            return
        }
        if (!admitPaired(pk, authorizedClientsCache) { revokedSince(generation, everyClientRevokedAt.get(), clientRevokedAt[pk]) }) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Ignoring connect from revoked client")
        }
        clientListChanged()
        // Off the engine's thread, which this callback holds up. No URL can also mean one failed
        // read, which must not leave a running bunker with none to show.
        serviceScope.launch(Dispatchers.IO) {
            repeat(URL_READS) {
                if (showBunkerUrl(handler)) return@launch
                delay(URL_READ_RETRY_MS)
            }
        }
    }

    /**
     * A client that came back on the grant it holds passes the gate already, unless a pairing
     * the core saved was never reported here. It is let in only if the config still lists it.
     */
    private fun clientReadmitted(pubkey: String, generation: Long, account: String) {
        val pk = pubkey.lowercase()
        if (pk in authorizedClientsCache || !HEX_PUBKEY_REGEX.matches(pk)) return
        serviceScope.launch(Dispatchers.IO) {
            BunkerConfigStore.withLock {
                val config = runCatching { keepMobileRef?.getBunkerConfig() }.getOrNull() ?: return@withLock
                if (!config.account.equals(account, ignoreCase = true)) return@withLock
                if (admitsListedClient(config.authorizedClients, pk, generation, everyClientRevokedAt.get(), clientRevokedAt[pk])) {
                    authorizedClientsCache.add(pk)
                }
            }
        }
    }

    // One read and publish at a time, so an older read never replaces a newer one. A URL the
    // core no longer gives out is not shown. False if it gave out none though this still serves.
    private fun showBunkerUrl(handler: BunkerHandler): Boolean = synchronized(bunkerUrlLock) {
        if (!serving || bunkerHandler !== handler) return true
        val url = handler.getBunkerUrl()
        _bunkerUrl.value = url
        url != null
    }

    private fun handleApprovalRequest(
        request: BunkerApprovalRequest,
    ): BunkerApprovalResult {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            if (BuildConfig.DEBUG) Log.e(TAG, "handleApprovalRequest called from main thread")
            return REJECTED
        }

        val clientPubkey = request.appPubkey
        if (!HEX_PUBKEY_REGEX.matches(clientPubkey)) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Invalid client pubkey format")
            return REJECTED
        }
        if (request.method.isBlank()) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Request method must not be blank")
            return REJECTED
        }

        val pk = clientPubkey.lowercase()
        val isAuthorized = isClientAuthorized(
            inPendingAuth = nostrconnectHolds.containsKey(pk),
            inCache = authorizedClientsCache.contains(pk)
        )
        val isConnectRequest = request.method == "connect"

        // Gate-then-budget ordering is contract-tested by RateLimitDelegationTest:
        // a null budget means the gate rejected before any limiter is consulted.
        val budget = rateLimitBudgetDecision(isAuthorized, isConnectRequest)
        if (budget == null) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Unauthorized client ${truncatePubkey(clientPubkey)} attempted ${request.method}")
            return REJECTED
        }

        if (isRateLimited(clientPubkey, budget)) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Request from ${truncatePubkey(clientPubkey)} rate limited")
            return REJECTED
        }

        val requestId = UUID.randomUUID().toString()
        val latch = java.util.concurrent.CountDownLatch(1)
        val resultRef = AtomicReference<BunkerApprovalResult?>(null)

        val pendingApproval = PendingApproval(
            request,
            isConnectRequest = isConnectRequest,
            account = servingAccount
        ) { result ->
            resultRef.set(result)
            latch.countDown()
        }

        if (!addPendingApproval(requestId, pendingApproval)) {
            return REJECTED
        }

        startApprovalActivity(requestId, request, isConnectRequest)

        val completed = latch.await(APPROVAL_TIMEOUT_MS, java.util.concurrent.TimeUnit.MILLISECONDS)
        cancelApprovalNotification(requestId)

        if (!completed) {
            pendingApprovals.remove(requestId)?.let {
                globalPendingCount.decrementAndGet()
                clientPendingCounts[clientPubkey]?.decrementAndGet()
            }
            dismissApprovalActivity(requestId)
            if (BuildConfig.DEBUG) Log.w(TAG, "Approval request $requestId timed out")
            return REJECTED
        }

        // A connect approval is not persisted here: the core can still refuse the connect
        // after this returns, at its own deadline or on its own checks. onConnect reports
        // the connects it accepted.
        return resultRef.get() ?: REJECTED
    }

    private fun startApprovalActivity(requestId: String, request: BunkerApprovalRequest, isConnectRequest: Boolean) {
        val intent = Intent(this, Nip46ApprovalActivity::class.java).apply {
            putExtra(Nip46ApprovalActivity.EXTRA_REQUEST_ID, requestId)
            putExtra(Nip46ApprovalActivity.EXTRA_APP_PUBKEY, request.appPubkey)
            putExtra(Nip46ApprovalActivity.EXTRA_APP_NAME, request.appName)
            putExtra(Nip46ApprovalActivity.EXTRA_IS_CONNECT, isConnectRequest)
            request.eventContent?.let { putExtra(Nip46ApprovalActivity.EXTRA_EVENT_CONTENT, it) }
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val _ = runCatching { startActivity(intent) }
        postApprovalNotification(requestId, request, intent)
    }

    private fun postApprovalNotification(requestId: String, request: BunkerApprovalRequest, intent: Intent) {
        if (ContextCompat.checkSelfPermission(this, android.Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED) return
        val notificationId = approvalNotificationId(requestId)
        val contentIntent = PendingIntent.getActivity(
            this,
            notificationId,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val appLabel = sanitizeDisplayName(request.appName).ifBlank { truncatePubkey(request.appPubkey) }
        val body = getString(R.string.bunker_approval_notification_text, appLabel, sanitizeDisplayName(request.method))
        val publicVersion = NotificationCompat.Builder(this, APPROVAL_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.bunker_approval_notification_title))
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .build()
        val notification = NotificationCompat.Builder(this, APPROVAL_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.bunker_approval_notification_title))
            .setContentText(body)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            .setContentIntent(contentIntent)
            .setFullScreenIntent(contentIntent, true)
            .setAutoCancel(true)
            .setTimeoutAfter(APPROVAL_TIMEOUT_MS)
            .build()
        val _ = runCatching {
            NotificationManagerCompat.from(this).notify(notificationId, notification)
        }
    }

    private fun cancelApprovalNotification(requestId: String) {
        val id = approvalIds.remove(requestId) ?: return
        val _ = runCatching { NotificationManagerCompat.from(this).cancel(id) }
    }

    private fun approvalNotificationId(requestId: String): Int =
        approvalIds.computeIfAbsent(requestId) {
            APPROVAL_NOTIFICATION_ID_BASE + 1 + approvalIdCounter.getAndIncrement()
        }

    private fun dismissApprovalActivity(requestId: String) {
        val intent = Intent(this, Nip46ApprovalActivity::class.java).apply {
            putExtra(Nip46ApprovalActivity.EXTRA_REQUEST_ID, requestId)
            putExtra(Nip46ApprovalActivity.EXTRA_TIMEOUT, true)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
        }
        val _ = runCatching { startActivity(intent) }
    }

    override fun onDestroy() {
        serving = false
        networkManager?.unregister()
        networkManager = null
        bunkerHandler?.stopBunker()
        bunkerHandler = null
        keepMobileRef = null
        permissionStore = null
        eventLogStore = null
        hideBunkerUrl()
        _status.value = BunkerStatus.STOPPED

        synchronized(approvalLock) {
            pendingApprovals.keys.toList().forEach { reqId ->
                pendingApprovals.remove(reqId)?.respond(REJECTED)
                cancelApprovalNotification(reqId)
            }
        }
        clearRateLimitState()
        serviceInstanceRef.set(null)

        serviceScope.cancel("Service destroyed")

        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.bunker_service_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.bunker_service_channel_description)
                setShowBadge(false)
            }
            val approvalChannel = NotificationChannel(
                APPROVAL_CHANNEL_ID,
                getString(R.string.bunker_approval_channel_name),
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = getString(R.string.bunker_approval_channel_description)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(channel)
            manager.createNotificationChannel(approvalChannel)
        }
    }

    private fun createNotification(isActive: Boolean): Notification {
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val textRes = if (isActive) R.string.bunker_service_text_active else R.string.bunker_service_text_starting

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.bunker_service_title))
            .setContentText(getString(textRes))
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setOngoing(true)
            .setContentIntent(pendingIntent)
            .build()
    }

    private fun updateNotification(isActive: Boolean) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, createNotification(isActive))
    }
}

class PendingApproval(
    val request: BunkerApprovalRequest,
    val isConnectRequest: Boolean = false,
    /** The account the bunker answers for. */
    val account: String?,
    private val onResponse: (BunkerApprovalResult) -> Unit
) {
    fun respond(result: BunkerApprovalResult) = onResponse(result)
}
