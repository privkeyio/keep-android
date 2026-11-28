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
import io.privkey.keep.uniffi.BunkerHandler
import io.privkey.keep.uniffi.BunkerLogEvent
import io.privkey.keep.uniffi.BunkerRememberDuration
import io.privkey.keep.uniffi.BunkerStatus
import io.privkey.keep.uniffi.ConnectAuthorization
import io.privkey.keep.uniffi.KeepMobileException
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

/**
 * Whether a connect save from a bunker started at [generation] comes after a revoke that
 * covers its client: one of that client ([clientRevokedAt], null if never revoked), or one
 * of every client ([everyClientRevokedAt]). A revoke of other clients does not count.
 */
internal fun revokedSince(generation: Long, everyClientRevokedAt: Long, clientRevokedAt: Long?): Boolean =
    maxOf(everyClientRevokedAt, clientRevokedAt ?: 0L) > generation

/**
 * Whether a `nostrconnect://` client the core just accepted is admitted past the request gate:
 * only while the bunker config, read under the lock revokes hold, still lists it and no revoke
 * covering it came after [generation], read before the accept began. A revoke that landed
 * before the accept does not count; one that landed after it wins.
 */
internal fun admitsNostrconnectClient(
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
            proxyPort: UShort
        ) = handler.startBunkerWithProxy(relays, callbacks, "127.0.0.1", proxyPort)

        // A full list refuses a new client rather than evicting the oldest, which kept
        // its engine grants and could connect again with the secret. Null when full.
        internal fun withClientAdded(clients: List<String>, pubkey: String): List<String>? {
            val pk = pubkey.lowercase()
            return when {
                clients.any { it.lowercase() == pk } -> clients
                clients.size >= MAX_AUTHORIZED_CLIENTS -> null
                else -> clients + pk
            }
        }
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
        ): Int {
            var chosen = 0
            revokeSelected(context, keepMobile) { clientsOverCap(it).also { over -> chosen = over.size } }
            return chosen
        }

        /** Whether every client is to be revoked before the next start serves. */
        internal fun revokeAllPending(context: Context): Boolean = revokeAllMark(context).isSet()

        internal const val BUNKER_MARKERS_PREFS = "keep_bunker_markers"
        internal const val KEY_ROTATED_FOR_EARLIER_REVOKES = "rotated_for_earlier_revokes"
        internal const val KEY_REVOKE_ALL_ON_START = "revoke_all_on_start"
        // The core's message for a start that a stop cancelled.
        private const val STOPPED_WHILE_STARTING = "The bunker was stopped while it was starting"
        private const val START_SETTLE_TIMEOUT_MS = 5_000L
        private const val START_SETTLE_POLL_MS = 25L

        private val HEX_PUBKEY_REGEX = Regex("^[a-fA-F0-9]{64}$")

        private val REJECTED = BunkerApprovalResult(
            approved = false,
            remember = BunkerRememberDuration.JUST_THIS_TIME,
        )

        private val _bunkerUrl = MutableStateFlow<String?>(null)
        val bunkerUrl: StateFlow<String?> = _bunkerUrl.asStateFlow()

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
        // switch before it halts the bunker. [everyClientRevokedAt] only grows. A connect is
        // saved only if no revoke of its client came after its bunker started: the core stops
        // that bunker, but one it already accepted can still be reported after the revoke
        // cleared the pending saves. Revoke All, a failed revoke and an account switch cover
        // every client.
        private val revokeGeneration = AtomicLong()
        private val everyClientRevokedAt = AtomicLong()
        private val clientRevokedAt = ConcurrentHashMap<String, Long>()
        // Clients a nostrconnect accept is admitting, each to the accept that holds it (see
        // acceptNostrconnect). Here rather than on an instance, as [acceptScope] is, so an
        // accept that outlives a service keeps its hold through the next one.
        private val nostrconnectHolds = ConcurrentHashMap<String, Any>()

        private val _clientListVersion = MutableStateFlow(0L)
        /** Moves after every nostrconnect accept ends, whatever its outcome, and after every revoke. */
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
         * gate before the cache lists it. A map of its own, so a `connect` save for the same key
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
            val name = nostrconnectClientName(info.name, pk)
            return acceptAndAdmit(
                pk = pk,
                holds = nostrconnectHolds,
                cache = service.authorizedClientsCache,
                revokes = NostrconnectRevokeState(revokeGeneration::get, everyClientRevokedAt::get) { clientRevokedAt[it] },
                withLock = { block -> BunkerConfigStore.withLock { block() } },
                accept = {
                    // Failed as the core fails a stopped bunker, so a revoke or switch since is reported as such.
                    if (current() !== service || service.bunkerHandler !== handler) throw KeepMobileException.BunkerNotRunning()
                    withContext(Dispatchers.IO) { handler.acceptNostrconnect(uri, approvedPerms) }
                },
                readClients = { withContext(Dispatchers.IO) { keepMobile.getBunkerConfig().authorizedClients } },
                saveName = {
                    withContext(Dispatchers.IO) {
                        runCatching { Nip46ClientStore.saveClient(context, pk, name, info.relays) }
                            .onFailure { if (BuildConfig.DEBUG) Log.w(TAG, "Could not name the nostrconnect client: ${it::class.simpleName}") }
                    }
                },
            )
        }

        /** Whether an accept for [pubkey] is in flight, which reports its own result. */
        internal fun isAcceptingNostrconnect(pubkey: String): Boolean =
            nostrconnectHolds.containsKey(pubkey.lowercase())

        // Outlives every screen and service instance, so an accept the core may have begun
        // always runs to its admission and its result.
        private val acceptScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        internal fun forgetPendingAuth(pubkey: String) {
            val pk = pubkey.lowercase()
            nostrconnectHolds.remove(pk)
            current()?.pendingAuthSaves?.remove(pk)
        }

        // Through a handler of its own: the core revoke reaches the running engine from any
        // handler, drops persisted grants with no bunker running, and stops whatever bunker
        // is running, which the caller restarts.
        private fun revokeClientInEngine(keepMobile: io.privkey.keep.uniffi.KeepMobile, pubkey: String) {
            current()?.authorizedClientsCache?.remove(pubkey.lowercase())
            try {
                BunkerHandler(keepMobile).use { it.revokeClient(pubkey) }
            } catch (e: Exception) {
                if (BuildConfig.DEBUG) Log.e(TAG, "Engine client revoke failed: ${e::class.simpleName}")
                throw e
            }
        }

        private fun revokeAllClientsInEngine(keepMobile: io.privkey.keep.uniffi.KeepMobile) {
            current()?.authorizedClientsCache?.clear()
            try {
                BunkerHandler(keepMobile).use { it.revokeAllClients() }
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
         * When the core revoke fails the old secret may still work, so the bunker key and
         * secret are rotated at once, which also orphans every grant, and every client is
         * revoked before the next start serves.
         */
        internal suspend fun revokeClients(
            context: Context,
            keepMobile: io.privkey.keep.uniffi.KeepMobile,
            pubkeys: Collection<String>?,
        ): io.privkey.keep.uniffi.BunkerConfigInfo =
            revokeSelected(context, keepMobile) { pubkeys }

        private suspend fun revokeSelected(
            context: Context,
            keepMobile: io.privkey.keep.uniffi.KeepMobile,
            select: (List<String>) -> Collection<String>?,
        ): io.privkey.keep.uniffi.BunkerConfigInfo {
            var revoked = emptySet<String>()
            var nothingChosen = false
            // Under the config lock, so a connect save that read the list before the core
            // rewrote it cannot write a revoked client back (see authorizeClient).
            val revokeFailure = BunkerConfigStore.withLock {
                val config = keepMobile.getBunkerConfig()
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
                    service?.pendingAuthSaves?.let { synchronized(it) { it.toList() } }.orEmpty() +
                        nostrconnectHolds.keys.toList(),
                )
                revoked.forEach {
                    clientRevokedAt[it] = generation
                    forgetPendingAuth(it)
                }
                val failure = try {
                    if (pubkeys == null) revokeAllClientsInEngine(keepMobile) else revoked.forEach { revokeClientInEngine(keepMobile, it) }
                    null
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    runCatching { BunkerHandler(keepMobile).use { it.rotateBunkerCredentials() } }.exceptionOrNull()?.let(e::addSuppressed)
                    e
                }
                // Under the lock, so an accept that admits the client again names it after this.
                revoked.forEach { pubkey ->
                    runCatching { Nip46ClientStore.removeClient(context, pubkey) }
                        .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Failed to remove NIP-46 client: ${it::class.simpleName}") }
                }
                if (pubkeys == null || failure != null) everyClientRevokedAt.accumulateAndGet(generation, ::maxOf)
                failure
            }
            if (nothingChosen) return keepMobile.getBunkerConfig()
            clientListChanged()
            // The mark holds in memory even when it cannot be saved, so the restart revokes first.
            revokeFailure?.let { e -> runCatching { revokeAllMark(context).set() }.exceptionOrNull()?.let(e::addSuppressed) }
            current()?.restartIfServing()
            revokeFailure?.let { throw it }
            return keepMobile.getBunkerConfig()
        }

        /**
         * Called on an account switch. The bunker's URL and its authorized clients are
         * device-wide, so without this the clients paired under the previous account would
         * reach the user under the new identity. Drops the clients, turns the bunker off,
         * rotates the URL and revokes every remembered grant, and marks the grants to be
         * revoked again before the next start serves, so a step that failed here is retried
         * there. A client can still be paired to the new account deliberately. The core already keeps the previous account's grants from loading,
         * since it scopes them to the bunker key and the account; this does not rely on that.
         *
         * Throws when the mark could not be saved, since only it carries the revoke to the
         * next start when this one failed. Returns false when another step failed, which the
         * mark still covers, so a reset over an unreadable bunker config does not block every
         * switch and delete.
         *
         * The turn-off, list clear and rotation go once the core keys the bunker config by
         * account. The Nip46ClientStore clear stays until that store is per account.
         */
        internal suspend fun resetForAccountSwitch(context: Context, keepMobile: io.privkey.keep.uniffi.KeepMobile): Boolean {
            // Every client is revoked from here, before the halt stops the bunker under an accept
            // in flight, so that accept reports the revoke rather than a bunker not running. The
            // bump under the lock below still covers what reads a generation after this one. The
            // max, since a revoke under the lock may set a later generation meanwhile.
            everyClientRevokedAt.accumulateAndGet(revokeGeneration.incrementAndGet(), ::maxOf)
            // The stop the switch asked for is asynchronous: halt a running instance now, so a
            // start in flight either finishes before the mark exists or serves nothing.
            current()?.haltForAccountSwitch()
            // Every step runs even if an earlier one failed, since each closes part of it. The
            // mark goes first: a reset cut short after it is finished by the next start.
            val failures = mutableListOf<Throwable>()
            suspend fun step(block: suspend () -> Unit): Boolean =
                try {
                    block()
                    true
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    failures += e
                    false
                }
            val marked = step { revokeAllMark(context).set() }
            step {
                BunkerConfigStore.update(keepMobile) {
                    // Inside the lock, so a connect save still queued behind it finds its
                    // client no longer pending and does not write it back (see authorizeClient).
                    everyClientRevokedAt.accumulateAndGet(revokeGeneration.incrementAndGet(), ::maxOf)
                    current()?.let { service ->
                        service.authorizedClientsCache.clear()
                        service.pendingAuthSaves.clear()
                    }
                    nostrconnectHolds.clear()
                    // No revision: the reset drops every client, whatever was listed since the read.
                    io.privkey.keep.uniffi.BunkerConfigInfo(false, emptyList())
                }
            }
            runCatching { Nip46ClientStore.getClients(context).keys.forEach { Nip46ClientStore.removeClient(context, it) } }
                .onFailure { if (BuildConfig.DEBUG) Log.w(TAG, "Could not clear the NIP-46 client list: ${it::class.simpleName}") }
            clientListChanged()
            // Standalone: the service is being stopped for the switch and must not restart.
            step { BunkerHandler(keepMobile).use { it.rotateBunkerCredentials() } }
            // Now rather than only at the next start, since the core revokes with no bunker
            // running; the mark retries it if this fails.
            step { BunkerHandler(keepMobile).use { it.revokeAllClients() } }
            // Again, now the config is off: a start asked for since the first halt read it on.
            stop(context)
            current()?.haltForAccountSwitch()
            if (!marked) throw failures.first().also { first -> failures.drop(1).forEach(first::addSuppressed) }
            if (BuildConfig.DEBUG) failures.forEach { Log.w(TAG, "Account switch reset step failed: ${it::class.simpleName}") }
            return failures.isEmpty()
        }

        private fun markers(context: Context) = context.getSharedPreferences(BUNKER_MARKERS_PREFS, Context.MODE_PRIVATE)

        private var revokeAllMarkInstance: RevokeAllMark? = null

        @Synchronized
        private fun revokeAllMark(context: Context): RevokeAllMark =
            revokeAllMarkInstance ?: RevokeAllMark(markers(context.applicationContext)).also { revokeAllMarkInstance = it }

        /** Saves the revoke-all mark before a store that may replace the active account. */
        internal fun markRevokeAllAhead(context: Context): (switched: Boolean) -> Unit = revokeAllMark(context).setAhead()

        /**
         * Rotate the bunker credentials whether or not the service is running.
         */
        internal suspend fun rotateBunkerCredentials(keepMobile: io.privkey.keep.uniffi.KeepMobile) {
            current()?.takeIf { it.serving }?.let { return it.rotateBunkerUrl() }
            BunkerHandler(keepMobile).use { it.rotateBunkerCredentials() }
            // A service that began starting meanwhile was stopped by the rotation.
            current()?.restartIfServing()
        }

        /**
         * Versions before revoke rotated the URL left every revoked client holding a
         * working connect secret, and before the core dropped persisted grants on revoke,
         * its grants too, so rotate the bunker key once if anything was ever revoked.
         * Returns whether it rotated. Can go once no supported upgrade starts from a
         * version older than the rotation on revoke.
         */
        internal fun rotateOnceForEarlierRevokes(context: Context, keepMobile: io.privkey.keep.uniffi.KeepMobile): Boolean {
            val markers = context.getSharedPreferences(BUNKER_MARKERS_PREFS, Context.MODE_PRIVATE)
            if (markers.getBoolean(KEY_ROTATED_FOR_EARLIER_REVOKES, false)) return false
            val rotate = Nip46ClientStore.getDenylist(context).isNotEmpty()
            if (rotate) BunkerHandler(keepMobile).use { it.rotateBunkerCredentials() }
            if (markers.edit().putBoolean(KEY_ROTATED_FOR_EARLIER_REVOKES, true).commit()) Nip46ClientStore.clearDenylist(context)
            return rotate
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

        /** Starts an enabled bunker that is not running once the core has a node to serve. */
        internal fun startAfterNodeBuilt(context: Context, keepMobile: io.privkey.keep.uniffi.KeepMobile) {
            // A live service's own start, and its retries, own the bunker.
            if (current()?.serving == true) return
            if (!runCatching { keepMobile.getBunkerConfig().enabled }.getOrDefault(false)) return
            runCatching { start(context) }
                .onFailure { if (BuildConfig.DEBUG) Log.w(TAG, "Could not start the bunker after a node build: ${it::class.simpleName}") }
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
    private val pendingAuthSaves = java.util.Collections.synchronizedSet(mutableSetOf<String>())
    private val authorizedClientsCache = java.util.Collections.synchronizedSet(mutableSetOf<String>())
    private val startStopMutex = Mutex()
    private val approvalIdCounter = AtomicInteger(0)
    private val approvalIds = ConcurrentHashMap<String, Int>()
    @Volatile private var bunkerHandler: BunkerHandler? = null
    private var networkManager: NetworkConnectivityManager? = null
    @Volatile private var keepMobileRef: io.privkey.keep.uniffi.KeepMobile? = null
    // Set before the first start is launched and cleared first thing in onDestroy.
    @Volatile private var serving = false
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
        if (bunkerConfig?.enabled != true) {
            serving = false
            stopSelf()
            return START_NOT_STICKY
        }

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
                    _bunkerUrl.value = null
                    _status.value = BunkerStatus.STARTING
                }
                serving && relays.isNotEmpty()
            }
            if (restart) startBunker(keepMobile, relays)
        }
    }

    private suspend fun haltForAccountSwitch() {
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
            handler.rotateBunkerCredentials()
            _bunkerUrl.value = null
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

            bunkerHandler?.let { runCatching { it.stopBunker() } }
            // After an account switch, before anything serves: retries a rotation the switch
            // could not do, and keeps the old URL dead while the old grants are loaded.
            if (revokeAllMark(this).isSet()) {
                BunkerHandler(keepMobile).use { it.rotateBunkerCredentials() }
            }
            // And revokes every remembered grant before this start can restore one. The core
            // revokes with no bunker running and reports a save that failed, which keeps the
            // mark and fails this start.
            revokeAllMark(this).revokeIfSet {
                BunkerHandler(keepMobile).use { it.revokeAllClients() }
                authorizedClientsCache.clear()
            }
            if (rotateOnceForEarlierRevokes(this, keepMobile)) {
                logActivity(EventLogCategory.BUNKER, EventLogLevel.WARN, "bunker", "URL rotated because a client was revoked before this version; pair clients again")
            }
            val handler = BunkerHandler(keepMobile)
            bunkerHandler = handler
            val generation = revokeGeneration.get()

            val callbacks = object : BunkerCallbacks {
                override fun onLog(event: BunkerLogEvent) {
                    if (BuildConfig.DEBUG) {
                        Log.d(TAG, "Bunker: ${event.app} ${event.action} success=${event.success}")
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
                    // Persist authorization only when the signer core asserts explicit consent
                    // (a matched connect secret or a user-approved prompt); an auto-approved
                    // connect is not persisted as an authorized client. Authorization is driven
                    // by an explicit assertion rather than the callback merely having fired.
                    if (shouldPersistConnectAuthorization(authorization)) {
                        authorizeClient(pubkey, generation, safeName, safeRelays)
                    } else {
                        if (BuildConfig.DEBUG) Log.w(TAG, "Bunker: not persisting auto-approved connect ${pubkey.take(8)}")
                        logActivity(EventLogCategory.BUNKER, EventLogLevel.WARN, safeName.ifBlank { pubkey.take(8) }, "connect not persisted (auto-approved)")
                    }
                }
            }

            if (proxy.enabled) {
                // A failed proxied start is handled below like a failed direct one and
                // never falls back to a direct connection, which would leak the user's
                // IP to the relays, defeating the point of the proxy (e.g. Tor).
                startBunkerThroughProxy(handler, safeRelays, callbacks, proxy.port)
            } else {
                handler.startBunker(safeRelays, callbacks)
            }

            // onDestroy cannot stop a handler whose start was still running.
            if (!serving) {
                runCatching { handler.stopBunker() }
                return false
            }

            // The core returns from the start before its run task marks the bunker running, so
            // the status is read once it leaves starting. A start that has not settled on running
            // within the timeout is tried again with a fresh handler, since this one still counts
            // as starting. Remove once the core's start returns with the bunker already running.
            val started = awaitStartSettled(handler)
            // onDestroy may have stopped it meanwhile, and reports the stop itself.
            if (!serving) {
                runCatching { handler.stopBunker() }
                return false
            }
            if (started != BunkerStatus.RUNNING) {
                runCatching { handler.stopBunker() }
                if (attempt < MAX_START_RETRIES) return true
                if (BuildConfig.DEBUG) Log.e(TAG, "Bunker start did not settle: $started")
                _status.value = BunkerStatus.ERROR
                stopSelf()
                return false
            }
            val url = handler.getBunkerUrl()
            _bunkerUrl.value = url
            _status.value = started

            updateNotification(isActive = true)

            return false
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            if (e is io.privkey.keep.uniffi.KeepMobileException.NotInitialized && attempt < MAX_START_RETRIES) {
                return true
            }
            // onDestroy stopped this handler while it started: a stop, not a failure.
            if (e is io.privkey.keep.uniffi.KeepMobileException.InitializationFailed && e.msg == STOPPED_WHILE_STARTING && !serving) {
                return false
            }
            if (BuildConfig.DEBUG) Log.e(TAG, "Failed to start bunker: ${e::class.simpleName}")
            _status.value = BunkerStatus.ERROR
            stopSelf()
            return false
        }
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
            runCatching { activityLog.log(category, level, source, message) }
        }
    }

    private fun logBunkerEvent(event: BunkerLogEvent) {
        val message = buildString {
            append(event.action)
            event.detail?.takeIf { it.isNotBlank() }?.let { append(": "); append(it) }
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

    private fun authorizeClient(
        pubkey: String,
        generation: Long,
        name: String? = null,
        relays: List<String> = emptyList(),
    ) {
        val pk = pubkey.lowercase()
        if (!HEX_PUBKEY_REGEX.matches(pk)) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Invalid pubkey in authorizeClient")
            return
        }
        pendingAuthSaves.add(pk)
        serviceScope.launch(Dispatchers.IO) {
            try {
                val mobile = keepMobileRef ?: return@launch
                var accepted = false
                var full = false
                runCatching {
                    BunkerConfigStore.update(mobile) { config ->
                        // A refused save runs this again on a fresh read, so only the last run counts.
                        accepted = false
                        full = false
                        // Decided under the same lock as revokeClients, which drops a client from
                        // pendingAuthSaves and records the generation when it revokes, so a revoke
                        // that lands while this connect is being saved is never undone by it.
                        if (pk !in pendingAuthSaves || revokedSince(generation, everyClientRevokedAt.get(), clientRevokedAt[pk])) return@update config
                        val clients = withClientAdded(config.authorizedClients, pk)
                            ?: return@update config.also { full = true }
                        accepted = true
                        config.copy(authorizedClients = clients)
                    }
                }.onSuccess {
                    if (accepted) authorizedClientsCache.add(pk)
                }.onFailure {
                    accepted = false
                    full = false
                    if (BuildConfig.DEBUG) Log.e(TAG, "Failed to persist authorized client: ${it::class.simpleName}")
                }
                if (full) {
                    logActivity(EventLogCategory.BUNKER, EventLogLevel.WARN, pk.take(8), "connect not saved: client limit reached")
                    return@launch
                }
                if (!accepted) {
                    if (BuildConfig.DEBUG) Log.w(TAG, "Ignoring connect from revoked client")
                    return@launch
                }
                if (name != null) {
                    runCatching { Nip46ClientStore.saveClient(this@BunkerService, pk, sanitizeDisplayName(name), relays) }
                }
            } finally {
                pendingAuthSaves.remove(pk)
            }
        }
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
            inPendingAuth = pendingAuthSaves.contains(pk) || nostrconnectHolds.containsKey(pk),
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
            isConnectRequest = isConnectRequest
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
        // the connects it accepted, and persists them.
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
        runCatching { startActivity(intent) }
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
        runCatching {
            NotificationManagerCompat.from(this).notify(notificationId, notification)
        }
    }

    private fun cancelApprovalNotification(requestId: String) {
        val id = approvalIds.remove(requestId) ?: return
        runCatching { NotificationManagerCompat.from(this).cancel(id) }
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
        runCatching { startActivity(intent) }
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
        _bunkerUrl.value = null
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
    private val onResponse: (BunkerApprovalResult) -> Unit
) {
    fun respond(result: BunkerApprovalResult) = onResponse(result)
}
