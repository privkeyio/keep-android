package io.privkey.keep

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import io.privkey.keep.approver.ApproverController
import io.privkey.keep.approver.ApproverKey
import io.privkey.keep.approver.ApproverReset
import io.privkey.keep.approver.approverDamaged
import io.privkey.keep.approver.resetUnreadableApprover
import io.privkey.keep.descriptor.DescriptorSessionManager
import io.privkey.keep.nip46.BunkerConfigStore
import io.privkey.keep.nip46.BunkerService
import io.privkey.keep.nip55.AUDIT_OP_ACCOUNT_SWITCH
import io.privkey.keep.nip55.AndroidSigningRateLimiterStorage
import io.privkey.keep.nip55.AppSignPolicyOverrides
import io.privkey.keep.nip55.AutoSigningSafeguards
import io.privkey.keep.nip55.CallerVerificationStore
import io.privkey.keep.nip55.EventLogCategory
import io.privkey.keep.nip55.EventLogLevel
import io.privkey.keep.nip55.EventLogStore
import io.privkey.keep.nip55.Nip55Database
import io.privkey.keep.nip55.ManualPolicyChoice
import io.privkey.keep.nip55.PermissionStore
import io.privkey.keep.nip55.UnansweredRequestNotifier
import io.privkey.keep.nip55.UnansweredRequests
import io.privkey.keep.service.KeepAliveService
import io.privkey.keep.service.NetworkConnectivityManager
import io.privkey.keep.service.SigningNotificationManager
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.storage.AndroidSigningAuditStorage
import io.privkey.keep.storage.AutoStartStore
import io.privkey.keep.storage.BiometricTimeoutStore
import io.privkey.keep.storage.ForegroundServiceStore
import io.privkey.keep.storage.KeystoreEncryptedPrefs
import io.privkey.keep.storage.KillSwitchStore
import io.privkey.keep.storage.carryKillSwitch
import io.privkey.keep.storage.OnboardingStore
import io.privkey.keep.storage.PinStore
import io.privkey.keep.storage.RelayAuthWhitelistStore
import io.privkey.keep.storage.SignPolicySelectionPrefs
import io.privkey.keep.uniffi.ConnectionStatus
import io.privkey.keep.uniffi.KeepLiveState
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepStateCallback
import io.privkey.keep.uniffi.Nip55Handler
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.PeerStatus
import io.privkey.keep.uniffi.ProxyConfigInfo
import io.privkey.keep.uniffi.RelayConfigInfo
import io.privkey.keep.uniffi.SignPolicyStore
import io.privkey.keep.uniffi.SigningAuditLog
import io.privkey.keep.uniffi.SigningRateLimiter
import io.privkey.keep.uniffi.StorageRead
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.UUID
import javax.crypto.Cipher
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

private const val TAG = "KeepMobileApp"
// Used only when the saved FROST relay list is empty or unreadable. coracle carries
// FROST's kind-24242 events and is keep-core's default; nos.lol carries them too.
private val DEFAULT_NODE_RELAYS = listOf("wss://bucket.coracle.social", "wss://nos.lol")
private const val EVENT_LOG_MAX_AGE_MS = 7L * 24 * 60 * 60 * 1000

class KeepMobileApp : Application() {
    // Volatile: written on the main thread during onCreate and read from binder
    // threads, where the signing gates consult it.
    @Volatile
    private var keepMobile: KeepMobile? = null
    private var storage: AndroidKeystoreStorage? = null
    private var killSwitchStore: KillSwitchStore? = null
    private var signPolicyStore: SignPolicyStore? = null
    private var manualPolicyChoice: ManualPolicyChoice? = null
    private var signPolicyPrefs: SignPolicySelectionPrefs? = null
    @Volatile
    private var relayAuthWhitelistStore: RelayAuthWhitelistStore? = null
    private var autoStartStore: AutoStartStore? = null
    private var foregroundServiceStore: ForegroundServiceStore? = null
    @Volatile
    private var pinStore: PinStore? = null
    private var biometricTimeoutStore: BiometricTimeoutStore? = null
    private var onboardingStore: OnboardingStore? = null
    // Volatile for the same reason as keepMobile: the provider reads it on a binder thread.
    @Volatile
    private var nip55Handler: Nip55Handler? = null
    @Volatile
    private var approverController: ApproverController? = null
    @Volatile
    private var approverError: Throwable? = null
    private var permissionStore: PermissionStore? = null
    private var callerVerificationStore: CallerVerificationStore? = null
    private val approvalWipeLock = Mutex()
    private var autoSigningSafeguards: AutoSigningSafeguards? = null
    private var signingRateLimiter: SigningRateLimiter? = null
    private var signingAuditLog: SigningAuditLog? = null
    private var eventLogStore: EventLogStore? = null
    private var networkManager: NetworkConnectivityManager? = null
    private var signingNotificationManager: SigningNotificationManager? = null
    private val unansweredRequestNotifier by lazy { UnansweredRequestNotifier(this) }
    internal val unansweredRequests: UnansweredRequests by lazy { unansweredRequestNotifier.requests(applicationScope) }
    private var initError: String? = null
    // Guards the two connect jobs and pinMismatchState together, so a connect that was cancelled
    // cannot raise its warning after whatever cancelled it cleared the last one.
    private val connectLock = Any()
    private var connectionJob: Job? = null
    private var reconnectJob: Job? = null
    private val initMutex = Mutex()
    private val started = CountDownLatch(1)
    private var keepAliveRefused = false
    private val initDispatcher = Dispatchers.IO.limitedParallelism(1)
    private val applicationScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val bunkerToggleDispatcher = Dispatchers.Default.limitedParallelism(1)
    private val mainHandler = Handler(Looper.getMainLooper())

    var liveState: KeepLiveState? by mutableStateOf(null)
        private set
    private val liveNode = LiveNodeTracker()

    // Compose state, so the screen shows the warning when a connect raises it and drops it on
    // dismiss.
    private var pinMismatchState: PinMismatchInfo? by mutableStateOf(null)

    @Volatile
    private var killSwitchMigrationFailed: Boolean = false

    // Activity-log dedup state. Read/written only inside the state-callback's
    // mainHandler.post block, so it is effectively single-threaded.
    private var lastConnStatusKey: String? = null
    private val lastPeerStatus = HashMap<UShort, PeerStatus>()

    override fun onCreate() {
        super.onCreate()
        try {
            initializeKeepMobile()
            initializePermissionStore()
            initializeNetworkMonitoring()
            initializeForegroundService()
            initializeNotifications()
            initializeBunkerService()
        } finally {
            started.countDown()
        }
    }

    /**
     * Whether [onCreate] finished within [timeoutMs]. Android lets other apps query a content
     * provider before it has run, so the request that starts Keep arrives while this is still going.
     */
    internal fun awaitStarted(timeoutMs: Long): Boolean = started.await(timeoutMs, TimeUnit.MILLISECONDS)

    private fun initializeKeepMobile() {
        runCatching {
            val newStorage = AndroidKeystoreStorage(this)
            runCatching { newStorage.migrateLegacyShareToRegistrySync() }
                .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Legacy migration failed: ${it::class.simpleName}", it) }
            val newKeepMobile = KeepMobile(newStorage)
            storage = newStorage
            AppSignPolicyOverrides.activeAccount = { runCatching { newStorage.getActiveShareKey() }.getOrNull() }
            killSwitchStore = KillSwitchStore(this)
            val policyPrefs = SignPolicySelectionPrefs(this)
            signPolicyPrefs = policyPrefs
            signPolicyStore = SignPolicyStore(policyPrefs)
            manualPolicyChoice = ManualPolicyChoice(
                getSharedPreferences(SignPolicySelectionPrefs.MARKER_PREFS_NAME, Context.MODE_PRIVATE),
                onRecorded = { state ->
                    if (state == ManualPolicyChoice.State.PENDING) {
                        unansweredRequestNotifier.postManualChoice()
                    } else {
                        unansweredRequestNotifier.cancelManualChoice()
                    }
                },
                readGlobal = policyPrefs::readGlobalPolicy
            )
            relayAuthWhitelistStore = RelayAuthWhitelistStore(this)
            autoStartStore = AutoStartStore(this)
            foregroundServiceStore = ForegroundServiceStore(this)
            pinStore = PinStore(this)
            biometricTimeoutStore = BiometricTimeoutStore(this)
            onboardingStore = OnboardingStore(this)
            // Carried before the instance is published, not after: content providers
            // are installed before Application.onCreate, so a binder thread reaching
            // isSigningKilled() while this runs would otherwise see a non-null core
            // that has not been told about an engaged legacy switch yet.
            migrateKillSwitch(newKeepMobile)
            keepMobile = newKeepMobile
            nip55Handler = Nip55Handler(newKeepMobile)
            initializeApprover(newKeepMobile)
            newKeepMobile.setStateCallback(object : KeepStateCallback {
                override fun onStateChanged(state: KeepLiveState) {
                    mainHandler.post {
                        liveState = state
                        io.privkey.keep.service.CosignNotifier.update(
                            applicationContext,
                            state.pendingRequests,
                        )
                        captureActivityEvents(state)
                    }
                }
            })
        }.onFailure { e ->
            initError = getString(R.string.keep_mobile_init_failed_error)
            if (BuildConfig.DEBUG) Log.e(TAG, "Failed to initialize KeepMobile: ${e::class.simpleName}", e)
        }
    }

    // The approver pairing belongs to the app install, not to an account, so it is
    // never reset on an account switch. A state that cannot be read now (a Keystore
    // fault at launch) leaves no controller, and the next lookup tries again.
    @Synchronized
    private fun initializeApprover(mobile: KeepMobile): ApproverController? {
        approverController?.let { return it }
        return runCatching { ApproverController(this, mobile) }
            .onSuccess { controller ->
                approverController = controller
                approverError = null
                applicationScope.launch(Dispatchers.IO) {
                    runCatching { controller.startIfPaired() }.onFailure { e ->
                        if (BuildConfig.DEBUG) Log.e(TAG, "Approver failed to start: ${e::class.simpleName}", e)
                    }
                }
            }
            .onFailure { e ->
                approverError = e
                if (BuildConfig.DEBUG) Log.e(TAG, "Approver unavailable: ${e::class.simpleName}", e)
            }
            .getOrNull()
    }

    fun isApproverUnreadable(): Boolean = approverDamaged()

    @Synchronized
    private fun approverDamaged(): Boolean {
        val store = storage ?: return false
        return approverDamaged(approverError, store.lastApproverLoad())
    }

    // The owner has confirmed this. Forgets the pairing as Remove pairing does, which
    // the core cannot do while no handler opens.
    @Synchronized
    fun resetUnreadableApprover(): ApproverReset<ApproverController> {
        val mobile = keepMobile ?: return ApproverReset.NotReset
        val store = storage ?: return ApproverReset.NotReset
        return resetUnreadableApprover(
            open = { initializeApprover(mobile) },
            damaged = ::approverDamaged,
            clear = {
                store.deleteShareByKey(AndroidKeystoreStorage.APPROVER_STATE_KEY)
                ApproverKey.delete()
            },
        )
    }

    // Called only on the main thread (from the state callback's mainHandler.post),
    // so the dedup fields need no synchronization. Logs relay status only on
    // transitions and peers only on per-share status changes; the first callback
    // seeds state without emitting to avoid a startup burst.
    private fun captureActivityEvents(state: KeepLiveState) {
        val statusKey = connectionStatusKey(state.connectionStatus)
        if (statusKey != lastConnStatusKey) {
            val previous = lastConnStatusKey
            lastConnStatusKey = statusKey
            if (previous != null || state.connectionStatus !is ConnectionStatus.Disconnected) {
                val (level, source, message) = connectionEventDetails(state.connectionStatus)
                logActivityEvent(EventLogCategory.RELAY, level, source, message)
            }
        }

        val seeded = lastPeerStatus.isNotEmpty()
        for (peer in state.peers) {
            val prev = lastPeerStatus[peer.shareIndex]
            if (prev != peer.status) {
                lastPeerStatus[peer.shareIndex] = peer.status
                if (seeded || prev != null) {
                    val label = peer.name?.takeIf { it.isNotBlank() } ?: "share #${peer.shareIndex}"
                    val level = if (peer.status == PeerStatus.OFFLINE) EventLogLevel.WARN else EventLogLevel.INFO
                    logActivityEvent(EventLogCategory.PEER, level, label, "peer ${peer.status.name.lowercase()}")
                }
            }
        }
    }

    private fun connectionStatusKey(status: ConnectionStatus): String = when (status) {
        is ConnectionStatus.Disconnected -> "disconnected"
        is ConnectionStatus.Connecting -> "connecting"
        is ConnectionStatus.Connected -> "connected"
        is ConnectionStatus.Error -> "error:${status.message}"
    }

    private fun connectionEventDetails(status: ConnectionStatus): Triple<EventLogLevel, String, String> = when (status) {
        is ConnectionStatus.Disconnected -> Triple(EventLogLevel.WARN, "", "disconnected")
        is ConnectionStatus.Connecting -> Triple(EventLogLevel.INFO, "", "connecting")
        is ConnectionStatus.Connected -> Triple(EventLogLevel.INFO, "", "connected")
        is ConnectionStatus.Error -> Triple(EventLogLevel.ERROR, "", status.message)
    }

    fun logActivityEvent(
        category: EventLogCategory,
        level: EventLogLevel,
        source: String,
        message: String,
        onNotLogged: () -> Unit = {},
    ) {
        val store = eventLogStore ?: return onNotLogged()
        applicationScope.launch {
            runCatching { store.log(category, level, source, message) }.onFailure { onNotLogged() }
        }
    }

    private fun initializeNetworkMonitoring() {
        val autoStartEnabled = autoStartStore?.isEnabled() == true
        val foregroundServiceEnabled = foregroundServiceStore?.isEnabled() == true
        if (autoStartEnabled && !foregroundServiceEnabled) {
            ensureNetworkManagerRegistered()
        }
    }

    private fun initializeForegroundService() {
        if (foregroundServiceStore?.isEnabled() == true) {
            // Android can refuse this when another app's request is what started Keep.
            runCatching { KeepAliveService.start(this) }
                .onFailure { e ->
                    keepAliveRefused = true
                    if (BuildConfig.DEBUG) Log.e(TAG, "Failed to start KeepAliveService: ${e::class.simpleName}", e)
                }
        }
    }

    /** Opening Keep lifts the refusal. Main thread only. */
    internal fun retryRefusedForegroundService() {
        if (!keepAliveRefused) return
        keepAliveRefused = false
        initializeForegroundService()
    }

    private fun initializePermissionStore() {
        runCatching {
            val db = Nip55Database.getInstance(this)
            val store = PermissionStore(db)
            permissionStore = store
            val safeguards = AutoSigningSafeguards(this)
            // Without its record of who was approved, an app under the same name but signed
            // by someone else is asked about as new, so nothing saved for the old one may be
            // left for it. A failure leaves the damaged file for the next launch.
            KeystoreEncryptedPrefs.resetIfDamaged(this, CallerVerificationStore.PREFS_NAME) {
                runBlocking {
                    store.revokeAllPermissions()
                    store.clearAllAppSettings()
                }
                check(safeguards.clearAll()) { "not saved" }
            }
            callerVerificationStore = CallerVerificationStore(this)
            autoSigningSafeguards = safeguards
            signingRateLimiter = SigningRateLimiter(AndroidSigningRateLimiterStorage(this))
            val eventLog = EventLogStore.getInstance(db)
            eventLogStore = eventLog
            initializeSigningAuditLog(db)
            applicationScope.launch {
                // First, so approvals saved by an earlier version are recorded under the
                // account they were given for before a switch can run.
                val _ = approvalsMatchAccount()
                store.cleanupExpired(signPolicyStore, autoSigningSafeguards)
                // After the expiry sweep, so a row that just aged out is not copied
                // into the core (which has no expiry) as a permanent override. The
                // one-shot gating lives in the migration itself.
                signPolicyStore?.let { policyStore ->
                    val markers = getSharedPreferences(
                        SignPolicySelectionPrefs.MARKER_PREFS_NAME,
                        Context.MODE_PRIVATE
                    )
                    // Before the row copy: that copy skips any package the core already
                    // answers for, and an unadopted pre-account tier answers as a floor.
                    AppSignPolicyOverrides.adoptLegacyOverrides(policyStore, store, markers)
                    AppSignPolicyOverrides.migrateLegacyOverrides(policyStore, store, markers)
                    // After both, so an app is not taken to follow the global policy while
                    // its own is still being moved.
                    manualPolicyChoice?.evaluate(policyStore, store)
                }
                callerVerificationStore?.cleanupExpiredNonces()
                val _ = runCatching {
                    eventLog.cleanupOld(System.currentTimeMillis() - EVENT_LOG_MAX_AGE_MS)
                }
            }
        }.onFailure { e ->
            if (BuildConfig.DEBUG) Log.e(TAG, "Failed to initialize PermissionStore: ${e::class.simpleName}")
            initError = getString(R.string.keep_mobile_permission_store_unavailable_error)
        }
    }

    private fun initializeSigningAuditLog(db: Nip55Database) {
        runCatching {
            val storage = AndroidSigningAuditStorage(db)
            signingAuditLog = SigningAuditLog(storage)
        }.onFailure { e ->
            Log.e(TAG, "Failed to initialize SigningAuditLog: ${e::class.simpleName}")
            initError = getString(R.string.keep_mobile_audit_log_unavailable_error)
        }
    }

    private fun initializeNotifications() {
        runCatching {
            signingNotificationManager = SigningNotificationManager(this)
        }.onFailure { e ->
            if (BuildConfig.DEBUG) Log.e(TAG, "Failed to initialize SigningNotificationManager: ${e::class.simpleName}", e)
        }
    }

    private fun initializeBunkerService() {
        applicationScope.launch(Dispatchers.IO) {
            runCatching { io.privkey.keep.nip46.Nip46ClientStore.dropLegacyClients(this@KeepMobileApp) }
                .onFailure { e -> if (BuildConfig.DEBUG) Log.w(TAG, "Could not drop the old NIP-46 client names: ${e::class.simpleName}") }
        }
        runCatching {
            val mobile = keepMobile ?: return
            val config = mobile.getBunkerConfig()
            // On its own, so a start refused in the background does not skip the trim below.
            if (config.enabled) {
                runCatching { BunkerService.start(this) }
                    .onFailure { e -> if (BuildConfig.DEBUG) Log.e(TAG, "Failed to start BunkerService: ${e::class.simpleName}", e) }
            }
            if (BunkerService.clientsOverCap(config.authorizedClients).isNotEmpty()) {
                applicationScope.launch(Dispatchers.IO) {
                    runCatching { BunkerService.revokeClientsOverCap(this@KeepMobileApp, mobile, config.account) }
                        .onSuccess { removed ->
                            if (removed > 0) {
                                val _ = runCatching {
                                    eventLogStore?.log(
                                        EventLogCategory.BUNKER, EventLogLevel.WARN, "bunker",
                                        "Removed $removed of the oldest apps to keep the list at ${BunkerService.MAX_AUTHORIZED_CLIENTS}. They need pairing again, and the bunker URL changed"
                                    )
                                }
                            }
                        }
                        .onFailure { e ->
                            if (BuildConfig.DEBUG) Log.e(TAG, "Failed to revoke clients over the cap: ${e::class.simpleName}")
                            val message = "Could not trim the app list to ${BunkerService.MAX_AUTHORIZED_CLIENTS}. Revoke older apps if bunker settings do not save"
                            val _ = runCatching { eventLogStore?.log(EventLogCategory.BUNKER, EventLogLevel.ERROR, "bunker", message) }
                        }
                }
            }
        }.onFailure { e ->
            if (BuildConfig.DEBUG) Log.e(TAG, "Failed to initialize BunkerService: ${e::class.simpleName}", e)
            if (e is io.privkey.keep.uniffi.KeepMobileException.BunkerLegacyRecordUnreadable) {
                applicationScope.launch(Dispatchers.IO) {
                    val _ = runCatching {
                        eventLogStore?.log(
                            EventLogCategory.BUNKER, EventLogLevel.ERROR, "bunker",
                            "Bunker not started: settings saved by an earlier version of Keep cannot be read. Open Bunker to try again or discard them"
                        )
                    }
                }
            }
        }
    }

    fun getKeepMobile(): KeepMobile? = keepMobile

    fun getStorage(): AndroidKeystoreStorage? = storage

    fun getApproverController(): ApproverController? =
        approverController ?: keepMobile?.let(::initializeApprover)

    fun isSigningKilled(): Boolean {
        if (killSwitchMigrationFailed) return true
        val mobile = getKeepMobile() ?: return true
        return runCatching { mobile.getKillSwitch() }
            .onFailure { Log.e(TAG, "Kill switch read failed, failing closed: ${it::class.simpleName}") }
            .getOrDefault(true)
    }

    // Transfer the legacy SharedPreferences kill-switch state into the Rust core
    // exactly once, at startup before any signing gate or FROST round can run, so a
    // previously engaged kill switch survives an upgrade. A state that cannot be read
    // is carried as engaged rather than as disengaged, so signing never resumes on a
    // restriction that was never seen.
    //
    // A read fault is classified rather than raised, so it takes the ordinary path:
    // the restriction goes into the core, where the user can see it and clear it
    // behind an auth factor, and the carry is retired so it cannot re-apply itself
    // on a later launch. Only a fault outside that classification reaches the
    // handler below, which leaves the store un-migrated and engages on the way out;
    // only an engage that itself fails falls back to killSwitchMigrationFailed,
    // which no authenticated disengage can clear.
    private fun migrateKillSwitch(mobile: KeepMobile) {
        val store = killSwitchStore ?: return
        val migrated = runCatching { store.hasMigrated() }
        if (migrated.getOrNull() == true) return
        runCatching {
            val _ = migrated.getOrThrow()
            carryKillSwitch(
                legacy = store.legacyState(),
                engage = { mobile.setKillSwitch(true) },
                retire = { store.markMigrated() },
            )
        }.onFailure { e ->
            if (BuildConfig.DEBUG) Log.e(TAG, "Kill switch migration failed: ${e::class.simpleName}", e)
            if (runCatching { mobile.setKillSwitch(true) }.isFailure) {
                killSwitchMigrationFailed = true
            }
        }
    }

    fun getSignPolicyStore(): SignPolicyStore? = signPolicyStore

    fun getManualPolicyChoice(): ManualPolicyChoice? = manualPolicyChoice

    /** The saved policy. One whose save failed is unavailable, as it may only be in memory. */
    fun readSignPolicy(): StorageRead =
        signPolicyPrefs?.takeUnless { manualPolicyChoice?.unconfirmed == true }?.readGlobalPolicy() ?: StorageRead.Unavailable

    internal fun approvalScreenShows(screen: Any, callerPackage: String, type: Nip55RequestType, content: String) {
        unansweredRequests.screenShows(screen, callerPackage, type, content)
        unansweredRequestNotifier.cancel(callerPackage)
    }

    internal fun manualChoiceShown() = unansweredRequestNotifier.cancelManualChoice()

    fun getRelayAuthWhitelistStore(): RelayAuthWhitelistStore? = relayAuthWhitelistStore

    fun getAutoStartStore(): AutoStartStore? = autoStartStore

    fun getForegroundServiceStore(): ForegroundServiceStore? = foregroundServiceStore

    fun getPinStore(): PinStore? = pinStore

    // A test that deletes one of these files under the live store leaves that store out of
    // step with what a fresh instance reads and writes, so the tests that drive the
    // provider reopen it rather than depend on running before such a test.
    @androidx.annotation.VisibleForTesting
    internal fun reopenPinStore(): PinStore = PinStore(this).also { pinStore = it }

    @androidx.annotation.VisibleForTesting
    internal fun reopenRelayAuthWhitelistStore(): RelayAuthWhitelistStore =
        RelayAuthWhitelistStore(this).also { relayAuthWhitelistStore = it }

    fun getBiometricTimeoutStore(): BiometricTimeoutStore? = biometricTimeoutStore

    fun getOnboardingStore(): OnboardingStore? = onboardingStore

    fun getNip55Handler(): Nip55Handler? = nip55Handler

    fun getPermissionStore(): PermissionStore? = permissionStore

    fun getCallerVerificationStore(): CallerVerificationStore? = callerVerificationStore

    fun getAutoSigningSafeguards(): AutoSigningSafeguards? = autoSigningSafeguards

    fun getSigningRateLimiter(): SigningRateLimiter? = signingRateLimiter

    fun getSigningAuditLog(): SigningAuditLog? = signingAuditLog

    fun getEventLogStore(): EventLogStore? = eventLogStore

    fun getSigningNotificationManager(): SigningNotificationManager? = signingNotificationManager

    fun getInitError(): String? = initError

    fun getPinMismatch(): PinMismatchInfo? = pinMismatchState

    fun updateBunkerService(account: String?, enabled: Boolean) {
        val mobile = keepMobile ?: return
        applicationScope.launch(bunkerToggleDispatcher) {
            BunkerConfigStore.withLock {
                runCatching {
                    BunkerConfigStore.updateHeld(mobile, account) { it.copy(enabled = enabled) }
                }.onFailure {
                    if (BuildConfig.DEBUG) Log.e(TAG, "Failed to save bunker config: ${it::class.simpleName}")
                    return@withLock
                }
                val action = if (enabled) BunkerService::start else BunkerService::stop
                action(this@KeepMobileApp)
            }
        }
    }

    private fun getActiveRelays(): List<String> {
        val mobile = keepMobile ?: return emptyList()
        val activeKey = storage?.getActiveShareKey()
        return runCatching { mobile.getRelayConfig(activeKey).frostRelays }
            .getOrDefault(emptyList())
    }

    suspend fun initializeWithRelays(relays: List<String>) {
        val mobile = keepMobile ?: return
        val activeKey = storage?.getActiveShareKey()
        val existing = runCatching { mobile.getRelayConfig(activeKey) }.getOrNull()
            ?: RelayConfigInfo(emptyList(), emptyList(), emptyList())
        withContext(Dispatchers.IO) {
            mobile.saveRelayConfig(activeKey, RelayConfigInfo(relays, existing.profileRelays, existing.bunkerRelays))
        }
    }

    suspend fun ensureInitialized(requestId: String? = null) {
        val mobile = keepMobile
            ?: throw IllegalStateException("KeepMobile not initialized")
        initMutex.withLock {
            if (isNodeLive() && mobile.getShareInfo() != null) return

            val relays = getActiveRelays().ifEmpty { DEFAULT_NODE_RELAYS }
            val store = storage
            withContext(initDispatcher) {
                if (requestId != null && store != null) {
                    store.setRequestIdContext(requestId)
                }
                try {
                    initializeConnection(mobile, relays)
                } finally {
                    if (requestId != null && store != null) {
                        store.clearRequestIdContext()
                    }
                }
            }
        }
    }

    fun connectWithCipher(cipher: Cipher, onSuccess: () -> Unit, onError: (String) -> Unit) {
        val mobile = keepMobile ?: return onError(getString(R.string.keep_mobile_not_initialized_error))
        val store = storage ?: return onError(getString(R.string.keep_mobile_storage_unavailable_error))

        val relays = getActiveRelays()
        if (relays.isEmpty()) return onError(getString(R.string.keep_mobile_no_relays_error))

        val connectId = UUID.randomUUID().toString()
        synchronized(connectLock) {
            connectionJob?.cancel()
            reconnectJob?.cancel()

            connectionJob = applicationScope.launch {
                runCatching {
                    store.setPendingCipher(connectId, cipher)
                    store.setRequestIdContext(connectId)
                    try {
                        initializeConnection(mobile, relays)
                    } finally {
                        store.clearRequestIdContext()
                        store.clearPendingCipher(connectId)
                    }
                }
                    .onSuccess {
                        if (BuildConfig.DEBUG) Log.d(TAG, "Connection successful")
                        updatePinMismatch(null)
                        withContext(Dispatchers.Main) { onSuccess() }
                    }
                    .onFailure { e ->
                        if (isCancellationException(e)) return@onFailure
                        if (BuildConfig.DEBUG) Log.e(TAG, "Failed to connect: ${e::class.simpleName}")
                        val mismatch = findPinMismatch(e)
                        if (mismatch != null) updatePinMismatch(mismatch)
                        val errorMsg = if (mismatch != null) {
                            getString(R.string.certificate_pin_mismatch_error)
                        } else {
                            getString(R.string.connection_failed_error)
                        }
                        withContext(Dispatchers.Main) { onError(errorMsg) }
                    }
            }
        }
    }

    /** Sets the warning from a connect job, unless that job has been cancelled. */
    private fun CoroutineScope.updatePinMismatch(mismatch: PinMismatchInfo?) {
        synchronized(connectLock) { if (isActive) pinMismatchState = mismatch }
    }

    private suspend fun initializeConnection(mobile: KeepMobile, relays: List<String>) {
        val startedAt = liveNode.beginInit()
        // Read without a fallback: a config that cannot be read may hold an enabled proxy,
        // and connecting directly would leak the user's IP to the relays.
        val proxyConfig = mobile.getProxyConfig()
        if (BuildConfig.DEBUG) {
            Log.d(TAG, "Initializing with ${relays.size} relay(s), proxy=${proxyConfig.enabled}")
        }
        if (proxyConfig.enabled) {
            mobile.initializeWithProxy(relays, "127.0.0.1", proxyConfig.port)
        } else {
            mobile.initialize(relays)
        }
        liveNode.built(startedAt)
        io.privkey.keep.nip46.BunkerService.startAfterNodeBuilt(this, mobile)
        if (BuildConfig.DEBUG) Log.d(TAG, "Initialize completed, peers: ${mobile.getPeers().size}")
    }

    /**
     * Clears the previous account's state. Stops the bunker first: the core keeps each
     * account's bunker clients, grants and URL apart, and the next account's bunker starts
     * once its node is built, when its own config is enabled.
     */
    suspend fun onAccountSwitched() {
        BunkerService.haltForAccountSwitch(this)
        synchronized(connectLock) {
            connectionJob?.cancel()
            reconnectJob?.cancel()
            pinMismatchState = null
        }
        DescriptorSessionManager.clearAll()
        withContext(Dispatchers.IO) {
            runAccountSwitchCleanup("clear app settings") { permissionStore?.clearAllAppSettings() }
            clearApprovals()
            runAccountSwitchCleanup("clear unanswered requests") {
                unansweredRequests.reset()
                unansweredRequestNotifier.cancelAll()
            }
            runAccountSwitchCleanup("clear approval notifications") { signingNotificationManager?.cancelAll() }
            runAccountSwitchCleanup("clear velocity") { permissionStore?.clearAllVelocity() }
            runAccountSwitchCleanup("clear auto-signing state") {
                check(autoSigningSafeguards?.clearAll() != false) { "not saved" }
            }
            runAccountSwitchCleanup("clear auto-sign rate limits") {
                check(signingRateLimiter?.clearAll() != false) { "not saved" }
            }
            runAccountSwitchCleanup("clear signing audit log") { permissionStore?.clearAuditLog() }
            runAccountSwitchCleanup("clear activity log") { eventLogStore?.clear() }
            // Genesis entry for the new account's fresh audit chain: the per-account wipe
            // above clears the prior trail, so record the activation itself here to keep
            // every account switch auditable (a switch is otherwise evidence-free).
            runAccountSwitchCleanup("record account-switch audit") {
                permissionStore?.logSelfEvent(AUDIT_OP_ACCOUNT_SWITCH)
            }
            // Last, and not through the permission store: this file has no
            // database behind it, so a store that never opened must not take it
            // down too, and running after the row steps means the marker that
            // protects a row is only dropped once the work on that row is done.
            // The startup migration writes these same keys and an account switch
            // does not cancel it, so going last also narrows the window in which
            // it can re-stamp what was just cleared.
            runAccountSwitchCleanup("retire the override migration") {
                clearAppOverrideMarkers(
                    getSharedPreferences(
                        SignPolicySelectionPrefs.MARKER_PREFS_NAME,
                        Context.MODE_PRIVATE
                    )
                )
            }
        }
    }

    /**
     * Retires the override migration and drops the per-package markers it left.
     *
     * The markers are the residue: one plaintext key per package the previous
     * account had pinned, which is a record of which applications that identity
     * used and how many. The migration sweeps them itself once a run completes,
     * so what reaches here is the install whose run never completes, because it
     * still holds a row the sweep could not clear. The digest over the package
     * name is obfuscation and not confidentiality, so it is no answer to that.
     *
     * Clearing them alone would not be safe, which is why the run-wide marker is
     * set in the same commit. Each per-package marker is also what stops the
     * migration copying that row's tier into the core, so dropping one hands
     * that protection away: a row whose clear failed earlier in this wipe
     * survives carrying the previous account's tier, and the next launch would
     * copy it into the core, where the row and the core then agree on it and the
     * new account inherits it. Leaving the row one-sided instead resolves to the
     * strictest tier.
     *
     * Setting the marker costs nothing legitimate. After a switch no surviving
     * row's tier should ever be copied: it belongs to the previous account. New
     * choices are written to both sides directly and never went through this
     * migration. The legacy-override adoption marker is set with it for the same
     * reason: a pre-account tier is the previous account's and must never be
     * adopted into the next one.
     *
     * [markers] is a parameter so a test can drive this against a file of its
     * own: the real one is shared with the other migrations and with the
     * migration this app runs at startup, which writes and sweeps the same keys.
     */
    @androidx.annotation.VisibleForTesting
    internal fun clearAppOverrideMarkers(markers: SharedPreferences) {
        val edit = markers.edit()
            .putBoolean(SignPolicySelectionPrefs.APP_OVERRIDE_MIGRATION_MARKER, true)
            .putBoolean(SignPolicySelectionPrefs.LEGACY_OVERRIDE_ADOPTION_MARKER, true)
        // Reads the committed state, so the marker staged above is not swept with
        // the per-package ones; it carries a different prefix either way.
        SignPolicySelectionPrefs.removeAppOverrideMarkers(markers, edit)
        if (!edit.commit() && BuildConfig.DEBUG) {
            // A wipe step that reports nothing is indistinguishable from a clean
            // one, which is what this file's own cleanup contract argues against.
            Log.e(TAG, "Per-app override markers could not be cleared")
        }
    }

    private suspend fun approvalsMatchAccount(): Boolean = withContext(Dispatchers.IO) {
        try {
            val account = AppSignPolicyOverrides.activeAccount()
            // A failed read also answers null. Taken for no account, it would let an approval
            // be saved with no owner, which the next account that reads would then own.
            if (account == null && storage?.readActiveShareKey() != StorageRead.Absent) return@withContext false
            permissionStore?.approvalsBelongTo(account) == true
        } catch (c: CancellationException) {
            throw c
        } catch (t: Throwable) {
            if (BuildConfig.DEBUG) Log.e(TAG, "Failed to read whose approvals are saved", t)
            false
        }
    }

    /**
     * Whether the saved permissions and trusted callers may be used for the active account.
     * They are not tied to one themselves, so a switch whose wipe failed would leave the
     * previous account's answering for the new key. When that is so the wipe is tried again
     * in the background, and the request that asked is refused.
     */
    suspend fun approvalsUsable(): Boolean {
        if (approvalsMatchAccount()) return true
        applicationScope.launch(Dispatchers.IO) {
            if (!approvalWipeLock.tryLock()) return@launch
            try {
                // An account or owner that cannot be read is no proof of a mismatch, and
                // the approvals may be the active account's own.
                val account = AppSignPolicyOverrides.activeAccount() ?: return@launch
                val belongs = runCatching { permissionStore?.approvalsBelongTo(account) }.getOrNull()
                if (belongs == false) wipeApprovals(account)
            } finally {
                approvalWipeLock.unlock()
            }
        }
        return false
    }

    /** Drops every saved permission and trusted caller, and anything still being approved. */
    suspend fun clearApprovals() = approvalWipeLock.withLock {
        // Read before the wipe, so an account activated during it does not become the owner.
        wipeApprovals(AppSignPolicyOverrides.activeAccount())
    }

    private suspend fun wipeApprovals(newOwner: String?) = withContext(Dispatchers.IO) {
        // First, so an approval still being signed cannot restore the trust cleared next.
        runAccountSwitchCleanup("revoke permissions") { permissionStore?.revokeAllPermissions() }
        // Only once nothing is left, as an allow left behind still has to be asked about, and
        // before the next account can save one.
        runAccountSwitchCleanup("end the Manual choice") {
            if (permissionStore?.getAllPermissions()?.isEmpty() == true) manualPolicyChoice?.nothingLeft()
        }
        runAccountSwitchCleanup("clear caller trust and hand over") {
            // Trust left behind keeps the old owner, so it stays unusable too.
            check(callerVerificationStore?.clearAllTrust() == true) { "not saved" }
            permissionStore?.handOverTo(newOwner)
        }
    }

    private suspend fun runAccountSwitchCleanup(label: String, action: suspend () -> Unit) {
        try {
            action()
        } catch (c: CancellationException) {
            throw c
        } catch (t: Throwable) {
            if (BuildConfig.DEBUG) Log.e(TAG, "Failed to $label on account switch", t)
        }
    }

    /**
     * A reconnect nobody asked for. It leaves a connect the user started to finish and report,
     * and keeps a warning still on screen, since it may fail before it can raise that again.
     */
    fun reconnectRelays() {
        val mobile = keepMobile ?: return
        val store = storage ?: return
        val relays = getActiveRelays()
        if (!store.hasShare() || relays.isEmpty()) return

        synchronized(connectLock) {
            if (connectionJob?.isActive == true) return
            reconnectJob?.cancel()

            reconnectJob = applicationScope.launch {
                runCatching { initializeConnection(mobile, relays) }
                    .onSuccess {
                        if (BuildConfig.DEBUG) Log.d(TAG, "Reconnection successful")
                        updatePinMismatch(null)
                    }
                    .onFailure { e ->
                        if (isCancellationException(e)) return@onFailure
                        if (BuildConfig.DEBUG) Log.e(TAG, "Failed to reconnect relays: ${e::class.simpleName}")
                        findPinMismatch(e)?.let { updatePinMismatch(it) }
                    }
            }
        }
    }

    fun updateNetworkMonitoring(enabled: Boolean) {
        if (!enabled) {
            networkManager?.unregister()
            return
        }
        if (foregroundServiceStore?.isEnabled() == true) return
        ensureNetworkManagerRegistered()
    }

    fun updateForegroundService(enabled: Boolean) {
        if (enabled) {
            networkManager?.unregister()
            KeepAliveService.start(this)
        } else {
            KeepAliveService.stop(this)
            if (autoStartStore?.isEnabled() == true) {
                ensureNetworkManagerRegistered()
            }
        }
    }

    private fun ensureNetworkManagerRegistered() {
        val manager = networkManager ?: NetworkConnectivityManager(this) { reconnectRelays() }
            .also { networkManager = it }
        manager.register()
    }

    /** Whether signing can use the node as it stands, rather than having to build one. */
    fun isNodeLive(): Boolean = liveState != null && liveNode.isLive()

    /**
     * For the operations after which the core has dropped its live node; see
     * [LiveNodeTracker]. No reconnect is attempted from here: building a node loads the
     * share, which needs an authenticated cipher this has no way to get, so the next
     * request that needs the node prompts for one and builds it.
     */
    fun onLiveNodeDropped() {
        liveNode.dropped()
        io.privkey.keep.nip46.BunkerService.restartAfterNodeDrop()
        mainHandler.post {
            // Not over a node an initialize has built since this drop.
            if (!liveNode.isLive()) {
                liveState = null
                // The drop discards the node's pending requests without a state callback.
                io.privkey.keep.service.CosignNotifier.update(applicationContext, emptyList())
            }
        }
    }

    /**
     * Saves the proxy setting. A changed setting makes the core drop the live node, stop
     * the bunker and restart the approver, since each kept the sockets it was started with,
     * so the drop is recorded here.
     */
    fun saveProxyConfig(config: ProxyConfigInfo) {
        if (checkNotNull(keepMobile) { "Keep not initialized" }.saveProxyConfig(config)) onLiveNodeDropped()
    }

    fun clearCertificatePin(hostname: String): Boolean =
        runCatching { checkNotNull(keepMobile).clearCertificatePin(hostname) }
            .onSuccess { onLiveNodeDropped() }
            .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Failed to clearCertificatePin: ${it::class.simpleName}") }
            .isSuccess

    /**
     * The node, bunker and approver relays waiting on the user for a pin, or null if unreadable.
     * The candidates are gathered here until the core lists the relays it connects to itself.
     * Any source that cannot be read makes the whole list unreadable rather than incomplete.
     */
    fun heldRelays(): List<String>? = runCatching {
        val mobile = checkNotNull(keepMobile)
        val nodeRelays = mobile.getRelayConfig(storage?.getActiveShareKey()).frostRelays.ifEmpty { DEFAULT_NODE_RELAYS }
        val bunkerRelays = mobile.getRelayConfig(null).bunkerRelays
        val approverRelays = approverController?.handlerStatusRelays().orEmpty()
        mobile.heldRelays((nodeRelays + bunkerRelays + approverRelays).distinct())
    }.onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Failed to read heldRelays: ${it::class.simpleName}") }
        .getOrNull()

    /** Pins [spkiHash] as the host's only key, for a mismatch the user chose to accept. Gate it on the user. */
    fun replaceCertificatePins(hostname: String, spkiHash: String): Boolean =
        runCatching { checkNotNull(keepMobile).replaceCertificatePins(hostname, spkiHash) }
            .onSuccess { onLiveNodeDropped() }
            .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Failed to replaceCertificatePins: ${it::class.simpleName}") }
            .isSuccess

    /**
     * Lets a probe of [hostname] in the next ten minutes trust whatever key it shows, so callers
     * gate it on the user and reconnect right after. Returns the host the core released. The core
     * resumes an approver waiting on it, but not the bunker yet, so that restart stays here.
     */
    fun releaseCertificatePinHold(hostname: String): String? =
        runCatching { checkNotNull(keepMobile).releaseCertificatePinHold(hostname) }
            .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Failed to releaseCertificatePinHold: ${it::class.simpleName}") }
            .getOrNull()
            // The core drops the node when it uses the host; this also restarts the bunker.
            ?.also { onLiveNodeDropped() }

    fun clearAllCertificatePins() {
        runCatching { keepMobile?.clearCertificatePins() }
            .onSuccess { if (it != null) onLiveNodeDropped() }
            .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Failed to clearCertificatePins: ${it::class.simpleName}") }
    }

    fun stageCertificatePin(hostname: String, spkiHash: String): Boolean =
        (keepMobile?.stageCertificatePinCompat(hostname, spkiHash) ?: false)
            .also { if (it) onLiveNodeDropped() }

    fun removeCertificatePin(hostname: String, spkiHash: String): CertPinRemoval? =
        keepMobile?.removeCertificatePinCompat(hostname, spkiHash)
            ?.also { onLiveNodeDropped() }

    /** Drops the warning for [hostname], but not one raised since for another host. */
    fun dismissPinMismatch(hostname: String) {
        synchronized(connectLock) {
            if (pinMismatchState?.hostname == hostname) pinMismatchState = null
        }
    }

    private fun findPinMismatch(e: Throwable): PinMismatchInfo? =
        generateSequence(e) { it.cause }
            .take(10)
            .firstOrNull { it::class.simpleName == "CertificatePinMismatch" }
            ?.let { mismatch ->
                runCatching {
                    val cls = mismatch::class.java
                    val hostname = cls.getMethod("getHostname").invoke(mismatch) as? String ?: return@runCatching null
                    val expected = cls.getMethod("getExpected").invoke(mismatch) as? String ?: return@runCatching null
                    val actual = cls.getMethod("getActual").invoke(mismatch) as? String ?: return@runCatching null
                    PinMismatchInfo(hostname, expected, actual)
                }.getOrNull()
            }

    private fun isCancellationException(e: Throwable): Boolean =
        generateSequence(e) { it.cause }
            .take(10)
            .any { it is CancellationException }
}

data class PinMismatchInfo(
    val hostname: String,
    val expected: String,
    val actual: String
) {
    override fun toString(): String = "PinMismatchInfo(hostname=$hostname)"
}
