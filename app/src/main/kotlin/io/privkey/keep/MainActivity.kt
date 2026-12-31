package io.privkey.keep

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.widget.Toast
import androidx.annotation.StringRes
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withLink
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import io.privkey.keep.approver.ApproverAuthenticator
import io.privkey.keep.approver.ApproverController
import io.privkey.keep.approver.ApproverNotifier
import io.privkey.keep.approver.ApproverReset
import io.privkey.keep.approver.ApproverResetDialog
import io.privkey.keep.approver.ApproverScreen
import io.privkey.keep.approver.OwnerConfirmation
import io.privkey.keep.descriptor.DescriptorSessionManager
import io.privkey.keep.descriptor.WalletDescriptorScreen
import io.privkey.keep.navigation.Route
import io.privkey.keep.nip46.BunkerScreen
import io.privkey.keep.nip46.BunkerService
import io.privkey.keep.nip46.bunkerDiscardFailureMessage
import io.privkey.keep.nip55.AUDIT_OP_ACCOUNT_DELETE
import io.privkey.keep.nip55.AppPermissionsScreen
import io.privkey.keep.nip55.AppSignPolicyOverrides
import io.privkey.keep.nip55.ConnectedAppsScreen
import io.privkey.keep.nip55.EventLogScreen
import io.privkey.keep.ui.components.KeepCard
import io.privkey.keep.ui.components.KeepListRow
import io.privkey.keep.ui.components.KeepOutlinedButton
import io.privkey.keep.ui.components.KeepRowAction
import io.privkey.keep.nip55.ManualPolicyChoice
import io.privkey.keep.nip55.ManualPolicyChoiceCard
import io.privkey.keep.nip55.ManualPolicyChoiceScreen
import io.privkey.keep.nip55.PermissionStore
import io.privkey.keep.nip55.PermissionsManagementScreen
import io.privkey.keep.nip55.UnconfirmedPoliciesCard
import io.privkey.keep.nip55.RelayAuthWhitelistScreen
import io.privkey.keep.nip55.SignPolicyScreen
import io.privkey.keep.nip55.SigningHistoryScreen
import io.privkey.keep.nip55.UnansweredRequestNotifier
import io.privkey.keep.nip55.globalPolicyAccess
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.storage.AutoStartStore
import io.privkey.keep.storage.BiometricTimeoutStore
import io.privkey.keep.storage.ForegroundServiceStore
import io.privkey.keep.storage.PinStore
import io.privkey.keep.storage.toSelection
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.ShareStoreStatus
import io.privkey.keep.uniffi.*
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import javax.crypto.Cipher
import kotlin.coroutines.resume

private const val MAX_SEED_WORDS_LENGTH = 1024

class MainActivity : FragmentActivity() {
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == ApproverNotifier.ACTION_SHOW_APPROVER) approverRequested = true
        appRequested = requestedApp(intent) ?: appRequested
    }

    private var biometricHelper: BiometricHelper? = null
    private var approverRequested by mutableStateOf(false)
    private var appRequested by mutableStateOf<String?>(null)

    // Other apps can start this activity, but not under the alias the notification uses.
    private fun requestedApp(intent: Intent?): String? =
        intent?.takeIf { it.component?.className == UnansweredRequestNotifier.SHOW_APP_ALIAS }
            ?.getStringExtra(UnansweredRequestNotifier.EXTRA_PACKAGE)

    // A tap waits here while Keep is locked, and the notification is already gone.
    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(UnansweredRequestNotifier.EXTRA_PACKAGE, appRequested)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setHideOverlayWindows(true)
        if (savedInstanceState == null) {
            approverRequested = intent?.action == ApproverNotifier.ACTION_SHOW_APPROVER
            appRequested = requestedApp(intent)
        } else {
            appRequested = savedInstanceState.getString(UnansweredRequestNotifier.EXTRA_PACKAGE)
        }

        val app = application as? KeepMobileApp ?: run { finish(); return }
        biometricHelper = BiometricHelper(this, app.getBiometricTimeoutStore())
        val keepMobile = app.getKeepMobile()
        val storage = app.getStorage()
        val signPolicyStore = app.getSignPolicyStore()
        val autoStartStore = app.getAutoStartStore()
        val foregroundServiceStore = app.getForegroundServiceStore()
        val pinStore = app.getPinStore()
        val biometricTimeoutStore = app.getBiometricTimeoutStore()
        val permissionStore = app.getPermissionStore()
        val onboardingStore = app.getOnboardingStore()

        val allDependenciesAvailable = listOf(
            keepMobile, storage, signPolicyStore,
            autoStartStore, foregroundServiceStore, pinStore, biometricTimeoutStore,
            permissionStore, onboardingStore
        ).all { it != null }

        setContent {
            val onboardingScope = rememberCoroutineScope()

            var isPinUnlocked by remember {
                mutableStateOf(pinStore?.isSessionValid() ?: true)
            }

            var onboardingCompleted by remember {
                mutableStateOf(onboardingStore?.isCompleted() ?: true)
            }

            var biometricStatus by remember {
                mutableStateOf(
                    biometricHelper?.checkBiometricStatus()
                        ?: BiometricHelper.BiometricStatus.NOT_AVAILABLE
                )
            }
            val biometricAvailable = biometricStatus == BiometricHelper.BiometricStatus.AVAILABLE

            var isBiometricUnlocked by remember {
                val lockOnLaunch = biometricAvailable &&
                    biometricTimeoutStore?.isLockOnLaunchEnabled() == true
                mutableStateOf(!lockOnLaunch)
            }

            DisposableEffect(pinStore) {
                val observer = LifecycleEventObserver { _, event ->
                    if (event == Lifecycle.Event.ON_RESUME) {
                        isPinUnlocked = pinStore?.isSessionValid() ?: true
                        biometricStatus = biometricHelper?.checkBiometricStatus()
                            ?: BiometricHelper.BiometricStatus.NOT_AVAILABLE
                        if (biometricAvailable &&
                            biometricTimeoutStore?.isLockOnLaunchEnabled() == true &&
                            biometricTimeoutStore.requiresBiometric()) {
                            isBiometricUnlocked = false
                        }
                    } else if (event == Lifecycle.Event.ON_STOP) {
                        // Close the biometric timeout window when the app leaves the
                        // foreground. Otherwise a recently-authenticated session survives a
                        // background transition, letting someone who resumes the app perform a
                        // presence-gated action (cosign approval, kill-switch disable) without a
                        // fresh biometric. ON_STOP (not ON_PAUSE) so the in-app BiometricPrompt
                        // overlay, which pauses but does not stop the activity, is not clobbered.
                        // Also lets lock-on-launch re-engage on resume (an open window suppressed it).
                        biometricTimeoutStore?.invalidateSession()
                    }
                }
                lifecycle.addObserver(observer)
                onDispose { lifecycle.removeObserver(observer) }
            }

            KeepAndroidTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    val pinStoreForUnlock = pinStore?.takeIf { it.isPinEnabled() && !isPinUnlocked }

                    val unlockTitle = stringResource(R.string.main_unlock_title)
                    val unlockSubtitle = stringResource(R.string.main_unlock_subtitle)
                    val removeTitle = stringResource(R.string.pin_unlock_unreadable_remove)
                    val removeSubtitle = stringResource(R.string.pin_unlock_unreadable_auth_subtitle)
                    if (pinStoreForUnlock != null) {
                        PinUnlockScreen(
                            pinStore = pinStoreForUnlock,
                            onUnlocked = { isPinUnlocked = true },
                            // Removing an unreadable PIN takes away an authentication factor
                            // before anyone has authenticated, so on a device with a secure
                            // lock it asks for a strong biometric or the lock-screen
                            // credential in one prompt. Allowing both means a biometric in
                            // lockout, or a sensor that is unavailable, offers the credential
                            // rather than refusing, and enrolling a biometric requires a
                            // secure lock, so this covers every device that has one. Only a
                            // device with no secure lock at all runs it unasked, because then
                            // there is nothing to ask for and refusing would leave no way
                            // into the app.
                            //
                            // Both platform answers fail closed. The secure-lock check is made
                            // against the platform rather than through the helper, so a
                            // missing helper on a secure device refuses; and a missing
                            // KeyguardManager refuses instead of counting as insecure, which
                            // would be the one input that reached the unasked branch.
                            authorizePinRemoval = authorize@{
                                val keyguard = getSystemService(KeyguardManager::class.java)
                                    ?: return@authorize false
                                if (!keyguard.isDeviceSecure) return@authorize true
                                val type = biometricHelper?.authenticateStrongOrDeviceCredential(
                                    removeTitle,
                                    removeSubtitle
                                ) ?: return@authorize false
                                // A biometric here is as good as the one the lock screen below
                                // would ask for, so it is not asked twice. A credential is not,
                                // so that screen still asks.
                                if (type == BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC) {
                                    isBiometricUnlocked = true
                                }
                                true
                            },
                            onBiometricAuth = if (biometricAvailable) {
                                {
                                    biometricHelper?.authenticate(
                                        title = unlockTitle,
                                        subtitle = unlockSubtitle,
                                        forcePrompt = true
                                    ) ?: false
                                }
                            } else null,
                            onBiometricSuccess = { isBiometricUnlocked = true }
                        )
                    } else if (!isBiometricUnlocked) {
                        BiometricUnlockScreen(
                            onAuthenticate = {
                                biometricHelper?.authenticateWithResult(
                                    title = unlockTitle,
                                    subtitle = unlockSubtitle,
                                    forcePrompt = true
                                ) ?: BiometricHelper.AuthResult.FAILED
                            },
                            onUnlocked = { isBiometricUnlocked = true }
                        )
                    } else if (allDependenciesAvailable && !onboardingCompleted) {
                        val safeSignPolicyStore = signPolicyStore ?: return@Surface
                        val safeOnboardingStore = onboardingStore ?: return@Surface
                        OnboardingScreen(
                            signPolicyStore = safeSignPolicyStore,
                            isPolicyUnset = app::isSignPolicyUnset,
                            onDone = { policy ->
                                onboardingScope.launch {
                                    val saved = withContext(Dispatchers.IO) {
                                        val selection = policy.toSelection()
                                        val policySaved = globalPolicyAccess.withLock {
                                            app.getManualPolicyChoice()?.choose(safeSignPolicyStore, selection)
                                                ?: safeSignPolicyStore.setGlobalPolicy(selection)
                                        }
                                        if (policySaved) safeOnboardingStore.setCompleted(true)
                                        policySaved
                                    }
                                    if (saved) {
                                        onboardingCompleted = true
                                    } else {
                                        Toast.makeText(this@MainActivity, R.string.onboarding_policy_not_saved, Toast.LENGTH_LONG).show()
                                    }
                                }
                            }
                        )
                    } else if (allDependenciesAvailable) {
                        val safeKeepMobile = keepMobile ?: return@Surface
                        val safeStorage = storage ?: return@Surface
                        val safeSignPolicyStore = signPolicyStore ?: return@Surface
                        val safeAutoStartStore = autoStartStore ?: return@Surface
                        val safeForegroundServiceStore = foregroundServiceStore ?: return@Surface
                        val safePinStore = pinStore ?: return@Surface
                        val safeBiometricTimeoutStore = biometricTimeoutStore ?: return@Surface
                        val safePermissionStore = permissionStore ?: return@Surface
                        MainScreen(
                            keepMobile = safeKeepMobile,
                            storage = safeStorage,
                            signPolicyStore = safeSignPolicyStore,
                            autoStartStore = safeAutoStartStore,
                            foregroundServiceStore = safeForegroundServiceStore,
                            pinStore = safePinStore,
                            biometricTimeoutStore = safeBiometricTimeoutStore,
                            permissionStore = safePermissionStore,
                            securityLevel = safeStorage.getSecurityLevel(),
                            lifecycleOwner = this@MainActivity,
                            biometricStatus = biometricStatus,
                            onRelaysChanged = { relays ->
                                app.initializeWithRelays(relays)
                            },
                            onConnect = { cipher, onResult ->
                                app.connectWithCipher(
                                    cipher,
                                    onSuccess = { onResult(true, null) },
                                    onError = { error -> onResult(false, error) }
                                )
                            },
                            onBiometricRequest = { title, subtitle, cipher, callback ->
                                lifecycleScope.launch {
                                    try {
                                        val authedCipher = biometricHelper?.authenticateWithCrypto(
                                            cipher, title, subtitle
                                        )
                                        callback(authedCipher)
                                    } catch (e: Exception) {
                                        Toast.makeText(
                                            this@MainActivity,
                                            getString(R.string.main_auth_failed),
                                            Toast.LENGTH_SHORT
                                        ).show()
                                        callback(null)
                                    }
                                }
                            },
                            onBiometricAuth = { title, subtitle, forcePrompt ->
                                biometricHelper?.authenticate(
                                    title = title,
                                    subtitle = subtitle,
                                    forcePrompt = forcePrompt
                                ) ?: false
                            },
                            onAutoStartChanged = { enabled ->
                                app.updateNetworkMonitoring(enabled)
                            },
                            onForegroundServiceChanged = { enabled ->
                                app.updateForegroundService(enabled)
                            },
                            onBunkerServiceChanged = { account, enabled ->
                                app.updateBunkerService(account, enabled)
                            },
                            onReconnectRelays = { app.reconnectRelays() },
                            onSaveProxyConfig = app::saveProxyConfig,
                            onReplaceCertificatePins = app::replaceCertificatePins,
                            onHeldRelays = app::heldRelays,
                            onReleaseCertificatePinHold = app::releaseCertificatePinHold,
                            onClearAllCertificatePins = app::clearAllCertificatePins,
                            onStageCertificatePin = app::stageCertificatePin,
                            onRemoveCertificatePin = { hostname, spkiHash ->
                                app.removeCertificatePin(hostname, spkiHash)
                            },
                            onDismissPinMismatch = app::dismissPinMismatch,
                            onAccountSwitched = { app.onAccountSwitched() },
                            onShareActivated = { app.clearApprovals() },
                            approverController = app::getApproverController,
                            approverUnreadable = app::isApproverUnreadable,
                            resetApprover = app::resetUnreadableApprover,
                            approverRequested = approverRequested,
                            onApproverRequestHandled = { approverRequested = false },
                            appRequested = appRequested,
                            onAppRequestHandled = { appRequested = null },
                            manualChoice = app.getManualPolicyChoice(),
                            authenticateApprover = { signature, title, subtitle ->
                                biometricHelper?.authenticateSignature(signature, title, subtitle)
                            },
                            confirmApproverOwner = { title ->
                                biometricHelper?.authenticateStrongOrDeviceCredential(
                                    title,
                                    getString(R.string.approver_biometric_subtitle)
                                ) != null
                            },
                            confirmRelayResetOwner = { title ->
                                biometricHelper?.authenticateStrongOrDeviceCredential(
                                    title,
                                    getString(R.string.connections_relays_reset_auth_subtitle)
                                ) != null
                            },
                            confirmBunkerDiscardOwner = { title ->
                                biometricHelper?.authenticateStrongOrDeviceCredential(
                                    title,
                                    getString(R.string.connections_bunker_legacy_discard_auth_subtitle)
                                ) != null
                            },
                            confirmOwnerFresh = { title ->
                                biometricHelper?.authenticateStrongOrDeviceCredential(
                                    title,
                                    getString(R.string.cosign_spend_auth_subtitle)
                                ) != null
                            },
                            confirmShareRemovalOwner = { title ->
                                biometricHelper?.authenticateStrongOrDeviceCredential(
                                    title,
                                    getString(R.string.share_unreadable_remove_auth_subtitle)
                                ) != null
                            }
                        )
                    } else {
                        ErrorScreen(app.getInitError() ?: stringResource(R.string.main_init_app_failed))
                    }
                }
            }
        }
    }
}

private fun showRelayHostCheckToast(context: Context, result: RelayHostCheck) {
    val resId = when (result) {
        RelayHostCheck.UNRESOLVABLE -> R.string.connections_relays_error_unreachable
        RelayHostCheck.INTERNAL -> R.string.connections_relays_error_private
        RelayHostCheck.REACHABLE -> return
    }
    Toast.makeText(context, resId, Toast.LENGTH_LONG).show()
}

internal suspend fun saveRelaysOrToast(context: Context, save: suspend () -> Unit): Boolean =
    runCatching { save() }
        .onFailure {
            if (it is CancellationException) throw it
            Toast.makeText(context, R.string.connections_bunker_toast_save_relay_failed, Toast.LENGTH_LONG).show()
        }
        .isSuccess

internal enum class KillSwitchEngage { SAVED, UNSAVED, FAILED }

/**
 * Engages the kill switch and reports what signing will now do. The core treats an
 * engage that did not save as engaged until a release saves, so a failed save is
 * reported by what the core reads, not as off.
 */
internal suspend fun engageKillSwitch(keepMobile: KeepMobile): KillSwitchEngage = withContext(Dispatchers.IO) {
    when {
        runCatching { keepMobile.setKillSwitch(true) }.isSuccess -> KillSwitchEngage.SAVED
        runCatching { keepMobile.getKillSwitch() }.getOrDefault(true) -> KillSwitchEngage.UNSAVED
        else -> KillSwitchEngage.FAILED
    }
}

/** Outcome of the pending-DKG gate that guards entry into the group-creation ceremony. */
enum class GroupCreationGate { WAIT, BLOCK, ALLOW }

internal enum class PendingDkgDialog { DISCARD_CONFIRM, RECOVER, UNREADABLE }

private const val UNREADABLE_DKG_SUBJECT = "unreadable"

// What a Later applies to: the share by its group key, or the unreadable stash. A
// different share, or one that becomes readable, is shown again.
internal fun pendingDkgSubject(share: PendingShareInfo?, unreadable: Boolean): String? =
    share?.groupPubkey ?: UNREADABLE_DKG_SUBJECT.takeIf { unreadable }

internal fun pendingDkgDialogFor(
    share: PendingShareInfo?,
    unreadable: Boolean,
    recovering: Boolean,
    confirmingDiscard: Boolean,
    deferredSubject: String?,
): PendingDkgDialog? {
    val deferred = deferredSubject != null && deferredSubject == pendingDkgSubject(share, unreadable)
    return when {
        confirmingDiscard && (share != null || unreadable) -> PendingDkgDialog.DISCARD_CONFIRM
        share != null && !recovering && !deferred -> PendingDkgDialog.RECOVER
        unreadable && !deferred -> PendingDkgDialog.UNREADABLE
        else -> null
    }
}

/**
 * Decide whether a Create Group request may proceed. Fail-closed: while the initial
 * marker read is still outstanding ([pendingCheckComplete] false) we cannot rule out a
 * pending share owning the single slot, so we WAIT rather than ALLOW. A known share or an
 * unreadable marker BLOCKs; only a completed check with a clear slot ALLOWs. A run whose
 * progress or result is on screen ([runShown]) keeps the screen, since the share it leaves
 * behind would otherwise close the screen before the owner has read what to do.
 */
fun groupCreationGate(
    pendingCheckComplete: Boolean,
    hasPendingShare: Boolean,
    pendingUnreadable: Boolean,
    runShown: Boolean = false,
): GroupCreationGate = when {
    runShown -> GroupCreationGate.ALLOW
    !pendingCheckComplete -> GroupCreationGate.WAIT
    hasPendingShare || pendingUnreadable -> GroupCreationGate.BLOCK
    else -> GroupCreationGate.ALLOW
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    keepMobile: KeepMobile,
    storage: AndroidKeystoreStorage,
    signPolicyStore: SignPolicyStore,
    autoStartStore: AutoStartStore,
    foregroundServiceStore: ForegroundServiceStore,
    pinStore: PinStore,
    biometricTimeoutStore: BiometricTimeoutStore,
    permissionStore: PermissionStore,
    securityLevel: String,
    lifecycleOwner: LifecycleOwner,
    onRelaysChanged: suspend (List<String>) -> Unit,
    onConnect: (Cipher, (Boolean, String?) -> Unit) -> Unit,
    onBiometricRequest: (String, String, Cipher, (Cipher?) -> Unit) -> Unit,
    biometricStatus: BiometricHelper.BiometricStatus = BiometricHelper.BiometricStatus.NOT_AVAILABLE,
    onBiometricAuth: (suspend (title: String, subtitle: String, forcePrompt: Boolean) -> Boolean)? = null,
    onAutoStartChanged: (Boolean) -> Unit = {},
    onForegroundServiceChanged: (Boolean) -> Unit = {},
    onBunkerServiceChanged: (account: String?, enabled: Boolean) -> Unit = { _, _ -> },
    onReconnectRelays: () -> Unit = {},
    onSaveProxyConfig: (ProxyConfigInfo) -> Unit,
    onReplaceCertificatePins: (String, String) -> Boolean = { _, _ -> false },
    onHeldRelays: () -> List<String>? = { null },
    onReleaseCertificatePinHold: (String) -> String? = { null },
    onClearAllCertificatePins: () -> Unit = {},
    onStageCertificatePin: (String, String) -> Boolean = { _, _ -> false },
    onRemoveCertificatePin: (String, String) -> CertPinRemoval? = { _, _ -> null },
    onDismissPinMismatch: () -> Unit = {},
    onAccountSwitched: suspend () -> Unit = {},
    onShareActivated: suspend () -> Unit = {},
    approverController: () -> ApproverController? = { null },
    approverUnreadable: () -> Boolean = { false },
    resetApprover: () -> ApproverReset<ApproverController> = { ApproverReset.NotReset },
    approverRequested: Boolean = false,
    onApproverRequestHandled: () -> Unit = {},
    appRequested: String? = null,
    onAppRequestHandled: () -> Unit = {},
    manualChoice: ManualPolicyChoice? = null,
    authenticateApprover: ApproverAuthenticator = { _, _, _ -> null },
    confirmApproverOwner: OwnerConfirmation = { false },
    confirmRelayResetOwner: OwnerConfirmation = { false },
    confirmBunkerDiscardOwner: OwnerConfirmation = { false },
    confirmOwnerFresh: OwnerConfirmation = { false },
    confirmShareRemovalOwner: OwnerConfirmation = { false }
) {
    val appContext = LocalContext.current.applicationContext
    val biometricAvailable = biometricStatus == BiometricHelper.BiometricStatus.AVAILABLE
    val requireBiometricReady = { BiometricHelper.requireBiometricReady(appContext, biometricStatus) }
    var hasShare by remember { mutableStateOf(keepMobile.hasShare()) }
    var shareInfo by remember { mutableStateOf(keepMobile.getShareInfo()) }
    var allAccounts by remember { mutableStateOf<List<AccountInfo>>(emptyList()) }
    var activeAccountKey by remember { mutableStateOf<String?>(null) }
    var shareStoreStatus by remember { mutableStateOf<ShareStoreStatus>(ShareStoreStatus.Readable) }
    var retryFailedShares by remember { mutableStateOf<Set<String>>(emptySet()) }
    var shareStoreRetrying by remember { mutableStateOf(false) }
    var unreadableShareToRemove by remember { mutableStateOf<String?>(null) }
    var shareRemovalInFlight by remember { mutableStateOf(false) }
    // Bumped by a retry or a removal, so a poll read that started before either cannot
    // write its older status over theirs.
    var shareStoreEpoch by remember { mutableStateOf(0) }
    var showUnreadableShareRemoved by remember { mutableStateOf(false) }
    // Null while the set-aside list cannot be read.
    var setAsideShares by remember { mutableStateOf<List<String>?>(emptyList()) }
    var setAsideToDiscard by remember { mutableStateOf<String?>(null) }
    // A lost share's discard that old bunker settings held back, and whether a retry did too.
    var discardBlocked by remember { mutableStateOf<Pair<String, Boolean>?>(null) }
    var showAccountSwitcher by remember { mutableStateOf(false) }
    var showImportScreen by remember { mutableStateOf(false) }
    var showCreateGroupScreen by remember { mutableStateOf(false) }
    var showImportNsecScreen by remember { mutableStateOf(false) }
    var showShareDetails by remember { mutableStateOf(false) }
    var showExportScreen by remember { mutableStateOf(false) }
    var showExportNcryptsecScreen by remember { mutableStateOf(false) }
    var showPermissionsScreen by remember { mutableStateOf(false) }
    var showHistoryScreen by remember { mutableStateOf(false) }
    var showSignPolicyScreen by remember { mutableStateOf(false) }
    var showRelayAuthWhitelistScreen by remember { mutableStateOf(false) }
    var pendingDkgShare by remember { mutableStateOf<PendingShareInfo?>(null) }
    // A failed marker read is NOT "nothing pending": frost_run_dkg fail-closes on the
    // same error, so collapsing it to null blocks group creation while hiding the only
    // control that can clear the block.
    var pendingDkgUnreadable by remember { mutableStateOf(false) }
    // False until the initial marker read resolves. Both the share and unreadable flags
    // default to "nothing pending", so a Create Group tap fired before that first read
    // lands would sail past the gate even when a completed-but-unrecovered stash owns
    // the slot. Group creation stays fail-closed until this flips true.
    var pendingDkgCheckComplete by remember { mutableStateOf(false) }
    // Bumped on every local mutation of the marker state. A poll captures it before its
    // read and drops the result if it changed, so a read that started before a discard
    // can't land afterward and resurrect the marker it just cleared. A plain
    // in-progress flag can't cover this: the flag is already false by the time the
    // stale result applies.
    var pendingDkgEpoch by remember { mutableIntStateOf(0) }
    var pendingDkgRefusal by remember { mutableStateOf<String?>(null) }
    var pendingDkgDeferredFor by remember { mutableStateOf<String?>(null) }
    var showDiscardDkgConfirm by remember { mutableStateOf(false) }
    var dkgDiscardInProgress by remember { mutableStateOf(false) }
    var dkgRecoveryInProgress by remember { mutableStateOf(false) }
    var importState by remember { mutableStateOf<ImportState>(ImportState.Idle) }
    val groupRun = remember { WatchedGroupRun() }
    DisposableEffect(groupRun) { onDispose { groupRun.abandon() } }
    val coroutineScope = rememberCoroutineScope()
    var relays by remember { mutableStateOf<List<String>>(emptyList()) }
    // False until the first account read, so an empty list is not shown as "no relays".
    var relaysLoaded by remember { mutableStateOf(false) }
    var relayConfigUnreadable by remember { mutableStateOf(false) }
    var killSwitchEnabled by remember { mutableStateOf(runCatching { keepMobile.getKillSwitch() }.getOrDefault(true)) }
    var autoStartEnabled by remember { mutableStateOf(autoStartStore.isEnabled()) }

    val appLiveState = (LocalContext.current.applicationContext as? KeepMobileApp)?.liveState
    val signingAuditLog = (LocalContext.current.applicationContext as? KeepMobileApp)?.getSigningAuditLog()
    val eventLogStore = (LocalContext.current.applicationContext as? KeepMobileApp)?.getEventLogStore()
    val autoSigningSafeguards =
        (LocalContext.current.applicationContext as? KeepMobileApp)?.getAutoSigningSafeguards()
    val peers = appLiveState?.peers ?: emptyList()
    val pendingCount = appLiveState?.pendingRequests?.size ?: 0
    val connectionStatus = appLiveState?.connectionStatus
    val isConnected = connectionStatus is ConnectionStatus.Connected
    val isConnecting = connectionStatus is ConnectionStatus.Connecting
    val connectionError = (connectionStatus as? ConnectionStatus.Error)?.message

    val pinMismatchInfo = (appContext as? KeepMobileApp)?.getPinMismatch()

    var foregroundServiceEnabled by remember { mutableStateOf(foregroundServiceStore.isEnabled()) }
    var showKillSwitchConfirmDialog by remember { mutableStateOf(false) }
    var showKillSwitchPinPrompt by remember { mutableStateOf(false) }
    // Re-auth gate for security-downgrade actions (e.g. clearing/removing a certificate
    // pin, which re-opens trust-on-first-use for that host).
    var pendingAuthGateAction by remember { mutableStateOf<(suspend () -> Unit)?>(null) }
    // Runs when the pin gate is dismissed without a verified pin; neutralized on success.
    var pendingAuthGateCancel by remember { mutableStateOf<() -> Unit>({}) }
    var authGateTitle by remember { mutableStateOf("") }
    var authGateMessage by remember { mutableStateOf("") }
    var authGateConfirm by remember { mutableStateOf("") }
    var showConnectedApps by remember { mutableStateOf(false) }
    var selectedAppPackage by remember { mutableStateOf<String?>(null) }
    var showPinSetup by remember { mutableStateOf(false) }
    var pinEnabled by remember { mutableStateOf(pinStore.isPinEnabled()) }
    var biometricTimeout by remember { mutableStateOf(biometricTimeoutStore.getTimeout()) }
    var biometricLockOnLaunch by remember { mutableStateOf(biometricTimeoutStore.isLockOnLaunchEnabled()) }
    var showBunkerScreen by remember { mutableStateOf(false) }
    var approver by remember { mutableStateOf<ApproverController?>(null) }
    var offerApproverReset by remember { mutableStateOf(false) }
    val openApprover = {
        approver = approverController()
        if (approver == null) {
            if (approverUnreadable()) {
                offerApproverReset = true
            } else {
                Toast.makeText(appContext, appContext.getString(R.string.approver_unavailable), Toast.LENGTH_LONG).show()
            }
        }
    }
    LaunchedEffect(approverRequested) {
        if (approverRequested) {
            openApprover()
            onApproverRequestHandled()
        }
    }
    var notifiedApp by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(appRequested) {
        if (appRequested != null) {
            notifiedApp = appRequested
            onAppRequestHandled()
        }
    }
    val manualChoiceState = manualChoice?.state?.collectAsState()?.value
    var showManualChoice by remember { mutableStateOf(false) }
    LaunchedEffect(manualChoiceState) {
        when (manualChoiceState) {
            ManualPolicyChoice.State.PENDING -> if (!manualChoice.postponed) showManualChoice = true
            // Something could not be read at startup.
            ManualPolicyChoice.State.NOT_EVALUATED ->
                withContext(Dispatchers.IO) { manualChoice.evaluateAgain(signPolicyStore, permissionStore) }
            else -> showManualChoice = false
        }
    }
    var unconfirmedPolicies by remember { mutableStateOf<List<String>>(emptyList()) }
    LaunchedEffect(manualChoiceState, notifiedApp, selectedAppPackage, activeAccountKey, showSignPolicyScreen) {
        // Kept as it was when it cannot be read.
        withContext(Dispatchers.IO) { runCatching { AppSignPolicyOverrides.unconfirmed(signPolicyStore, permissionStore) } }
            .onSuccess { unconfirmedPolicies = it }
    }
    var showWalletDescriptorScreen by remember { mutableStateOf(false) }
    var descriptorCount by remember { mutableIntStateOf(0) }
    val bunkerUrl by BunkerService.bunkerUrl.collectAsState()
    val bunkerStatus by BunkerService.status.collectAsState()
    var certificatePins by remember { mutableStateOf(emptyList<CertificatePin>()) }
    var heldRelays by remember { mutableStateOf<List<String>?>(emptyList()) }
    var profileRelays by remember { mutableStateOf(emptyList<String>()) }
    var showSecuritySettings by remember { mutableStateOf(false) }
    var showExportLogs by remember { mutableStateOf(false) }
    var showEventLog by remember { mutableStateOf(false) }
    var showBackupRestore by remember { mutableStateOf(false) }
    var showRecoverNsec by remember { mutableStateOf(false) }
    var showCreateAccountScreen by remember { mutableStateOf(false) }
    var showMnemonicRecoveryScreen by remember { mutableStateOf(false) }
    var activeDidBackup by remember { mutableStateOf<Boolean?>(null) }
    var showSeedWordsScreen by remember { mutableStateOf(false) }
    val seedWordsData = remember { SecureShareData(MAX_SEED_WORDS_LENGTH) }
    var seedWordsLoading by remember { mutableStateOf(false) }
    var seedWordsRequestToken by remember { mutableStateOf(0) }

    DisposableEffect(Unit) {
        onDispose { seedWordsData.clear() }
    }

    val proxyConfig = remember { runCatching { keepMobile.getProxyConfig() }.getOrNull() }
    var proxyEnabled by remember { mutableStateOf(proxyConfig?.enabled == true) }
    var proxyPort by remember { mutableStateOf(proxyConfig?.port?.toInt() ?: 9050) }

    val handleKillSwitchToggle: (Boolean) -> Unit = { newValue ->
        if (newValue) {
            showKillSwitchConfirmDialog = true
        } else if (biometricAvailable) {
            coroutineScope.launch {
                // Downgrade action: force a live prompt so an open biometric-timeout
                // window can't be ridden to disable the kill switch silently.
                val authenticated = onBiometricAuth?.invoke(
                    appContext.getString(R.string.main_disable_kill_switch_title),
                    appContext.getString(R.string.main_disable_kill_switch_subtitle),
                    true,
                ) ?: false
                if (authenticated) {
                    val updated = withContext(Dispatchers.IO) {
                        runCatching { keepMobile.setKillSwitch(false) }.isSuccess
                    }
                    if (updated) killSwitchEnabled = false
                }
            }
        } else {
            // Biometrics unavailable: fall back to PIN so the kill switch cannot lock the
            // user out of signing permanently (the switch is enabled here only when a PIN
            // is set). Disabling still requires a verified auth factor.
            showKillSwitchPinPrompt = true
        }
    }

    // Runs [action] only after a verified auth factor: biometric when available, else a
    // PIN prompt, else (no factor configured) immediately, consistent with the rest of the
    // app in that config. Used to gate security-downgrade actions like clearing a cert pin.
    fun requireAuthThen(
        title: String,
        message: String,
        confirmLabel: String,
        onCancel: () -> Unit = {},
        action: suspend () -> Unit
    ) {
        when {
            biometricAvailable -> coroutineScope.launch {
                // Downgrade gate (cert-pin clear/retire, app-lock weakening): force a
                // live prompt rather than accepting an open biometric-timeout window.
                if (onBiometricAuth?.invoke(title, message, true) == true) action() else onCancel()
            }
            pinEnabled -> {
                authGateTitle = title
                authGateMessage = message
                authGateConfirm = confirmLabel
                pendingAuthGateCancel = onCancel
                pendingAuthGateAction = action
            }
            else -> coroutineScope.launch { action() }
        }
    }

    val accountActions = remember {
        AccountActions(
            keepMobile = keepMobile,
            storage = storage,
            coroutineScope = coroutineScope,
            appContext = appContext,
            onBiometricRequest = onBiometricRequest,
            onAccountSwitched = onAccountSwitched,
            onShareActivated = onShareActivated,
            onAccountDeleted = {
                try {
                    permissionStore.logSelfEvent(AUDIT_OP_ACCOUNT_DELETE)
                } catch (c: CancellationException) {
                    throw c
                } catch (_: Throwable) {
                    // best-effort audit; a failed append must not block deletion
                }
            },
            onLiveNodeDropped = { (appContext.applicationContext as? KeepMobileApp)?.onLiveNodeDropped() },
            onStateChanged = { state ->
                hasShare = state.hasShare
                shareInfo = state.shareInfo
                activeAccountKey = state.activeAccountKey
                allAccounts = state.allAccounts
                relays = state.relays
                relaysLoaded = !state.relayConfigUnreadable
                profileRelays = state.profileRelays
                relayConfigUnreadable = state.relayConfigUnreadable
                activeDidBackup = state.activeDidBackup
            }
        )
    }

    LaunchedEffect(relays, relaysLoaded) {
        accountActions.setCurrentRelays(relays.takeIf { relaysLoaded })
    }

    suspend fun refreshCertificatePins() {
        certificatePins = withContext(Dispatchers.IO) { keepMobile.getCertificatePinsCompat() }
        heldRelays = withContext(Dispatchers.IO) { onHeldRelays() }
    }

    LaunchedEffect(Unit) { refreshCertificatePins() }

    suspend fun afterPinTrust(hostname: String, trusted: Boolean) {
        refreshCertificatePins()
        if (trusted) {
            onReconnectRelays()
        } else {
            Toast.makeText(
                appContext,
                appContext.getString(R.string.settings_cert_pins_trust_failed, hostname),
                Toast.LENGTH_LONG
            ).show()
        }
    }

    fun loadProfileRelays(accountKey: String?): List<String> {
        if (accountKey == null) return emptyList()
        return runCatching { keepMobile.getRelayConfig(accountKey).profileRelays }.getOrDefault(emptyList())
    }

    suspend fun storedRelayConfig(): RelayConfigInfo? = withContext(Dispatchers.IO) {
        runCatching { keepMobile.getRelayConfig(storage.getActiveShareKey()) }.getOrNull()
    }

    suspend fun saveProfileRelays(updated: List<String>) {
        val key = withContext(Dispatchers.IO) { storage.getActiveShareKey() } ?: return
        withContext(Dispatchers.IO) {
            // A failed read fails the save, so the frost relays are never replaced by a placeholder.
            val existing = keepMobile.getRelayConfig(key)
            keepMobile.saveRelayConfig(key, RelayConfigInfo(existing.frostRelays, updated, existing.bunkerRelays))
        }
    }

    LaunchedEffect(Unit) {
        val dkgEpochAtRead = pendingDkgEpoch
        val shareEpochAtRead = shareStoreEpoch
        // listAllShares/getActiveShareKey read Keystore-encrypted prefs; a transient
        // decrypt fault must not crash launch. On failure treat the pending-DKG slot as
        // unreadable so the group-creation gate fails closed rather than open.
        runCatching {
            val initial = withContext(Dispatchers.IO) {
                val a = storage.listAllShares().map { it.toAccountInfo() }
                val k = storage.getActiveShareKey()
                val config = readRelayConfig(k, keepMobile::getRelayConfig)
                val pdkg = runCatching { keepMobile.pendingDkgShare() }
                AccountInitial(a, k, config.config.frostRelays, config.config.profileRelays, config.unreadable, pdkg, keepMobile.shareStoreStatus(), readSetAside(keepMobile))
            }
            if (shareStoreEpoch == shareEpochAtRead) {
                shareStoreStatus = initial.shareStoreStatus
                setAsideShares = initial.setAside
            }
            allAccounts = initial.accounts
            activeAccountKey = initial.activeKey
            relays = initial.relays
            relaysLoaded = !initial.relayConfigUnreadable
            profileRelays = initial.profileRelays
            relayConfigUnreadable = initial.relayConfigUnreadable
            // A discard/recover that bumps the epoch while this read was in flight has
            // already cleared the marker; drop the stale write so this read can't resurrect
            // it, mirroring the poll guard below. Complete the check either way so the gate
            // doesn't latch on WAIT.
            if (pendingDkgEpoch == dkgEpochAtRead) {
                initial.pendingDkgShare
                    .onSuccess { pendingDkgShare = it; pendingDkgUnreadable = false }
                    .onFailure { pendingDkgUnreadable = true }
            }
        }.onFailure {
            if (it is CancellationException) throw it
            if (pendingDkgEpoch == dkgEpochAtRead) {
                pendingDkgUnreadable = true
            }
        }
        pendingDkgCheckComplete = true
    }

    LaunchedEffect(Unit) {
        DescriptorSessionManager.clearAll()
        DescriptorSessionManager.activate()
        runCatching {
            withContext(Dispatchers.IO) {
                keepMobile.walletDescriptorSetCallbacks(DescriptorSessionManager.createCallbacks())
            }
        }.onSuccess {
            DescriptorSessionManager.setCallbacksRegistered(true)
        }.onFailure {
            if (it is CancellationException) throw it
            Log.e("MainActivity", "Failed to set descriptor callbacks", it)
            DescriptorSessionManager.setCallbacksRegistered(false)
        }
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            repeat(Int.MAX_VALUE) {
                val dkgEpochAtRead = pendingDkgEpoch
                val shareEpochAtRead = shareStoreEpoch
                val pollResult = withContext(Dispatchers.IO) {
                    val h = keepMobile.hasShare()
                    val s = keepMobile.getShareInfo()
                    val a = storage.listAllShares().map { it.toAccountInfo() }
                    val k = storage.getActiveShareKey()
                    val dc = if (h) {
                        runCatching { keepMobile.walletDescriptorList().size }
                            .onFailure { if (it is CancellationException) throw it }
                            .getOrDefault(descriptorCount)
                    } else 0
                    val db = runCatching { keepMobile.getActiveShareMetadata()?.didBackup }
                        .onFailure { if (it is CancellationException) throw it }
                        .getOrNull()
                    // Marker-only read, no biometric; safe to poll.
                    val pdkg = runCatching { keepMobile.pendingDkgShare() }
                        .onFailure { if (it is CancellationException) throw it }
                    PollResult(h, s, a, k, dc, db, pdkg, keepMobile.shareStoreStatus(), readSetAside(keepMobile))
                }
                if (!shareStoreRetrying && !shareRemovalInFlight && shareStoreEpoch == shareEpochAtRead) {
                    shareStoreStatus = pollResult.shareStoreStatus
                    setAsideShares = pollResult.setAside
                    retryFailedShares = retryFailedShares.filterTo(mutableSetOf()) { it in unreadableGroups(pollResult.shareStoreStatus) }
                }
                hasShare = pollResult.hasShare
                shareInfo = pollResult.shareInfo
                allAccounts = pollResult.allAccounts
                activeAccountKey = pollResult.activeAccountKey
                descriptorCount = pollResult.descriptorCount
                // The first read failed before it reached the relays, so read them here.
                if (!relaysLoaded) {
                    val config = withContext(Dispatchers.IO) { readRelayConfig(pollResult.activeAccountKey, keepMobile::getRelayConfig) }
                    // A switch or refresh that landed during the read has the newer relays.
                    if (!relaysLoaded && activeAccountKey == pollResult.activeAccountKey) {
                        relays = config.config.frostRelays
                        relayConfigUnreadable = config.unreadable
                        relaysLoaded = !config.unreadable
                    }
                }
                activeDidBackup = pollResult.activeDidBackup
                // Don't clobber the dialog state mid-recovery: an in-flight biometric
                // chain hasn't cleared the marker yet, so a poll would re-show it.
                if (!dkgRecoveryInProgress && !dkgDiscardInProgress && pendingDkgEpoch == dkgEpochAtRead) {
                    // Keep the last known marker on a read failure rather than clearing it.
                    pollResult.pendingDkgShare
                        .onSuccess { pendingDkgShare = it; pendingDkgUnreadable = false }
                        .onFailure { pendingDkgUnreadable = true }
                }
                refreshCertificatePins()
                profileRelays = withContext(Dispatchers.IO) { loadProfileRelays(pollResult.activeAccountKey) }
                delay(10_000)
            }
        }
    }

    if (showKillSwitchConfirmDialog) {
        KillSwitchConfirmDialog(
            onConfirm = {
                coroutineScope.launch {
                    val result = engageKillSwitch(keepMobile)
                    killSwitchEnabled = result != KillSwitchEngage.FAILED
                    val failure = when (result) {
                        KillSwitchEngage.SAVED -> null
                        KillSwitchEngage.UNSAVED -> R.string.main_enable_kill_switch_unsaved
                        KillSwitchEngage.FAILED -> R.string.main_enable_kill_switch_failed
                    }
                    if (failure != null) {
                        Toast.makeText(appContext, appContext.getString(failure), Toast.LENGTH_LONG).show()
                    }
                    showKillSwitchConfirmDialog = false
                }
            },
            onDismiss = { showKillSwitchConfirmDialog = false }
        )
    }

    if (showKillSwitchPinPrompt) {
        PinPromptDialog(
            title = stringResource(R.string.main_disable_kill_switch_title),
            message = stringResource(R.string.main_disable_kill_switch_subtitle),
            confirmLabel = stringResource(R.string.settings_pin_disable),
            onVerify = { pin ->
                val verified = withContext(Dispatchers.IO) { pinStore.verifyPin(pin) }
                if (!verified) {
                    false
                } else {
                    val updated = withContext(Dispatchers.IO) {
                        runCatching { keepMobile.setKillSwitch(false) }.isSuccess
                    }
                    if (updated) killSwitchEnabled = false
                    updated
                }
            },
            onDismiss = { showKillSwitchPinPrompt = false }
        )
    }

    pendingAuthGateAction?.let { action ->
        PinPromptDialog(
            title = authGateTitle,
            message = authGateMessage,
            confirmLabel = authGateConfirm,
            onVerify = { pin ->
                val verified = withContext(Dispatchers.IO) { pinStore.verifyPin(pin) }
                if (verified) {
                    // Success dismisses the dialog too; drop the cancel so it doesn't fire.
                    pendingAuthGateCancel = {}
                    action()
                    true
                } else {
                    false
                }
            },
            onDismiss = {
                pendingAuthGateCancel()
                pendingAuthGateCancel = {}
                pendingAuthGateAction = null
            }
        )
    }

    if (offerApproverReset) {
        ApproverResetDialog(
            onDismiss = { offerApproverReset = false },
            onReset = {
                offerApproverReset = false
                coroutineScope.launch {
                    if (!confirmApproverOwner(appContext.getString(R.string.approver_reset_auth))) return@launch
                    val reset = runCatching { withContext(Dispatchers.IO) { resetApprover() } }
                        .onFailure { if (it is CancellationException) throw it }
                        .getOrDefault(ApproverReset.NotReset)
                    val notice = when (reset) {
                        is ApproverReset.Kept -> R.string.approver_reset_kept
                        is ApproverReset.Cleared -> R.string.approver_error_key_not_deleted.takeUnless { reset.keyDeleted }
                        ApproverReset.NotReset -> R.string.approver_reset_failed
                    }
                    notice?.let { Toast.makeText(appContext, appContext.getString(it), Toast.LENGTH_LONG).show() }
                    approver = when (reset) {
                        is ApproverReset.Kept -> reset.approver
                        is ApproverReset.Cleared -> reset.approver
                        ApproverReset.NotReset -> null
                    }
                }
            }
        )
    }

    if (showManualChoice && manualChoice != null) {
        LaunchedEffect(Unit) { (appContext as? KeepMobileApp)?.manualChoiceShown() }
        Dialog(
            onDismissRequest = {},
            properties = DialogProperties(dismissOnClickOutside = false, usePlatformDefaultWidth = false)
        ) {
            ManualPolicyChoiceScreen(manualChoice, signPolicyStore, permissionStore) {
                manualChoice.postponed = true
                showManualChoice = false
            }
        }
    }

    // Over whatever is open instead of in its place, so an account or group being created
    // is still there afterwards.
    notifiedApp?.let { pkg ->
        Dialog(
            onDismissRequest = { notifiedApp = null },
            properties = DialogProperties(dismissOnClickOutside = false, usePlatformDefaultWidth = false)
        ) {
            key(pkg) {
                AppPermissionsScreen(
                    packageName = pkg,
                    permissionStore = permissionStore,
                    signPolicyStore = signPolicyStore,
                    manualChoice = manualChoice,
                    onDismiss = { notifiedApp = null }
                )
            }
        }
    }

    approver?.let { controller ->
        ApproverScreen(
            controller = controller,
            authenticate = authenticateApprover,
            confirmOwner = confirmApproverOwner,
            backgroundServiceEnabled = foregroundServiceEnabled,
            onDismiss = { approver = null }
        )
        return
    }

    if (showPinSetup) {
        PinSetupScreen(
            pinStore = pinStore,
            onPinSet = {
                pinEnabled = true
                showPinSetup = false
            },
            onDismiss = { showPinSetup = false }
        )
        return
    }

    if (showSecuritySettings) {
        SecuritySettingsScreen(
            pinEnabled = pinEnabled,
            onSetupPin = { showPinSetup = true },
            onDisablePin = { currentPin ->
                val disabled = pinStore.disablePin(currentPin)
                if (disabled) pinEnabled = false
                disabled
            },
            biometricTimeout = biometricTimeout,
            onTimeoutChanged = { newTimeout ->
                val applyTimeout: suspend () -> Unit = {
                    val saved = withContext(Dispatchers.IO) { biometricTimeoutStore.setTimeout(newTimeout) }
                    if (saved) biometricTimeout = newTimeout
                }
                // A larger value is a longer window before re-auth, so it weakens the gate;
                // require a fresh factor. Shortening it (or every-time) applies immediately.
                if (newTimeout > biometricTimeout) {
                    requireAuthThen(
                        appContext.getString(R.string.settings_biometric_timeout_reauth_title),
                        appContext.getString(R.string.settings_biometric_timeout_reauth_text),
                        appContext.getString(R.string.settings_reauth_confirm),
                        action = applyTimeout,
                    )
                } else {
                    coroutineScope.launch { applyTimeout() }
                }
            },
            biometricLockOnLaunch = biometricLockOnLaunch,
            onBiometricLockOnLaunchChanged = { enabled ->
                val applyLockOnLaunch: suspend () -> Unit = {
                    val saved = withContext(Dispatchers.IO) { biometricTimeoutStore.setLockOnLaunch(enabled) }
                    if (saved) biometricLockOnLaunch = enabled
                }
                // Disabling app-lock weakens the gate; require a fresh factor. Enabling applies immediately.
                if (!enabled) {
                    requireAuthThen(
                        appContext.getString(R.string.settings_biometric_lock_disable_reauth_title),
                        appContext.getString(R.string.settings_biometric_lock_disable_reauth_text),
                        appContext.getString(R.string.settings_reauth_confirm),
                        action = applyLockOnLaunch,
                    )
                } else {
                    coroutineScope.launch { applyLockOnLaunch() }
                }
            },
            biometricAvailable = biometricAvailable,
            killSwitchEnabled = killSwitchEnabled,
            onKillSwitchToggle = handleKillSwitchToggle,
            onExportLogs = {
                showSecuritySettings = false
                showExportLogs = true
            },
            onViewActivityLog = {
                showSecuritySettings = false
                showEventLog = true
            },
            onDismiss = { showSecuritySettings = false }
        )
        return
    }

    if (showExportLogs) {
        ExportLogsScreen(
            keepMobile = keepMobile,
            storage = storage,
            signingAuditLog = signingAuditLog,
            permissionStore = permissionStore,
            eventLogStore = eventLogStore,
            foregroundServiceEnabled = foregroundServiceEnabled,
            onDismiss = { showExportLogs = false }
        )
        return
    }

    if (showEventLog) {
        if (eventLogStore != null) {
            EventLogScreen(
                eventLogStore = eventLogStore,
                onDismiss = { showEventLog = false }
            )
            return
        }
        showEventLog = false
    }

    if (showBackupRestore) {
        BackupRestoreScreen(
            keepMobile = keepMobile,
            storage = storage,
            onGetBackupCipher = { key -> requireBiometricReady(); storage.getCipherForShareDecryption(key) },
            onGetRestoreCipher = {
                requireBiometricReady()
                storage.getCipherForEncryption()
            },
            onBiometricAuth = { cipher, step, total, callback ->
                onBiometricRequest(
                    appContext.getString(R.string.main_vault_backup_title),
                    if (total > 1) {
                        appContext.getString(R.string.main_vault_backup_subtitle_step, step, total)
                    } else {
                        appContext.getString(R.string.main_vault_backup_subtitle)
                    },
                    cipher,
                    callback
                )
            },
            onDismiss = { showBackupRestore = false }
        )
        return
    }

    fun retryShareStore() {
        if (shareStoreRetrying || shareRemovalInFlight) return
        shareStoreRetrying = true
        val epoch = ++shareStoreEpoch
        val retried = unreadableGroups(shareStoreStatus)
        coroutineScope.launch {
            try {
                val now = withContext(Dispatchers.IO) { keepMobile.shareStoreStatus() }
                if (shareStoreEpoch != epoch) return@launch
                retryFailedShares = afterRetry(retryFailedShares, retried, now)
                val wasUnavailable = shareStoreStatus is ShareStoreStatus.Unavailable
                shareStoreStatus = now
                val message = when {
                    now is ShareStoreStatus.Unavailable -> R.string.share_unreadable_still
                    retried.any { it in unreadableGroups(now) } -> R.string.share_unreadable_still
                    else -> R.string.share_unreadable_readable_again
                }
                Toast.makeText(appContext, message, Toast.LENGTH_SHORT).show()
                if (now !is ShareStoreStatus.Unavailable && (wasUnavailable || retried.isNotEmpty())) {
                    runCatching { accountActions.refreshAccountState() }
                        .onFailure { if (it is CancellationException) throw it }
                }
            } finally {
                shareStoreRetrying = false
            }
        }
    }

    // A fresh authentication for changing a share. A key that needs the owner's
    // authentication is unlocked by the prompt itself, so the probe can decrypt with it.
    // Otherwise the owner confirms with a strong biometric or the device credential.
    suspend fun authorizeShareChange(
        group: String,
        title: String,
        subtitle: String = appContext.getString(R.string.share_unreadable_remove_auth_subtitle),
        confirmOwner: OwnerConfirmation = confirmShareRemovalOwner,
    ): Pair<Boolean, Cipher?> {
        val cipher = withContext(Dispatchers.IO) { storage.cipherForShareProbe(group) }
            ?: return confirmOwner(title) to null
        val authed = suspendCancellableCoroutine { cont ->
            onBiometricRequest(title, subtitle, cipher) {
                if (cont.isActive) cont.resume(it)
            }
        }
        return (authed != null) to authed
    }

    suspend fun reloadShareStore() {
        shareStoreEpoch++
        val (now, setAside) = withContext(Dispatchers.IO) { keepMobile.shareStoreStatus() to readSetAside(keepMobile) }
        shareStoreStatus = now
        setAsideShares = setAside
        retryFailedShares = retryFailedShares.filterTo(mutableSetOf()) { it in unreadableGroups(now) }
    }

    // Discards the bunker settings from before accounts. With no account active the core
    // probes the one set-aside share it names, so the prompt unlocks that share's key. A
    // refusal because the shares set aside changed reloads them, and the next try asks the
    // core again. Null when the owner declined.
    suspend fun discardOldBunkerSettings(): Result<Unit>? {
        val title = appContext.getString(R.string.connections_bunker_legacy_discard_auth)
        val discarded = accountActions.authorizeAndDiscardOldBunkerSettings { expected ->
            if (expected == null) return@authorizeAndDiscardOldBunkerSettings confirmBunkerDiscardOwner(title) to null
            authorizeShareChange(
                expected,
                title,
                appContext.getString(R.string.connections_bunker_legacy_discard_auth_subtitle),
                confirmBunkerDiscardOwner,
            )
        } ?: return null
        val refusal = (discarded.exceptionOrNull() as? KeepMobileException.BunkerDiscardRefused)?.reason
        if (refusal == BunkerDiscardRefusal.SET_ASIDE_SHARE_CHANGED) reloadShareStore()
        return discarded
    }

    fun changeShare(block: suspend () -> Unit) {
        if (shareRemovalInFlight) return
        shareRemovalInFlight = true
        coroutineScope.launch {
            try {
                block()
            } finally {
                shareRemovalInFlight = false
            }
        }
    }

    unreadableShareToRemove?.let { group ->
        RemoveUnreadableShareDialog(
            group = group,
            onConfirm = {
                unreadableShareToRemove = null
                changeShare {
                    val title = appContext.getString(R.string.share_unreadable_remove_auth_title)
                    val (authorized, cipher) = authorizeShareChange(group, title)
                    if (!authorized) return@changeShare
                    val outcome = suspendCancellableCoroutine { cont ->
                        accountActions.removeUnreadableShare(group, cipher) { if (cont.isActive) cont.resume(it) }
                    }
                    reloadShareStore()
                    val message = when (outcome) {
                        is UnreadableShareRemoval.Removed -> R.string.share_unreadable_set_aside
                        UnreadableShareRemoval.Readable -> R.string.share_unreadable_readable_again
                        UnreadableShareRemoval.Recoverable -> R.string.share_unreadable_recoverable
                        UnreadableShareRemoval.Unverified -> R.string.share_unreadable_unverified
                        UnreadableShareRemoval.Absent -> R.string.share_unreadable_absent
                        UnreadableShareRemoval.RegistryUnavailable -> R.string.share_unreadable_registry_unavailable
                        null -> return@changeShare
                    }
                    Toast.makeText(appContext, message, Toast.LENGTH_LONG).show()
                }
            },
            onDismiss = { unreadableShareToRemove = null },
        )
    }

    fun restoreSetAside(group: String) = changeShare {
        val restored = suspendCancellableCoroutine { cont ->
            accountActions.restoreQuarantinedShare(group) { if (cont.isActive) cont.resume(it) }
        }
        reloadShareStore()
        if (restored) Toast.makeText(appContext, R.string.share_set_aside_restored, Toast.LENGTH_SHORT).show()
    }

    suspend fun discardSetAside(group: String, retry: Boolean) {
        val title = appContext.getString(R.string.share_set_aside_discard_auth_title)
        val (authorized, cipher) = authorizeShareChange(group, title)
        if (!authorized) return
        val result = suspendCancellableCoroutine { cont ->
            accountActions.discardLostShare(group, cipher) { if (cont.isActive) cont.resume(it) }
        }
        reloadShareStore()
        val outcome = when (result) {
            is LostShareDiscard.Finished -> result.outcome
            LostShareDiscard.BlockedByOldBunkerSettings -> {
                discardBlocked = group to retry
                return
            }
            LostShareDiscard.Failed -> return
        }
        val message = when (outcome) {
            is QuarantineDiscard.Discarded -> {
                showUnreadableShareRemoved = true
                return
            }
            QuarantineDiscard.Readable -> R.string.share_set_aside_discard_readable
            QuarantineDiscard.Unverified -> R.string.share_set_aside_discard_unconfirmed
            QuarantineDiscard.NotSetAside -> R.string.share_set_aside_discard_not_set_aside
        }
        Toast.makeText(appContext, message, Toast.LENGTH_LONG).show()
    }

    setAsideToDiscard?.let { group ->
        DiscardSetAsideShareDialog(
            group = group,
            onConfirm = {
                setAsideToDiscard = null
                changeShare { discardSetAside(group, retry = false) }
            },
            onDismiss = { setAsideToDiscard = null },
        )
    }

    discardBlocked?.let { (group, retried) ->
        OldBunkerSettingsBlockDialog(
            retried = retried,
            onRetry = {
                discardBlocked = null
                changeShare { discardSetAside(group, retry = true) }
            },
            onDiscardOldSettings = {
                discardBlocked = null
                changeShare {
                    val discarded = discardOldBunkerSettings() ?: return@changeShare
                    discarded.exceptionOrNull()?.let {
                        Toast.makeText(appContext, bunkerDiscardFailureMessage(it), Toast.LENGTH_LONG).show()
                        return@changeShare
                    }
                    discardSetAside(group, retry = true)
                }
            },
            onDismiss = { discardBlocked = null },
        )
    }

    if (showUnreadableShareRemoved) {
        UnreadableShareRemovedDialog(
            onRestore = { showUnreadableShareRemoved = false; showBackupRestore = true },
            onImport = { showUnreadableShareRemoved = false; showImportScreen = true },
            onDone = { showUnreadableShareRemoved = false },
        )
    }

    if (showRecoverNsec) {
        RecoverNsecScreen(
            keepMobile = keepMobile,
            storage = storage,
            shareInfo = shareInfo,
            onGetCipher = { requireBiometricReady(); getShareAwareCipher(storage) },
            onBiometricAuth = { cipher, callback ->
                onBiometricRequest(
                    appContext.getString(R.string.main_recover_nsec_title),
                    appContext.getString(R.string.main_recover_nsec_subtitle),
                    cipher,
                    callback
                )
            },
            onDismiss = { showRecoverNsec = false }
        )
        return
    }

    if (showSignPolicyScreen) {
        SignPolicyScreen(
            signPolicyStore = signPolicyStore,
            permissionStore = permissionStore,
            manualChoice = manualChoice,
            onManualChoice = { showManualChoice = true },
            unconfirmedApps = unconfirmedPolicies,
            onOpenApp = { notifiedApp = it },
            onDismiss = { showSignPolicyScreen = false }
        )
        return
    }

    if (showRelayAuthWhitelistScreen) {
        val whitelistStore = (LocalContext.current.applicationContext as? KeepMobileApp)?.getRelayAuthWhitelistStore()
        if (whitelistStore != null) {
            RelayAuthWhitelistScreen(
                store = whitelistStore,
                onDismiss = { showRelayAuthWhitelistScreen = false },
                // Resetting the whitelist drops the kind 22242 gate from rejecting
                // every relay to deferring to per-app grants, which auto-approve in
                // the background, so it is gated like the other downgrades here.
                gateReset = { action ->
                    requireAuthThen(
                        appContext.getString(R.string.connections_nip55_relay_auth_whitelist_reset_title),
                        // Short, because this becomes the biometric prompt's subtitle and
                        // a long one is clipped. The consequence is spelled out in the
                        // dialog the person has already read to get here.
                        appContext.getString(R.string.connections_nip55_relay_auth_whitelist_reset_auth_subtitle),
                        appContext.getString(R.string.connections_nip55_relay_auth_whitelist_reset_confirm),
                        action = action
                    )
                }
            )
            return
        }
        LaunchedEffect(Unit) { showRelayAuthWhitelistScreen = false }
    }

    if (showPermissionsScreen) {
        PermissionsManagementScreen(
            permissionStore = permissionStore,
            signPolicyStore = signPolicyStore,
            manualChoice = manualChoice,
            onDismiss = { showPermissionsScreen = false }
        )
        return
    }

    if (showHistoryScreen) {
        SigningHistoryScreen(
            signingAuditLog = signingAuditLog,
            permissionStore = permissionStore,
            onDismiss = { showHistoryScreen = false }
        )
        return
    }

    val currentShareInfoForScreens = shareInfo
    if (showExportScreen && currentShareInfoForScreens != null) {
        ExportShareScreen(
            keepMobile = keepMobile,
            shareInfo = currentShareInfoForScreens,
            storage = storage,
            onGetCipher = { requireBiometricReady(); getShareAwareCipher(storage) },
            onBiometricAuth = { cipher, callback ->
                onBiometricRequest(
                    appContext.getString(R.string.main_export_share_title),
                    appContext.getString(R.string.main_export_share_subtitle),
                    cipher,
                    callback
                )
            },
            onDismiss = { showExportScreen = false }
        )
        return
    }

    if (showExportNcryptsecScreen && currentShareInfoForScreens != null) {
        ExportNcryptsecScreen(
            keepMobile = keepMobile,
            shareInfo = currentShareInfoForScreens,
            storage = storage,
            onGetCipher = { requireBiometricReady(); getShareAwareCipher(storage) },
            onBiometricAuth = { cipher, callback ->
                onBiometricRequest(
                    appContext.getString(R.string.main_export_encrypted_key_title),
                    appContext.getString(R.string.main_export_encrypted_key_subtitle),
                    cipher,
                    callback
                )
            },
            onDismiss = { showExportNcryptsecScreen = false }
        )
        return
    }

    if (showShareDetails && currentShareInfoForScreens != null) {
        ShareDetailsScreen(
            shareInfo = currentShareInfoForScreens,
            onExport = {
                showShareDetails = false
                showExportScreen = true
            },
            onDismiss = { showShareDetails = false }
        )
        return
    }

    if (showConnectedApps) {
        selectedAppPackage?.let { pkg ->
            AppPermissionsScreen(
                packageName = pkg,
                permissionStore = permissionStore,
                signPolicyStore = signPolicyStore,
                manualChoice = manualChoice,
                onDismiss = { selectedAppPackage = null }
            )
            return
        }

        ConnectedAppsScreen(
            permissionStore = permissionStore,
            onAppClick = { selectedAppPackage = it },
            onDismiss = { showConnectedApps = false }
        )
        return
    }

    if (showBunkerScreen) {
        BunkerScreen(
            keepMobile = keepMobile,
            bunkerUrl = bunkerUrl,
            bunkerStatus = bunkerStatus,
            onToggleBunker = onBunkerServiceChanged,
            onDismiss = { showBunkerScreen = false },
            discardOldSettings = { discardOldBunkerSettings() },
        )
        return
    }

    if (showWalletDescriptorScreen) {
        WalletDescriptorScreen(
            keepMobile = keepMobile,
            // A single-key account has no peers to co-sign with.
            activeGroupPubkey = activeAccountKey?.takeUnless { key -> allAccounts.any { it.groupPubkeyHex == key && it.isNsecKey } },
            nodeStatus = connectionStatus,
            onDismiss = { showWalletDescriptorScreen = false }
        )
        return
    }

    if (showAccountSwitcher) {
        AccountSwitcherSheet(
            accounts = allAccounts,
            activeAccountKey = activeAccountKey,
            onSwitchAccount = { account ->
                accountActions.switchAccount(account) { showAccountSwitcher = false }
            },
            onDeleteAccount = { account ->
                accountActions.deleteAccount(account) { showAccountSwitcher = false }
            },
            onRenameAccount = { account, newName ->
                accountActions.renameAccount(account, newName)
            },
            onImportAccount = {
                showAccountSwitcher = false
                showImportScreen = true
            },
            onImportNsec = {
                showAccountSwitcher = false
                showImportNsecScreen = true
            },
            onCreateAccount = {
                showAccountSwitcher = false
                showCreateAccountScreen = true
            },
            onCreateGroup = {
                showAccountSwitcher = false
                showCreateGroupScreen = true
            },
            onRecoverMnemonic = {
                showAccountSwitcher = false
                showMnemonicRecoveryScreen = true
            },
            onDismiss = { showAccountSwitcher = false }
        )
    }

    if (showImportScreen) {
        ImportShareScreen(
            onImport = { data, passphrase, name, cipher ->
                accountActions.importShare(data, passphrase, name, cipher) { importState = it }
            },
            onGetCipher = {
                requireBiometricReady()
                storage.getCipherForEncryption()
            },
            onBiometricAuth = { cipher, callback ->
                onBiometricRequest(
                    appContext.getString(R.string.main_import_share_title),
                    appContext.getString(R.string.main_import_share_subtitle),
                    cipher,
                    callback
                )
            },
            onDismiss = {
                showImportScreen = false
                importState = ImportState.Idle
            },
            importState = importState
        )
        return
    }

    if (showCreateGroupScreen) {
        when (groupCreationGate(pendingDkgCheckComplete, pendingDkgShare != null, pendingDkgUnreadable, groupRun.state !is CreateGroupState.Idle)) {
            GroupCreationGate.WAIT -> {
                // The initial marker read hasn't resolved yet, so we don't know whether a
                // pending stash owns the single slot. Fail closed: hold the ceremony behind
                // a spinner rather than let a Create tap in this window slip past the block
                // below and kick off a DKG that persistence would only reject.
                BackHandler { showCreateGroupScreen = false }
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
                return
            }
            GroupCreationGate.BLOCK -> {
                // A completed-but-unrecovered DKG stash owns the single pending slot, so a
                // new ceremony would run the whole multi-round DKG only to be refused at
                // persistence (frost_run_dkg). Refuse at the door instead and re-surface the
                // recover/discard dialog, sparing the user -- and every peer -- that wasted
                // round trip. Covers the deferred-unreadable path #492 made reachable.
                val blockedMessage = stringResource(R.string.main_pending_dkg_blocks_create_group)
                LaunchedEffect(Unit) {
                    showCreateGroupScreen = false
                    pendingDkgDeferredFor = null
                    Toast.makeText(appContext, blockedMessage, Toast.LENGTH_LONG).show()
                }
                return
            }
            GroupCreationGate.ALLOW -> Unit
        }
        // Cache the fallback lookup so the getRelayConfig FFI is not re-run on every
        // recomposition; recompute only when the preferred relays change.
        val groupRelays = remember(relays) {
            relays.ifEmpty {
                runCatching { keepMobile.getRelayConfig(null).frostRelays }.getOrDefault(emptyList())
            }
        }
        CreateGroupScreen(
            relays = groupRelays,
            onCreateGroup = { config, name, cipher ->
                if (!groupRun.start { onState -> accountActions.createGroup(config, name, cipher, onState) }) {
                    Toast.makeText(appContext, appContext.getString(R.string.create_group_in_progress), Toast.LENGTH_LONG).show()
                }
            },
            onDkgBegin = { name -> accountActions.dkgBegin(name) },
            onCancel = { accountActions.cancelDkg() },
            onGetCipher = {
                requireBiometricReady()
                storage.getCipherForEncryption()
            },
            onBiometricAuth = { cipher, callback ->
                onBiometricRequest(
                    appContext.getString(R.string.main_create_group_title),
                    appContext.getString(R.string.main_create_group_subtitle),
                    cipher,
                    callback
                )
            },
            onDismiss = {
                showCreateGroupScreen = false
                groupRun.dismiss()
            },
            createGroupState = groupRun.state
        )
        // Before another group exists that the warning could be taken to mean.
        if (groupRun.state is CreateGroupState.Idle) {
            val _ = leftGroupWarningDialog()
        }
        return
    }

    if (showImportNsecScreen) {
        ImportNsecScreen(
            onImport = { nsec, name, cipher ->
                accountActions.importNsec(nsec, name, cipher) { importState = it }
            },
            onGetCipher = {
                requireBiometricReady()
                storage.getCipherForEncryption()
            },
            onBiometricAuth = { cipher, callback ->
                onBiometricRequest(
                    appContext.getString(R.string.main_import_nsec_title),
                    appContext.getString(R.string.main_import_nsec_subtitle),
                    cipher,
                    callback
                )
            },
            onDismiss = {
                showImportNsecScreen = false
                importState = ImportState.Idle
            },
            importState = importState
        )
        return
    }

    if (showCreateAccountScreen) {
        CreateAccountScreen(
            keepMobile = keepMobile,
            onCreateAccount = { mnemonic, passphrase, name, cipher ->
                accountActions.createAccountFromMnemonic(mnemonic, passphrase, name, cipher) { importState = it }
            },
            onGetCipher = {
                requireBiometricReady()
                storage.getCipherForEncryption()
            },
            onBiometricAuth = { cipher, callback ->
                onBiometricRequest(
                    appContext.getString(R.string.main_create_account_title),
                    appContext.getString(R.string.main_create_account_subtitle),
                    cipher,
                    callback
                )
            },
            onDismiss = {
                showCreateAccountScreen = false
                importState = ImportState.Idle
            },
            importState = importState
        )
        return
    }

    if (showSeedWordsScreen) {
        val activeAccount = remember(activeAccountKey, allAccounts) {
            activeAccountKey?.let { key -> allAccounts.firstOrNull { it.groupPubkeyHex == key } }
        }
        val confirmBackupFailedMessage = stringResource(R.string.main_confirm_backup_failed)
        SeedWordsScreen(
            mnemonicData = seedWordsData,
            isLoading = seedWordsLoading,
            didBackup = activeDidBackup == true,
            onConfirmBackedUp = {
                val acct = activeAccount
                if (acct != null) {
                    accountActions.markBackedUp(acct) { success ->
                        if (success) {
                            seedWordsData.clear()
                            showSeedWordsScreen = false
                        } else if (showSeedWordsScreen) {
                            // Only surface the toast while the sheet is still attached; ON_STOP
                            // may have already torn it down and called onDismiss.
                            Toast.makeText(
                                appContext,
                                confirmBackupFailedMessage,
                                Toast.LENGTH_SHORT
                            ).show()
                        }
                    }
                }
            },
            onDismiss = {
                seedWordsData.clear()
                showSeedWordsScreen = false
            }
        )
        return
    }

    if (showMnemonicRecoveryScreen) {
        MnemonicRecoveryScreen(
            keepMobile = keepMobile,
            onCreateAccount = { mnemonic, passphrase, name, cipher ->
                accountActions.createAccountFromMnemonic(mnemonic, passphrase, name, cipher) { importState = it }
            },
            onGetCipher = {
                requireBiometricReady()
                storage.getCipherForEncryption()
            },
            onBiometricAuth = { cipher, callback ->
                onBiometricRequest(
                    appContext.getString(R.string.main_import_from_seed_words_title),
                    appContext.getString(R.string.main_import_from_seed_words_subtitle),
                    cipher,
                    callback
                )
            },
            onDismiss = {
                showMnemonicRecoveryScreen = false
                importState = ImportState.Idle
            },
            importState = importState
        )
        return
    }

    if (pinMismatchInfo != null) {
        PinMismatchDialog(
            hostname = pinMismatchInfo.hostname,
            actualSpkiHash = pinMismatchInfo.actual,
            onClearAndRetry = {
                // Pins the exact key the dialog showed, so nothing else is learned in between.
                requireAuthThen(
                    appContext.getString(R.string.main_trust_new_certificate_title),
                    appContext.getString(R.string.main_clear_pin_and_retry_text, pinMismatchInfo.hostname),
                    appContext.getString(R.string.main_clear_pin_and_retry),
                ) {
                    val trusted = withContext(Dispatchers.IO) {
                        onReplaceCertificatePins(pinMismatchInfo.hostname, pinMismatchInfo.actual)
                    }
                    afterPinTrust(pinMismatchInfo.hostname, trusted)
                }
            },
            onDismiss = onDismissPinMismatch
        )
    }

    val biometricUnavailableMessage = stringResource(R.string.main_biometric_unavailable)
    val initEncryptionFailedMessage = stringResource(R.string.main_init_encryption_failed)
    val connectRelaysTitle = stringResource(R.string.main_connect_relays_title)
    val connectRelaysSubtitle = stringResource(R.string.main_connect_relays_subtitle)

    val pendingDkgRecoverTitle = stringResource(R.string.main_pending_dkg_recover_title)
    val pendingDkgRecoverSubtitle = stringResource(R.string.main_pending_dkg_recover_subtitle)
    val pendingDkgRecoveredMessage = stringResource(R.string.main_pending_dkg_recovered)
    val pendingDkgRecoverFailedMessage = stringResource(R.string.main_pending_dkg_recover_failed)
    val pendingDkgDiscardAuthTitle = stringResource(R.string.main_pending_dkg_discard_auth_title)
    val pendingDkgDiscardAuthSubtitle = stringResource(R.string.main_pending_dkg_discard_auth_subtitle)
    val pendingDkgDiscardLabel = stringResource(R.string.main_pending_dkg_discard)
    val pendingDkgDiscardFailedMessage = stringResource(R.string.main_pending_dkg_discard_failed)
    val pendingDkgStillUnreadableMessage = stringResource(R.string.main_pending_dkg_still_unreadable)

    // Reaching neither a marker nor an error means there is nothing to confirm; drop a
    // stale confirm so a later poll can't re-present the destructive dialog unprompted.
    LaunchedEffect(pendingDkgShare, pendingDkgUnreadable) {
        if (pendingDkgShare == null && !pendingDkgUnreadable) showDiscardDkgConfirm = false
    }

    fun startPendingDkgDiscard() {
        // Single-flight: a double-tap must not launch two concurrent discards
        // (the native call takes no lock of its own).
        if (dkgDiscardInProgress) return
        dkgDiscardInProgress = true
        // Destructive: gate behind a verified auth factor. Uses the auth-only
        // prompt (not the DKG vault cipher) so discard still works when the
        // stash is unrecoverable -- its whole reason to exist.
        requireAuthThen(
            pendingDkgDiscardAuthTitle,
            pendingDkgDiscardAuthSubtitle,
            pendingDkgDiscardLabel,
            onCancel = { dkgDiscardInProgress = false }
        ) {
            val ok = withContext(Dispatchers.IO) {
                runCatching { accountActions.discardPendingDkgShare() }.isSuccess
            }
            if (ok) {
                pendingDkgShare = null
                pendingDkgUnreadable = false
                pendingDkgEpoch++
            } else {
                Toast.makeText(appContext, pendingDkgDiscardFailedMessage, Toast.LENGTH_LONG).show()
            }
            showDiscardDkgConfirm = false
            dkgDiscardInProgress = false
        }
    }

    val pendingDkg = pendingDkgShare
    val deferPendingDkg = { pendingDkgDeferredFor = pendingDkgSubject(pendingDkgShare, pendingDkgUnreadable) }
    val dkgRefusal = pendingDkgRefusal
    if (dkgRefusal != null) {
        PendingDkgRefusedDialog(dkgRefusal, onDismiss = { pendingDkgRefusal = null })
    } else if (!leftGroupWarningDialog()) when (pendingDkgDialogFor(pendingDkg, pendingDkgUnreadable, dkgRecoveryInProgress, showDiscardDkgConfirm, pendingDkgDeferredFor)) {
        PendingDkgDialog.DISCARD_CONFIRM -> {
            DiscardPendingDkgDialog(
                onConfirm = { startPendingDkgDiscard() },
                onDismiss = {
                    // Backing out of the confirm dialog itself; auth-cancel is handled by
                    // requireAuthThen's onCancel above.
                    dkgDiscardInProgress = false
                    showDiscardDkgConfirm = false
                }
            )
        }
        PendingDkgDialog.RECOVER -> if (pendingDkg != null) {
            PendingDkgShareDialog(
                groupName = pendingDkg.name,
                onLater = deferPendingDkg,
                onRecover = {
                    // Single-flight: a same-frame double-tap must not start two recoveries.
                    if (!dkgRecoveryInProgress) try {
                        requireBiometricReady()
                        dkgRecoveryInProgress = true
                        accountActions.recoverPendingDkgShare(
                            title = pendingDkgRecoverTitle,
                            subtitle = pendingDkgRecoverSubtitle,
                            onResult = { info ->
                                dkgRecoveryInProgress = false
                                if (info != null) {
                                    pendingDkgShare = null
                                    pendingDkgUnreadable = false
                                    pendingDkgEpoch++
                                    Toast.makeText(appContext, pendingDkgRecoveredMessage, Toast.LENGTH_SHORT).show()
                                } else {
                                    Toast.makeText(appContext, pendingDkgRecoverFailedMessage, Toast.LENGTH_LONG).show()
                                }
                            },
                            onDismiss = { reason ->
                                dkgRecoveryInProgress = false
                                // Null means the user cancelled; anything else has to be shown.
                                pendingDkgRefusal = reason
                            }
                        )
                    } catch (e: BiometricHelper.BiometricNotReadyException) {
                        Toast.makeText(appContext, e.message ?: biometricUnavailableMessage, Toast.LENGTH_LONG).show()
                    }
                },
                onDiscard = { showDiscardDkgConfirm = true }
            )
        }
        PendingDkgDialog.UNREADABLE -> {
            PendingDkgUnreadableDialog(
                onLater = deferPendingDkg,
                onRetry = {
                    coroutineScope.launch {
                        withContext(Dispatchers.IO) { runCatching { keepMobile.pendingDkgShare() } }
                            .onSuccess { pendingDkgShare = it; pendingDkgUnreadable = false; pendingDkgEpoch++ }
                            .onFailure {
                                Toast.makeText(appContext, pendingDkgStillUnreadableMessage, Toast.LENGTH_LONG).show()
                            }
                    }
                },
                onDiscard = { showDiscardDkgConfirm = true }
            )
        }
        null -> Unit
    }

    val navController = rememberNavController()

    Scaffold(
        bottomBar = {
            NavigationBar {
                val navBackStackEntry by navController.currentBackStackEntryAsState()
                val currentDestination = navBackStackEntry?.destination
                Route.items.forEach { route ->
                    NavigationBarItem(
                        icon = { Icon(route.icon, contentDescription = route.label) },
                        label = { Text(route.label) },
                        selected = currentDestination?.hierarchy?.any { it.route == route.route } == true,
                        onClick = {
                            navController.navigate(route.route) {
                                popUpTo(navController.graph.findStartDestination().id) {
                                    saveState = true
                                }
                                launchSingleTop = true
                                restoreState = true
                            }
                        }
                    )
                }
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = Route.Home.route,
            modifier = Modifier.padding(innerPadding)
        ) {
            composable(Route.Home.route) {
                HomeTab(
                    unreadableShares = unreadableGroups(shareStoreStatus),
                    shareStoreUnavailable = shareStoreStatus is ShareStoreStatus.Unavailable,
                    retryFailedShares = retryFailedShares,
                    shareStoreRetrying = shareStoreRetrying || shareRemovalInFlight,
                    onRetryShareStore = ::retryShareStore,
                    onRemoveUnreadableShare = { unreadableShareToRemove = it },
                    setAsideShares = setAsideShares,
                    shareChangeInFlight = shareRemovalInFlight,
                    onRestoreSetAside = ::restoreSetAside,
                    onDiscardSetAside = { setAsideToDiscard = it },
                    hasShare = hasShare,
                    shareInfo = shareInfo,
                    allAccounts = allAccounts,
                    peers = peers,
                    pendingCount = pendingCount,
                    pendingRequests = appLiveState?.pendingRequests ?: emptyList(),
                    onApproveRequest = { id ->
                        coroutineScope.launch {
                            val request = appLiveState?.pendingRequests?.find { it.id == id } ?: return@launch
                            val approval = authorizeCosign(
                                request,
                                deviceSecure = { appContext.getSystemService(KeyguardManager::class.java)?.isDeviceSecure },
                                strongOrCredential = {
                                    confirmOwnerFresh(
                                        appContext.getString(
                                            if (request.metadata?.spend != null) R.string.cosign_spend_auth_title else R.string.cosign_strict_auth_title,
                                        ),
                                    )
                                },
                                usual = {
                                    if (biometricAvailable && onBiometricAuth != null) {
                                        // Signing approval, not a downgrade: respect the biometric-
                                        // timeout window (forcePrompt=false) so batch approvals work
                                        // as configured.
                                        onBiometricAuth.invoke(
                                            appContext.getString(R.string.cosign_request_label),
                                            appContext.getString(R.string.cosign_approve),
                                            false,
                                        )
                                    } else {
                                        true
                                    }
                                },
                            )
                            when (approval) {
                                CosignApproval.APPROVED -> withContext(Dispatchers.IO) {
                                    val _ = runCatching { keepMobile.approveRequest(id) }
                                }
                                CosignApproval.NO_SCREEN_LOCK -> Toast.makeText(
                                    appContext,
                                    if (request.metadata?.spend != null) R.string.cosign_spend_needs_screen_lock else R.string.cosign_strict_needs_screen_lock,
                                    Toast.LENGTH_LONG,
                                ).show()
                                CosignApproval.NOT_AUTHENTICATED -> Unit
                            }
                        }
                    },
                    onRejectRequest = { id ->
                        coroutineScope.launch(Dispatchers.IO) {
                            val _ = runCatching { keepMobile.rejectRequest(id) }
                        }
                    },
                    isConnected = isConnected,
                    isConnecting = isConnecting,
                    connectionError = connectionError,
                    relays = relays.takeIf { relaysLoaded },
                    relayConfigUnreadable = relayConfigUnreadable,
                    securityLevel = securityLevel,
                    killSwitchEnabled = killSwitchEnabled,
                    unconfirmedPolicies = unconfirmedPolicies,
                    onOpenApp = { notifiedApp = it },
                    onManualChoice = { showManualChoice = true }
                        .takeIf { manualChoiceState == ManualPolicyChoice.State.PENDING },
                    biometricAvailable = biometricAvailable,
                    pinEnabled = pinEnabled,
                    onShareDetailsClick = { showShareDetails = true },
                    onAccountSwitcherClick = { showAccountSwitcher = true },
                    onImport = { showImportScreen = true },
                    onImportNsec = { showImportNsecScreen = true },
                    onCreateAccount = { showCreateAccountScreen = true },
                    onRecoverMnemonic = { showMnemonicRecoveryScreen = true },
                    onCreateGroup = { showCreateGroupScreen = true },
                    onConnect = {
                        coroutineScope.launch {
                            val cipher = try {
                                requireBiometricReady()
                                withContext(Dispatchers.IO) {
                                    getShareAwareCipher(storage)
                                }
                            } catch (e: BiometricHelper.BiometricNotReadyException) {
                                Toast.makeText(appContext, e.message ?: biometricUnavailableMessage, Toast.LENGTH_LONG).show()
                                return@launch
                            }
                            if (cipher == null) {
                                Toast.makeText(appContext, initEncryptionFailedMessage, Toast.LENGTH_SHORT).show()
                                return@launch
                            }
                            onBiometricRequest(connectRelaysTitle, connectRelaysSubtitle, cipher) { authedCipher ->
                                authedCipher?.let { onConnect(it) { _, _ -> } }
                            }
                        }
                    },
                    onKillSwitchToggle = handleKillSwitchToggle
                )
            }

            composable(Route.Apps.route) {
                AppsTab(
                    hasShare = hasShare,
                    bunkerStatus = bunkerStatus,
                    descriptorCount = descriptorCount,
                    onConnectedAppsClick = { showConnectedApps = true },
                    onSignPolicyClick = { showSignPolicyScreen = true },
                    onRelayAuthWhitelistClick = { showRelayAuthWhitelistScreen = true },
                    onPermissionsClick = { showPermissionsScreen = true },
                    onHistoryClick = { showHistoryScreen = true },
                    onBunkerClick = { showBunkerScreen = true },
                    onWalletDescriptorClick = { showWalletDescriptorScreen = true }
                )
            }

            composable(Route.Settings.route) {
                SettingsTab(
                    hasShare = hasShare,
                    relays = relays.takeIf { relaysLoaded },
                    profileRelays = profileRelays,
                    relayConfigUnreadable = relayConfigUnreadable,
                    // Null (not running) also covers a stale state left by a stop or error.
                    relayHealth = appLiveState?.relays?.takeIf { isConnected || isConnecting },
                    certificatePins = certificatePins,
                    heldRelays = heldRelays,
                    proxyEnabled = proxyEnabled,
                    proxyPort = proxyPort,
                    autoStartEnabled = autoStartEnabled,
                    foregroundServiceEnabled = foregroundServiceEnabled,
                    isConnected = isConnected,
                    onAddRelay = { relay ->
                        // Before the relays are read, the empty list would replace them.
                        if (relaysLoaded && !relays.contains(relay) && relays.size < 20) {
                            coroutineScope.launch {
                                val check = withContext(Dispatchers.IO) { checkRelayHost(relay) }
                                if (check == RelayHostCheck.REACHABLE) {
                                    val updated = relays + relay
                                    relays = updated
                                    if (!saveRelaysOrToast(appContext) { onRelaysChanged(updated) }) {
                                        relays = storedRelayConfig()?.frostRelays ?: (relays - relay)
                                    }
                                } else {
                                    showRelayHostCheckToast(appContext, check)
                                }
                            }
                        }
                    },
                    onRemoveRelay = remove@{ relay ->
                        if (!relaysLoaded) return@remove
                        val updated = relays - relay
                        relays = updated
                        coroutineScope.launch {
                            if (!saveRelaysOrToast(appContext) { onRelaysChanged(updated) }) {
                                relays = storedRelayConfig()?.frostRelays ?: (relays + relay)
                            }
                        }
                    },
                    onAddProfileRelay = { relay ->
                        if (!profileRelays.contains(relay) && profileRelays.size < 20) {
                            coroutineScope.launch {
                                val check = withContext(Dispatchers.IO) { checkRelayHost(relay) }
                                if (check == RelayHostCheck.REACHABLE) {
                                    val updated = profileRelays + relay
                                    profileRelays = updated
                                    if (!saveRelaysOrToast(appContext) { saveProfileRelays(updated) }) {
                                        profileRelays = storedRelayConfig()?.profileRelays ?: (profileRelays - relay)
                                    }
                                } else {
                                    showRelayHostCheckToast(appContext, check)
                                }
                            }
                        }
                    },
                    onRemoveProfileRelay = { relay ->
                        val updated = profileRelays - relay
                        profileRelays = updated
                        coroutineScope.launch {
                            if (!saveRelaysOrToast(appContext) { saveProfileRelays(updated) }) {
                                profileRelays = storedRelayConfig()?.profileRelays ?: (profileRelays + relay)
                            }
                        }
                    },
                    onResetRelayConfig = {
                        val confirmedKey = activeAccountKey
                        coroutineScope.launch {
                            if (confirmedKey == null) return@launch
                            if (!confirmRelayResetOwner(appContext.getString(R.string.connections_relays_reset_auth))) return@launch
                            val reset = runCatching { accountActions.resetUnreadableRelayConfig(confirmedKey) }
                                .onFailure { if (it is CancellationException) throw it }
                            // A record that reads again after a failed reset is no longer
                            // a fault, so only a reset that left it unreadable is reported.
                            if (reset.isFailure && relayConfigUnreadable) {
                                Toast.makeText(
                                    appContext,
                                    appContext.getString(R.string.connections_relays_reset_failed),
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                        }
                    },
                    onStagePin = { hostname, spkiHash ->
                        coroutineScope.launch {
                            val staged = withContext(Dispatchers.IO) {
                                onStageCertificatePin(hostname, spkiHash)
                            }
                            refreshCertificatePins()
                            val message = if (staged) {
                                appContext.getString(R.string.settings_cert_pins_staged, hostname)
                            } else {
                                appContext.getString(R.string.settings_cert_pins_stage_failed)
                            }
                            Toast.makeText(appContext, message, Toast.LENGTH_SHORT).show()
                        }
                    },
                    onRetirePin = { hostname, spkiHash ->
                        // Removing a pin can leave a host unpinned (re-opening TOFU), so gate
                        // it behind auth too, otherwise the clear-all gate is bypassable by
                        // retiring pins one at a time.
                        requireAuthThen(
                            appContext.getString(R.string.settings_cert_pins_clear_dialog_title),
                            appContext.getString(
                                if (isLastPinForHost(certificatePins, hostname)) {
                                    R.string.settings_cert_pins_retire_last_dialog_text
                                } else {
                                    R.string.settings_cert_pins_retire_keep_others
                                },
                                hostname
                            ),
                            appContext.getString(R.string.settings_cert_pins_clear),
                        ) {
                            val removal = withContext(Dispatchers.IO) {
                                onRemoveCertificatePin(hostname, spkiHash)
                            }
                            refreshCertificatePins()
                            if (removal?.hostNowUnpinned == true) {
                                Toast.makeText(
                                    appContext,
                                    appContext.getString(R.string.settings_cert_pins_unpinned_warning, hostname),
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                        }
                    },
                    onTrustNextKey = { hostname ->
                        requireAuthThen(
                            appContext.getString(R.string.settings_cert_pins_trust_dialog_title),
                            appContext.getString(R.string.settings_cert_pins_trust_dialog_text, hostname),
                            appContext.getString(R.string.settings_cert_pins_trust_next),
                        ) {
                            afterPinTrust(hostname, withContext(Dispatchers.IO) { onReleaseCertificatePinHold(hostname) } != null)
                        }
                    },
                    onClearAllPins = {
                        requireAuthThen(
                            appContext.getString(R.string.settings_cert_pins_clear_all_dialog_title),
                            appContext.getString(R.string.settings_cert_pins_clear_all_dialog_text),
                            appContext.getString(R.string.settings_cert_pins_clear_all),
                        ) {
                            withContext(Dispatchers.IO) { onClearAllCertificatePins() }
                            refreshCertificatePins()
                        }
                    },
                    onProxyActivate = { port ->
                        coroutineScope.launch {
                            withContext(Dispatchers.IO) {
                                onSaveProxyConfig(ProxyConfigInfo(true, port.toUShort()))
                            }
                            proxyEnabled = true
                            proxyPort = port
                            if (isConnected) onReconnectRelays()
                        }
                    },
                    onProxyDeactivate = {
                        coroutineScope.launch {
                            withContext(Dispatchers.IO) {
                                onSaveProxyConfig(ProxyConfigInfo(false, proxyPort.toUShort()))
                            }
                            proxyEnabled = false
                            if (isConnected) onReconnectRelays()
                        }
                    },
                    onAutoStartToggle = { newValue ->
                        coroutineScope.launch {
                            withContext(Dispatchers.IO) { autoStartStore.setEnabled(newValue) }
                            autoStartEnabled = newValue
                            onAutoStartChanged(newValue)
                        }
                    },
                    onForegroundServiceToggle = { newValue ->
                        coroutineScope.launch {
                            withContext(Dispatchers.IO) { foregroundServiceStore.setEnabled(newValue) }
                            foregroundServiceEnabled = newValue
                            onForegroundServiceChanged(newValue)
                        }
                    },
                    onSecurityClick = { showSecuritySettings = true },
                    onBackupClick = { showBackupRestore = true },
                    onApproverClick = openApprover,
                    onSigningHistoryClick = { showHistoryScreen = true },
                    onClearLogsAndActivity = {
                        withContext(Dispatchers.IO) {
                            permissionStore.cleanupExpired(signPolicyStore, autoSigningSafeguards)
                        }
                    }
                )
            }

            composable(Route.Account.route) {
                AccountTab(
                    hasShare = hasShare,
                    shareInfo = shareInfo,
                    allAccounts = allAccounts,
                    activeDidBackup = activeDidBackup,
                    onAccountSwitcherClick = { showAccountSwitcher = true },
                    onShareDetailsClick = { showShareDetails = true },
                    onExportClick = { showExportScreen = true },
                    onExportNcryptsecClick = { showExportNcryptsecScreen = true },
                    onViewSeedWords = {
                        val acct = activeAccountKey?.let { key ->
                            allAccounts.firstOrNull { it.groupPubkeyHex == key }
                        }
                        if (acct != null) {
                            val token = ++seedWordsRequestToken
                            seedWordsLoading = true
                            seedWordsData.clear()
                            showSeedWordsScreen = true
                            accountActions.viewSeedWords(
                                acct,
                                onResult = { mnemonic ->
                                    if (token != seedWordsRequestToken || !showSeedWordsScreen) return@viewSeedWords
                                    if (mnemonic != null) {
                                        if (!seedWordsData.updateFromBytes(mnemonic)) {
                                            Log.w("MainActivity", "Seed words exceeded MAX_SEED_WORDS_LENGTH=$MAX_SEED_WORDS_LENGTH; truncated/rejected")
                                        }
                                    }
                                    seedWordsLoading = false
                                },
                                onDismiss = { success ->
                                    if (token != seedWordsRequestToken) return@viewSeedWords
                                    seedWordsLoading = false
                                    if (!success) {
                                        seedWordsData.clear()
                                        showSeedWordsScreen = false
                                    }
                                }
                            )
                        }
                    },
                    onImport = { showImportScreen = true },
                    onImportNsec = { showImportNsecScreen = true },
                    onCreateAccount = { showCreateAccountScreen = true },
                    onRecoverMnemonic = { showMnemonicRecoveryScreen = true },
                    onRecoverNsec = { showRecoverNsec = true },
                    onCreateGroup = { showCreateGroupScreen = true }
                )
            }
        }
    }
}

@Composable
private fun HomeTab(
    unreadableShares: List<String>,
    shareStoreUnavailable: Boolean,
    retryFailedShares: Set<String>,
    shareStoreRetrying: Boolean,
    onRetryShareStore: () -> Unit,
    onRemoveUnreadableShare: (String) -> Unit,
    setAsideShares: List<String>?,
    shareChangeInFlight: Boolean,
    onRestoreSetAside: (String) -> Unit,
    onDiscardSetAside: (String) -> Unit,
    hasShare: Boolean,
    shareInfo: ShareInfo?,
    allAccounts: List<AccountInfo>,
    peers: List<PeerInfo>,
    pendingCount: Int,
    pendingRequests: List<SignRequest>,
    onApproveRequest: (String) -> Unit,
    onRejectRequest: (String) -> Unit,
    isConnected: Boolean,
    isConnecting: Boolean,
    connectionError: String?,
    // Null until the relays have been read.
    relays: List<String>?,
    relayConfigUnreadable: Boolean,
    securityLevel: String,
    killSwitchEnabled: Boolean,
    unconfirmedPolicies: List<String>,
    onOpenApp: (String) -> Unit,
    onManualChoice: (() -> Unit)?,
    onShareDetailsClick: () -> Unit,
    onAccountSwitcherClick: () -> Unit,
    onImport: () -> Unit,
    onImportNsec: () -> Unit,
    onCreateAccount: () -> Unit,
    onRecoverMnemonic: () -> Unit,
    onCreateGroup: () -> Unit,
    onConnect: () -> Unit,
    biometricAvailable: Boolean,
    pinEnabled: Boolean,
    onKillSwitchToggle: (Boolean) -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Image(
                painter = painterResource(R.drawable.keep_crest),
                contentDescription = null,
                modifier = Modifier.size(40.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Text(
                text = stringResource(R.string.main_home_title),
                style = MaterialTheme.typography.headlineLarge
            )
        }
        Spacer(modifier = Modifier.height(4.dp))
        SecurityLevelBadge(securityLevel)
        Spacer(modifier = Modifier.height(16.dp))

        // Pending co-sign requests, surfaced at the top so they're seen and acted
        // on immediately (not buried below the status cards).
        if (pendingRequests.isNotEmpty()) {
            pendingRequests.forEach { req ->
                KeepCard(contentPadding = PaddingValues(0.dp)) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text(
                            stringResource(R.string.cosign_request_label),
                            style = MaterialTheme.typography.titleMedium
                        )
                        if (req.unverifiable()) {
                            Text(
                                stringResource(R.string.cosign_unverifiable_warning),
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        Text(
                            req.describe(),
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = { onApproveRequest(req.id) }) {
                                Text(stringResource(R.string.cosign_approve))
                            }
                            KeepOutlinedButton(onClick = { onRejectRequest(req.id) }) {
                                Text(stringResource(R.string.cosign_reject))
                            }
                        }
                    }
                }
                Spacer(modifier = Modifier.height(16.dp))
            }
        }

        if (shareStoreUnavailable) {
            ShareStoreUnavailableCard(retrying = shareStoreRetrying, onRetry = onRetryShareStore)
            Spacer(modifier = Modifier.height(16.dp))
        }

        if (unreadableShares.isNotEmpty()) {
            UnreadableSharesCard(
                groups = unreadableShares,
                retryFailed = retryFailedShares,
                retrying = shareStoreRetrying,
                onRetry = onRetryShareStore,
                onRemove = onRemoveUnreadableShare,
            )
            Spacer(modifier = Modifier.height(16.dp))
        }

        if (setAsideShares == null) {
            Text(
                stringResource(R.string.share_set_aside_unreadable),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
            Spacer(modifier = Modifier.height(16.dp))
        } else if (setAsideShares.isNotEmpty()) {
            SetAsideSharesCard(
                groups = setAsideShares,
                busy = shareChangeInFlight,
                onRestore = onRestoreSetAside,
                onDiscard = onDiscardSetAside,
            )
            Spacer(modifier = Modifier.height(16.dp))
        }

        if (onManualChoice != null) {
            ManualPolicyChoiceCard(onOpen = onManualChoice)
            Spacer(modifier = Modifier.height(16.dp))
        }

        if (unconfirmedPolicies.isNotEmpty()) {
            UnconfirmedPoliciesCard(unconfirmedPolicies, onOpenApp)
            Spacer(modifier = Modifier.height(16.dp))
        }

        KillSwitchCard(
            enabled = killSwitchEnabled,
            onToggle = onKillSwitchToggle,
            toggleEnabled = biometricAvailable || pinEnabled
        )

        Spacer(modifier = Modifier.height(16.dp))

        if (allAccounts.isNotEmpty()) {
            AccountSelectorCard(
                accountCount = allAccounts.size,
                onClick = onAccountSwitcherClick
            )
            Spacer(modifier = Modifier.height(16.dp))
        }

        val currentShareInfo = shareInfo
        if (hasShare && currentShareInfo != null) {
            ShareInfoCard(
                info = currentShareInfo,
                onClick = onShareDetailsClick
            )
            Spacer(modifier = Modifier.height(16.dp))

            ConnectCard(
                isConnected = isConnected,
                isConnecting = isConnecting,
                error = connectionError,
                relaysConfigured = relays?.isNotEmpty(),
                relayConfigUnreadable = relayConfigUnreadable,
                onConnect = onConnect
            )
            Spacer(modifier = Modifier.height(16.dp))

            PeersCard(peers)
        } else {
            NoShareCard(
                onImport = onImport,
                onImportNsec = onImportNsec,
                onCreateAccount = onCreateAccount,
                onRecoverMnemonic = onRecoverMnemonic,
                onCreateGroup = onCreateGroup
            )
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}

@Composable
private fun AppsTab(
    hasShare: Boolean,
    bunkerStatus: BunkerStatus,
    descriptorCount: Int,
    onConnectedAppsClick: () -> Unit,
    onSignPolicyClick: () -> Unit,
    onRelayAuthWhitelistClick: () -> Unit,
    onPermissionsClick: () -> Unit,
    onHistoryClick: () -> Unit,
    onBunkerClick: () -> Unit,
    onWalletDescriptorClick: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(text = stringResource(R.string.main_apps_title), style = MaterialTheme.typography.headlineLarge)
        Spacer(modifier = Modifier.height(16.dp))

        if (hasShare) {
            ConnectedAppsCard(onClick = onConnectedAppsClick)
            Spacer(modifier = Modifier.height(16.dp))

            Nip55SettingsCard(
                onSignPolicyClick = onSignPolicyClick,
                onRelayAuthWhitelistClick = onRelayAuthWhitelistClick,
                onPermissionsClick = onPermissionsClick,
                onHistoryClick = onHistoryClick
            )
            Spacer(modifier = Modifier.height(16.dp))

            BunkerCard(
                status = bunkerStatus,
                onClick = onBunkerClick
            )
            Spacer(modifier = Modifier.height(16.dp))

            WalletDescriptorCard(
                descriptorCount = descriptorCount,
                onClick = onWalletDescriptorClick
            )
        } else {
            KeepCard(contentPadding = PaddingValues(0.dp)) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text(
                        stringResource(R.string.main_apps_no_share),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}

@Composable
private fun SettingsTab(
    hasShare: Boolean,
    // Null until the relays have been read.
    relays: List<String>?,
    profileRelays: List<String>,
    relayConfigUnreadable: Boolean,
    relayHealth: List<RelayHealth>?,
    certificatePins: List<CertificatePin>,
    heldRelays: List<String>?,
    proxyEnabled: Boolean,
    proxyPort: Int,
    autoStartEnabled: Boolean,
    foregroundServiceEnabled: Boolean,
    isConnected: Boolean,
    onAddRelay: (String) -> Unit,
    onRemoveRelay: (String) -> Unit,
    onAddProfileRelay: (String) -> Unit,
    onRemoveProfileRelay: (String) -> Unit,
    onResetRelayConfig: () -> Unit,
    onStagePin: (String, String) -> Unit,
    onRetirePin: (String, String) -> Unit,
    onTrustNextKey: (String) -> Unit,
    onClearAllPins: () -> Unit,
    onProxyActivate: (Int) -> Unit,
    onProxyDeactivate: () -> Unit,
    onAutoStartToggle: (Boolean) -> Unit,
    onForegroundServiceToggle: (Boolean) -> Unit,
    onSecurityClick: () -> Unit,
    onBackupClick: () -> Unit,
    onApproverClick: () -> Unit,
    onSigningHistoryClick: () -> Unit,
    onClearLogsAndActivity: suspend () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var databaseSizeMb by remember { mutableStateOf("") }

    suspend fun refreshDatabaseSize() {
        withContext(Dispatchers.IO) {
            val dbFile = context.getDatabasePath("nip55_permissions.db")
            val size = if (dbFile.exists()) dbFile.length() else 0L
            databaseSizeMb = "%.2f".format(size / (1024.0 * 1024.0))
        }
    }

    LaunchedEffect(Unit) { refreshDatabaseSize() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(text = stringResource(R.string.main_settings_title), style = MaterialTheme.typography.headlineLarge)
        Spacer(modifier = Modifier.height(16.dp))

        if (hasShare) {
            ShareSettingsSection(
                relays = relays,
                profileRelays = profileRelays,
                relayConfigUnreadable = relayConfigUnreadable,
                relayHealth = relayHealth,
                certificatePins = certificatePins,
                heldRelays = heldRelays,
                proxyEnabled = proxyEnabled,
                proxyPort = proxyPort,
                onAddRelay = onAddRelay,
                onRemoveRelay = onRemoveRelay,
                onAddProfileRelay = onAddProfileRelay,
                onRemoveProfileRelay = onRemoveProfileRelay,
                onResetRelayConfig = onResetRelayConfig,
                onStagePin = onStagePin,
                onRetirePin = onRetirePin,
                onTrustNextKey = onTrustNextKey,
                onClearAllPins = onClearAllPins,
                onProxyActivate = onProxyActivate,
                onProxyDeactivate = onProxyDeactivate
            )
        }

        AutoStartCard(
            enabled = autoStartEnabled,
            onToggle = onAutoStartToggle
        )
        Spacer(modifier = Modifier.height(16.dp))

        ForegroundServiceCard(
            enabled = foregroundServiceEnabled,
            onToggle = onForegroundServiceToggle
        )
        Spacer(modifier = Modifier.height(16.dp))

        SecuritySettingsCard(onClick = onSecurityClick)
        Spacer(modifier = Modifier.height(16.dp))

        BackupSettingsCard(onClick = onBackupClick)
        Spacer(modifier = Modifier.height(16.dp))

        ApproverSettingsCard(onClick = onApproverClick)
        Spacer(modifier = Modifier.height(16.dp))

        if (hasShare) {
            SigningHistoryCard(onClick = onSigningHistoryClick)
            Spacer(modifier = Modifier.height(16.dp))
        }

        Spacer(modifier = Modifier.height(8.dp))
        HorizontalDivider()
        Spacer(modifier = Modifier.height(16.dp))

        DatabaseManagementSection(
            databaseSizeMb = databaseSizeMb,
            onCleanup = {
                scope.launch {
                    onClearLogsAndActivity()
                    refreshDatabaseSize()
                }
            }
        )

        SettingsFooterLinks()
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SecuritySettingsCard(onClick: () -> Unit) {
    KeepCard(onClick = onClick) {
        KeepListRow(
            title = stringResource(R.string.main_security_title),
            subtitle = stringResource(R.string.main_security_subtitle),
            trailing = { KeepRowAction(stringResource(R.string.main_manage)) }
        )
    }
}

@Composable
private fun SigningHistoryCard(onClick: () -> Unit) {
    KeepCard(onClick = onClick) {
        KeepListRow(
            title = stringResource(R.string.main_signing_history_title),
            subtitle = stringResource(R.string.main_signing_history_subtitle),
            trailing = { KeepRowAction(stringResource(R.string.main_view)) }
        )
    }
}

@Composable
private fun AccountTab(
    hasShare: Boolean,
    shareInfo: ShareInfo?,
    allAccounts: List<AccountInfo>,
    activeDidBackup: Boolean?,
    onAccountSwitcherClick: () -> Unit,
    onShareDetailsClick: () -> Unit,
    onExportClick: () -> Unit,
    onExportNcryptsecClick: () -> Unit,
    onViewSeedWords: () -> Unit,
    onImport: () -> Unit,
    onImportNsec: () -> Unit,
    onCreateAccount: () -> Unit,
    onRecoverMnemonic: () -> Unit,
    onRecoverNsec: () -> Unit,
    onCreateGroup: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(text = stringResource(R.string.main_keys_title), style = MaterialTheme.typography.headlineLarge)
        Spacer(modifier = Modifier.height(16.dp))

        if (hasShare && activeDidBackup == false) {
            BackupPromptCard(onClick = onViewSeedWords)
            Spacer(modifier = Modifier.height(16.dp))
        }

        if (allAccounts.isNotEmpty()) {
            AccountSelectorCard(
                accountCount = allAccounts.size,
                onClick = onAccountSwitcherClick
            )
            Spacer(modifier = Modifier.height(16.dp))
        }

        val currentShareInfo = shareInfo
        if (hasShare && currentShareInfo != null) {
            ShareInfoCard(
                info = currentShareInfo,
                onClick = onShareDetailsClick
            )
            Spacer(modifier = Modifier.height(16.dp))

            KeepCard(contentPadding = PaddingValues(0.dp)) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(stringResource(R.string.main_key_management), style = MaterialTheme.typography.titleMedium)
                    Spacer(modifier = Modifier.height(12.dp))
                    KeepOutlinedButton(
                        onClick = onViewSeedWords,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.main_view_seed_words))
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    KeepOutlinedButton(
                        onClick = onExportClick,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.main_export_share_button))
                    }
                    if (shareInfo.threshold == 1u.toUShort() && shareInfo.totalShares == 1u.toUShort()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        KeepOutlinedButton(
                            onClick = onExportNcryptsecClick,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(stringResource(R.string.main_export_ncryptsec))
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        KeepOutlinedButton(
                            onClick = onImport,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(stringResource(R.string.main_import_share_button))
                        }
                        KeepOutlinedButton(
                            onClick = onImportNsec,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(stringResource(R.string.main_import_nsec_button))
                        }
                    }
                    if (shareInfo.threshold >= 2u.toUShort()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        KeepOutlinedButton(
                            onClick = onRecoverNsec,
                            modifier = Modifier.fillMaxWidth(),
                            colors = ButtonDefaults.outlinedButtonColors(
                                contentColor = MaterialTheme.colorScheme.error
                            )
                        ) {
                            Text(stringResource(R.string.main_recover_nsec_from_shares))
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    HorizontalDivider()
                    Spacer(modifier = Modifier.height(8.dp))
                    Button(
                        onClick = onCreateAccount,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.main_create_account_button))
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    KeepOutlinedButton(
                        onClick = onRecoverMnemonic,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.main_import_from_seed_words_button))
                    }
                }
            }
        } else {
            NoShareCard(
                onImport = onImport,
                onImportNsec = onImportNsec,
                onCreateAccount = onCreateAccount,
                onRecoverMnemonic = onRecoverMnemonic,
                onCreateGroup = onCreateGroup
            )
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}

private data class AccountInitial(
    val accounts: List<AccountInfo>,
    val activeKey: String?,
    val relays: List<String>,
    val profileRelays: List<String>,
    val relayConfigUnreadable: Boolean,
    val pendingDkgShare: Result<PendingShareInfo?>,
    val shareStoreStatus: ShareStoreStatus,
    val setAside: List<String>?
)

private fun readSetAside(keepMobile: KeepMobile): List<String>? =
    runCatching { keepMobile.listQuarantinedShares() }
        .onFailure { if (it is CancellationException) throw it }
        .getOrNull()

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BackupPromptCard(onClick: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        onClick = onClick,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer
        )
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                stringResource(R.string.main_backup_prompt_title),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onErrorContainer
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                stringResource(R.string.main_backup_prompt_text),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onErrorContainer
            )
        }
    }
}

private data class PollResult(
    val hasShare: Boolean,
    val shareInfo: ShareInfo?,
    val allAccounts: List<AccountInfo>,
    val activeAccountKey: String?,
    val descriptorCount: Int,
    val activeDidBackup: Boolean?,
    val pendingDkgShare: Result<PendingShareInfo?>,
    val shareStoreStatus: ShareStoreStatus,
    val setAside: List<String>?
)

@Composable
private fun KillSwitchConfirmDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.main_kill_switch_dialog_title)) },
        text = { Text(stringResource(R.string.main_kill_switch_dialog_text)) },
        confirmButton = {
            TextButton(onClick = onConfirm) { Text(stringResource(R.string.main_enable)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.main_cancel)) }
        }
    )
}

@Composable
internal fun PendingDkgShareDialog(
    groupName: String,
    onLater: () -> Unit,
    onRecover: () -> Unit,
    onDiscard: () -> Unit
) {
    // Later hides it for the session, as for an unreadable stash. It returns on the next
    // launch, and starting a new group re-shows it, since the stash blocks that.
    AlertDialog(
        onDismissRequest = onLater,
        properties = DialogProperties(dismissOnClickOutside = false, securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text(stringResource(R.string.main_pending_dkg_title)) },
        text = { Text(stringResource(R.string.main_pending_dkg_text, groupName)) },
        confirmButton = {
            TextButton(onClick = onRecover) { Text(stringResource(R.string.main_pending_dkg_recover)) }
        },
        dismissButton = {
            Row {
                TextButton(onClick = onDiscard) { Text(stringResource(R.string.main_pending_dkg_discard)) }
                TextButton(onClick = onLater) { Text(stringResource(R.string.main_pending_dkg_later)) }
            }
        }
    )
}

/**
 * Warns that others may hold a group whose run was left, and says whether it does. It can come
 * up unprompted, so only its button clears it.
 */
@Composable
internal fun leftGroupWarningDialog(): Boolean {
    val warning = leftGroupWarning.collectAsState().value ?: return false
    PendingDkgRefusedDialog(warning, R.string.create_group_left_title, onDismissRequest = {}) { leftGroupWarning.value = null }
    return true
}

/** A toast cuts these reasons short, and they say what to do next. */
@Composable
internal fun PendingDkgRefusedDialog(
    reason: String,
    @StringRes title: Int = R.string.main_pending_dkg_recover_refused_title,
    onDismissRequest: (() -> Unit)? = null,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismissRequest ?: onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text(stringResource(title)) },
        text = { Text(reason, modifier = Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.account_ok)) }
        }
    )
}

@Composable
private fun PendingDkgUnreadableDialog(
    onLater: () -> Unit,
    onRetry: () -> Unit,
    onDiscard: () -> Unit
) {
    // Storage being unreadable must not corner the user into the destructive option to
    // get their app back. Dismissing only hides the dialog for the session; the Rust
    // still fail-closes group creation, so nothing unsafe is unlocked by deferring.
    AlertDialog(
        onDismissRequest = onLater,
        title = { Text(stringResource(R.string.main_pending_dkg_unreadable_title)) },
        text = { Text(stringResource(R.string.main_pending_dkg_unreadable_text)) },
        confirmButton = {
            TextButton(onClick = onRetry) { Text(stringResource(R.string.main_pending_dkg_retry)) }
        },
        dismissButton = {
            Row {
                TextButton(onClick = onDiscard) { Text(stringResource(R.string.main_pending_dkg_discard)) }
                TextButton(onClick = onLater) { Text(stringResource(R.string.main_pending_dkg_later)) }
            }
        }
    )
}

@Composable
private fun DiscardPendingDkgDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.main_pending_dkg_discard_confirm_title)) },
        text = { Text(stringResource(R.string.main_pending_dkg_discard_confirm_text)) },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text(
                    stringResource(R.string.main_pending_dkg_discard),
                    color = MaterialTheme.colorScheme.error
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.main_cancel)) }
        }
    )
}

@Composable
internal fun PinMismatchDialog(
    hostname: String,
    actualSpkiHash: String,
    onClearAndRetry: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.main_pin_mismatch_title)) },
        text = {
            // Shown here, not only in the auth prompt, which a device with no lock skips.
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.main_pin_mismatch_text, hostname))
                Text(stringResource(R.string.main_clear_pin_and_retry_text, hostname))
                Text(
                    stringResource(R.string.main_pin_mismatch_new_key, actualSpkiHash),
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onClearAndRetry) { Text(stringResource(R.string.main_clear_pin_and_retry)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.main_dismiss)) }
        }
    )
}

@Composable
private fun ShareSettingsSection(
    relays: List<String>?,
    profileRelays: List<String>,
    relayConfigUnreadable: Boolean,
    relayHealth: List<RelayHealth>?,
    certificatePins: List<CertificatePin>,
    heldRelays: List<String>?,
    proxyEnabled: Boolean,
    proxyPort: Int,
    onAddRelay: (String) -> Unit,
    onRemoveRelay: (String) -> Unit,
    onAddProfileRelay: (String) -> Unit,
    onRemoveProfileRelay: (String) -> Unit,
    onResetRelayConfig: () -> Unit,
    onStagePin: (String, String) -> Unit,
    onRetirePin: (String, String) -> Unit,
    onTrustNextKey: (String) -> Unit,
    onClearAllPins: () -> Unit,
    onProxyActivate: (Int) -> Unit,
    onProxyDeactivate: () -> Unit
) {
    RelaysCard(
        relays = relays,
        onAddRelay = onAddRelay,
        onRemoveRelay = onRemoveRelay,
        profileRelays = profileRelays,
        onAddProfileRelay = onAddProfileRelay,
        onRemoveProfileRelay = onRemoveProfileRelay,
        relayConfigUnreadable = relayConfigUnreadable,
        onResetRelayConfig = onResetRelayConfig,
        relayHealth = relayHealth,
    )
    Spacer(modifier = Modifier.height(16.dp))

    CertificatePinsCard(
        pins = certificatePins,
        held = heldRelays,
        onStagePin = onStagePin,
        onRetirePin = onRetirePin,
        onTrustNextKey = onTrustNextKey,
        onClearAllPins = onClearAllPins
    )
    Spacer(modifier = Modifier.height(16.dp))

    TorOrbotCard(
        enabled = proxyEnabled,
        port = proxyPort,
        onActivate = onProxyActivate,
        onDeactivate = onProxyDeactivate
    )
    Spacer(modifier = Modifier.height(16.dp))
}

@Composable
private fun DatabaseManagementSection(
    databaseSizeMb: String,
    onCleanup: () -> Unit
) {
    Text(
        stringResource(R.string.main_database_size_label, databaseSizeMb),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(modifier = Modifier.height(8.dp))

    KeepOutlinedButton(
        onClick = onCleanup,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(stringResource(R.string.main_cleanup_expired_data))
    }

    Spacer(modifier = Modifier.height(16.dp))

    Text(
        stringResource(R.string.main_version_label, BuildConfig.VERSION_NAME),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(modifier = Modifier.height(8.dp))
}

@Composable
private fun SettingsFooterLinks() {
    val primaryColor = MaterialTheme.colorScheme.primary
    Text(
        buildAnnotatedString {
            withLink(
                LinkAnnotation.Url(
                    "https://github.com/privkeyio/keep-android",
                    styles = TextLinkStyles(
                        style = SpanStyle(
                            color = primaryColor,
                            textDecoration = TextDecoration.Underline
                        )
                    )
                )
            ) {
                append(stringResource(R.string.main_source_code))
            }
            append("  |  ")
            withLink(
                LinkAnnotation.Url(
                    "https://privkey.io",
                    styles = TextLinkStyles(
                        style = SpanStyle(
                            color = primaryColor,
                            textDecoration = TextDecoration.Underline
                        )
                    )
                )
            ) {
                append(stringResource(R.string.main_support_development))
            }
        },
        style = MaterialTheme.typography.bodySmall,
        textAlign = TextAlign.Center
    )

    Spacer(modifier = Modifier.height(24.dp))
}

private fun getShareAwareCipher(storage: AndroidKeystoreStorage): Cipher? =
    runCatching {
        val key = storage.getActiveShareKey()
        if (key != null) storage.getCipherForShareDecryption(key)
        else storage.getCipherForDecryption()
    }.onFailure {
        if (BuildConfig.DEBUG) Log.e("MainActivity", "Failed to get cipher: ${it::class.simpleName}")
    }.getOrNull()
