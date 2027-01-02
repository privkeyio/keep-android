package io.privkey.keep.nip55

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Bundle
import android.util.Log
import android.widget.Toast
import androidx.annotation.VisibleForTesting
import androidx.activity.compose.setContent
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import io.privkey.keep.BiometricHelper
import io.privkey.keep.BuildConfig
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.PinUnlockScreen
import io.privkey.keep.R
import io.privkey.keep.service.SigningNotificationManager
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.setSecureScreen
import io.privkey.keep.storage.PinRecord
import io.privkey.keep.storage.PinStore
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.Nip55DeclaredPermission
import io.privkey.keep.uniffi.Nip55Handler
import io.privkey.keep.uniffi.Nip55Request
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.Nip55RelayAuthGate
import io.privkey.keep.uniffi.Nip55Response
import io.privkey.keep.uniffi.nip55ExtractRelayHost
import io.privkey.keep.uniffi.nip55MaxBatchSize
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.URL
import java.util.UUID
import javax.crypto.Cipher

class Nip55Activity : FragmentActivity() {
    private lateinit var biometricHelper: BiometricHelper
    private val keepApp: KeepMobileApp? get() = application as? KeepMobileApp
    private var handler: Nip55Handler? = null
    private var storage: AndroidKeystoreStorage? = null
    private var permissionStore: PermissionStore? = null
    private var pinStore: PinStore? = null
    private var callerVerificationStore: CallerVerificationStore? = null
    private var request: Nip55Request? = null
    private var requestId: String? = null
    // The account active when the first request arrived, which alone may answer.
    private var account: String? = null
    private var accountKnown = false
    private var callerPackage: String? = null
    private var callerVerified: Boolean = false
    private var callerSignatureHash: String? = null
    private var callerPendingFirstUse: Boolean = false
    private var notificationManager: SigningNotificationManager? = null
    private var reminder: Job? = null
    private var leftByUser = false
    private var unlocking = false
    private var askingWhileLocked by mutableStateOf("")

    // Set once the request has failed. The result is ready and the screen says why.
    private var notCompleted: NotCompleted? = null

    private class NotCompleted(val reason: String, val resultCode: Int, val result: Intent, val caller: String?, val callerVerified: Boolean)

    private var signing: Job? = null

    // Android sends this for Home and Recents. Not exported, so no other app can fake it.
    private val leaving = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.getStringExtra("reason") in LEAVING_REASONS) leftByUser = true
        }
    }
    private var isNotificationOriginated: Boolean = false
    private var riskAssessment: RiskAssessment? = null

    // Batch / multi-event signing state machine. Sign requests from the same caller
    // that arrive (via onNewIntent) before the user acts are accumulated here; size 1
    // renders the single-request UI, size >1 the multi-event UI. The gate owns the
    // pending list, the displayed snapshot the decision binds to, and the commit lock,
    // and enforces the three TOCTOU guards so a late-racing request can never be folded
    // into the signed set (gh #372).
    private val gate by lazy {
        BatchConsentGate<PendingNip55Request, DisplayedCaller>(MAX_BATCH_SIZE) { it.request.requestType }
    }

    private class PendingNip55Request(
        val request: Nip55Request,
        val requestId: String?,
    ) {
        var risk: RiskAssessment? = null
        var alwaysAsks = true
    }

    // Caller identity captured with the displayed batch so a late different-caller
    // intent that swaps the live caller state between render and the tap cannot
    // redirect the grant/trust/sign to the attacker's package (gh #372).
    private data class DisplayedCaller(
        val packageName: String?,
        val verified: Boolean,
        val signatureHash: String?,
        val pendingFirstUse: Boolean,
    )

    private fun currentDisplayedCaller() =
        DisplayedCaller(callerPackage, callerVerified, callerSignatureHash, callerPendingFirstUse)

    // Re-bind the mutable caller fields to the snapshot the decision was displayed
    // with, mirroring the request-field re-bind in handleApprove. All downstream sign
    // /grant/trust/audit reads then use the caller the user actually saw.
    private fun rebindDisplayedCaller() {
        val bound = gate.displayedCaller ?: return
        callerPackage = bound.packageName
        callerVerified = bound.verified
        callerSignatureHash = bound.signatureHash
        callerPendingFirstUse = bound.pendingFirstUse
    }

    private class PreApproveFailedException(cause: Throwable?) : Exception(cause)

    private class AccountChangedException : Exception()

    // The core signs with whichever account is active when it is called.
    private fun accountChanged() = AppSignPolicyOverrides.activeAccount() != account

    companion object {
        private const val TAG = "Nip55Activity"
        private const val STATE_ACCOUNT = "account"
        private const val STATE_REASON = "reason"
        private const val STATE_RESULT_CODE = "result_code"
        private const val STATE_RESULT = "result"
        private const val STATE_CALLER = "caller"
        private const val STATE_CALLER_VERIFIED = "caller_verified"
        private val signingDispatcher = Dispatchers.Default.limitedParallelism(1)
        private const val REMINDER_DELAY_MS = 1_500L
        private val LEAVING_REASONS = setOf("homekey", "recentapps")
        private const val MAX_CONTENT_LENGTH = 1024 * 1024
        private const val MAX_PUBKEY_LENGTH = 128
        private const val MAX_EXTRA_LENGTH = 2048
        private const val MAX_PERMISSIONS_LENGTH = 8 * 1024 // as in the core
        // keep-mobile owns the batch cap; read it rather than duplicate the value and
        // risk drift across the RMP boundary. Bounds accumulation against a spammy caller.
        // Computed (not a stored val) so the FFI call happens at the use site during
        // request handling rather than at class-init: in the degraded state where
        // initializeKeepMobile() failed, a NIP-55 intent then fails on the signing path
        // as a handled error rather than an opaque ExceptionInInitializerError at load.
        private val MAX_BATCH_SIZE: Int get() = nip55MaxBatchSize().toInt()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setSecureScreen(this, true)
        window.setHideOverlayWindows(true)
        val app = application as? KeepMobileApp
        biometricHelper = BiometricHelper(this, app?.getBiometricTimeoutStore())
        handler = app?.getNip55Handler()
        storage = app?.getStorage()
        permissionStore = app?.getPermissionStore()
        pinStore = app?.getPinStore()
        notificationManager = app?.getSigningNotificationManager()
        callerVerificationStore = app?.getCallerVerificationStore()
        @Suppress("DEPRECATION")
        val closing = IntentFilter(Intent.ACTION_CLOSE_SYSTEM_DIALOGS)
        val _ = ContextCompat.registerReceiver(this, leaving, closing, ContextCompat.RECEIVER_NOT_EXPORTED)
        // Android can destroy a waiting approval and bring it back after a switch.
        if (savedInstanceState?.containsKey(STATE_ACCOUNT) == true) {
            account = savedInstanceState.getString(STATE_ACCOUNT)
            accountKnown = true
        }
        // A request that already failed must not be asked again on a rotation.
        val reason = savedInstanceState?.getString(STATE_REASON)
        val result = savedInstanceState?.getParcelable(STATE_RESULT, Intent::class.java)
        if (reason != null && result != null) {
            return showNotCompleted(
                NotCompleted(
                    reason,
                    savedInstanceState.getInt(STATE_RESULT_CODE),
                    result,
                    savedInstanceState.getString(STATE_CALLER),
                    savedInstanceState.getBoolean(STATE_CALLER_VERIFIED)
                )
            )
        }
        handleIntent(intent)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        if (accountKnown) outState.putString(STATE_ACCOUNT, account)
        notCompleted?.let {
            outState.putString(STATE_REASON, it.reason)
            outState.putInt(STATE_RESULT_CODE, it.resultCode)
            outState.putParcelable(STATE_RESULT, it.result)
            outState.putString(STATE_CALLER, it.caller)
            outState.putBoolean(STATE_CALLER_VERIFIED, it.callerVerified)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        reminder?.cancel()
        notificationManager?.cancel(taskId)
        val caller = callerPackage?.takeIf { notCompleted == null } ?: return
        gate.pending.forEach { keepApp?.approvalScreenShows(this, caller, it.request.requestType, it.request.content) }
    }

    // Left with Home, the screen is no longer seen, so the app's other requests are notified again.
    override fun onStop() {
        keepApp?.unansweredRequests?.screenClosed(this)
        remindIfLeftUnanswered()
        // As in MainActivity. An unlock here must not keep Keep itself open once it is left.
        keepApp?.getBiometricTimeoutStore()?.invalidateSession()
        super.onStop()
    }

    // Android keeps the approval in the asking app's task, where nothing else in Keep leads back to it.
    // That app can also cover it with a screen of its own, which a notification must not lead to.
    private fun remindIfLeftUnanswered() {
        val left = gate.pending.lastOrNull() ?: return
        val caller = callerPackage ?: return
        if (isFinishing || notCompleted != null || !gate.admitsAction) return
        reminder = lifecycleScope.launch {
            delay(REMINDER_DELAY_MS)
            // Turning the screen off is not leaving. Unlocking returns to the approval.
            if (leftByUser) notificationManager?.show(left.request.requestType, caller, taskId)
        }
    }

    // A screen that finishes while it is being created never stops.
    override fun onDestroy() {
        keepApp?.unansweredRequests?.screenClosed(this)
        unregisterReceiver(leaving)
        // Android may also destroy a waiting approval to save memory, and then brings it back.
        if (isFinishing) notificationManager?.cancel(taskId)
        super.onDestroy()
    }

    override fun onResume() {
        super.onResume()
        leftByUser = false
        if (notCompleted != null) return
        if (keepApp?.isSigningKilled() == true) return finishWithError("signing_disabled")
        if (gate.pending.isEmpty() || !gate.admitsAction) return
        if (pinStore?.requiresAuthentication() == true) return askForUnlock()
        if (accountChanged()) return finishWithError("account_changed")
        // Unlocked in Keep itself while this waited.
        if (unlocking) continueUnlocked()
    }

    /** Keep locks itself after a while, so the request waits while the user unlocks it here. */
    private fun askForUnlock() {
        val pins = pinStore ?: return
        // Only Keep's own screen can clear a PIN that cannot be read.
        if (pins.pinRecord() == PinRecord.UNREADABLE) return finishWithError("locked")
        askingWhileLocked = callerPackage?.let { labelWithPackage(appName(this, it), it) }.orEmpty()
        // Another request can arrive while the PIN is being typed.
        if (unlocking) return
        unlocking = true
        val title = getString(R.string.main_unlock_title)
        val subtitle = getString(R.string.main_unlock_subtitle)
        val biometrics = biometricHelper.checkBiometricStatus() == BiometricHelper.BiometricStatus.AVAILABLE
        setContent {
            KeepAndroidTheme {
                PinUnlockScreen(
                    pinStore = pins,
                    onUnlocked = ::continueUnlocked,
                    onBiometricAuth = if (biometrics) {
                        { biometricHelper.authenticate(title = title, subtitle = subtitle, forcePrompt = true) }
                    } else {
                        null
                    },
                    prompt = "${stringResource(R.string.connections_nip55_unlock_prompt)}\n\n$askingWhileLocked",
                    authorizePinRemoval = { false }
                )
            }
        }
    }

    private fun continueUnlocked() {
        unlocking = false
        if (notCompleted != null || !gate.admitsAction) return
        if (keepApp?.isSigningKilled() == true) return finishWithError("signing_disabled")
        if (pinStore?.requiresAuthentication() == true) return finishWithError("locked")
        if (accountChanged()) return finishWithError("account_changed")
        calculateRiskAndSetupContent()
    }

    private fun handleIntent(intent: Intent) {
        // As one that arrives after a decision, below.
        if (notCompleted != null) return
        if (keepApp?.isSigningKilled() == true) {
            // Only so the screen can name the app.
            if (gate.pending.isEmpty()) identifyDirectCaller()
            return finishWithError("signing_disabled")
        }
        // An approval that cannot be recorded is refused rather than taken, so the
        // foreground path answers a dead permission store exactly as the background
        // path does (Nip55ContentProvider, same message). Every store use below is
        // null-safe, so without this the activity would prompt, decide against no
        // stored DENY row, hand over a signature, and skip the audit append, with
        // get_public_key losing the risk-based escalation to PIN as well.
        //
        // That state is unreachable today for an unrelated reason: the store and the
        // caller-verification store are assigned in that order out of one try block,
        // so a null store leaves identifyCaller with nothing and the caller
        // check below refuses first. That is an accident of two adjacent lines in
        // KeepMobileApp, it reports a signer storage fault as a caller fault, and
        // reordering them is a plausible change, so the refusal is stated here
        // rather than inherited from it.
        if (permissionStore == null) return finishWithError("store_unavailable")
        // The user has already committed a decision on the displayed set; do not
        // fold a late-arriving request into it. The activity is finishing.
        if (!gate.admitsAction) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Ignoring intent after decision was committed")
            return
        }

        identifyCaller(intent)
        val caller = callerPackage
        if (caller == null) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Rejecting request from unverified caller")
            return finishWithError("unknown_caller")
        }

        val rawId = intent.getStringExtra("id")
        if (rawId != null && (rawId.length > MAX_EXTRA_LENGTH || !rawId.isValidUnicode())) return finishWithError("Invalid request")
        val uriStr = intent.data?.let { uri ->
            if (uri.scheme != "nostrsigner") return finishWithError("Invalid URI scheme")
            uri.toString()
        }
        if (handler == null) return finishWithError("Handler not initialized")

        val parsed = parseRequest(intent, uriStr) ?: return finishWithError("Invalid request")
        val parsedId = rawId?.takeIf { it.isNotBlank() } ?: parsed.id

        if (!accountKnown) {
            account = AppSignPolicyOverrides.activeAccount()
            accountKnown = true
        } else if (accountChanged()) {
            return finishWithError("account_changed")
        }

        // Accumulate only same-caller operation requests (never get_public_key) up to
        // the cap.
        val item = PendingNip55Request(parsed, parsedId)
        when (gate.accumulate(item, caller)) {
            BatchAccumulation.DROP_OVER_CAP -> {
                if (BuildConfig.DEBUG) Log.w(TAG, "Dropping batch request beyond cap of $MAX_BATCH_SIZE")
                return
            }
            // null (a committed decision locked the batch) is already excluded by the
            // guard above; RESET/ACCUMULATE both accumulated the item.
            else -> {}
        }

        keepApp?.approvalScreenShows(this, caller, parsed.requestType, parsed.content)

        // Legacy single-request fields drive the single-request path and UI.
        request = parsed
        requestId = parsedId

        calculateRiskAndSetupContent()
    }

    private fun calculateRiskAndSetupContent() {
        val item = gate.pending.lastOrNull() ?: return
        val pkg = callerPackage
        val store = permissionStore

        if (pkg == null || store == null) {
            setupContent()
            return
        }

        lifecycleScope.launch {
            if (keepApp?.approvalsUsable() != true) {
                if (gate.admitsAction && notCompleted == null) finishWithError("store_unavailable")
                return@launch
            }
            val assessment = runCatching {
                store.riskAssessor.assess(pkg, item.request.eventKind(), item.request.requestType)
            }.getOrElse {
                RiskAssessment(
                    score = 100,
                    factors = listOf(RiskFactor.HIGH_FREQUENCY),
                    requiredAuth = AuthLevel.EXPLICIT
                )
            }
            item.risk = assessment
            item.alwaysAsks = alwaysAsks(pkg, store)
            riskAssessment = assessment
            // The user may have already decided while this assessment was running;
            // do not resurrect the approval UI.
            if (!gate.admitsAction || notCompleted != null) return@launch
            setupContent()
        }
    }

    private fun identifyCaller(intent: Intent) {
        val verificationStore = callerVerificationStore
        isNotificationOriginated = false

        val nonce = intent.getStringExtra("nip55_nonce")
        if (nonce != null && verificationStore != null) {
            val nonceResult = verificationStore.consumeNonce(nonce)
            if (nonceResult is CallerVerificationStore.NonceResult.Valid) {
                val directCaller = callingActivity?.packageName
                if (directCaller != null && directCaller != nonceResult.packageName) {
                    if (BuildConfig.DEBUG) Log.w(TAG, "Nonce package mismatch")
                    clearCallerState()
                    return
                }
                val result = verificationStore.verifyOrTrust(nonceResult.packageName)
                if (result is CallerVerificationStore.VerificationResult.SignatureMismatch) {
                    if (BuildConfig.DEBUG) Log.w(TAG, "Signature mismatch for the nonce's package")
                    clearCallerState()
                } else {
                    isNotificationOriginated = true
                    applyVerificationResult(nonceResult.packageName, result)
                }
                return
            }
            if (BuildConfig.DEBUG) Log.w(TAG, "Invalid or expired nonce")
        }

        identifyDirectCaller()
    }

    private fun identifyDirectCaller() {
        val verificationStore = callerVerificationStore
        val directCallerPackage = callingActivity?.packageName
        if (directCallerPackage != null && verificationStore != null) {
            val result = verificationStore.verifyOrTrust(directCallerPackage)
            if (result is CallerVerificationStore.VerificationResult.SignatureMismatch) {
                if (BuildConfig.DEBUG) Log.w(TAG, "Signature mismatch for the calling package")
                clearCallerState()
            } else {
                applyVerificationResult(directCallerPackage, result)
            }
            return
        }

        clearCallerState()
    }

    private fun applyVerificationResult(packageName: String, result: CallerVerificationStore.VerificationResult) {
        callerPackage = packageName
        callerVerified = result is CallerVerificationStore.VerificationResult.Verified
        callerSignatureHash = result.signatureHash
        callerPendingFirstUse = result is CallerVerificationStore.VerificationResult.FirstUseRequiresApproval
    }

    private fun clearCallerState() {
        callerPackage = null
        callerVerified = false
        callerSignatureHash = null
        callerPendingFirstUse = false
    }

    private fun setupContent() {
        if (pinStore?.requiresAuthentication() == true) return askForUnlock()
        if (unlocking) return
        // A late async render must not re-display (and re-enable) the approval UI
        // after the user has already committed a decision; the gate returns null and
        // leaves the displayed snapshot untouched once a decision is locked. The caller
        // is captured with the batch so the decision binds to who the user saw.
        val items = gate.render(currentDisplayedCaller()) ?: return
        if (items.size > 1) {
            setupBatchContent(items)
            return
        }

        val current = items.firstOrNull() ?: return
        val currentRequest = current.request
        val currentCallerPackage = callerPackage
        val currentCallerVerified = callerVerified
        val currentPendingFirstUse = callerPendingFirstUse
        val currentSignatureHash = callerSignatureHash
        val currentAccount = account
        val currentRisk = current.risk
        val currentAlwaysAsks = current.alwaysAsks

        setContent {
            KeepAndroidTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    ApprovalScreen(
                        request = currentRequest,
                        callerPackage = currentCallerPackage,
                        callerVerified = currentCallerVerified,
                        account = currentAccount,
                        showFirstUseWarning = currentPendingFirstUse,
                        callerSignatureFingerprint = if (currentPendingFirstUse) currentSignatureHash else null,
                        riskAssessment = currentRisk,
                        alwaysAsks = currentAlwaysAsks,
                        onApprove = { duration, bundle, relayScope -> handleApprove(duration, bundle, relayScope) },
                        onReject = { duration, relayScope -> handleReject(duration, relayScope) }
                    )
                }
            }
        }
    }

    private fun setupBatchContent(items: List<PendingNip55Request>) {
        val currentCallerPackage = callerPackage
        val currentCallerVerified = callerVerified
        val currentPendingFirstUse = callerPendingFirstUse
        val currentSignatureHash = callerSignatureHash
        val currentAccount = account
        val highestRisk = items.mapNotNull { it.risk }.maxByOrNull { it.score }
        val anyAlwaysAsks = items.any { it.alwaysAsks }

        setContent {
            KeepAndroidTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    BatchApprovalScreen(
                        requests = items.map { it.request },
                        callerPackage = currentCallerPackage,
                        callerVerified = currentCallerVerified,
                        account = currentAccount,
                        showFirstUseWarning = currentPendingFirstUse,
                        callerSignatureFingerprint = if (currentPendingFirstUse) currentSignatureHash else null,
                        riskAssessment = highestRisk,
                        alwaysAsks = anyAlwaysAsks,
                        onApprove = { duration -> handleApprove(duration, emptyList()) },
                        onReject = { duration -> handleReject(duration) }
                    )
                }
            }
        }
    }

    private fun parseRequest(intent: Intent, uriStr: String?): Nip55Request? {
        val uri = uriStr ?: return null
        val h = handler ?: return null

        // The core reads only a request carried whole in the URI. Given one that carries its
        // type in the extras, it would answer with a public key request instead.
        val parsed = if (intent.hasExtra("type")) {
            parseRequestFromExtras(intent, uri)
        } else {
            runCatching { h.parseIntentUri(uri) }.getOrNull()
        } ?: return null
        if (!parsed.isValidUnicode() || parsed.scope.orEmpty().length > MAX_EXTRA_LENGTH) return null

        if (BuildConfig.DEBUG) Log.d(TAG, "Parsed request: type=${parsed.requestType.name}, contentLen=${parsed.content.length}, pubkey=${parsed.pubkey?.take(8)}")
        return parsed
    }

    private fun Nip55Request.isValidUnicode(): Boolean =
        listOfNotNull(content, pubkey, returnType, compressionType, callbackUrl, id, currentUser, permissions, scope).all { it.isValidUnicode() }

    private fun parseRequestFromExtras(intent: Intent, uri: String): Nip55Request? {
        val extras = intent.extras ?: return null
        val type = when (extras.getString("type")) {
            "get_public_key" -> Nip55RequestType.GET_PUBLIC_KEY
            "sign_event" -> Nip55RequestType.SIGN_EVENT
            "nip04_encrypt" -> Nip55RequestType.NIP04_ENCRYPT
            "nip04_decrypt" -> Nip55RequestType.NIP04_DECRYPT
            "nip44_encrypt" -> Nip55RequestType.NIP44_ENCRYPT
            "nip44_decrypt" -> Nip55RequestType.NIP44_DECRYPT
            "nip44v3_encrypt" -> Nip55RequestType.NIP44_V3_ENCRYPT
            "nip44v3_decrypt" -> Nip55RequestType.NIP44_V3_DECRYPT
            "decrypt_zap_event" -> Nip55RequestType.DECRYPT_ZAP_EVENT
            else -> return null
        }
        val isV3 = type.isNip44V3()
        // v3 carries a mandatory kind and optional scope. A missing/invalid (incl.
        // negative) kind on a v3 request fails closed (the caller maps null to
        // finishWithError). Parsed as UInt to match the content-provider and Rust
        // URI paths, so a negative value is rejected rather than wrapped.
        val v3Kind = extras.getString("kind")?.toUIntOrNull()
        if (isV3 && v3Kind == null) return null
        val v3Scope = extras.getString("scope") ?: ""
        if (v3Scope.length > MAX_EXTRA_LENGTH) return null
        val uriBody = requestContent(uri)
        val content = if (uriBody.isNotEmpty()) {
            uriBody
        } else {
            extras.getString("data") ?: ""
        }
        if (content.length > MAX_CONTENT_LENGTH) return null

        val pubkey = extras.getString("pubKey") ?: extras.getString("pubkey")
        if (pubkey != null && pubkey.length > MAX_PUBKEY_LENGTH) return null

        val returnType = extras.getString("returnType") ?: "signature"
        val compressionType = extras.getString("compressionType") ?: "none"
        // A login asks which account this is, so it has none to match yet.
        val currentUser = extras.getString("current_user").takeUnless { it.isNullOrBlank() || type == Nip55RequestType.GET_PUBLIC_KEY }
        // Only pre-selects what the user may allow, so a list too long to use costs just that.
        val permissions = extras.getString("permissions")?.takeIf { it.length <= MAX_PERMISSIONS_LENGTH }

        if (returnType.length > MAX_EXTRA_LENGTH) return null
        if (compressionType.length > MAX_EXTRA_LENGTH) return null
        if (currentUser != null && currentUser.length > MAX_PUBKEY_LENGTH) return null

        val callbackUrl = extras.getString("callbackUrl")
            ?.takeIf { it.length <= MAX_EXTRA_LENGTH }
            ?.takeIf { runCatching { URL(it) }.getOrNull()?.protocol == "https" }

        return Nip55Request(
            requestType = type,
            content = content,
            pubkey = pubkey,
            returnType = returnType,
            compressionType = compressionType,
            callbackUrl = callbackUrl,
            id = extras.getString("id")?.takeIf { it.length <= MAX_EXTRA_LENGTH },
            currentUser = currentUser,
            permissions = permissions,
            kind = if (isV3) v3Kind else null,
            scope = if (isV3) v3Scope else null
        )
    }

    private fun handleApprove(duration: PermissionDuration, declaredBundle: List<Nip55DeclaredPermission>, relayScope: RelayAuthScope? = null) {
        // Re-entry guard: a second tap, or an async render that re-enabled the
        // buttons, must not commit a second decision.
        if (!gate.admitsAction || notCompleted != null) return
        if (keepApp?.isSigningKilled() == true) {
            return finishWithError("signing_disabled")
        }
        // Keep can lock, or another account become active, while the request is open.
        if (pinStore?.requiresAuthentication() == true) return askForUnlock()
        if (accountChanged()) return finishWithError("account_changed")
        // Lock in the decision and act on exactly the snapshot the user saw. commit()
        // locks the batch after the kill-switch check and returns the displayed set;
        // rebind the caller to the one displayed with it before any grant/trust/sign.
        val shown = gate.commit() ?: return
        rebindDisplayedCaller()
        if (shown.size > 1) return handleApproveBatch(duration, shown)
        // Re-bind the single-request fields to the displayed request so a request
        // that raced in after render (overwriting the fields) is never signed.
        shown.firstOrNull()?.let {
            request = it.request
            requestId = it.requestId
            riskAssessment = it.risk
        }

        // The batch is locked by commit() above, so finish rather than bare-return to
        // avoid soft-locking the screen if there is somehow no displayed request.
        val req = request ?: return finishWithError("Invalid request")
        val nip55Handler = handler ?: return finishWithError("Handler not initialized")
        val keystoreStorage = storage
        val callerId = callerPackage ?: run {
            if (BuildConfig.DEBUG) Log.w(TAG, "Rejecting request from unknown caller for ${req.requestType.name}")
            return finishWithError("unknown_caller")
        }
        val store = permissionStore
        val approvedAt = store?.revocationMark(callerId) ?: 0L
        val eventKind = req.eventKind()

        // Relay-auth allowlist: reject a non-whitelisted 22242 before any biometric/sign.
        if (relayAuthRejected(req)) {
            lifecycleScope.launch {
                store?.logOperation(callerId, req.requestType, eventKind, "deny_relay_whitelist", wasAutomatic = false)
                val unreadable = relayWhitelistInputs(keepApp?.getRelayAuthWhitelistStore()).second
                val reason = if (unreadable) R.string.connections_nip55_failed_relay_list else R.string.connections_nip55_failed_relay
                showNotCompleted(NotCompleted(getString(reason), RESULT_OK, rejectionResult(), callerId, callerVerified))
            }
            return
        }

        val needsBiometric = req.requestType != Nip55RequestType.GET_PUBLIC_KEY ||
            (riskAssessment?.requiredAuth ?: AuthLevel.NONE).atLeast(AuthLevel.PIN)
        // The caller picks its own id, so it never keys the shared pending-cipher queue.
        val cipherKey = UUID.randomUUID().toString()

        signing = lifecycleScope.launch {
            val currentApp = application as? KeepMobileApp

            if (keystoreStorage != null && currentApp != null && req.requestType != Nip55RequestType.GET_PUBLIC_KEY) {
                try {
                    val initError = initializeNodeIfNeeded(keystoreStorage, currentApp)
                    if (initError != null) {
                        finishWithError(initError)
                        return@launch
                    }
                } catch (e: BiometricHelper.BiometricNotReadyException) {
                    finishWithError("biometric_not_ready", e.message)
                    return@launch
                }
            }

            if (needsBiometric && !authenticateForRequest(keystoreStorage, req, cipherKey)) return@launch

            try {
                val signResult = signOneRequest(req, cipherKey, nip55Handler, callerId, keystoreStorage, currentApp)
                signResult
                    .onSuccess { response ->
                        // Verify a get_public_key response BEFORE persisting any grant
                        // or first-use trust, so a failed connect leaves no persisted
                        // state (#330).
                        val pubkeyError = verifyGetPublicKeyResult(response)
                        if (pubkeyError != null) {
                            store?.logOperation(callerId, req.requestType, eventKind, "pubkey_verification_failed", wasAutomatic = false)
                            finishWithError(pubkeyError)
                            return@onSuccess
                        }
                        if (keepApp?.isSigningKilled() != false) {
                            store?.logOperation(callerId, req.requestType, eventKind, "signing_disabled", wasAutomatic = false)
                            finishWithError("signing_disabled")
                            return@onSuccess
                        }
                        recordGrantAndTrust(store, callerId, approvedAt, req, eventKind, duration, relayScopeForGrant(req, relayScope))
                        // On a get_public_key connect, grant the checked pre-declared
                        // permission bundle so the ContentProvider can answer those
                        // methods later (only persists if the user chose a remembered
                        // duration; sensitive kinds stay clamped by the Rust rule).
                        if (declaredBundle.isNotEmpty()) {
                            grantDeclaredBundle(store, callerId, approvedAt, declaredBundle, duration)
                        }
                        finishWithResult(response)
                    }
                    .onFailure { e ->
                        if (e is PreApproveFailedException) {
                            store?.logOperation(callerId, req.requestType, eventKind, "preapprove_failed", wasAutomatic = false)
                            finishWithError("preapprove_failed", reason = e.cause?.let(::mapExceptionToError) ?: "request_failed")
                            return@onFailure
                        }
                        if (BuildConfig.DEBUG) Log.e(TAG, "Request failed: ${e::class.simpleName}: ${e.message}")
                        finishWithError(mapExceptionToError(e))
                    }
            } finally {
                keystoreStorage?.clearPendingCipher(cipherKey)
            }
        }
    }

    private fun handleApproveBatch(duration: PermissionDuration, items: List<PendingNip55Request>) {
        val nip55Handler = handler ?: return finishWithError("Handler not initialized")
        val keystoreStorage = storage
        val callerId = callerPackage ?: run {
            if (BuildConfig.DEBUG) Log.w(TAG, "Rejecting batch from unknown caller")
            return finishWithError("unknown_caller")
        }
        val store = permissionStore
        val approvedAt = store?.revocationMark(callerId) ?: 0L
        val batchAuthId = UUID.randomUUID().toString()

        signing = lifecycleScope.launch {
            val currentApp = application as? KeepMobileApp

            // All batch items are operation requests (never get_public_key).
            if (keystoreStorage != null && currentApp != null) {
                try {
                    val initError = initializeNodeIfNeeded(keystoreStorage, currentApp)
                    if (initError != null) {
                        finishWithError(initError)
                        return@launch
                    }
                } catch (e: BiometricHelper.BiometricNotReadyException) {
                    finishWithError("biometric_not_ready", e.message)
                    return@launch
                }
            }

            // One biometric presence gate covers the whole batch; the live node
            // signs each event without re-consuming the (single-use) cipher.
            if (!authenticateForBatch(keystoreStorage, items, batchAuthId)) return@launch

            try {
                val responses = ArrayList<Nip55Response>(items.size)
                for (item in items) {
                    val req = item.request
                    val eventKind = req.eventKind()
                    // Relay-auth allowlist: a non-whitelisted 22242 event is rejected
                    // rather than signed, without blocking the rest of the batch.
                    if (relayAuthRejected(req)) {
                        store?.logOperation(callerId, req.requestType, eventKind, "deny_relay_whitelist", wasAutomatic = false)
                        responses.add(Nip55Response(result = "", event = null, error = "relay_not_whitelisted", id = item.requestId, rejected = true))
                        continue
                    }
                    val result = signOneRequest(req, null, nip55Handler, callerId, keystoreStorage, currentApp)
                    result
                        .onSuccess { response ->
                            if (keepApp?.isSigningKilled() != false) {
                                store?.logOperation(callerId, req.requestType, eventKind, "signing_disabled", wasAutomatic = false)
                                responses.add(Nip55Response(result = "", event = null, error = "request_failed", id = item.requestId, rejected = true))
                                return@onSuccess
                            }
                            // Batch has no per-event scope toggle; relay-auth events grant
                            // to their specific relay (the secure default).
                            recordGrantAndTrust(store, callerId, approvedAt, req, eventKind, batchDuration(req.requestType, eventKind, duration), relayScopeForGrant(req, RelayAuthScope.SPECIFIC))
                            responses.add(response.copy(id = item.requestId))
                        }
                        .onFailure { e ->
                            if (e is AccountChangedException) {
                                // The log is already the next account's, which was not asked.
                                responses.add(Nip55Response(result = "", event = null, error = "request_failed", id = item.requestId, rejected = true))
                                return@onFailure
                            }
                            val action = when {
                                e is PreApproveFailedException -> "preapprove_failed"
                                mapExceptionToError(e) == "signing_disabled" -> "signing_disabled"
                                else -> "deny"
                            }
                            store?.logOperation(callerId, req.requestType, eventKind, action, wasAutomatic = false)
                            if (BuildConfig.DEBUG) Log.w(TAG, "Batch item failed: ${e::class.simpleName}")
                            responses.add(Nip55Response(result = "", event = null, error = "request_failed", id = item.requestId, rejected = true))
                        }
                }
                finishWithBatchResults(nip55Handler, responses)
            } finally {
                keystoreStorage?.clearPendingCipher(batchAuthId)
            }
        }
    }

    // Runs preApprove (sign_event only) followed by the Rust handler for one
    // request on the single-threaded signing dispatcher.
    private suspend fun signOneRequest(
        req: Nip55Request,
        cipherKey: String?,
        nip55Handler: Nip55Handler,
        callerId: String,
        keystoreStorage: AndroidKeystoreStorage?,
        currentApp: KeepMobileApp?
    ): Result<Nip55Response> = withContext(signingDispatcher) {
        cipherKey?.let { keystoreStorage?.setRequestIdContext(it) }
        try {
            if (accountChanged()) return@withContext Result.failure(AccountChangedException())
            val km = currentApp?.getKeepMobile()
            if (req.requestType == Nip55RequestType.SIGN_EVENT && km != null) {
                val preApprove = runCatching { km.preApproveNostrEvent(req.content) }
                if (preApprove.isFailure) {
                    if (BuildConfig.DEBUG) Log.w(TAG, "preApprove failed: ${preApprove.exceptionOrNull()?.message}")
                    return@withContext Result.failure<Nip55Response>(PreApproveFailedException(preApprove.exceptionOrNull()))
                }
            }
            // Checked again, as a switch can land while the core is answering.
            runCatching { nip55Handler.handleRequest(req, callerId).also { if (accountChanged()) throw AccountChangedException() } }
        } finally {
            keystoreStorage?.clearRequestIdContext()
        }
    }

    // Foreground allowlist enforcement (matches the background ContentProvider gate):
    // a kind-22242 request whose relay is not on a non-empty whitelist is rejected
    // without signing, so the whitelist can't be bypassed via the Intent path.
    private fun relayAuthRejected(req: Nip55Request): Boolean {
        if (req.requestType != Nip55RequestType.SIGN_EVENT || req.eventKind() != KIND_NIP42_AUTH) return false
        return evaluateRelayAuthGate(keepApp?.getRelayAuthWhitelistStore(), req.content).first == Nip55RelayAuthGate.AUTO_REJECT
    }

    // Resolves the relay scope to persist for a grant. Only kind-22242 (NIP-42) carries
    // a relay: ALL -> the wildcard; SPECIFIC -> the event's relay host. If the host
    // can't be extracted (missing/empty/multi relay tag) this falls back to RELAY_NONE,
    // NOT the wildcard. Every relay auth without a readable relay would share that one
    // scope, so no allow is remembered for it (see recordGrantAndTrust) and the core
    // asks for each one even with a stored allow. Every non-22242 request grants with
    // no relay scope.
    private fun relayScopeForGrant(req: Nip55Request, scope: RelayAuthScope?): String {
        if (req.requestType != Nip55RequestType.SIGN_EVENT || req.eventKind() != KIND_NIP42_AUTH) {
            return RELAY_NONE
        }
        if (scope == RelayAuthScope.ALL) return RELAY_WILDCARD
        return nip55ExtractRelayHost(req.content) ?: RELAY_NONE
    }

    private suspend fun alwaysAsks(callerId: String, store: PermissionStore): Boolean = withContext(Dispatchers.IO) {
        AppSignPolicyOverrides.alwaysAsks(keepApp?.getSignPolicyStore(), store, callerId, keepApp?.getManualPolicyChoice())
    }

    // Read when saving too, as the policy may have changed since the screen was drawn. An
    // allow saved under Manual would do nothing now and then approve once Manual is left.
    private suspend fun onlyThisTime(callerId: String, store: PermissionStore?, requestType: Nip55RequestType): Boolean =
        requestType != Nip55RequestType.GET_PUBLIC_KEY && (store == null || alwaysAsks(callerId, store))

    @VisibleForTesting
    internal suspend fun recordGrantAndTrust(
        store: PermissionStore?,
        callerId: String,
        approvedAt: Long,
        req: Nip55Request,
        eventKind: Int?,
        duration: PermissionDuration,
        relay: String = RELAY_NONE
    ) {
        val kept = if (onlyThisTime(callerId, store, req.requestType)) {
            PermissionDuration.JUST_THIS_TIME
        } else {
            rememberedDuration(req.requestType, eventKind, relay, duration)
        }
        val permResult = runCatching {
            store?.grantPermission(callerId, req.requestType, eventKind, kept, relay, approvedAt)

            // An account switch clears caller trust too, so a late approval must not restore it.
            if (callerPendingFirstUse && store?.revocationMark(callerId) == approvedAt) {
                val sigHash = callerSignatureHash
                val verificationStore = callerVerificationStore
                if (sigHash != null && verificationStore != null) {
                    verificationStore.trustPackage(callerId, sigHash)
                    callerPendingFirstUse = false
                    callerVerified = true
                } else {
                    if (BuildConfig.DEBUG) Log.w(TAG, "Trust persistence skipped: verification store unavailable")
                }
            }
        }
        if (permResult.isFailure && BuildConfig.DEBUG) {
            Log.e(TAG, "Permission/trust write failed: ${permResult.exceptionOrNull()?.message}")
        }
        val auditAction = if (permResult.isFailure) "allow_grant_failed" else "allow"
        store?.logOperation(callerId, req.requestType, eventKind, auditAction, wasAutomatic = false)
    }

    // Grants the user-checked pre-declared permission bundle from a get_public_key
    // connect. The Rust duration clamp is applied per grant; JUST_THIS_TIME grants
    // simply do not persist (matching the reference signer's default).
    private suspend fun grantDeclaredBundle(
        store: PermissionStore?,
        callerId: String,
        approvedAt: Long,
        declared: List<Nip55DeclaredPermission>,
        duration: PermissionDuration
    ) {
        if (store == null || alwaysAsks(callerId, store)) return
        declared.forEach { perm ->
            val grantResult = runCatching { store.grantPermission(callerId, perm.requestType, perm.kind, rememberedDuration(perm.requestType, perm.kind, RELAY_NONE, duration), approvedAt = approvedAt) }
                .onFailure { if (BuildConfig.DEBUG) Log.w(TAG, "Bundle grant failed for ${perm.requestType.name}: ${it.message}") }
            val auditAction = if (grantResult.isFailure) "allow_grant_failed" else "allow"
            store.logOperation(callerId, perm.requestType, perm.kind, auditAction, wasAutomatic = false)
        }
    }

    private suspend fun authenticateForRequest(keystoreStorage: AndroidKeystoreStorage?, req: Nip55Request, cipherKey: String): Boolean {
        val authedCipher = obtainAuthedCipher(keystoreStorage, req.requestType.displayName(this)) ?: return false
        keystoreStorage?.setPendingCipher(cipherKey, authedCipher)
        return true
    }

    private suspend fun authenticateForBatch(
        keystoreStorage: AndroidKeystoreStorage?,
        items: List<PendingNip55Request>,
        batchAuthId: String
    ): Boolean {
        val subtitle = getString(R.string.connections_nip55_batch_auth_subtitle, items.size)
        val authedCipher = obtainAuthedCipher(keystoreStorage, subtitle) ?: return false
        // The share is loaded (and the cipher consumed) only at init, which uses
        // its own cipher; signing runs on the live node. So this authed cipher is
        // purely the biometric presence gate. Register it under the batch id only.
        keystoreStorage?.setPendingCipher(batchAuthId, authedCipher)
        return true
    }

    private suspend fun obtainAuthedCipher(keystoreStorage: AndroidKeystoreStorage?, subtitle: String): Cipher? {
        if (keystoreStorage == null) {
            finishWithError("Storage unavailable")
            return null
        }

        val biometricStatus = biometricHelper.checkBiometricStatus()
        if (biometricStatus != BiometricHelper.BiometricStatus.AVAILABLE) {
            finishWithError("biometric_not_ready", BiometricHelper.getBiometricNotReadyMessage(this, biometricStatus))
            return null
        }

        val cipher = runCatching { keystoreStorage.getCipherForDecryption() }
            .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Failed to get cipher: ${it::class.simpleName}") }
            .getOrNull()

        if (cipher == null) {
            finishWithError(if (keystoreStorage.hasShare()) "Storage error" else "No share stored")
            return null
        }

        val authedCipher = runCatching {
            biometricHelper.authenticateWithCrypto(
                cipher = cipher,
                title = "Approve Request",
                subtitle = subtitle
            )
        }.getOrElse {
            if (BuildConfig.DEBUG) Log.e(TAG, "Biometric authentication failed: ${it::class.simpleName}")
            finishWithError(authenticationError(it))
            return null
        }

        if (authedCipher == null) {
            finishWithError(AUTHENTICATION_FAILED)
            return null
        }

        return authedCipher
    }

    /** Null once the node runs, otherwise the error. */
    private suspend fun initializeNodeIfNeeded(keystoreStorage: AndroidKeystoreStorage, app: KeepMobileApp): String? {
        val mobile = app.getKeepMobile() ?: return "No share stored"
        if (!mobile.hasShare()) return "No share stored"

        if (app.isNodeLive()) return null

        BiometricHelper.requireBiometricReady(this, biometricHelper.checkBiometricStatus())

        val cipher = runCatching { keystoreStorage.getCipherForDecryption() }
            .getOrNull() ?: return "Storage error"

        val authedCipher = runCatching {
            biometricHelper.authenticateWithCrypto(
                cipher = cipher,
                title = "Connect to Network",
                subtitle = "Authenticate to enable signing"
            )
        }.getOrElse { return authenticationError(it) } ?: return AUTHENTICATION_FAILED

        val initId = UUID.randomUUID().toString()
        keystoreStorage.setPendingCipher(initId, authedCipher)
        return try {
            app.ensureInitialized(requestId = initId)
            null
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) Log.e(TAG, "Node initialization failed: ${e::class.simpleName}")
            "Node initialization failed"
        } finally {
            keystoreStorage.clearPendingCipher(initId)
        }
    }

    private fun mapErrorToUserMessage(error: String): String = when (error) {
        "signing_disabled" -> KILL_SWITCH_MESSAGE
        "locked" -> "Keep is locked, please unlock it first"
        "account_changed" -> "The active account in Keep changed, please try again"
        "unknown_caller" -> "Request from unverified app"
        "store_unavailable" -> STORE_UNAVAILABLE_MESSAGE
        "Storage unavailable" -> "Key storage is not available"
        "Storage error" -> "Failed to access stored keys"
        "No share stored" -> "No key is stored in Keep"
        AUTHENTICATION_FAILED, "biometric_failed", "biometric_lockout" -> "Biometric authentication failed"
        "request_failed" -> "Request failed"
        "preapprove_failed" -> "Request failed"
        "rate_limited" -> "Too many requests, please try again later"
        "not_initialized" -> "Keep is not connected to the network"
        "pubkey_mismatch" -> "Public key does not match the stored key"
        "invalid_timestamp" -> "Request has an invalid timestamp"
        "pubkey_verification_failed" -> "Public key verification failed"
        "Node initialization failed" -> "Failed to connect to network"
        "User rejected" -> "Request was declined"
        "biometric_not_ready" -> "Biometric authentication is currently unavailable"
        else -> "Request failed"
    }

    private fun mapExceptionToError(e: Throwable): String = when (e) {
        is AccountChangedException -> "account_changed"
        is KeepMobileException.RateLimited -> "rate_limited"
        is KeepMobileException.NotInitialized -> "not_initialized"
        is KeepMobileException.PubkeyMismatch -> "pubkey_mismatch"
        is KeepMobileException.InvalidTimestamp -> "invalid_timestamp"
        // The core refuses with this once the switch is engaged after the checks above.
        is KeepMobileException.PolicyViolation ->
            if (e.reason == mapErrorToUserMessage("signing_disabled")) "signing_disabled" else "request_failed"
        else -> "request_failed"
    }

    private fun handleReject(duration: PermissionDuration, relayScope: RelayAuthScope? = null) {
        // Re-entry guard: mirrors handleApprove so neither path can run twice or
        // after the other has already committed.
        if (!gate.admitsAction || notCompleted != null) return
        // Refused all the same, but not saved past the lock or for an account that was not asked.
        val save = pinStore?.requiresAuthentication() != true && !accountChanged()
        val shown = gate.commit() ?: return
        rebindDisplayedCaller()
        if (shown.size > 1) return handleRejectBatch(duration, shown, save)
        shown.firstOrNull()?.let {
            request = it.request
            requestId = it.requestId
        }

        val req = request ?: return finishWithError("Invalid request")
        val callerId = callerPackage
        val store = permissionStore
        val eventKind = req.eventKind()

        lifecycleScope.launch {
            if (save && store != null && callerId != null) {
                // Persist the deny at the same relay scope a grant would use (host or "*"
                // for kind-22242), so a remembered reject is consulted by the same lookup
                // and replaces any matching ALLOW row.
                val relay = relayScopeForGrant(req, relayScope)
                store.denyPermission(callerId, req.requestType, eventKind, rememberedDuration(req.requestType, eventKind, relay, duration), relay)
                store.logOperation(callerId, req.requestType, eventKind, "deny", wasAutomatic = false)
            }
            finishWithRejection()
        }
    }

    private fun handleRejectBatch(duration: PermissionDuration, items: List<PendingNip55Request>, save: Boolean) {
        val callerId = callerPackage
        val store = permissionStore
        val nip55Handler = handler

        lifecycleScope.launch {
            if (save && store != null && callerId != null) {
                items.forEach { item ->
                    val eventKind = item.request.eventKind()
                    // Mirror the batch grant default (specific relay) so a batch reject for
                    // kind-22242 is scoped and remembered like its approve counterpart.
                    store.denyPermission(callerId, item.request.requestType, eventKind, batchDuration(item.request.requestType, eventKind, duration), relayScopeForGrant(item.request, RelayAuthScope.SPECIFIC))
                    store.logOperation(callerId, item.request.requestType, eventKind, "deny", wasAutomatic = false)
                }
            }
            if (nip55Handler != null) {
                val rejected = items.map {
                    Nip55Response(result = "", event = null, error = null, id = it.requestId, rejected = true)
                }
                finishWithBatchResults(nip55Handler, rejected)
            } else {
                finishWithRejection()
            }
        }
    }

    // Reads the captured request type and stored group pubkey, then delegates to
    // the pure checkPubkey helper. Used both to gate grant/trust persistence before
    // it happens and to gate returning the result.
    private fun verifyGetPublicKeyResult(response: Nip55Response): String? =
        checkPubkey(request?.requestType, response.result, storage?.getShareMetadata()?.groupPubkey)

    private fun finishWithResult(response: Nip55Response) {
        if (notCompleted != null) return
        if (keepApp?.isSigningKilled() != false) return finishWithError("signing_disabled")
        val req = request

        // Defense-in-depth: the single-request path already verified this before
        // persisting any grant/trust. This re-check intentionally duplicates that
        // gate so other callers of finishWithResult can never return an unverified
        // get_public_key result; do not assume either gate covers the other.
        verifyGetPublicKeyResult(response)?.let { return finishWithError(it) }

        if (BuildConfig.DEBUG) Log.d(TAG, "Returning result for ${req?.requestType?.name} (requestId=${requestId})")
        val resultIntent = Intent().apply {
            putExtra("signature", response.result)
            putExtra("result", response.result)
            putExtra("package", packageName)
            response.event?.let { putExtra("event", it) }
            requestId?.let { putExtra("id", it) }
            if (req?.requestType == Nip55RequestType.GET_PUBLIC_KEY) {
                putExtra("pubkey", response.result)
            }
        }
        setResult(RESULT_OK, resultIntent)
        finish()
    }

    private fun finishWithBatchResults(nip55Handler: Nip55Handler, responses: List<Nip55Response>) {
        if (notCompleted != null) return
        if (responses.any { !it.rejected } && keepApp?.isSigningKilled() != false) return finishWithError("signing_disabled")
        val json = runCatching { nip55Handler.serializeBatchResults(responses) }
            .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Failed to serialize batch results: ${it::class.simpleName}") }
            .getOrNull() ?: return finishWithError("request_failed")

        if (BuildConfig.DEBUG) Log.d(TAG, "Returning batch results for ${responses.size} requests")
        val resultIntent = Intent().apply {
            putExtra("results", json)
            putExtra("package", packageName)
        }
        setResult(RESULT_OK, resultIntent)
        // Too large to keep through a rotation, so these are not held back for a screen.
        val failed = responses.count { it.error != null }
        if (failed > 0) {
            val text = resources.getQuantityString(R.plurals.connections_nip55_batch_failed, failed, failed, responses.size)
            Toast.makeText(applicationContext, text, Toast.LENGTH_LONG).show()
        }
        finish()
    }

    // A user rejection is NOT a signer failure: per NIP-55, return RESULT_OK with
    // rejected=true so the client can tell a declined request from a crash
    // (RESULT_CANCELED). finishWithError stays reserved for actual failures.
    private fun finishWithRejection() {
        if (notCompleted != null) return
        if (BuildConfig.DEBUG) Log.d(TAG, "User rejected request (requestId=$requestId)")
        setResult(RESULT_OK, rejectionResult())
        finish()
    }

    private fun rejectionResult() = Intent().apply {
        putExtra("rejected", true)
        putExtra("package", packageName)
        requestId?.let { putExtra("id", it) }
    }

    /** What to tell the user about [error], or null when they know, as they closed the prompt themselves. */
    private fun explain(error: String, userMessage: String?): String? = when (error) {
        AUTHENTICATION_FAILED -> null
        "biometric_not_ready" -> userMessage ?: getString(R.string.connections_nip55_failed)
        "signing_disabled" -> getString(R.string.connections_nip55_failed_off)
        "locked" -> getString(R.string.connections_nip55_locked)
        "account_changed" -> getString(R.string.connections_nip55_account_changed)
        "invalid_timestamp" -> getString(R.string.connections_nip55_failed_date)
        "pubkey_mismatch" -> getString(R.string.connections_nip55_other_account)
        "rate_limited" -> getString(R.string.connections_nip55_failed_rate)
        "biometric_lockout" -> getString(R.string.connections_nip55_failed_lockout)
        "not_initialized" -> getString(
            if (keepApp?.getKeepMobile()?.hasShare() == false) R.string.connections_nip55_failed_no_key
            else R.string.connections_nip55_failed_connection
        )
        "Node initialization failed" -> getString(R.string.connections_nip55_failed_connection)
        "store_unavailable", "Storage unavailable", "Storage error" -> getString(R.string.connections_nip55_failed_storage)
        "No share stored" -> getString(R.string.connections_nip55_failed_no_key)
        else -> getString(R.string.connections_nip55_failed)
    }

    private fun finishWithError(error: String, userMessage: String? = null, reason: String = error) {
        if (notCompleted != null) return
        if (BuildConfig.DEBUG) {
            val idSuffix = requestId?.let { " (requestId=$it)" }.orEmpty()
            Log.e(TAG, "NIP-55 request failed: $error$idSuffix")
        }
        val result = Intent().apply {
            putExtra("error", userMessage ?: mapErrorToUserMessage(error))
        }
        // Silent for a request that never opened, as any app or link can send one that is broken.
        // The kill switch is explained to an app that Android vouches for.
        val silent = when {
            gate.pending.isNotEmpty() -> false
            // Only compared with a request that was open, also when Android has brought it back since.
            error == "account_changed" -> false
            else -> error != "signing_disabled" || callerPackage == null
        }
        val text = if (silent) null else explain(reason, userMessage)
        if (text != null) return showNotCompleted(NotCompleted(text, RESULT_CANCELED, result, callerPackage, callerVerified))
        setResult(RESULT_CANCELED, result)
        finish()
    }

    /** Says why before closing, as the request would otherwise just vanish. */
    private fun showNotCompleted(what: NotCompleted) {
        notCompleted = what
        // The app has its answer, so one still being worked on must not replace it.
        signing?.cancel()
        unlocking = false
        setResult(what.resultCode, what.result)
        // Nothing waits for an answer any more.
        keepApp?.unansweredRequests?.screenClosed(this)
        setContent {
            KeepAndroidTheme {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    NotCompletedScreen(what.reason, what.caller, what.callerVerified, onClose = ::finish)
                }
            }
        }
    }
}

private const val NEVER_IN_AN_ENCODED_URI = "\"#<>\\^`{|}"
private val ENCODED_BYTE = Regex("%[0-9A-Fa-f]{2}")

// Two passes, since one pattern for both takes quadratic time on a body built to fail it.
/** The prompt was closed, by the user or by leaving it. */
internal const val AUTHENTICATION_FAILED = "Authentication failed"

internal fun authenticationError(e: Throwable): String = when ((e as? BiometricHelper.BiometricException)?.errorCode) {
    BiometricPrompt.ERROR_LOCKOUT, BiometricPrompt.ERROR_LOCKOUT_PERMANENT -> "biometric_lockout"
    BiometricPrompt.ERROR_CANCELED -> AUTHENTICATION_FAILED
    else -> "biometric_failed"
}

private fun isPercentEncoded(body: String) =
    body.all { it in '!'..'~' && it !in NEVER_IN_AN_ENCODED_URI } && ENCODED_BYTE.containsMatchIn(body)

/**
 * What a nostrsigner URI asks to be signed, encrypted or decrypted. Apps send it either as
 * it is or percent-encoded. Encoded content has no bare question mark, so one starts the
 * query. Content sent as it is may hold any character, NIP-04's "?iv=" and hashtags included.
 */
internal fun requestContent(uri: String): String {
    val body = uri.substringAfter(':', "")
    return if (isPercentEncoded(body)) Uri.decode(body.substringBefore('?')) else body
}
