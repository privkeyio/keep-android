package io.privkey.keep.nip46

import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.view.WindowManager
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import android.widget.Toast
import io.privkey.keep.BiometricHelper
import io.privkey.keep.BuildConfig
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.nip55.PermissionDuration
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.BunkerRememberDuration
import kotlinx.coroutines.launch

class Nip46ApprovalActivity : FragmentActivity() {

    companion object {
        private const val TAG = "Nip46ApprovalActivity"
        const val EXTRA_REQUEST_ID = "request_id"
        const val EXTRA_APP_PUBKEY = "app_pubkey"
        const val EXTRA_APP_NAME = "app_name"
        const val EXTRA_EVENT_CONTENT = "event_content"
        const val EXTRA_IS_CONNECT = "is_connect"
        const val EXTRA_TIMEOUT = "timeout"
    }

    private lateinit var biometricHelper: BiometricHelper
    private val keepApp: KeepMobileApp? get() = application as? KeepMobileApp
    private var storage: AndroidKeystoreStorage? = null
    private var requestId: String? = null
    private var clientPubkey: String? = null
    private var approveCompletionCallback: ((Boolean) -> Unit)? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        window.setHideOverlayWindows(true)
        val app = application as? KeepMobileApp
        biometricHelper = BiometricHelper(this, app?.getBiometricTimeoutStore())
        storage = app?.getStorage()

        requestId = intent.getStringExtra(EXTRA_REQUEST_ID)
        clientPubkey = intent.getStringExtra(EXTRA_APP_PUBKEY)
        if (requestId == null) {
            if (BuildConfig.DEBUG) Log.e(TAG, "No request ID provided")
            finish()
            return
        }

        val reqId = requestId ?: return
        val pendingApproval = BunkerService.getPendingApproval(reqId)
        if (pendingApproval == null) {
            if (BuildConfig.DEBUG) Log.e(TAG, "No pending approval found for $reqId")
            sayExpired()
            finish()
            return
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                respond(false, null)
            }
        })

        if (keepApp?.isSigningKilled() == true) {
            respond(false, null)
            return
        }

        val request = pendingApproval.request
        val isConnect = pendingApproval.isConnectRequest

        setContent {
            KeepAndroidTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    Nip46ApprovalScreen(
                        appPubkey = request.appPubkey,
                        appName = request.appName,
                        method = request.method,
                        eventKind = request.eventKind?.toInt(),
                        eventContent = request.eventContent,
                        isConnectRequest = isConnect,
                        account = pendingApproval.account,
                        requestedPermissions = request.requestedPermissions,
                        hasHttpAuth = request.httpAuth != null,
                        httpAuthUrl = request.httpAuth?.url,
                        httpAuthMethod = request.httpAuth?.method,
                        onApprove = ::handleApprove,
                        onReject = ::handleReject
                    )
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        val id = requestId ?: return
        // It timed out, or the bunker restarted, while this was out of sight.
        if (!isFinishing && BunkerService.getPendingApproval(id) == null) {
            sayExpired()
            respond(false, null)
        }
    }

    private fun sayExpired() =
        Toast.makeText(this, getString(io.privkey.keep.R.string.connections_nip46_expired), Toast.LENGTH_LONG).show()

    private fun handleApprove(duration: PermissionDuration, onComplete: (Boolean) -> Unit) {
        approveCompletionCallback = onComplete

        val keystoreStorage = storage
        val killed = keepApp?.isSigningKilled() == true
        if (keystoreStorage == null || killed) {
            if (killed) {
                Toast.makeText(this, getString(io.privkey.keep.R.string.kill_switch_active_toast), Toast.LENGTH_SHORT).show()
            }
            respond(false, null)
            return
        }

        val status = biometricHelper.checkBiometricStatus()
        if (status != BiometricHelper.BiometricStatus.AVAILABLE) {
            Toast.makeText(this, BiometricHelper.getBiometricNotReadyMessage(this, status), Toast.LENGTH_LONG).show()
            respond(false, null)
            return
        }

        lifecycleScope.launch {
            val cipher = runCatching { keystoreStorage.getCipherForDecryption() }
                .onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Failed to get cipher: ${it::class.simpleName}") }
                .getOrNull()

            if (cipher == null) {
                Toast.makeText(this@Nip46ApprovalActivity, getString(io.privkey.keep.R.string.failed_to_access_stored_keys_toast), Toast.LENGTH_SHORT).show()
                respond(false, null)
                return@launch
            }

            val authedCipher = runCatching {
                biometricHelper.authenticateWithCrypto(
                    cipher = cipher,
                    title = "Approve NIP-46 Request",
                    subtitle = "Authenticate to sign"
                )
            }.onFailure { if (BuildConfig.DEBUG) Log.e(TAG, "Biometric auth failed: ${it::class.simpleName}") }
                .getOrNull()

            if (authedCipher == null) {
                respond(false, null)
                return@launch
            }

            val reqId = requestId ?: run {
                respond(false, null)
                return@launch
            }
            try {
                keystoreStorage.setPendingCipher(reqId, authedCipher) {
                    keystoreStorage.clearPendingCipher(reqId)
                }
                respond(true, duration)
            } catch (e: kotlin.coroutines.cancellation.CancellationException) {
                throw e
            } catch (e: Exception) {
                keystoreStorage.clearPendingCipher(reqId)
                if (BuildConfig.DEBUG) Log.e(TAG, "Error during approval: ${e::class.simpleName}")
                respond(false, null)
            }
        }
    }

    private fun handleReject(duration: PermissionDuration) {
        respond(false, duration)
    }

    private fun respond(approved: Boolean, duration: PermissionDuration?) {
        approveCompletionCallback?.invoke(approved)
        approveCompletionCallback = null
        // The duration applies to whichever answer was given. A refusal
        // carrying one is remembered by the signer and answers the retries, so
        // a client that retries on failure stops re-prompting the user.
        //
        // Every internal caller passes null here: a kill switch, a failed
        // biometric, a missing cipher, a back press. Those map to the one-shot
        // duration, which records nothing. Only a refusal the user actually
        // chose a duration for is remembered.
        val remember = mapPermissionDurationToRemember(duration)
        requestId?.let {
            BunkerService.respondToApproval(it, approved, clientPubkey, remember)
        }
        finish()
    }

    private fun mapPermissionDurationToRemember(
        duration: PermissionDuration?,
    ): BunkerRememberDuration =
        when (duration) {
            null, PermissionDuration.JUST_THIS_TIME ->
                BunkerRememberDuration.JUST_THIS_TIME
            PermissionDuration.ONE_MINUTE ->
                BunkerRememberDuration.ONE_MINUTE
            PermissionDuration.FIVE_MINUTES ->
                BunkerRememberDuration.FIVE_MINUTES
            PermissionDuration.TEN_MINUTES ->
                BunkerRememberDuration.TEN_MINUTES
            PermissionDuration.ONE_HOUR ->
                BunkerRememberDuration.ONE_HOUR
            PermissionDuration.ONE_DAY ->
                BunkerRememberDuration.ONE_DAY
            PermissionDuration.FOREVER ->
                BunkerRememberDuration.FOREVER
        }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val newRequestId = intent.getStringExtra(EXTRA_REQUEST_ID)
        val isTimeout = intent.getBooleanExtra(EXTRA_TIMEOUT, false)

        if (isTimeout && newRequestId == requestId) {
            sayExpired()
            respond(false, null)
            return
        }

        if (newRequestId != null && newRequestId != requestId) {
            requestId?.let { BunkerService.respondToApproval(it, false, clientPubkey) }
            finish()
        }
    }

}
