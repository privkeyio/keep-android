package io.privkey.keep.nip55

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.R
import io.privkey.keep.uniffi.Nip55Request
import io.privkey.keep.uniffi.Nip55RequestType
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class RememberedKindTest {

    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createEmptyComposeRule()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val app = context.applicationContext as KeepMobileApp
    // The instrumentation APK is what the activity sees as its caller.
    private val caller = InstrumentationRegistry.getInstrumentation().context.packageName
    private val permissions get() = app.getPermissionStore() ?: error("permission store not initialized")
    private val callers get() = app.getCallerVerificationStore() ?: error("caller store not initialized")
    private var wasUntrusted = false

    @Before
    fun setup() {
        wasUntrusted = callers.verifyOrTrust(caller) is CallerVerificationStore.VerificationResult.FirstUseRequiresApproval
        assumeTrue("the test caller is already trusted", wasUntrusted)
    }

    @After
    fun teardown() {
        if (!wasUntrusted) return
        runBlocking { permissions.revokeAllForApp(caller) }
        callers.untrustPackage(caller)
    }

    // Signing needs a live node and a fingerprint, so this drives the step that saves the choice.
    @Test
    fun rememberingOneKindDoesNotAllowOthers() {
        val note = Nip55Request(
            requestType = Nip55RequestType.SIGN_EVENT,
            content = """{"kind":1,"content":"gm","tags":[]}""",
            pubkey = null,
            returnType = "signature",
            compressionType = "none",
            callbackUrl = null,
            id = null,
            currentUser = null,
            permissions = null,
            kind = null,
            scope = null
        )
        ActivityScenario.launchActivityForResult<Nip55Activity>(intent("get_public_key", "")).use { scenario ->
            scenario.onActivity { activity ->
                runBlocking { activity.recordGrantAndTrust(permissions, caller, note, 1, PermissionDuration.FOREVER) }
            }
        }
        assertEquals(listOf(Nip55RequestType.SIGN_EVENT.name to 1), saved())
    }

    @Test
    fun rejectingAnEventWhoseKindCannotBeReadSavesNothing() {
        rejectForever("""{"kind":1,"content":"how are you""")
        assertEquals(emptyList<Pair<String, Int>>(), saved())

        rejectForever("""{"kind":1,"content":"gm","tags":[]}""")
        assertEquals(listOf(Nip55RequestType.SIGN_EVENT.name to 1), saved())
    }

    private fun saved() =
        runBlocking { permissions.getPermissionsForCaller(caller) }.map { it.requestType to it.eventKind }

    private fun intent(type: String, body: String) = Intent(context, Nip55Activity::class.java).apply {
        action = Intent.ACTION_VIEW
        data = Uri.parse("nostrsigner:" + Uri.encode(body))
        putExtra("nip55_nonce", callers.generateNonce(caller))
        putExtra("type", type)
        putExtra("id", "one-kind")
    }

    private fun rejectForever(event: String) {
        ActivityScenario.launchActivityForResult<Nip55Activity>(intent("sign_event", event)).use { scenario ->
            val reject = context.getString(R.string.connections_nip55_reject)
            compose.waitUntil(10_000) { compose.onAllNodes(hasText(reject)).fetchSemanticsNodes().isNotEmpty() }
            scenario.onActivity { activity ->
                Nip55Activity::class.java
                    .getDeclaredMethod("handleReject", PermissionDuration::class.java, RelayAuthScope::class.java)
                    .apply { isAccessible = true }
                    .invoke(activity, PermissionDuration.FOREVER, null)
            }
            compose.waitUntil(10_000) { scenario.state == Lifecycle.State.DESTROYED }
        }
    }
}
