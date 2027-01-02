package io.privkey.keep.nip55

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.view.WindowManager
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.R
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.storage.KeystoreEncryptedPrefs
import io.privkey.keep.storage.PinRecord
import io.privkey.keep.storage.PinStore
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.Nip55Handler
import io.privkey.keep.uniffi.Nip55Request
import io.privkey.keep.uniffi.Nip55Response
import io.privkey.keep.uniffi.NoHandle
import kotlinx.coroutines.runBlocking
import java.util.concurrent.CountDownLatch
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** An approval left open while Keep locks or another account becomes the active one. */
@RunWith(AndroidJUnit4::class)
class OpenApprovalAccountTest {

    @get:Rule
    val compose = createEmptyComposeRule()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val app = context.applicationContext as KeepMobileApp
    private val caller = InstrumentationRegistry.getInstrumentation().context.packageName
    private val permissions = app.getPermissionStore() ?: error("permission store not initialized")
    private val callers = app.getCallerVerificationStore() ?: error("caller store not initialized")
    private val originalActiveAccount = AppSignPolicyOverrides.activeAccount

    @Volatile
    private var active = ACCOUNT_A

    @Volatile
    private var asked = 0
    private var whileAnswering: () -> Unit = {}

    @Before
    fun setup() {
        AppSignPolicyOverrides.activeAccount = { active }
        KeystoreEncryptedPrefs.create(context, SHARE_PREFS).edit()
            .putString("share_data", "share-bytes")
            .putString("share_iv", "iv")
            .putString("share_name", "account")
            .putInt("share_index", 1)
            .putInt("share_threshold", 1)
            .putInt("share_total", 1)
            .putString("share_group_pubkey", GROUP_B64)
            .commit()
    }

    @After
    fun teardown() {
        context.deleteSharedPreferences(SHARE_PREFS)
        runBlocking { permissions.revokeAllForApp(caller) }
        callers.untrustPackage(caller)
        AppSignPolicyOverrides.activeAccount = originalActiveAccount
        runBlocking { app.clearApprovals() }
    }

    @Test
    fun theAccountThatWasAskedAnswers() = open { scenario ->
        tap(R.string.connections_nip55_approve)
        assertEquals(Activity.RESULT_OK, scenario.result.resultCode)
        assertEquals(GROUP_HEX, scenario.result.resultData.getStringExtra("result"))
        assertEquals(1, asked)
    }

    @Test
    fun anotherAccountDoesNotAnswer() = open { scenario ->
        active = ACCOUNT_B
        tap(R.string.connections_nip55_approve)
        assertRefused(scenario, CHANGED, R.string.connections_nip55_account_changed)
        assertEquals("the core must not be asked", 0, asked)
    }

    @Test
    fun anAnswerGivenWhileTheAccountChangesIsNotDelivered() = open(whileAnswering = { active = ACCOUNT_B }) { scenario ->
        tap(R.string.connections_nip55_approve)
        assertRefused(scenario, CHANGED, R.string.connections_nip55_account_changed)
        assertEquals(1, asked)
        assertTrue("the app must not become trusted", isFirstUse())
    }

    // As when the switch lands while the fingerprint prompt is up.
    @Test
    fun anotherAccountIsNotAskedAfterTheTap() = open { scenario ->
        var reads = 0
        AppSignPolicyOverrides.activeAccount = { if (reads++ == 0) ACCOUNT_A else ACCOUNT_B }
        tap(R.string.connections_nip55_approve)
        assertRefused(scenario, CHANGED, R.string.connections_nip55_account_changed)
        assertEquals("the core must not be asked", 0, asked)
    }

    // Android does this on a rotation, or to save memory.
    @Test
    fun anApprovalBroughtBackAfterASwitchIsRefused() = open { scenario ->
        scenario.onActivity { it.intent.putExtra("nip55_nonce", callers.generateNonce(caller)) }
        active = ACCOUNT_B
        // The scenario's own recreate() fails unless the screen opens again.
        scenario.onActivity { it.recreate() }
        assertRefused(scenario, CHANGED, R.string.connections_nip55_account_changed)
    }

    @Test
    fun anApprovalBroughtBackUnderTheSameAccountStaysOpen() = open { scenario ->
        scenario.onActivity { it.intent.putExtra("nip55_nonce", callers.generateNonce(caller)) }
        scenario.recreate()
        compose.waitUntil(10_000) { shows(R.string.connections_nip55_approve) }
        scenario.onActivity(::answerHere)
        tap(R.string.connections_nip55_approve)
        assertEquals(GROUP_HEX, scenario.result.resultData.getStringExtra("result"))
    }

    @Test
    fun aRequestAddedAfterASwitchClosesTheApproval() = open(type = "sign_event") { scenario ->
        active = ACCOUNT_B
        add(scenario)
        assertRefused(scenario, CHANGED, R.string.connections_nip55_account_changed)
    }

    @Test
    fun aBatchRejectedAfterASwitchAnswersEveryRequestAndSavesNothing() = open(type = "sign_event") { scenario ->
        add(scenario)
        compose.waitUntil(10_000) { shows(R.string.connections_nip55_batch_header, 2) }
        active = ACCOUNT_B
        reject(scenario)
        assertEquals("open,added", scenario.result.resultData.getStringExtra("results"))
        assertTrue(saved().isEmpty())
    }

    @Test
    fun comingBackAfterASwitchClosesTheApproval() = open { scenario ->
        active = ACCOUNT_B
        scenario.onActivity { InstrumentationRegistry.getInstrumentation().callActivityOnResume(it) }
        assertRefused(scenario, CHANGED, R.string.connections_nip55_account_changed)
    }

    @Test
    fun aRejectionAfterASwitchIsNotRemembered() = open(type = "sign_event") { scenario ->
        active = ACCOUNT_B
        reject(scenario)
        assertTrue(scenario.result.resultData.getBooleanExtra("rejected", false))
        assertTrue(saved().isEmpty())
    }

    @Test
    fun aRejectionByTheAccountThatWasAskedIsRemembered() = open(type = "sign_event") { scenario ->
        reject(scenario)
        assertTrue(scenario.result.resultData.getBooleanExtra("rejected", false))
        assertEquals(1, saved().size)
    }

    @Test
    fun aLockedKeepAsksForThePinBeforeItAnswers() = open { scenario ->
        lockedWithPin(scenario) {
            tap(R.string.connections_nip55_approve)
            compose.waitUntil(10_000) { showsUnlock() }
            assertFalse(shows(R.string.connections_nip55_approve))
            assertEquals(0, asked)

            enterPin()
            tap(R.string.connections_nip55_approve)
            assertEquals(GROUP_HEX, scenario.result.resultData.getStringExtra("result"))
            assertEquals(1, asked)
        }
    }

    @Test
    fun comingBackToALockedKeepAsksForThePinAndThenShowsTheRequest() = open { scenario ->
        lockedWithPin(scenario) {
            resume(scenario)
            compose.waitUntil(10_000) { showsUnlock() }
            // Coming back again must not clear what was typed.
            compose.onNode(hasSetTextAction()).performTextInput(PIN.take(2))
            resume(scenario)
            compose.onNode(hasSetTextAction()).performTextInput(PIN.drop(2))
            compose.onNodeWithText(context.getString(R.string.pin_unlock_button)).performClick()
            compose.waitUntil(10_000) { shows(R.string.connections_nip55_approve) }
            // The PIN screen must not have left the request open to screenshots.
            scenario.onActivity {
                assertTrue(it.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
            }
            tap(R.string.connections_nip55_approve)
            assertEquals(GROUP_HEX, scenario.result.resultData.getStringExtra("result"))
        }
    }

    @Test
    fun anotherAccountIsNotAskedAfterTheUnlock() = open { scenario ->
        lockedWithPin(scenario) {
            resume(scenario)
            compose.waitUntil(10_000) { showsUnlock() }
            active = ACCOUNT_B
            enterPin()
            assertRefused(scenario, CHANGED, R.string.connections_nip55_account_changed)
            assertEquals(0, asked)
        }
    }

    @Test
    fun aRequestAddedWhileLockedWaitsForThePin() = open(type = "sign_event") { scenario ->
        lockedWithPin(scenario) {
            add(scenario)
            compose.waitUntil(10_000) { showsUnlock() }
            enterPin()
            compose.waitUntil(10_000) { shows(R.string.connections_nip55_batch_header, 2) }
            reject(scenario)
            assertEquals("open,added", scenario.result.resultData.getStringExtra("results"))
        }
    }

    // Nothing typed can open it, so the request ends and says where to go.
    @Test
    fun aPinThatCannotBeReadEndsTheRequest() = open { scenario ->
        locked(scenario) {
            tap(R.string.connections_nip55_approve)
            assertRefused(scenario, LOCKED, R.string.connections_nip55_locked)
            assertEquals(0, asked)
        }
    }

    @Test
    fun aFailureIsExplainedAndNotAskedAgainOnARotation() = open(whileAnswering = { throw KeepMobileException.RateLimited() }) { scenario ->
        tap(R.string.connections_nip55_approve)
        compose.waitUntil(10_000) { shows(R.string.connections_nip55_failed_rate) }
        scenario.recreate()
        assertRefused(scenario, "Too many requests, please try again later", R.string.connections_nip55_failed_rate)
        assertEquals(1, asked)
    }

    @Test
    fun withNoKeyInKeepTheReasonIsThatAndNotTheConnection() = open(whileAnswering = { throw KeepMobileException.NotInitialized() }) { scenario ->
        assertEquals("needs an install with no key", false, app.getKeepMobile()?.hasShare())
        tap(R.string.connections_nip55_approve)
        assertRefused(scenario, "Keep is not connected to the network", R.string.connections_nip55_failed_no_key)
    }

    // As when the kill switch goes on while co-signers are still answering.
    @Test
    fun anAnswerThatArrivesAfterAFailureIsNotDelivered() {
        val answer = CountDownLatch(1)
        open(whileAnswering = { answer.await() }) { scenario ->
            tap(R.string.connections_nip55_approve)
            compose.waitUntil(10_000) { asked == 1 }
            val mobile = checkNotNull(app.getKeepMobile())
            mobile.setKillSwitch(true)
            resume(scenario)
            mobile.setKillSwitch(false)
            try {
                compose.waitUntil(10_000) { shows(R.string.connections_nip55_failed_off) }
            } finally {
                answer.countDown()
            }
            Thread.sleep(500)
            assertRefused(scenario, KILL_SWITCH_MESSAGE, R.string.connections_nip55_failed_off)
        }
    }

    @Test
    fun aRequestThatArrivesAfterAFailureDoesNotReopenIt() = open(type = "sign_event") { scenario ->
        active = ACCOUNT_B
        add(scenario)
        compose.waitUntil(10_000) { shows(R.string.connections_nip55_account_changed) }
        active = ACCOUNT_A
        add(scenario)
        resume(scenario)
        assertRefused(scenario, CHANGED, R.string.connections_nip55_account_changed)
    }

    @Test
    fun aRejectionWhileLockedIsNotRemembered() = open(type = "sign_event") { scenario ->
        locked(scenario) {
            reject(scenario)
            assertTrue(scenario.result.resultData.getBooleanExtra("rejected", false))
            assertTrue(saved().isEmpty())
        }
    }

    private fun resume(scenario: ActivityScenario<Nip55Activity>) {
        scenario.onActivity { InstrumentationRegistry.getInstrumentation().callActivityOnResume(it) }
    }

    private fun enterPin() {
        compose.onNode(hasSetTextAction()).performTextInput(PIN)
        compose.onNodeWithText(context.getString(R.string.pin_unlock_button)).performClick()
    }

    private fun lockedWithPin(scenario: ActivityScenario<Nip55Activity>, check: () -> Unit) {
        val pins = PinStore(context)
        assertFalse("needs an install with no PIN", pins.isPinEnabled())
        try {
            assertTrue(pins.setPin(PIN))
            pins.invalidateSession()
            assertTrue(pins.requiresAuthentication())
            scenario.onActivity { set(it, "pinStore", pins) }
            check()
        } finally {
            pins.clearPinForTest()
        }
    }

    private fun PinStore.clearPinForTest() {
        disablePin(PIN)
        assertEquals("the PIN must be gone for the tests after this", PinRecord.NOT_SET, pinRecord())
    }

    private fun locked(scenario: ActivityScenario<Nip55Activity>, check: () -> Unit) {
        assertFalse("needs an install with no PIN", PinStore(context).isPinEnabled())
        val prefs = KeystoreEncryptedPrefs.create(context, PinStore.PREFS_NAME)
        try {
            assertTrue(prefs.edit().putBoolean("pin_enabled", true).commit())
            val locked = PinStore(context)
            assertTrue(locked.requiresAuthentication())
            scenario.onActivity { set(it, "pinStore", locked) }
            check()
        } finally {
            prefs.edit().remove("pin_enabled").commit()
        }
    }

    private fun reject(scenario: ActivityScenario<Nip55Activity>) {
        scenario.onActivity { activity ->
            Nip55Activity::class.java
                .getDeclaredMethod("handleReject", PermissionDuration::class.java, RelayAuthScope::class.java)
                .apply { isAccessible = true }
                .invoke(activity, PermissionDuration.FOREVER, null)
        }
    }

    private fun add(scenario: ActivityScenario<Nip55Activity>) {
        scenario.onActivity {
            val first = it.intent
            InstrumentationRegistry.getInstrumentation().callActivityOnNewIntent(it, request("sign_event", "added"))
            // The scenario follows the activity by the intent it was launched with.
            it.intent = first
        }
    }

    private fun shows(label: Int, vararg args: Any) =
        compose.onAllNodes(hasText(context.getString(label, *args))).fetchSemanticsNodes().isNotEmpty()

    private fun showsUnlock() = compose.onAllNodes(
        hasText(context.getString(R.string.connections_nip55_unlock_prompt), substring = true) and hasText(caller, substring = true)
    ).fetchSemanticsNodes().isNotEmpty()

    private fun isFirstUse() =
        callers.verifyOrTrust(caller) is CallerVerificationStore.VerificationResult.FirstUseRequiresApproval

    private fun assertRefused(scenario: ActivityScenario<Nip55Activity>, message: String, reason: Int) {
        // While the screen is being made again there is nothing to look in.
        compose.waitUntil(10_000) { runCatching { shows(reason) }.getOrDefault(false) }
        compose.onNodeWithText(context.getString(R.string.connections_nip55_close)).performClick()
        assertEquals(Activity.RESULT_CANCELED, scenario.result.resultCode)
        assertEquals(message, scenario.result.resultData.getStringExtra("error"))
        assertNull(scenario.result.resultData.getStringExtra("result"))
    }

    private fun open(
        type: String = "get_public_key",
        whileAnswering: () -> Unit = {},
        check: (ActivityScenario<Nip55Activity>) -> Unit
    ) {
        this.whileAnswering = whileAnswering
        ActivityScenario.launchActivityForResult<Nip55Activity>(request(type, "open")).use { scenario ->
            compose.waitUntil(10_000) { shows(R.string.connections_nip55_approve) }
            scenario.onActivity(::answerHere)
            check(scenario)
            // Closing a scenario whose activity is still finishing itself stalls for 45 seconds.
            // Its state cannot be read in the middle of a change.
            compose.waitUntil(10_000) { runCatching { scenario.state }.getOrNull() == Lifecycle.State.DESTROYED }
        }
    }

    private fun request(type: String, id: String): Intent {
        val body = if (type == "sign_event") """{"kind":1,"content":"$id","tags":[]}""" else ""
        return Intent(context, Nip55Activity::class.java).apply {
            action = Intent.ACTION_VIEW
            data = Uri.parse("nostrsigner:" + Uri.encode(body))
            putExtra("nip55_nonce", callers.generateNonce(caller))
            putExtra("type", type)
            putExtra("id", id)
        }
    }

    private fun answerHere(activity: Nip55Activity) {
        set(activity, "handler", AnsweringHandler { asked++; whileAnswering() })
        set(activity, "storage", AndroidKeystoreStorage(context, requireUserAuth = false, prefsSuffix = SUFFIX))
        clearRisk(activity)
    }

    private fun tap(label: Int) {
        compose.tapOnceArmed(context.getString(label))
    }

    private fun saved() = runBlocking { permissions.getPermissionsForCaller(caller) }

    // Many requests within a minute, as other tests here send, ask for a fingerprint.
    private fun clearRisk(activity: Nip55Activity) {
        val gate = Nip55Activity::class.java.getDeclaredField("gate\$delegate").apply { isAccessible = true }.get(activity) as Lazy<*>
        (gate.value as BatchConsentGate<*, *>).pending.forEach { item ->
            checkNotNull(item).javaClass.getDeclaredField("risk").apply { isAccessible = true }.set(item, null)
        }
    }

    private fun set(activity: Nip55Activity, field: String, value: Any) =
        Nip55Activity::class.java.getDeclaredField(field).apply { isAccessible = true }.set(activity, value)

    private class AnsweringHandler(private val onAsked: () -> Unit) : Nip55Handler(NoHandle) {
        override fun serializeBatchResults(responses: List<Nip55Response>) = responses.joinToString(",") { it.id.orEmpty() }

        override fun handleRequest(request: Nip55Request, callerId: String): Nip55Response {
            onAsked()
            return Nip55Response(result = GROUP_HEX, event = null, error = null, id = request.id, rejected = false)
        }
    }

    private companion object {
        const val CHANGED = "The active account in Keep changed, please try again"
        const val LOCKED = "Keep is locked, please unlock it first"
        const val PIN = "2580"
        const val SUFFIX = "_open_approval_test"
        const val SHARE_PREFS = "keep_secure_prefs$SUFFIX"
        const val GROUP_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        const val GROUP_HEX = "0000000000000000000000000000000000000000000000000000000000000000"
        val ACCOUNT_A = "ab".repeat(32)
        val ACCOUNT_B = "cd".repeat(32)
    }
}
