package io.privkey.keep.nip46

import android.content.Intent
import android.view.accessibility.AccessibilityEvent
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.R
import io.privkey.keep.nip55.PermissionDuration
import io.privkey.keep.nip55.sensitiveKindWarning
import io.privkey.keep.nip55.tapOnceArmed
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.BunkerApprovalRequest
import io.privkey.keep.uniffi.NostrConnectInfo
import io.privkey.keep.uniffi.formatPubkeyDisplay
import io.privkey.keep.uniffi.hexToNpub
import io.privkey.keep.uniffi.truncateStr
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** What a remote app's request must tell the user, including what Keep is not told. */
@RunWith(AndroidJUnit4::class)
class RemoteApprovalScreenTest {

    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val app = "ab".repeat(32)
    private val account = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    private val npub = checkNotNull(hexToNpub(account))
    private var approvedFor: PermissionDuration? = null
    private var rejectedFor: PermissionDuration? = null

    private fun text(@StringRes id: Int) = context.getString(id)
    private fun isThere(@StringRes id: Int) = compose.onNodeWithText(text(id)).performScrollTo().assertIsDisplayed()
    private fun isMissing(@StringRes id: Int) = compose.onAllNodesWithText(text(id)).assertCountEquals(0)

    private fun show(
        method: String = "sign_event",
        kind: Int? = 1,
        content: String? = "gm",
        name: String = "Damus",
        url: String? = null,
        permissions: String? = null,
        small: Boolean = false
    ) = compose.setContent {
        val density = LocalDensity.current
        CompositionLocalProvider(LocalDensity provides if (small) Density(density.density, 2f) else density) {
            KeepAndroidTheme {
                Box(if (small) Modifier.requiredSize(360.dp, 420.dp) else Modifier) {
                    Nip46ApprovalScreen(
                        appPubkey = app, appName = name, method = method, eventKind = kind, eventContent = content,
                        isConnectRequest = method == "connect", account = account, requestedPermissions = permissions,
                        hasHttpAuth = url != null, httpAuthUrl = url, httpAuthMethod = url?.let { "GET" },
                        onApprove = { duration, _ -> approvedFor = duration }, onReject = { rejectedFor = it }
                    )
                }
            }
        }
    }

    private fun openDurations() {
        compose.onNodeWithText(text(R.string.permission_duration_just_this_time)).performScrollTo().performClick()
        compose.waitForIdle()
    }

    @Test
    fun namesTheAppItsKeyAndTheAccount() {
        show()
        compose.onNodeWithText("Damus").assertIsDisplayed()
        compose.onNodeWithText(formatPubkeyDisplay(app)).assertIsDisplayed()
        compose.onNodeWithText(truncateStr(npub, 12u, 8u)).assertIsDisplayed()
    }

    @Test
    fun anEvent_isSaidToBeAPreview() {
        show()
        compose.onNodeWithText("gm").assertIsDisplayed()
        isThere(R.string.connections_nip46_preview)
    }

    @Test
    fun anEventWithNoText_saysSo() {
        show(content = null)
        isThere(R.string.connections_nip46_content_empty)
        isThere(R.string.connections_nip46_preview)
    }

    @Test
    fun accentsAreKept_andHiddenCharactersMarked() {
        show(content = "cafe\u0301 a\u202Eb")
        compose.onNodeWithText("cafe\u0301 a\uFFFDb").assertIsDisplayed()
    }

    @Test
    fun aTextWithManyLines_canBeShownInFull() {
        show(content = (1..20).joinToString("\n") { "line $it" })
        compose.onNodeWithText(text(R.string.connections_nip55_show_more)).performScrollTo().performClick()
        isThere(R.string.connections_nip55_show_less)
        compose.onNodeWithText(text(R.string.connections_nip46_approve)).assertIsDisplayed()
    }

    @Test
    fun aDecryption_saysWhatIsNotShown_andOffersNoDuration() {
        show(method = "nip44_decrypt", kind = null, content = null)
        isThere(R.string.connections_nip46_not_shown)
        isMissing(R.string.connections_nip46_remember_decision)
        compose.tapOnceArmed(text(R.string.connections_nip46_approve))
        assertEquals(PermissionDuration.JUST_THIS_TIME, approvedFor)
    }

    @Test
    fun anHttpLogin_showsItsTargetAndLastsTenMinutesAtMost() {
        show(kind = 27235, content = "", url = "https://example.com/\u202Eupload")
        compose.onNodeWithText("https://example.com/\\u202eupload").performScrollTo().assertIsDisplayed()
        isThere(R.string.connections_nip46_preview_http)
        openDurations()
        compose.onNodeWithText(text(R.string.permission_duration_ten_minutes)).assertExists()
        isMissing(R.string.permission_duration_one_hour)
        isMissing(R.string.permission_duration_forever)
    }

    @Test
    fun aSensitiveKind_isExplainedAndNeverAllowedForever() {
        show(kind = 0)
        compose.onNodeWithText(checkNotNull(sensitiveKindWarning(0))).performScrollTo().assertIsDisplayed()
        openDurations()
        compose.onNodeWithText(text(R.string.permission_duration_one_day)).assertExists()
        isMissing(R.string.permission_duration_forever)
    }

    @Test
    fun anOrdinaryKind_canBeAllowedForever() {
        show()
        openDurations()
        compose.onNodeWithText(text(R.string.permission_duration_forever)).assertExists()
    }

    @Test
    fun aRejection_isNeverForever_andSaysSo() {
        show()
        openDurations()
        compose.onNodeWithText(text(R.string.permission_duration_forever)).performClick()
        isThere(R.string.connections_nip46_rejection_limit)
        compose.onNodeWithText(text(R.string.connections_nip46_reject)).performClick()
        assertEquals(PermissionDuration.ONE_DAY, rejectedFor)
    }

    @Test
    fun aConnection_showsWhatItAsksFor() {
        show(method = "connect", kind = null, content = null, permissions = "sign_event:1, nip44_decrypt,")
        compose.onNodeWithText(granted("get_public_key", "sign_event", "nip44_decrypt")).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("sign_event:1, nip44_decrypt").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun aPermissionBehindALongList_isStillShown() {
        show(method = "connect", kind = null, content = null, permissions = "a\n\u2800,".repeat(3_000) + "nip44_decrypt")
        compose.onNodeWithText(granted("get_public_key", "nip44_decrypt")).performScrollTo().assertIsDisplayed()
        val leftOut = "a\n\u2800, ".repeat(3_000).length + "nip44_decrypt".length - 10_000
        compose.onNodeWithText(context.resources.getQuantityString(R.plurals.connections_nip55_content_left_out, leftOut, leftOut))
            .performScrollTo().assertIsDisplayed()
    }

    private fun granted(vararg methods: String) = methods.joinToString("\n") {
        text(
            when (it) {
                "get_public_key" -> R.string.connections_nip46_method_get_public_key
                "sign_event" -> R.string.connections_nip46_method_sign_event
                else -> R.string.connections_nip46_method_nip44_decrypt
            }
        )
    }

    @Test
    fun aConnectionNamingNothing_saysSo() {
        show(method = "connect", kind = null, content = null, permissions = " , ")
        isThere(R.string.connections_nostrconnect_default_permissions)
        compose.onNodeWithText(granted("get_public_key", "sign_event")).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun aConnection_lastsUntilRevoked() {
        show(method = "connect", kind = null, content = null)
        isThere(R.string.connections_nip46_connect_description)
        isMissing(R.string.connections_nip46_remember_decision)
        compose.tapOnceArmed(text(R.string.connections_nip46_authorize))
        assertEquals(PermissionDuration.FOREVER, approvedFor)
    }

    @Test
    fun onASmallScreenWithLargeText_everythingCanBeReached() {
        show(small = true, kind = 0, content = "the content", name = "A very long name ".repeat(5))
        compose.onNodeWithText("the content").performScrollTo().assertIsDisplayed()
        isThere(R.string.connections_nip46_preview)
        compose.onNodeWithText(formatPubkeyDisplay(app)).assertIsDisplayed()
        compose.onNodeWithText(truncateStr(npub, 8u, 4u)).assertIsDisplayed()
        compose.onNodeWithContentDescription(text(R.string.copy)).assertExists()
        compose.onNodeWithText(text(R.string.connections_nip46_approve)).assertIsDisplayed()
        compose.onNodeWithText(text(R.string.connections_nip46_reject)).assertIsDisplayed()
    }

    @Test
    fun aPairing_showsWhoAsksForWhichAccountAndWhatItGets() {
        var granted: String? = null
        val info = NostrConnectInfo(
            clientPubkey = app, name = "Damus", url = "https://damus.io", image = null, relays = listOf("wss://relay.example.com"),
            requestedPermissions = "sign_event", grantedMethods = listOf("get_public_key", "sign_event"), alreadyConnected = false
        )
        compose.setContent {
            KeepAndroidTheme { NostrConnectApprovalScreen(info, account, onApprove = { perms, _ -> granted = perms }, onReject = {}) }
        }
        compose.onNodeWithText("Damus").assertIsDisplayed()
        compose.onNodeWithText(formatPubkeyDisplay(app)).assertIsDisplayed()
        compose.onNodeWithText(truncateStr(npub, 12u, 8u)).assertIsDisplayed()
        isThere(R.string.connections_nostrconnect_unverified)
        compose.onNodeWithText("https://damus.io").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("relay.example.com").performScrollTo().assertIsDisplayed()

        compose.onNodeWithText(text(R.string.connections_nip46_method_sign_event)).performScrollTo().performClick()
        compose.tapOnceArmed(text(R.string.connections_nostrconnect_connect))
        compose.waitForIdle()
        assertEquals("get_public_key", granted)
    }

    /** Puts a request in the bunker's queue and returns the intent that opens it. */
    private fun waiting(id: String): Intent {
        val request = BunkerApprovalRequest(
            appPubkey = app, appName = "Damus", method = "sign_event", eventKind = 1u, eventContent = "gm",
            requestedPermissions = null, httpAuth = null
        )
        assertTrue(BunkerService.addPendingApproval(id, PendingApproval(request, account = account) {}))
        return Intent(context, Nip46ApprovalActivity::class.java).putExtra(Nip46ApprovalActivity.EXTRA_REQUEST_ID, id)
    }

    @Test
    fun aRequestThatTimesOutOnTheScreen_closesAndSaysWhy() {
        val id = "timed-out"
        ActivityScenario.launch<Nip46ApprovalActivity>(waiting(id)).use { scenario ->
            // Not a copy of the first intent, which the scenario told to start a new task.
            val timeout = Intent(context, Nip46ApprovalActivity::class.java)
                .putExtra(Nip46ApprovalActivity.EXTRA_REQUEST_ID, id)
                .putExtra(Nip46ApprovalActivity.EXTRA_TIMEOUT, true)
            val expired = text(R.string.connections_nip46_expired)
            // A toast is announced as an event, and is the only window that raises this kind.
            val _ = InstrumentationRegistry.getInstrumentation().uiAutomation.executeAndWaitForEvent(
                { scenario.onActivity { it.startActivity(timeout) } },
                { it.eventType == AccessibilityEvent.TYPE_NOTIFICATION_STATE_CHANGED && expired in it.text.map(CharSequence::toString) },
                10_000
            )
            compose.waitUntil(10_000) { runCatching { scenario.state == Lifecycle.State.DESTROYED }.getOrDefault(false) }
        }
    }

    @Test
    fun aRequestNoLongerWaiting_closesWhenItIsReturnedTo() {
        val id = "returned-to"
        val intent = waiting(id)
        ActivityScenario.launch<Nip46ApprovalActivity>(intent).use { scenario ->
            scenario.onActivity { assertFalse(it.isFinishing) }
            compose.waitUntil(10_000) { compose.onAllNodesWithText(truncateStr(npub, 12u, 8u)).fetchSemanticsNodes().isNotEmpty() }
            scenario.moveToState(Lifecycle.State.CREATED)
            BunkerService.respondToApproval(id, false, app)
            val _ = runCatching { scenario.moveToState(Lifecycle.State.RESUMED) }
            compose.waitUntil(10_000) { runCatching { scenario.state == Lifecycle.State.DESTROYED }.getOrDefault(false) }
        }
    }
}
