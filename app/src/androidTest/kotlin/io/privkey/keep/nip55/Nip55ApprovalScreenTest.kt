package io.privkey.keep.nip55

import io.privkey.keep.formatDateTime
import android.os.SystemClock
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.R
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.Nip55DeclaredPermission
import io.privkey.keep.uniffi.Nip55Request
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.formatPubkeyDisplay
import io.privkey.keep.uniffi.hexToNpub
import io.privkey.keep.uniffi.truncateStr
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * User-flow tests for the NIP-55 approval screen: the screen a user sees when an
 * external app asks Keep to sign. Guards against the approve/reject controls
 * disappearing, being renamed, or wiring to the wrong callback.
 */
@RunWith(AndroidJUnit4::class)
class Nip55ApprovalScreenTest {

    // createComposeRule() is deprecated in favor of the v2 API; the classic rule
    // is intentional here, and the project builds with -Werror.
    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun signEventRequest() = Nip55Request(
        requestType = Nip55RequestType.SIGN_EVENT,
        content = """{"kind":1,"content":"gm","tags":[]}""",
        pubkey = null,
        returnType = "signature",
        compressionType = "none",
        callbackUrl = null,
        id = "req-1",
        currentUser = null,
        permissions = null,
        kind = null,
        scope = null
    )

    @Test
    fun signEvent_approve_invokesCallbackWithJustThisTime() {
        var approved = false
        var duration: PermissionDuration? = null
        var bundle: List<Nip55DeclaredPermission>? = null

        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(
                    request = signEventRequest(),
                    callerPackage = "com.example.client",
                    callerVerified = false,
                    account = null,
                    onApprove = { d, b, _ -> approved = true; duration = d; bundle = b },
                    onReject = { _, _ -> }
                )
            }
        }

        compose.onNodeWithText(context.getString(R.string.connections_nip55_approve)).assertIsDisplayed()
        compose.tapOnceArmed(context.getString(R.string.connections_nip55_approve))
        compose.waitForIdle()

        assertTrue("onApprove should fire when Approve is tapped", approved)
        assertEquals(
            "Duration is forced to JUST_THIS_TIME when remember-choice is gated off " +
                "(here callerVerified=false and showFirstUseWarning=false)",
            PermissionDuration.JUST_THIS_TIME,
            duration
        )
        assertTrue("No declared permissions to grant for a bare sign_event", bundle!!.isEmpty())
    }

    private fun show(request: Nip55Request) = compose.setContent {
        KeepAndroidTheme {
            ApprovalScreen(
                request = request,
                callerPackage = "com.example.client",
                callerVerified = true,
                account = null,
                onApprove = { _, _, _ -> },
                onReject = { _, _ -> }
            )
        }
    }

    @Test
    fun signEvent_showsWhatIsBeingSigned() {
        show(signEventRequest())

        compose.onNodeWithText(Nip55RequestType.SIGN_EVENT.displayName(context)).assertIsDisplayed()
        compose.onNodeWithText(EventKind.displayName(context, 1)).assertIsDisplayed()
        compose.onNodeWithText("gm").assertIsDisplayed()
    }

    private val account = "ab".repeat(32)
    private val other = "cd".repeat(32)

    private fun signedBy(pubkey: String) =
        signEventRequest().copy(content = """{"kind":1,"created_at":1790000000,"pubkey":"$pubkey","content":"gm","tags":[]}""")

    private fun showFor(vararg requests: Nip55Request) = compose.setContent {
        KeepAndroidTheme {
            if (requests.size == 1) {
                ApprovalScreen(requests[0], "com.example.client", true, account, onApprove = { _, _, _ -> }, onReject = { _, _ -> })
            } else {
                BatchApprovalScreen(requests.toList(), "com.example.client", true, account, onApprove = {}, onReject = {})
            }
        }
    }

    // The button is off for a moment on every screen, so this waits past that.
    private fun assertCannotApprove(label: String) {
        compose.onNodeWithText(context.getString(R.string.connections_nip55_other_account), substring = true).assertExists()
        Thread.sleep(1_000)
        compose.waitForIdle()
        compose.onNodeWithText(label).assertIsNotEnabled()
    }

    @Test
    fun theDateOfAnEventIsShown() {
        showFor(signedBy(account))
        compose.onNodeWithText(formatDateTime(context, 1790000000)).assertExists()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_other_account), substring = true).assertDoesNotExist()
    }

    @Test
    fun anEventOfAnotherAccountCannotBeApproved() {
        showFor(signedBy(other))
        assertCannotApprove(context.getString(R.string.connections_nip55_approve))
    }

    @Test
    fun aRequestForAnotherAccountCannotBeApproved() {
        showFor(signEventRequest().copy(requestType = Nip55RequestType.NIP44_ENCRYPT, pubkey = other, currentUser = other))
        assertCannotApprove(context.getString(R.string.connections_nip55_approve))
    }

    @Test
    fun theSameAccountInAFormTheCoreRefusesIsNotCalledAnother() {
        showFor(signEventRequest().copy(requestType = Nip55RequestType.NIP44_ENCRYPT, pubkey = other, currentUser = hexToNpub(account)))
        compose.onNodeWithText(context.getString(R.string.connections_nip55_account_form)).assertExists()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_other_account), substring = true).assertDoesNotExist()
    }

    @Test
    fun aBatchWithAnEventOfAnotherAccountCannotBeApproved() {
        showFor(signedBy(account), signedBy(other))
        assertCannotApprove(context.getString(R.string.connections_nip55_batch_approve_all, 2))
    }

    @Test
    fun anInstalledApp_isShownByNameWithItsPackageUnderIt() {
        val label = context.packageManager.getApplicationLabel(context.applicationInfo).toString()
        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(signEventRequest(), context.packageName, true, null, onApprove = { _, _, _ -> }, onReject = { _, _ -> })
            }
        }
        compose.waitUntil(10_000) { compose.onAllNodesWithText(label).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText(label).assertIsDisplayed()
        compose.onNodeWithText(context.packageName).assertIsDisplayed()
    }

    @Test
    fun aNameThatLooksLikeAPackage_isNotShown() {
        assertEquals("Notes", appName("Notes"))
        assertEquals("Notes 2.0", appName("Notes 2.0"))
        assertEquals(null, appName("com.vitorpamplona.amethyst"))
        assertEquals(null, appName("com.vitorpamplona\u200B.amethyst "))
    }

    // An app can add a request just as Approve is tapped.
    @Test
    fun aRequestThatJustArrived_cannotBeApprovedYet() {
        var approved = 0
        var requests by mutableStateOf(listOf(signEvent("one"), signEvent("two")))
        compose.setContent {
            KeepAndroidTheme { BatchApprovalScreen(requests, "com.example.client", true, null, onApprove = { approved++ }, onReject = { }) }
        }
        val both = context.getString(R.string.connections_nip55_batch_approve_all, 2)
        compose.onNodeWithText(both).assertIsNotEnabled().performClick()
        compose.waitUntil(10_000) { compose.onAllNodes(hasText(both) and isEnabled()).fetchSemanticsNodes().isNotEmpty() }

        requests = requests + signEvent("three")
        val all = context.getString(R.string.connections_nip55_batch_approve_all, 3)
        compose.onNodeWithText(all).assertIsNotEnabled().performClick()
        assertEquals(0, approved)
        compose.tapOnceArmed(all)
        assertEquals(1, approved)
    }

    @Test
    fun theAccountThatAnswers_isAlwaysOnScreen() {
        val account = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        val npub = checkNotNull(hexToNpub(account))
        var batch by mutableStateOf(false)
        onASmallScreen {
            if (batch) {
                BatchApprovalScreen(listOf(profile, profile), "com.example.client", true, account, onApprove = { }, onReject = { })
            } else {
                ApprovalScreen(profile, "com.example.client", true, account, onApprove = { _, _, _ -> }, onReject = { _, _ -> })
            }
        }
        compose.onNodeWithText("the content").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(truncateStr(npub, 8u, 4u)).assertIsDisplayed()

        batch = true
        compose.waitForIdle()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_batch_header, 2)).assertIsDisplayed()
        compose.onNodeWithText(truncateStr(npub, 8u, 4u)).assertIsDisplayed()
    }

    @Test
    fun signEvent_ofASensitiveKind_showsTheWarning() {
        show(signEventRequest().copy(content = """{"kind":0,"content":"{}","tags":[]}"""))

        compose.onNodeWithText(checkNotNull(sensitiveKindWarning(0))).assertIsDisplayed()
    }

    @Test
    fun decrypt_showsItsContent() {
        show(signEventRequest().copy(requestType = Nip55RequestType.NIP44_DECRYPT, content = "ciphertext"))

        compose.onNodeWithText(Nip55RequestType.NIP44_DECRYPT.displayName(context)).assertIsDisplayed()
        compose.onNodeWithText("ciphertext").assertIsDisplayed()
    }

    @Test
    fun aLongEvent_scrollsAndLeavesTheButtonsOnScreen() {
        val lines = (1..60).joinToString("\\n") { "line $it" }
        show(signEventRequest().copy(content = """{"kind":1,"content":"$lines","tags":[["p","${"ab".repeat(32)}"]]}"""))

        compose.onNodeWithText(context.getString(R.string.connections_nip55_show_more)).performScrollTo().performClick()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_show_less)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_approve)).assertIsDisplayed()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_reject)).assertIsDisplayed()
    }

    private fun signEvent(content: String) =
        signEventRequest().copy(content = JSONObject().put("kind", 1).put("content", content).put("tags", JSONArray()).toString())

    private fun text(id: Int) = context.getString(id)

    @Test
    fun aShortTextWithManyLines_canBeShownInFull() {
        show(signEvent("gm\n\n\n\n\n\nand the rest"))

        compose.onNodeWithText(text(R.string.connections_nip55_show_more)).performScrollTo().performClick()
        compose.onNodeWithText(text(R.string.connections_nip55_show_less)).assertExists()
    }

    @Test
    fun aTextThatFits_offersNothingMore() {
        show(signEvent("gm"))
        compose.waitForIdle()

        compose.onNodeWithText(text(R.string.connections_nip55_show_more)).assertDoesNotExist()
    }

    @Test
    fun aTextTooLongToShow_saysHowMuchIsLeftOut() {
        val leftOut = context.resources.getQuantityString(R.plurals.connections_nip55_content_left_out, 7, 7)
        var request by mutableStateOf(signEvent("a".repeat(10_007)))
        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(request, "com.example.client", true, null, onApprove = { _, _, _ -> }, onReject = { _, _ -> })
            }
        }
        compose.onNodeWithText(leftOut).performScrollTo().assertIsDisplayed()

        request = signEventRequest().copy(requestType = Nip55RequestType.NIP44_ENCRYPT, content = "b".repeat(10_007))
        compose.waitForIdle()
        compose.onNodeWithText("bbb", substring = true).assertExists()
        compose.onNodeWithText(leftOut).performScrollTo().assertIsDisplayed()

        request = signEvent("c".repeat(9_999) + "😀")
        compose.waitForIdle()
        val both = context.resources.getQuantityString(R.plurals.connections_nip55_content_left_out, 2, 2)
        compose.onNodeWithText(both).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun aKeyTheRequestDoesNotUse_isNotShown() {
        show(signEvent("gm").copy(pubkey = "Verified by Keep"))
        compose.onNodeWithText("Verified", substring = true).assertDoesNotExist()
        compose.onNodeWithText(text(R.string.connections_nip55_recipient_label)).assertDoesNotExist()
    }

    @Test
    fun theOtherPartyOfAnEncryption_isAKeyOrSaidNotToBe() {
        val key = "ab".repeat(32)
        var request by mutableStateOf(
            signEventRequest().copy(requestType = Nip55RequestType.NIP44_ENCRYPT, content = "hi", pubkey = "Verified by Keep")
        )
        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(request, "com.example.client", true, null, onApprove = { _, _, _ -> }, onReject = { _, _ -> })
            }
        }
        compose.onNodeWithText(text(R.string.connections_nip55_invalid_key)).assertIsDisplayed()
        compose.onNodeWithText("Verified", substring = true).assertDoesNotExist()

        request = request.copy(pubkey = "02$key")
        compose.waitForIdle()
        compose.onNodeWithText(formatPubkeyDisplay(key)).assertIsDisplayed()
        compose.onNodeWithText(text(R.string.connections_nip55_recipient_label)).assertIsDisplayed()

        request = request.copy(requestType = Nip55RequestType.NIP04_DECRYPT, pubkey = key)
        compose.waitForIdle()
        compose.onNodeWithText(formatPubkeyDisplay(key)).assertIsDisplayed()
        compose.onNodeWithText(text(R.string.connections_nip55_conversation_label)).assertIsDisplayed()
    }

    @Test
    fun aV3Encryption_showsItsKindAndWarning() {
        show(signEventRequest().copy(requestType = Nip55RequestType.NIP44_V3_ENCRYPT, content = "hi", kind = 0u, scope = ""))

        compose.onNodeWithText(EventKind.displayName(context, 0)).assertIsDisplayed()
        compose.onNodeWithText(checkNotNull(sensitiveKindWarning(0))).assertIsDisplayed()
    }

    @Test
    fun anEncryptionWithNoKey_saysSo() {
        show(signEventRequest().copy(requestType = Nip55RequestType.NIP44_ENCRYPT, content = "hi"))

        compose.onNodeWithText(text(R.string.connections_nip55_invalid_key)).assertIsDisplayed()
    }

    @Test
    fun aV3KindLargerThanAnInt_isShownAsSent() {
        show(signEventRequest().copy(requestType = Nip55RequestType.NIP44_V3_ENCRYPT, content = "hi", kind = UInt.MAX_VALUE, scope = ""))

        compose.onNodeWithText(context.getString(R.string.event_kind_unknown, 4_294_967_295)).assertIsDisplayed()
        compose.onNodeWithText("Invalid event kind").assertDoesNotExist()
    }

    @Test
    fun aBatch_showsOnlyKeysThatAreUsedAndValid() {
        val v3 = signEventRequest().copy(requestType = Nip55RequestType.NIP44_V3_ENCRYPT, content = "hi", kind = 0u, scope = "", pubkey = "Verified by Keep")
        compose.setContent {
            KeepAndroidTheme {
                BatchApprovalScreen(
                    listOf(signEvent("a\u202Eb").copy(pubkey = "Verified by Keep"), v3),
                    "com.example.client", true, null, onApprove = { }, onReject = { }
                )
            }
        }
        compose.onAllNodesWithText("Verified", substring = true).assertCountEquals(0)
        compose.onNodeWithText(text(R.string.connections_nip55_invalid_key)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText(EventKind.displayName(context, 0)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("a\uFFFDb").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun aRequestThatReplacesAnother_startsAfresh() {
        val warning = context.getString(R.string.nip55_first_use_warning)
        var request by mutableStateOf(signEvent((1..60).joinToString("\n") { "line $it" }))
        var duration: PermissionDuration? = null
        compose.setContent {
            KeepAndroidTheme {
                Box(Modifier.requiredSize(360.dp, 420.dp)) {
                    ApprovalScreen(
                        request, "com.example.client", true, null, showFirstUseWarning = true,
                        onApprove = { d, _, _ -> duration = d }, onReject = { _, _ -> }
                    )
                }
            }
        }
        compose.onNodeWithText(context.getString(PermissionDuration.JUST_THIS_TIME.displayNameRes)).performScrollTo().performClick()
        compose.onNodeWithText(context.getString(PermissionDuration.FOREVER.displayNameRes)).performClick()
        compose.waitForIdle()
        compose.onNodeWithText(warning).assertIsNotDisplayed()

        request = signEvent((1..60).joinToString("\n") { "other $it" })
        compose.waitForIdle()
        compose.onNodeWithText(warning).assertIsDisplayed()
        compose.tapOnceArmed(text(R.string.connections_nip55_approve))
        compose.waitForIdle()
        assertEquals(PermissionDuration.JUST_THIS_TIME, duration)
    }

    @Test
    fun aBatchThatReplacesAnother_startsAfresh() {
        var requests by mutableStateOf(listOf(signEvent("a"), signEvent("b")))
        var duration: PermissionDuration? = null
        compose.setContent {
            KeepAndroidTheme {
                BatchApprovalScreen(requests, "com.example.client", true, null, onApprove = { duration = it }, onReject = { })
            }
        }
        compose.onNodeWithText(context.getString(PermissionDuration.JUST_THIS_TIME.displayNameRes)).performScrollTo().performClick()
        compose.onNodeWithText(context.getString(PermissionDuration.FOREVER.displayNameRes)).performClick()
        compose.waitForIdle()
        requests = listOf(signEvent("c"), signEvent("d"))
        compose.waitForIdle()
        compose.tapOnceArmed(context.getString(R.string.connections_nip55_batch_approve_all, 2))
        compose.waitForIdle()
        assertEquals(PermissionDuration.JUST_THIS_TIME, duration)
    }

    @Test
    fun aVeryLongAppName_leavesRoomForTheDetails() {
        onASmallScreen {
            ApprovalScreen(
                profile, "com.example.client" + ".longname".repeat(22), true, null,
                onApprove = { _, _, _ -> }, onReject = { _, _ -> }
            )
        }
        assertDetailsCanBeReached()
    }

    private fun onASmallScreen(content: @Composable () -> Unit) = compose.setContent {
        val density = LocalDensity.current
        CompositionLocalProvider(LocalDensity provides Density(density.density, 2f)) {
            KeepAndroidTheme { Box(Modifier.requiredSize(360.dp, 420.dp)) { content() } }
        }
    }

    private fun assertDetailsCanBeReached() {
        compose.onNodeWithText("com.example.client", substring = true).assertIsDisplayed()
        compose.onNodeWithText(text(R.string.connections_nip55_reject)).assertIsDisplayed()
        compose.onNodeWithText(checkNotNull(sensitiveKindWarning(0))).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("the content").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("com.example.client", substring = true).assertIsDisplayed()
        compose.onNodeWithText(text(R.string.connections_nip55_reject)).assertIsDisplayed()
    }

    private val profile = signEventRequest().copy(content = """{"kind":0,"content":"the content","tags":[]}""")
    private val risk = RiskAssessment(95, RiskFactor.entries, AuthLevel.EXPLICIT)

    @Test
    fun onASmallScreenWithLargeText_theDetailsCanBeReached() {
        onASmallScreen {
            ApprovalScreen(
                profile, "com.example.client", true, null, showFirstUseWarning = true, callerSignatureFingerprint = "ab".repeat(32),
                riskAssessment = risk, onApprove = { _, _, _ -> }, onReject = { _, _ -> }
            )
        }
        assertDetailsCanBeReached()
    }

    @Test
    fun onASmallScreenWithLargeText_aBatchCanBeReached() {
        onASmallScreen {
            BatchApprovalScreen(
                listOf(signEventRequest(), profile), "com.example.client", true, null, showFirstUseWarning = true,
                callerSignatureFingerprint = "ab".repeat(32), riskAssessment = risk, onApprove = { }, onReject = { }
            )
        }
        assertDetailsCanBeReached()
    }

    @Test
    fun hiddenCharacters_areMarked() {
        assertEquals("a\uFFFDb\n\tc", shownContent("a\u202Eb\n\tc"))
        assertEquals("\uFFFD\uFFFD\uFFFD", shownContent("\u200B\u2066\u0007"))
        assertEquals("👩\u200D🌾", shownContent("👩\u200D🌾"))
        assertEquals(10_000, shownContent("a".repeat(10_001)).length)
        assertEquals("not half of the last one", "a".repeat(9_999), shownContent("a".repeat(9_999) + "😀"))
        assertEquals("gm\uFFFD\uFFFD\uFFFD", shownContent("gm\uDB40\uDD00\u3164\u2028"))
        assertEquals("one is part of an emoji", "❤\uFE0F\u200D🔥", shownContent("❤\uFE0F\u200D🔥"))
        assertEquals("a run of them is not", "a\uFE0F\uFFFD\uFFFD", shownContent("a\uFE0F\uFE0E\uFE0F"))
    }

    @Test
    fun signEvent_reject_invokesCallback() {
        var rejected = false

        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(
                    request = signEventRequest(),
                    callerPackage = "com.example.client",
                    callerVerified = false,
                    account = null,
                    onApprove = { _, _, _ -> },
                    onReject = { _, _ -> rejected = true }
                )
            }
        }

        compose.onNodeWithText(context.getString(R.string.connections_nip55_reject))
            .assertIsDisplayed()
            .performClick()
        compose.waitForIdle()

        assertTrue("onReject should fire when Reject is tapped", rejected)
    }

    @Test
    fun approve_hidesBothButtons_soASecondTapCannotDoubleSubmit() {
        var approveCount = 0
        var rejectCount = 0

        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(
                    request = signEventRequest(),
                    callerPackage = "com.example.client",
                    callerVerified = false,
                    account = null,
                    onApprove = { _, _, _ -> approveCount++ },
                    onReject = { _, _ -> rejectCount++ }
                )
            }
        }

        compose.tapOnceArmed(context.getString(R.string.connections_nip55_approve))
        compose.waitForIdle()

        // isLoading flips true on the first tap and the footer swaps to a progress
        // spinner, so neither button remains in the tree: a second tap (or a Reject
        // after an Approve) can never commit a second decision.
        compose.onNodeWithText(context.getString(R.string.connections_nip55_approve))
            .assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_reject))
            .assertDoesNotExist()
        assertEquals("Approve fires exactly once", 1, approveCount)
        assertEquals("Reject must not fire after Approve", 0, rejectCount)
    }

    @Test
    fun reject_hidesBothButtons_soASecondTapCannotDoubleSubmit() {
        var approveCount = 0
        var rejectCount = 0

        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(
                    request = signEventRequest(),
                    callerPackage = "com.example.client",
                    callerVerified = false,
                    account = null,
                    onApprove = { _, _, _ -> approveCount++ },
                    onReject = { _, _ -> rejectCount++ }
                )
            }
        }

        compose.onNodeWithText(context.getString(R.string.connections_nip55_reject))
            .performClick()
        compose.waitForIdle()

        compose.onNodeWithText(context.getString(R.string.connections_nip55_reject))
            .assertDoesNotExist()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_approve))
            .assertDoesNotExist()
        assertEquals("Reject fires exactly once", 1, rejectCount)
        assertEquals("Approve must not fire after Reject", 0, approveCount)
    }

    @Test
    fun firstUseCaller_canRememberChoice_showsDurationSelector() {
        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(
                    request = signEventRequest(),
                    callerPackage = "com.example.client",
                    callerVerified = false,
                    account = null,
                    showFirstUseWarning = true,
                    onApprove = { _, _, _ -> },
                    onReject = { _, _ -> }
                )
            }
        }

        compose.onNodeWithText(context.getString(R.string.connections_nip55_remember_choice))
            .assertIsDisplayed()
    }

    @Test
    fun unverifiedCaller_showsWarning() {
        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(
                    request = signEventRequest(),
                    callerPackage = "com.example.client",
                    callerVerified = false,
                    account = null,
                    onApprove = { _, _, _ -> },
                    onReject = { _, _ -> }
                )
            }
        }

        compose.onNodeWithText(context.getString(R.string.nip55_unverified_caller_warning))
            .assertIsDisplayed()
    }

    private fun relayAuthRequest(relay: String) = signEventRequest().copy(
        content = """{"kind":22242,"content":"","tags":[["relay","$relay"],["challenge","c"]]}"""
    )

    private fun rememberChoiceCount(relay: String) = rememberChoiceCount(relayAuthRequest(relay))

    private fun rememberChoiceCount(request: Nip55Request): Int {
        var duration: PermissionDuration? = null
        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(
                    request = request,
                    callerPackage = "com.example.client",
                    callerVerified = true,
                    account = null,
                    onApprove = { d, _, _ -> duration = d },
                    onReject = { _, _ -> }
                )
            }
        }
        val count = compose.onAllNodesWithText(context.getString(R.string.connections_nip55_remember_choice))
            .fetchSemanticsNodes().size
        compose.tapOnceArmed(context.getString(R.string.connections_nip55_approve))
        compose.waitForIdle()
        assertEquals(PermissionDuration.JUST_THIS_TIME, duration)
        return count
    }

    @Test
    fun relayAuth_withAReadableRelay_offersToRememberTheChoice() {
        assertEquals(1, rememberChoiceCount("wss://relay.example.com"))
    }

    @Test
    fun relayAuth_withoutAReadableRelay_isOnlyAnsweredOnce() {
        assertEquals(0, rememberChoiceCount("https://relay.example.com"))
    }

    @Test
    fun anEventWhoseKindCannotBeRead_isOnlyAnsweredOnce() {
        assertEquals(0, rememberChoiceCount(signEventRequest().copy(content = UNREADABLE_EVENT)))
    }

    private fun batchRememberChoiceCount(requests: List<Nip55Request>): Int {
        compose.setContent {
            KeepAndroidTheme {
                BatchApprovalScreen(
                    requests = requests,
                    callerPackage = "com.example.client",
                    callerVerified = true,
                    account = null,
                    onApprove = { },
                    onReject = { }
                )
            }
        }
        return compose.onAllNodesWithText(context.getString(R.string.connections_nip55_remember_choice))
            .fetchSemanticsNodes().size
    }

    @Test
    fun batch_withoutARelayAuth_offersToRememberTheChoice() {
        assertEquals(1, batchRememberChoiceCount(listOf(signEventRequest(), signEventRequest().copy(id = "req-2"))))
    }

    // Under Manual a saved allow for signing would never be used, so only a denial is remembered.
    @Test
    fun underManual_aChosenDurationIsForTheDenialOnly() {
        var approvedFor: PermissionDuration? = null
        var deniedFor: PermissionDuration? = null
        var shown by mutableIntStateOf(0)
        compose.setContent {
            KeepAndroidTheme {
                key(shown) {
                    ApprovalScreen(
                        request = signEventRequest(),
                        callerPackage = "com.example.client",
                        callerVerified = true,
                        account = null,
                        alwaysAsks = true,
                        onApprove = { d, _, _ -> approvedFor = d },
                        onReject = { d, _ -> deniedFor = d }
                    )
                }
            }
        }
        compose.onAllNodesWithText(context.getString(R.string.connections_nip55_remember_choice)).assertCountEquals(0)
        compose.onNodeWithText(context.getString(R.string.connections_nip55_remember_denial)).assertIsDisplayed()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_manual_once)).assertIsDisplayed()

        pickForever()
        compose.tapOnceArmed(context.getString(R.string.connections_nip55_approve))
        compose.runOnIdle { assertEquals(PermissionDuration.JUST_THIS_TIME, approvedFor) }

        shown++
        pickForever()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_reject)).performClick()
        compose.runOnIdle { assertEquals(PermissionDuration.FOREVER, deniedFor) }
    }

    @Test
    fun underManual_aBatchRemembersOnlyADenial() {
        var approvedFor: PermissionDuration? = null
        var deniedFor: PermissionDuration? = null
        var shown by mutableIntStateOf(0)
        compose.setContent {
            KeepAndroidTheme {
                key(shown) {
                    BatchApprovalScreen(
                        requests = listOf(signEventRequest(), signEventRequest().copy(id = "req-2")),
                        callerPackage = "com.example.client",
                        callerVerified = true,
                        account = null,
                        alwaysAsks = true,
                        onApprove = { approvedFor = it },
                        onReject = { deniedFor = it }
                    )
                }
            }
        }
        compose.onNodeWithText(context.getString(R.string.connections_nip55_remember_denial)).assertIsDisplayed()
        pickForever()
        compose.tapOnceArmed(context.getString(R.string.connections_nip55_batch_approve_all, 2))
        compose.runOnIdle { assertEquals(PermissionDuration.JUST_THIS_TIME, approvedFor) }

        shown++
        pickForever()
        compose.onNodeWithText(context.getString(R.string.connections_nip55_reject)).performClick()
        compose.runOnIdle { assertEquals(PermissionDuration.FOREVER, deniedFor) }
    }

    // Manual still honors a saved allow for the public key, but none declared along with it.
    @Test
    fun underManual_aLoginIsRememberedWithoutItsDeclaredPermissions() {
        var approvedFor: PermissionDuration? = null
        var declared: List<Nip55DeclaredPermission>? = null
        var alwaysAsks by mutableStateOf(false)
        compose.setContent {
            KeepAndroidTheme {
                key(alwaysAsks) {
                    ApprovalScreen(
                        request = signEventRequest().copy(
                            requestType = Nip55RequestType.GET_PUBLIC_KEY,
                            content = "",
                            permissions = """[{"type":"sign_event","kind":1}]"""
                        ),
                        callerPackage = "com.example.client",
                        callerVerified = true,
                        account = null,
                        alwaysAsks = alwaysAsks,
                        onApprove = { d, b, _ -> approvedFor = d; declared = b },
                        onReject = { _, _ -> }
                    )
                }
            }
        }
        compose.onNodeWithText(context.getString(R.string.connections_nip55_requested_permissions)).assertExists()
        compose.tapOnceArmed(context.getString(R.string.connections_nip55_approve))
        compose.runOnIdle { assertEquals(1, declared?.size) }

        alwaysAsks = true
        compose.onNodeWithText(context.getString(R.string.connections_nip55_manual_declared)).assertExists()
        compose.onAllNodesWithText(context.getString(R.string.connections_nip55_requested_permissions)).assertCountEquals(0)
        compose.onNodeWithText(context.getString(R.string.connections_nip55_remember_choice)).assertIsDisplayed()
        pickForever()
        compose.tapOnceArmed(context.getString(R.string.connections_nip55_approve))
        compose.runOnIdle {
            assertEquals(PermissionDuration.FOREVER, approvedFor)
            assertEquals(emptyList<Nip55DeclaredPermission>(), declared)
        }
    }

    private fun pickForever() {
        compose.onNodeWithText(context.getString(PermissionDuration.JUST_THIS_TIME.displayNameRes)).performClick()
        compose.onNodeWithText(context.getString(PermissionDuration.FOREVER.displayNameRes)).performClick()
        compose.waitForIdle()
    }

    @Test
    fun batch_withARelayAuth_doesNotOfferToRememberTheChoice() {
        assertEquals(0, batchRememberChoiceCount(listOf(signEventRequest(), relayAuthRequest("wss://relay.example.com").copy(id = "req-2"))))
    }

    @Test
    fun batch_withAnEventWhoseKindCannotBeRead_doesNotOfferToRememberTheChoice() {
        assertEquals(0, batchRememberChoiceCount(listOf(signEventRequest(), signEventRequest().copy(id = "req-2", content = UNREADABLE_EVENT))))
    }

    private fun event(kind: Int, vararg tags: List<String>) = signEventRequest().copy(
        content = JSONObject().put("kind", kind).put("content", "").put("tags", JSONArray(tags.map { JSONArray(it) })).toString()
    )

    private fun shows(text: String) = compose.onNodeWithText(text).performScrollTo().assertIsDisplayed()

    @Test
    fun anHttpLogin_showsItsAddressAndMethod() {
        show(event(27235, listOf("u", "https://ok.example/a\nb\u05D0"), listOf("method", "GET")))
        shows("https://ok.example/a\\u000ab\\u05d0")
        shows("GET")
    }

    @Test
    fun anHttpLogin_withSeveralAddresses_listsThemAndWarns() {
        show(event(27235, listOf("u", "https://ok.example/a"), listOf("U", "https://other.example/"), listOf("method", "GET")))
        shows("1. https://ok.example/a\n2. https://other.example/")
        shows(context.getString(R.string.connections_nip55_http_repeated, 2))
    }

    @Test
    fun anHttpLogin_withNoAddress_saysSo() {
        show(event(27235, listOf("u", " "), listOf("method")))
        compose.onNodeWithText(text(R.string.connections_nip46_http_url)).assertExists()
        compose.onAllNodesWithText(text(R.string.connections_nip46_http_unspecified)).assertCountEquals(2)
    }

    @Test
    fun aRelayLogin_namesItsRelayOrSaysItCannotBeRead() {
        var verified by mutableStateOf(false)
        var request by mutableStateOf(relayAuthRequest("wss://relay.example.com"))
        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(request, "com.example.client", verified, null, onApprove = { _, _, _ -> }, onReject = { _, _ -> })
            }
        }
        shows("relay.example.com")
        request = relayAuthRequest("https://relay.example.com")
        verified = true
        compose.waitForIdle()
        shows(text(R.string.connections_nip55_relay_unreadable))
    }

    @Test
    fun everyTag_isShownAsSigned() {
        show(event(5, listOf("a", "30023:ab:my/post"), listOf("k", "30023"), listOf("x", "one\n[\"a\",\"two\"]"), listOf("d", "a\u202Eb"), listOf("t", "\u05D0", "1"), listOf("split", "\u0662\u0660", "\u0669")))
        shows(context.getString(R.string.connections_nip55_tags_label, 6))
        shows("""
            1. ["a","30023:ab:my/post"]
            2. ["k","30023"]
            3. ["x","one\n[\"a\",\"two\"]"]
            4. ["d","a${"\uFFFD"}b"]
            5. ["t",${"\u2068\"\u05D0\"\u2069"},"1"]
            6. ["split",${"\u2068\"\u0662\u0660\"\u2069"},${"\u2068\"\u0669\"\u2069"}]
        """.trimIndent())
    }

    // As many and as large as the core signs, with the one that matters last.
    @Test
    fun theLastTagOfTheLargestEvent_canBeRead() {
        val tags = Array(1_000) { listOf("p", "%064x".format(it), "wss://relay.example.com/${"x".repeat(20)}") }
        tags[999] = listOf("a", "30023:ab:the-last-one")
        val largest = event(5, *tags)
        assertTrue(largest.content.length in 110_000..131_072)
        show(largest)
        val opened = SystemClock.elapsedRealtime()
        compose.onNodeWithText(text(R.string.connections_nip55_show_more)).performScrollTo().performClick()
        compose.onNodeWithText("1000. [\"a\",\"30023:ab:the-last-one\"]", substring = true).assertExists()
        val took = SystemClock.elapsedRealtime() - opened
        assertTrue("took $took ms", took < 5_000)
        compose.onNodeWithText("larger than Keep can sign", substring = true).assertDoesNotExist()
    }

    // The form that grows the most when written out, at exactly the size the core still signs.
    @Test
    fun everyTagOfTheLongestEventOnScreen_isShown() {
        val values = List(1_000) { if (it < 788) 26 else 25 }
        val tags = values.joinToString(",") { count -> List(count) { "\"\u05D0\"" }.joinToString(",", "[", "]") }
        val event = """{"kind":5,"content":"","tags":[$tags]}"""
        assertTrue("${event.toByteArray().size} bytes", event.toByteArray().size in 128_000..131_072)
        assertEquals(1_000, parseEventPreview(event)?.shownTags?.size)
    }

    // A tag cut in the middle of a character used to lose the address, the method and every tag.
    @Test
    fun aLongTagThatIsNoKey_doesNotHideTheOthers() {
        for (name in listOf("p", "e")) {
            val preview = parseEventPreview(event(27235, listOf(name, "a".repeat(1_023) + "\uD83D\uDE00"), listOf("u", "https://ok.example/")).content)
            assertEquals(name, listOf("https://ok.example/"), preview?.httpUrls)
            assertEquals(name, 2, preview?.shownTags?.size)
        }
    }

    @Test
    fun anHttpLogin_withSeveralLongAddresses_givesBothWarnings() {
        show(event(27235, listOf("u", "a".repeat(10_001)), listOf("u", "b")))
        shows(context.getString(R.string.connections_nip55_http_repeated, 2) + "\n" + context.resources.getQuantityString(R.plurals.connections_nip55_content_left_out, 1, 1))
    }

    @Test
    fun anEventTooLargeToSign_isBoundedAndSaysSo() {
        val urls = List(50_000) { "[\"u\",\"x\"]" }.joinToString(",")
        val huge = signEventRequest().copy(content = """{"kind":27235,"content":"","tags":[$urls]}""")
        val started = SystemClock.elapsedRealtime()
        show(huge)
        compose.waitForIdle()
        val took = SystemClock.elapsedRealtime() - started
        assertTrue("took $took ms", took < 5_000)
        shows(context.resources.getQuantityString(R.plurals.connections_nip55_tags_left_out, 49_000, 49_000))
        val long = checkNotNull(parseEventPreview(event(1, listOf("t", "a"), listOf("x", "b".repeat(200_000)), listOf("t", "c")).content))
        assertEquals(listOf("1. [\"t\",\"a\"]"), long.shownTags)
        assertEquals(3, long.tagCount)
    }

    // Half of a character cannot reach the core, which would end the app.
    @Test
    fun aBrokenCharacterInATag_doesNotEndTheScreen() {
        val id = "ab".repeat(32)
        show(signEventRequest().copy(content = """{"kind":1,"content":"","tags":[["e","$id","\ud800"]]}"""))
        compose.onNodeWithText(text(R.string.connections_nip55_events_label)).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun aRelayHostTooLongToBeOne_isUnreadable() {
        show(relayAuthRequest("wss://" + "a".repeat(5_000)))
        shows(text(R.string.connections_nip55_relay_unreadable))
    }

    @Test
    fun anEventWithNoTags_showsNoTagSection() {
        show(signEventRequest())
        compose.onNodeWithText(context.getString(R.string.connections_nip55_tags_label, 0)).assertDoesNotExist()
    }

    @Test
    fun aV3Encryption_showsItsScopeExactly() {
        val v3 = signEventRequest().copy(requestType = Nip55RequestType.NIP44_V3_ENCRYPT, content = "hi", kind = 1u, scope = "wallet")
        var request by mutableStateOf(v3)
        compose.setContent {
            KeepAndroidTheme {
                ApprovalScreen(request, "com.example.client", true, null, onApprove = { _, _, _ -> }, onReject = { _, _ -> })
            }
        }
        shows("\"wallet\"")
        request = v3.copy(scope = " ")
        compose.waitForIdle()
        shows("\" \"")
        request = v3.copy(scope = "")
        compose.waitForIdle()
        shows(text(R.string.connections_nip55_scope_none))
    }

    @Test
    fun aBatch_showsWhatEachRequestIsForAndCanBeExpanded() {
        val long = signEvent((1..9).joinToString("\n") { "line $it" })
        compose.setContent {
            KeepAndroidTheme {
                BatchApprovalScreen(
                    listOf(event(27235, listOf("u", "https://ok.example/a"), listOf("method", "GET")), relayAuthRequest("wss://relay.example.com"), long),
                    "com.example.client", true, null, onApprove = { }, onReject = { }
                )
            }
        }
        shows("https://ok.example/a")
        shows("GET")
        shows("1. [\"u\",\"https://ok.example/a\"]\n2. [\"method\",\"GET\"]")
        shows("relay.example.com")
        compose.onNodeWithText(text(R.string.connections_nip55_show_more)).performScrollTo().performClick()
        shows(text(R.string.connections_nip55_show_less))
    }

    private companion object {
        const val UNREADABLE_EVENT = """{"kind":1,"content":"how are you"""
    }
}
