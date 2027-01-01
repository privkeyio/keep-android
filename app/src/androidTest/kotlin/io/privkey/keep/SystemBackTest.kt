package io.privkey.keep

import android.Manifest
import androidx.activity.OnBackPressedDispatcher
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.nip55.FrostSignTestSupport
import io.privkey.keep.nip55.SignPolicyScreen
import io.privkey.keep.nip55.globalPolicyAccess
import io.privkey.keep.storage.SignPolicySelectionPrefs
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.DkgProgressUpdate
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.SignPolicyStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** The system Back button does what the page's own cancel button does, and never leaves the app. */
@RunWith(AndroidJUnit4::class)
class SystemBackTest {

    // The classic rule runs what follows an IO hop on the IO thread, where it can miss a
    // recomposition or corrupt the composition. This one returns to the main thread.
    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var dispatcher: OnBackPressedDispatcher
    private var dismissals = 0

    private fun show(content: @Composable () -> Unit) {
        compose.setContent {
            dispatcher = LocalOnBackPressedDispatcherOwner.current!!.onBackPressedDispatcher
            KeepAndroidTheme { content() }
        }
        compose.waitForIdle()
    }

    private fun pressBack() {
        compose.runOnIdle {
            assertTrue("Back would leave the app", dispatcher.hasEnabledCallbacks())
            dispatcher.onBackPressed()
        }
        compose.waitForIdle()
    }

    private fun tap(text: Int) = compose.onNodeWithText(context.getString(text)).performScrollTo().performClick()

    private fun assertShown(text: Int) =
        compose.onNodeWithText(context.getString(text)).performScrollTo().assertIsDisplayed()

    @Test
    fun accountCreationGoesBackOneStepAtATime() {
        val mobile = KeepMobile(FrostSignTestSupport.noAuthStorage())
        var state: ImportState by mutableStateOf(ImportState.Idle)
        show {
            CreateAccountScreen(
                keepMobile = mobile,
                onCreateAccount = { _, _, _, _ -> },
                onGetCipher = { error("not reached") },
                onBiometricAuth = { _, _ -> },
                onDismiss = { dismissals++ },
                importState = state,
            )
        }
        compose.waitUntil(10_000) {
            compose.onAllNodes(hasText(context.getString(R.string.create_account_generated_hint)))
                .fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithText(context.getString(R.string.common_next)).performClick()
        compose.onNodeWithText(context.getString(R.string.create_account_saved_button)).performClick()
        val _ = assertShown(R.string.create_account_check_intro)

        state = ImportState.Importing
        compose.waitForIdle()
        pressBack()
        val _ = assertShown(R.string.create_account_check_intro)

        state = ImportState.Idle
        compose.waitForIdle()
        pressBack()
        val _ = assertShown(R.string.create_account_seed_warning)
        pressBack()
        val _ = assertShown(R.string.create_account_generated_hint)
        assertEquals(0, dismissals)

        pressBack()
        assertEquals(1, dismissals)
    }

    @Test
    fun anImportIsNotAbandonedWhileItRuns() {
        var state: ImportState by mutableStateOf(ImportState.Importing)
        show {
            ImportNsecScreen(
                onImport = { _, _, _ -> },
                onGetCipher = { error("not reached") },
                onBiometricAuth = { _, _ -> },
                onDismiss = { dismissals++ },
                importState = state,
            )
        }

        pressBack()
        assertEquals(0, dismissals)

        state = ImportState.Idle
        compose.waitForIdle()
        pressBack()
        assertEquals(1, dismissals)
    }

    @Test
    fun anOpenScannerClosesBeforeItsPage() {
        // Without it the scanner asks for the permission, and a refusal closes it on its own.
        InstrumentationRegistry.getInstrumentation().uiAutomation
            .grantRuntimePermission(context.packageName, Manifest.permission.CAMERA)
        show {
            ImportNsecScreen(
                onImport = { _, _, _ -> },
                onGetCipher = { error("not reached") },
                onBiometricAuth = { _, _ -> },
                onDismiss = { dismissals++ },
                importState = ImportState.Idle,
            )
        }
        val _ = tap(R.string.import_nsec_scan_qr)
        compose.waitForIdle()
        val _ = compose.onNodeWithText(context.getString(R.string.import_nsec_scan_title)).assertIsDisplayed()

        pressBack()
        assertEquals(0, dismissals)
        val _ = assertShown(R.string.import_nsec_scan_qr)

        pressBack()
        assertEquals(1, dismissals)
    }

    @Test
    fun aGroupSetupOthersMayHaveScannedIsLeftOnlyByItsCancelButton() {
        show {
            CreateGroupScreen(
                relays = listOf("wss://relay.example"),
                onCreateGroup = { _, _, _ -> },
                onDkgBegin = { "a".repeat(64) },
                onCancel = {},
                onGetCipher = { error("not reached") },
                onBiometricAuth = { _, _ -> },
                onDismiss = { dismissals++ },
                createGroupState = CreateGroupState.Idle,
            )
        }
        pressBack()
        assertEquals(1, dismissals)

        val _ = tap(R.string.create_group_begin)
        compose.waitForIdle()
        compose.onNodeWithText(context.getString(R.string.create_group_begin)).assertDoesNotExist()
        pressBack()
        assertEquals(1, dismissals)

        val _ = tap(R.string.create_group_cancel)
        assertEquals(2, dismissals)
    }

    @Test
    fun aRunningGroupSetupIsLeftOnlyAfterCancelIsPressed() {
        var cancels = 0
        show {
            CreateGroupScreen(
                relays = listOf("wss://relay.example"),
                onCreateGroup = { _, _, _ -> },
                onDkgBegin = { "a".repeat(64) },
                onCancel = { cancels++ },
                onGetCipher = { error("not reached") },
                onBiometricAuth = { _, _ -> },
                onDismiss = { dismissals++ },
                createGroupState = CreateGroupState.Running(DkgProgressUpdate.Connecting),
            )
        }

        pressBack()
        assertEquals(0, cancels)
        assertEquals(0, dismissals)

        val _ = tap(R.string.create_group_cancel)
        pressBack()
        assertEquals(1, cancels)
        assertEquals(1, dismissals)
    }

    @Test
    fun aPlainPageClosesInsteadOfLeavingTheApp() {
        val store = SignPolicyStore(SignPolicySelectionPrefs(context))
        val permissions = checkNotNull((context.applicationContext as KeepMobileApp).getPermissionStore())
        show { SignPolicyScreen(store, permissions, manualChoice = null, onManualChoice = {}, unconfirmedApps = emptyList(), onOpenApp = {}, onDismiss = { dismissals++ }) }
        pressBack()
        assertEquals(1, dismissals)
        // The lock outlives this test, and is let go on its clock.
        compose.waitUntil(10_000) { !globalPolicyAccess.isLocked }
    }
}
