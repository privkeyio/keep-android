package io.privkey.keep

import android.view.WindowManager
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.ui.theme.KeepAndroidTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PendingDkgShareDialogTest {

    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private var later = 0
    private var recover = 0
    private var discard = 0

    private fun show() = compose.setContent {
        KeepAndroidTheme {
            PendingDkgShareDialog(
                groupName = "Family Wallet",
                onLater = { later++ },
                onRecover = { recover++ },
                onDiscard = { discard++ },
            )
        }
    }

    @Test
    fun laterDefersWithoutRecoveringOrDiscarding() {
        show()
        compose.onNodeWithText(context.getString(R.string.main_pending_dkg_later)).performClick()
        compose.runOnIdle {
            assertEquals(1, later)
            assertEquals(0, recover)
            assertEquals(0, discard)
        }
    }

    @Test
    fun backDefersWithoutDiscarding() {
        show()
        compose.waitForIdle()
        pressBackOnDialog()
        compose.runOnIdle {
            assertEquals(1, later)
            assertEquals(0, discard)
        }
    }

    @Test
    fun theDialogWindowIsSecure() {
        show()
        compose.waitForIdle()
        assertTrue(dialogWindowFlags() and WindowManager.LayoutParams.FLAG_SECURE != 0)
    }

    @Test
    fun aRefusalStaysUntilItIsReadAndLeavesThePendingShareAlone() {
        var closed = 0
        val reason = context.getString(R.string.main_pending_dkg_recover_wallet_mismatch, "79be667e…f81798")
        compose.setContent { KeepAndroidTheme { PendingDkgRefusedDialog(reason, onDismiss = { closed++ }) } }
        compose.onNodeWithText(reason).assertIsDisplayed()
        assertTrue(dialogWindowFlags() and WindowManager.LayoutParams.FLAG_SECURE != 0)
        compose.onNodeWithText(context.getString(R.string.account_ok)).performClick()
        compose.runOnIdle { assertEquals(1, closed) }
    }
}
