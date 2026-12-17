package io.privkey.keep

import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.KeepMobile
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore

@RunWith(AndroidJUnit4::class)
class SeedWordErrorTest {

    // createComposeRule() is deprecated in favor of the v2 API; the classic rule
    // is intentional here, and the project builds with -Werror.
    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val notAWord = context.getString(R.string.mnemonic_recovery_not_a_word)

    @After
    fun teardown() {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList().filter { it.startsWith(ALIAS) }.forEach { keyStore.deleteEntry(it) }
    }

    private fun showScreen() {
        val storage = AndroidKeystoreStorage(context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX)
        val mobile = KeepMobile(storage)
        compose.setContent {
            KeepAndroidTheme {
                MnemonicRecoveryScreen(
                    keepMobile = mobile,
                    onCreateAccount = { _, _, _, _ -> },
                    onGetCipher = { error("not reached") },
                    onBiometricAuth = { _, _ -> },
                    onDismiss = {},
                    importState = ImportState.Idle,
                )
            }
        }
    }

    private fun field(n: Int) = compose.onNode(hasSetTextAction() and hasText("$n. "))

    private fun marked(): Int {
        compose.waitForIdle()
        return compose.onAllNodesWithText(notAWord).fetchSemanticsNodes().size
    }

    @Test
    fun theFieldBeingTypedInIsMarkedOnlyOnceNoTypingCanCompleteIt() {
        showScreen()
        field(1).performTextInput("aban")
        assertEquals(0, marked())

        field(1).performTextReplacement("qq")
        assertEquals(1, marked())

        field(1).performTextReplacement("abandon")
        assertEquals(0, marked())
    }

    @Test
    fun aPartWordIsMarkedOnceFocusLeavesIt() {
        showScreen()
        field(1).performTextInput("aban")
        assertEquals(0, marked())

        field(2).performTextInput("zoo")
        assertEquals(1, marked())
    }

    @Test
    fun aWordEndedWithASpaceIsNotMarked() {
        showScreen()
        field(1).performTextInput("abandon ")
        assertEquals(0, marked())
    }

    @Test
    fun aPasteMarksEachWordThatIsNotOnTheList() {
        showScreen()
        field(1).performTextInput("abandon qq aban about")
        assertEquals("qq and the cut-off aban, not the words around them", 2, marked())
    }

    @Test
    fun aPartLastWordIsMarkedWhenImportIsTapped() {
        showScreen()
        field(1).performTextInput(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon aban"
        )
        field(12).performClick()
        assertEquals(0, marked())

        compose.onNodeWithText(context.getString(R.string.import_share_import)).performClick()
        assertEquals(1, marked())
    }

    private companion object {
        const val SUFFIX = "_seed_word_error_test"
        const val ALIAS = "keep_frost_share$SUFFIX"
    }
}
