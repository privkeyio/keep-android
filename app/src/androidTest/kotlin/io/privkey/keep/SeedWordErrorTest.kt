package io.privkey.keep

import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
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

    @Test
    fun aWordNoTypingCanCompleteIsMarkedWhileAPrefixIsNot() {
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
        val first = compose.onNode(hasSetTextAction() and hasText("1. "))

        first.performTextInput("aban")
        compose.waitForIdle()
        assertEquals(0, compose.onAllNodesWithText(notAWord).fetchSemanticsNodes().size)

        first.performTextReplacement("qq")
        compose.waitForIdle()
        assertEquals(1, compose.onAllNodesWithText(notAWord).fetchSemanticsNodes().size)

        first.performTextReplacement("abandon")
        compose.waitForIdle()
        assertEquals(0, compose.onAllNodesWithText(notAWord).fetchSemanticsNodes().size)
    }

    private companion object {
        const val SUFFIX = "_seed_word_error_test"
        const val ALIAS = "keep_frost_share$SUFFIX"
    }
}
