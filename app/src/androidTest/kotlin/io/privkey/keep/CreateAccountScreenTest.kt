package io.privkey.keep

import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isSelectable
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.nip55.FrostSignTestSupport
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.KeepMobile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import javax.crypto.Cipher

/** An account is created only after its words were checked or the check was knowingly skipped. */
@RunWith(AndroidJUnit4::class)
class CreateAccountScreenTest {

    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val created = mutableListOf<String>()
    private var state: ImportState by mutableStateOf(ImportState.Idle)
    private var small by mutableStateOf(false)
    private var reopen by mutableStateOf(0)
    private var open by mutableStateOf(true)
    private var getCipher: () -> Cipher = { Cipher.getInstance("AES/GCM/NoPadding") }
    private var authenticate: (Cipher, (Cipher?) -> Unit) -> Unit = { cipher, done -> done(cipher) }

    private fun text(id: Int, vararg args: Any) = context.getString(id, *args)
    private fun tap(id: Int) {
        compose.onNodeWithText(text(id)).performClick()
        compose.waitForIdle()
    }

    @Before
    fun openTheWords() {
        val mobile = KeepMobile(FrostSignTestSupport.noAuthStorage())
        compose.setContent {
            KeepAndroidTheme {
                Box(if (small) Modifier.requiredSize(360.dp, 420.dp) else Modifier) { if (open) key(reopen) { CreateAccountScreen(
                    keepMobile = mobile,
                    onCreateAccount = { mnemonic, _, _, _ -> created += String(mnemonic) },
                    onGetCipher = { getCipher() },
                    onBiometricAuth = { cipher, done -> authenticate(cipher, done) },
                    onDismiss = {},
                    importState = state,
                ) } }
            }
        }
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(text(R.string.create_account_generated_hint)).fetchSemanticsNodes().isNotEmpty()
        }
        tap(R.string.common_next)
    }

    private fun textOf(matcher: SemanticsMatcher) =
        compose.onNode(matcher).fetchSemanticsNode().config[SemanticsProperties.Text].map { it.text }

    /** The phrase as it is on the screen, in order. */
    private fun shownWords() = (1..12).map { n ->
        textOf(hasText(text(R.string.mnemonic_word_number, n)))[1]
    }

    /** The positions asked about, each with the words offered for it. */
    private fun questions(): List<Pair<Int, List<String>>> {
        val asked = (1..12).filter {
            compose.onAllNodesWithText(text(R.string.create_account_check_word, it)).fetchSemanticsNodes().isNotEmpty()
        }
        val choices = compose.onAllNodes(isSelectable()).fetchSemanticsNodes()
            .map { it.config[SemanticsProperties.Text].single().text }.chunked(4)
        assertEquals(asked.size, choices.size)
        return asked.zip(choices)
    }

    private fun choose(question: Int, word: String) {
        val nodes = compose.onAllNodes(isSelectable() and hasText(word))
        val all = compose.onAllNodes(isSelectable()).fetchSemanticsNodes()
            .map { it.config[SemanticsProperties.Text].single().text }
        val before = all.take(question * 4).count { it == word }
        val _ = nodes[before].performScrollTo().performClick()
        compose.waitForIdle()
    }

    private fun createButton() = compose.onNode(hasText(text(R.string.create_account_title)) and hasClickAction())

    private fun secure() =
        compose.activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    @Suppress("DEPRECATION")
    private fun resizes() = compose.activity.window.attributes.softInputMode and
        WindowManager.LayoutParams.SOFT_INPUT_MASK_ADJUST == WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE

    @Test
    fun theKeyboardLeavesRoomForTheButtons_onlyWhileThePageIsOpen() {
        assertTrue(resizes())
        open = false
        compose.waitForIdle()
        assertFalse(resizes())
    }

    @Test
    fun theRightWordsCreateTheAccount() {
        val words = shownWords()
        assertEquals(12, words.size)
        assertTrue("the words must not be captured", secure())
        tap(R.string.create_account_saved_button)
        assertTrue("the check shows words too", secure())

        createButton().assertIsNotEnabled()
        questions().forEachIndexed { i, (position, _) -> choose(i, words[position - 1]) }
        createButton().assertIsEnabled()
        assertTrue(created.isEmpty())
        val _ = createButton().performClick()
        compose.waitForIdle()
        assertEquals(listOf(words.joinToString(" ")), created)
    }

    /** Answers with one wrong word and returns the message that names it. */
    private fun failTheCheck(words: List<String>): String {
        tap(R.string.create_account_saved_button)
        val asked = questions()
        val (badPosition, badChoices) = asked[1]
        asked.forEachIndexed { i, (position, _) ->
            choose(i, if (i == 1) badChoices.first { it != words[badPosition - 1] } else words[position - 1])
        }
        val _ = createButton().performClick()
        compose.waitForIdle()

        return text(R.string.create_account_check_wrong, badPosition.toString())
    }

    /** The words in view now with no part of them cut off. */
    private fun wordsInFull() = (1..12).filter { n ->
        val row = compose.onNode(hasText(text(R.string.mnemonic_word_number, n))).fetchSemanticsNode()
        row.boundsInRoot.height >= row.size.height - 1
    }

    @Test
    fun aDoubleTapAsksForOneFingerprint() {
        var asked = 0
        authenticate = { _, _ -> asked++ }
        val words = shownWords()
        tap(R.string.create_account_saved_button)
        questions().forEachIndexed { i, (position, _) -> choose(i, words[position - 1]) }
        val click = checkNotNull(createButton().fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        compose.runOnUiThread {
            val _ = click()
            val _ = click()
        }
        compose.waitForIdle()

        assertEquals(1, asked)
        createButton().assertIsNotEnabled()
    }

    @Test
    fun onASmallScreenEveryWordIsShownBeforeGoingOn() {
        tap(R.string.create_account_saved_button)
        small = true
        // The page is opened anew, as the first time.
        reopen++
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(text(R.string.create_account_generated_hint)).fetchSemanticsNodes().isNotEmpty()
        }
        tap(R.string.common_next)

        compose.onNodeWithText(text(R.string.create_account_saved_button)).assertDoesNotExist()
        val seen = wordsInFull().toMutableSet()
        var taps = 0
        while (compose.onAllNodesWithText(text(R.string.create_account_more_words)).fetchSemanticsNodes().isNotEmpty()) {
            assertTrue("the button must lead to the end", taps++ < 20)
            tap(R.string.create_account_more_words)
            seen += wordsInFull()
        }
        assertEquals((1..12).toSet(), seen)
        compose.onNodeWithText(text(R.string.create_account_saved_button)).assertIsDisplayed()
    }

    @Test
    fun aWrongWordIsNamedAndCreatesNothing() {
        val words = shownWords()
        compose.onNodeWithText(text(R.string.create_account_new_words)).performScrollTo().assertIsDisplayed()
        small = true
        compose.waitForIdle()
        val message = failTheCheck(words)

        // Without scrolling to it, on a screen too small for the page.
        compose.onNodeWithText(message).assertIsDisplayed()
        createButton().assertDoesNotExist()
        assertTrue(created.isEmpty())

        tap(R.string.create_account_check_again)
        assertEquals("the words must not change", words, shownWords())
        compose.onNodeWithText(text(R.string.create_account_new_words)).assertDoesNotExist()
        tap(R.string.create_account_saved_button)
        createButton().assertIsNotEnabled()
    }

    @Test
    fun skippingTheCheckNeedsASecondTap() {
        tap(R.string.create_account_saved_button)
        tap(R.string.create_account_check_skip)
        compose.onNodeWithText(text(R.string.create_account_skip_text)).assertIsDisplayed()
        assertTrue(created.isEmpty())
        tap(R.string.common_cancel)
        assertTrue(created.isEmpty())

        tap(R.string.create_account_check_skip)
        tap(R.string.create_account_skip_confirm)
        assertEquals(1, created.size)
    }

    @Test
    fun aCancelledFingerprintAfterAFailedCheckLeavesItClosed() {
        authenticate = { _, done -> done(null) }
        val _ = failTheCheck(shownWords())
        tap(R.string.create_account_check_skip)
        tap(R.string.create_account_skip_confirm)

        assertTrue(created.isEmpty())
        createButton().assertDoesNotExist()
        compose.onNodeWithText(text(R.string.create_account_check_again)).assertIsDisplayed()
    }

    @Test
    fun theFingerprintIsAskedForOnce() {
        var asked = 0
        var answer: (Cipher?) -> Unit = {}
        authenticate = { _, done ->
            asked++
            answer = done
        }
        tap(R.string.create_account_saved_button)
        tap(R.string.create_account_check_skip)
        tap(R.string.create_account_skip_confirm)
        compose.onNodeWithText(text(R.string.create_account_check_skip)).assertIsNotEnabled()
        assertEquals(1, asked)

        compose.runOnIdle { answer(null) }
        compose.onNodeWithText(text(R.string.create_account_check_skip)).assertIsEnabled()
    }

    @Test
    fun aMissingFingerprintIsExplained() {
        getCipher = { throw BiometricHelper.BiometricNotReadyException("none") }
        tap(R.string.create_account_saved_button)
        tap(R.string.create_account_check_skip)
        tap(R.string.create_account_skip_confirm)
        compose.onNodeWithText(text(R.string.create_account_biometric_unavailable)).assertIsDisplayed()
        assertTrue(created.isEmpty())
    }

    @Test
    fun theFinishedAccountSaysWhatComesNext() {
        state = ImportState.Success("Mobile Key", "ab".repeat(32))
        compose.waitForIdle()
        compose.onNodeWithText(text(R.string.create_account_success, "Mobile Key")).assertIsDisplayed()
        compose.onNodeWithText(text(R.string.create_account_next_step)).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun aFailureIsShownAndCanBeTriedAgain() {
        tap(R.string.create_account_saved_button)
        state = ImportState.Error("It did not work")
        compose.waitForIdle()
        compose.onNodeWithText("It did not work").assertIsDisplayed()
        tap(R.string.create_account_check_skip)
        tap(R.string.create_account_skip_confirm)
        assertEquals(1, created.size)
    }
}
