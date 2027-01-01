package io.privkey.keep

import androidx.compose.runtime.Composable
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isSelectable
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.storage.SignPolicy
import io.privkey.keep.storage.SignPolicySelectionPrefs
import io.privkey.keep.storage.corruptExistingValue
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.SignPolicySelection
import io.privkey.keep.uniffi.SignPolicyStore
import io.privkey.keep.uniffi.StorageRead
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Onboarding asks for a policy only when none is saved, and leaves saving it to its caller. The
 * screen reports the choice once through `onDone` and writes nothing itself.
 */
@RunWith(AndroidJUnit4::class)
class OnboardingScreenTest {

    // The classic rule runs what follows an IO hop on the IO thread, where it can miss a
    // recomposition or corrupt the composition. This one returns to the main thread.
    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var signPolicyStore: SignPolicyStore
    private val reported = mutableListOf<SignPolicy?>()
    private var read: () -> StorageRead = { SignPolicySelectionPrefs(context).readGlobalPolicy() }

    @Before
    fun setup() {
        clearPrefs()
        signPolicyStore = SignPolicyStore(SignPolicySelectionPrefs(context))
    }

    @After
    fun teardown() {
        clearPrefs()
    }

    private fun clearPrefs() {
        context.deleteSharedPreferences(SIGN_POLICY_PREFS)
        context.deleteSharedPreferences(SIGN_POLICY_SELECTION_PREFS)
    }

    @Composable
    private fun Screen() = KeepAndroidTheme {
        OnboardingScreen({ read() }, onDone = { reported += it })
    }

    private fun option(title: Int) = compose.onNode(isSelectable() and hasText(context.getString(title)))

    private fun tap(text: Int) {
        compose.onNodeWithText(context.getString(text)).performClick()
        compose.waitForIdle()
    }

    private fun getStarted() {
        tap(R.string.onboarding_get_started)
        compose.waitUntil(10_000) {
            reported.isNotEmpty() ||
                compose.onAllNodesWithText(context.getString(R.string.onboarding_continue)).fetchSemanticsNodes().isNotEmpty()
        }
    }

    private fun assertNothingSaved() =
        assertEquals(StorageRead.Absent, SignPolicySelectionPrefs(context).readGlobalPolicy())

    @Test
    fun aFreshInstallIsOfferedBasicAndSavesNothingItself() {
        compose.setContent { Screen() }
        getStarted()

        option(R.string.sign_policy_basic).assertIsSelected()
        option(R.string.sign_policy_auto).assertDoesNotExist()
        assertTrue(reported.isEmpty())

        tap(R.string.onboarding_continue)
        assertEquals(listOf<SignPolicy?>(SignPolicy.BASIC), reported)
        assertNothingSaved()
    }

    @Test
    fun choosingManualReportsManualOnlyWhenConfirmed() {
        compose.setContent { Screen() }
        getStarted()

        option(R.string.sign_policy_manual).performScrollTo().performClick().assertIsSelected()
        assertTrue(reported.isEmpty())
        assertNothingSaved()

        tap(R.string.onboarding_continue)
        assertEquals(listOf<SignPolicy?>(SignPolicy.MANUAL), reported)
    }

    @Test
    fun aSavedPolicyIsNotAskedAboutAgain() {
        assertTrue(signPolicyStore.setGlobalPolicy(SignPolicySelection.AUTO))
        compose.setContent { Screen() }
        getStarted()

        assertEquals(listOf<SignPolicy?>(null), reported)
        assertEquals(SignPolicySelection.AUTO, signPolicyStore.globalPolicy())
    }

    @Test
    fun aPolicyThatCannotBeReadStartsOnManual() {
        assertTrue(signPolicyStore.setGlobalPolicy(SignPolicySelection.AUTO))
        corruptExistingValue(context, SIGN_POLICY_SELECTION_PREFS, SignPolicySelectionPrefs.GLOBAL_POLICY_KEY) {
            it.putString(SignPolicySelectionPrefs.GLOBAL_POLICY_KEY, "2")
        }
        compose.setContent { Screen() }
        getStarted()

        option(R.string.sign_policy_manual).assertIsSelected()
        assertTrue(reported.isEmpty())
    }

    @Test
    fun thePageAndTheSelectionSurviveTheAppBeingKilledInTheBackground() {
        val restoration = StateRestorationTester(compose)
        restoration.setContent { Screen() }
        getStarted()
        val _ = option(R.string.sign_policy_manual).performScrollTo().performClick()

        restoration.emulateSavedInstanceStateRestore()
        compose.waitForIdle()

        option(R.string.sign_policy_manual).assertIsSelected()
        assertNothingSaved()
    }

    @Test
    fun goingBackKeepsTheChoice() {
        compose.setContent { Screen() }
        getStarted()
        val _ = option(R.string.sign_policy_manual).performScrollTo().performClick()
        compose.onNodeWithContentDescription(context.getString(R.string.back)).performClick()
        getStarted()

        option(R.string.sign_policy_manual).assertIsSelected()
    }

    @Test
    fun aChoiceThatDidNotSaveIsAskedForAgain() {
        compose.setContent { Screen() }
        getStarted()
        tap(R.string.onboarding_continue)
        reported.clear()
        // What the app answers after a failed save.
        read = { StorageRead.Unavailable }
        compose.onNodeWithContentDescription(context.getString(R.string.back)).performClick()
        getStarted()

        assertTrue("it must not be taken as saved", reported.isEmpty())
        option(R.string.sign_policy_basic).assertIsSelected()
    }

    @Test
    fun aPolicyThatCanBeReadAgainIsLeftAlone() {
        read = { StorageRead.Unavailable }
        compose.setContent { Screen() }
        getStarted()
        compose.onNodeWithContentDescription(context.getString(R.string.back)).performClick()
        read = { StorageRead.Found(SignPolicySelection.MANUAL.ordinal.toString()) }
        tap(R.string.onboarding_get_started)
        compose.waitUntil(10_000) { reported.isNotEmpty() }

        assertEquals(listOf<SignPolicy?>(null), reported)
    }

    @Test
    fun theExplanationLeadsBackToTheWelcome() {
        compose.setContent { Screen() }
        tap(R.string.onboarding_how_it_works)
        compose.onNodeWithText(context.getString(R.string.onboarding_backup_body)).performScrollTo().assertIsDisplayed()

        tap(R.string.onboarding_understood)
        compose.onNodeWithText(context.getString(R.string.onboarding_headline)).assertIsDisplayed()
        assertTrue(reported.isEmpty())
    }

    @Test
    fun anyTwoKeysSign() {
        compose.setContent { Screen() }
        fun says(text: Int) = compose.onNodeWithText(context.getString(text)).performScrollTo().assertIsDisplayed()
        fun turn(holder: Int) = compose.onNode(isToggleable() and hasText(context.getString(holder))).performScrollTo().performClick()

        val _ = says(R.string.three_keys_none)
        val _ = turn(R.string.three_keys_phone)
        val _ = says(R.string.three_keys_one)
        val _ = turn(R.string.three_keys_hardware)
        val _ = says(R.string.three_keys_two)
        val _ = turn(R.string.three_keys_desktop)
        val _ = says(R.string.three_keys_three)
        val _ = turn(R.string.three_keys_phone)
        val _ = says(R.string.three_keys_two)
    }

    private companion object {
        const val SIGN_POLICY_PREFS = "keep_sign_policy"
        const val SIGN_POLICY_SELECTION_PREFS = "keep_sign_policy_selection"
    }
}
