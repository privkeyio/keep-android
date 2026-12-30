package io.privkey.keep

import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isSelectable
import androidx.compose.ui.test.isSelected
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.storage.SignPolicy
import io.privkey.keep.storage.SignPolicySelectionPrefs
import io.privkey.keep.storage.corruptExistingValue
import io.privkey.keep.storage.toSignPolicy
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.SignPolicySelection
import io.privkey.keep.uniffi.SignPolicySelectionStorage
import io.privkey.keep.uniffi.SignPolicyStore
import io.privkey.keep.uniffi.StorageRead
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.atomic.AtomicInteger

/**
 * Onboarding hoists persistence to its caller: selecting an option only moves the
 * selection, and the chosen policy is reported once via `onDone`. This guards the
 * regression where tapping an option immediately committed the global signing
 * policy, so merely reading the least-secure "Auto" option applied it.
 *
 * The screen scrolls, so every interaction scrolls its target into view first.
 * Each test also asserts the tap landed, otherwise a no-op click would satisfy
 * the "nothing was persisted" assertions vacuously.
 */
@RunWith(AndroidJUnit4::class)
class OnboardingScreenTest {

    // The classic rule runs what follows an IO hop on the IO thread, where it can miss a
    // recomposition or corrupt the composition. This one returns to the main thread.
    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var signPolicyStore: SignPolicyStore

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

    private fun setContent(store: SignPolicyStore = signPolicyStore, onDone: (SignPolicy) -> Unit) {
        compose.setContent {
            KeepAndroidTheme {
                OnboardingScreen(
                    store,
                    { SignPolicySelectionPrefs(context).isGlobalPolicyUnset() },
                    onDone = onDone
                )
            }
        }
        compose.waitForIdle()
    }

    /**
     * The selectable card for the option titled exactly [title]. `Modifier.selectable`
     * merges its descendants, so the card node carries the title and description text
     * itself; [hasText] matches a whole entry, so the title never matches the body copy.
     */
    private fun optionCard(title: String) =
        compose.onNode(isSelectable() and hasText(title))

    private fun countingStore(loads: AtomicInteger): SignPolicyStore {
        val prefs = SignPolicySelectionPrefs(context)
        return SignPolicyStore(object : SignPolicySelectionStorage by prefs {
            override fun load(key: String): StorageRead = prefs.load(key).also { loads.incrementAndGet() }
        })
    }

    // The policy is read off the main thread, and what it does to the selection shows a moment later.
    private fun awaitPolicyLoad(loads: AtomicInteger, before: Int = 0) {
        compose.waitUntil(10_000) { loads.get() > before }
        Thread.sleep(300)
        compose.waitForIdle()
    }

    private fun selectAuto() {
        val auto = optionCard(context.getString(R.string.sign_policy_auto))
        auto.performScrollTo().performClick()
        compose.waitForIdle()
        auto.assertIsSelected()
    }

    @Test
    fun aFreshInstallStartsOnBasicWithoutSavingIt() {
        assertTrue(SignPolicySelectionPrefs(context).isGlobalPolicyUnset())
        setContent {}

        compose.waitUntil(10_000) {
            compose.onAllNodes(isSelected() and hasText(context.getString(R.string.sign_policy_basic)))
                .fetchSemanticsNodes().isNotEmpty()
        }
        assertTrue(SignPolicySelectionPrefs(context).isGlobalPolicyUnset())
    }

    @Test
    fun aStoredManualStaysSelected() {
        assertTrue(signPolicyStore.setGlobalPolicy(SignPolicySelection.MANUAL))
        assertFalse(SignPolicySelectionPrefs(context).isGlobalPolicyUnset())
        val loads = AtomicInteger()
        setContent(countingStore(loads)) {}
        awaitPolicyLoad(loads)

        optionCard(context.getString(R.string.sign_policy_manual)).performScrollTo().assertIsSelected()
    }

    @Test
    fun aPolicyThatCannotBeReadStaysOnManual() {
        assertTrue(signPolicyStore.setGlobalPolicy(SignPolicySelection.AUTO))
        corruptExistingValue(context, SIGN_POLICY_SELECTION_PREFS, SignPolicySelectionPrefs.GLOBAL_POLICY_KEY) {
            it.putString(SignPolicySelectionPrefs.GLOBAL_POLICY_KEY, "2")
        }
        assertFalse(SignPolicySelectionPrefs(context).isGlobalPolicyUnset())
        val loads = AtomicInteger()
        setContent(countingStore(loads)) {}
        awaitPolicyLoad(loads)

        optionCard(context.getString(R.string.sign_policy_manual)).performScrollTo().assertIsSelected()
    }

    @Test
    fun selectingPolicyDoesNotPersistIt() {
        var reported: SignPolicy? = null
        setContent { reported = it }

        selectAuto()

        assertEquals(SignPolicy.MANUAL, signPolicyStore.globalPolicy().toSignPolicy())
        assertNull(reported)
    }

    @Test
    fun confirmingReportsSelectionWithoutWritingFromTheScreen() {
        var reported: SignPolicy? = null
        setContent { reported = it }

        selectAuto()
        compose.onNodeWithText(context.getString(R.string.onboarding_get_started))
            .performScrollTo()
            .performClick()
        compose.waitForIdle()

        assertEquals(SignPolicy.AUTO, reported)
        // The screen reports the choice; MainActivity performs the single write.
        assertEquals(SignPolicy.MANUAL, signPolicyStore.globalPolicy().toSignPolicy())
    }

    @Test
    fun theSelectionSurvivesTheAppBeingKilledInTheBackground() {
        val loads = AtomicInteger()
        val store = countingStore(loads)
        val restoration = StateRestorationTester(compose)
        restoration.setContent {
            KeepAndroidTheme {
                OnboardingScreen(store, { false }, onDone = {})
            }
        }
        awaitPolicyLoad(loads)
        selectAuto()

        val loadsBefore = loads.get()
        restoration.emulateSavedInstanceStateRestore()
        // The stored policy is read again after a restore, and must not replace the
        // restored choice once it arrives.
        awaitPolicyLoad(loads, loadsBefore)

        optionCard(context.getString(R.string.sign_policy_auto)).assertIsSelected()
        assertEquals(SignPolicy.MANUAL, signPolicyStore.globalPolicy().toSignPolicy())
    }

    private companion object {
        const val SIGN_POLICY_PREFS = "keep_sign_policy"
        const val SIGN_POLICY_SELECTION_PREFS = "keep_sign_policy_selection"
    }
}
