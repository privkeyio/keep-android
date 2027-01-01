package io.privkey.keep

import android.content.Intent
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.storage.SignPolicySelectionPrefs
import io.privkey.keep.uniffi.SignPolicySelection
import io.privkey.keep.uniffi.SignPolicySelectionStorage
import io.privkey.keep.uniffi.SignPolicyStore
import io.privkey.keep.uniffi.StorageRead
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** What the real activity saves when the first run ends. */
@RunWith(AndroidJUnit4::class)
class OnboardingActivityTest {

    @get:Rule
    val compose = createEmptyComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val app = context.applicationContext as KeepMobileApp
    private val onboarding = checkNotNull(app.getOnboardingStore())

    // The app's own instance. Other tests delete this file, which leaves the app on the copy it
    // opened and a new instance on another.
    private val prefs = field("signPolicyPrefs").get(app) as SignPolicySelectionPrefs
    private val store = checkNotNull(app.getSignPolicyStore())
    private var wasCompleted = false
    private lateinit var policyBefore: StorageRead

    private fun field(name: String) = KeepMobileApp::class.java.getDeclaredField(name).apply { isAccessible = true }

    @Before
    fun remember() {
        wasCompleted = onboarding.isCompleted()
        policyBefore = prefs.readGlobalPolicy()
        onboarding.setCompleted(false)
    }

    @After
    fun restore() {
        onboarding.setCompleted(wasCompleted)
        field("signPolicyStore").set(app, store)
        // Ends what a failed save left behind.
        runBlocking { assertTrue(checkNotNull(app.getManualPolicyChoice()).choose(store, SignPolicySelection.BASIC)) }
        val before = policyBefore
        val _ = if (before is StorageRead.Found) prefs.save(KEY, before.value) else prefs.remove(KEY)
    }

    private fun shown(text: Int) =
        compose.onAllNodesWithText(context.getString(text)).fetchSemanticsNodes().isNotEmpty()

    private fun tap(text: Int) {
        compose.waitUntil(10_000) { shown(text) }
        compose.onNodeWithText(context.getString(text)).performClick()
    }

    private fun launch(steps: () -> Unit) =
        ActivityScenario.launch<MainActivity>(Intent(context, MainActivity::class.java)).use {
            steps()
            compose.waitUntil(10_000) { onboarding.isCompleted() && !shown(R.string.onboarding_title) }
        }

    @Test
    fun aStoredPolicyIsLeftAlone() {
        val stored = SignPolicySelection.AUTO.ordinal.toString()
        assertTrue(prefs.save(KEY, stored))
        launch { tap(R.string.onboarding_get_started) }
        assertEquals(StorageRead.Found(stored), prefs.readGlobalPolicy())
    }

    @Test
    fun aConfirmedChoiceIsSaved() {
        val _ = prefs.remove(KEY)
        launch {
            tap(R.string.onboarding_get_started)
            tap(R.string.onboarding_continue)
        }
        assertEquals(StorageRead.Found(SignPolicySelection.BASIC.ordinal.toString()), prefs.readGlobalPolicy())
    }

    @Test
    fun aFailedSaveIsNeverTakenAsSaved() {
        val _ = prefs.remove(KEY)
        // As SharedPreferences does it: the value is there to read, but did not reach the disk.
        val unsaved = object : SignPolicySelectionStorage by prefs {
            override fun save(key: String, value: String): Boolean = prefs.save(key, value).let { false }
        }
        field("signPolicyStore").set(app, SignPolicyStore(unsaved))
        // Twice, as closing the first one loses what its screen remembers.
        repeat(2) {
            ActivityScenario.launch<MainActivity>(Intent(context, MainActivity::class.java)).use {
                tap(R.string.onboarding_get_started)
                tap(R.string.onboarding_continue)
                compose.waitUntil(10_000) { checkNotNull(app.getManualPolicyChoice()).unconfirmed }
                compose.waitForIdle()
                assertFalse(onboarding.isCompleted())
                assertTrue(shown(R.string.onboarding_continue))
            }
        }
    }

    private companion object {
        const val KEY = SignPolicySelectionPrefs.GLOBAL_POLICY_KEY
    }
}
