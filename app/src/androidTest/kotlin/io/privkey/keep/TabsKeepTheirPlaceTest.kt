package io.privkey.keep

import android.content.Intent
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.navigation.Route
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Back from a screen leads to the tab it was opened from. */
@RunWith(AndroidJUnit4::class)
class TabsKeepTheirPlaceTest {

    @get:Rule
    val compose = createEmptyComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val onboarding = checkNotNull((context.applicationContext as KeepMobileApp).getOnboardingStore())
    private var wasCompleted = false

    @Before
    fun skipTheFirstRun() {
        wasCompleted = onboarding.isCompleted()
        onboarding.setCompleted(true)
    }

    @After
    fun restore() = onboarding.setCompleted(wasCompleted)

    private fun waitFor(text: String) =
        compose.waitUntil(10_000) { compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }

    private fun backFrom(tab: Route, row: Int, screen: Int) =
        ActivityScenario.launch<MainActivity>(Intent(context, MainActivity::class.java)).use {
            waitFor(tab.label)
            compose.onNode(hasText(tab.label) and hasClickAction()).performClick()
            waitFor(context.getString(row))
            val opened = hasText(context.getString(row)) and hasClickAction()
            fun top() = compose.onNode(opened).fetchSemanticsNode().positionInRoot.y
            val unscrolled = top()
            compose.onNode(hasScrollAction()).performTouchInput { swipeUp() }
            compose.onNode(opened).performScrollTo()
            val before = top()
            assertTrue("the list did not scroll", before < unscrolled)
            compose.onNode(opened).performClick()
            waitFor(context.getString(screen))
            Espresso.pressBack()
            waitFor(context.getString(row))
            assertEquals(before, top(), 1f)
        }

    @Test
    fun backReturnsToTheSamePlaceInSettings() =
        backFrom(Route.Settings, R.string.approver_settings_subtitle, R.string.approver_unpaired_body)
}
