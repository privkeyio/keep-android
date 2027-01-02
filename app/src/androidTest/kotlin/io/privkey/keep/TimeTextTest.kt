package io.privkey.keep

import android.content.Context
import android.content.res.Configuration
import androidx.compose.material3.Text
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Locale
import java.util.TimeZone

@RunWith(AndroidJUnit4::class)
class TimeTextTest {
    @get:Rule
    val compose = createComposeRule()

    private val zoneBefore = TimeZone.getDefault()
    private val now = 1_790_000_000_000L
    private val minute = 60_000L

    private fun context(locale: Locale = Locale.US): Context {
        val base = InstrumentationRegistry.getInstrumentation().targetContext
        return base.createConfigurationContext(Configuration(base.resources.configuration).apply { setLocale(locale) })
    }

    @After
    fun restoreZone() = TimeZone.setDefault(zoneBefore)

    @Test
    fun aDateIsShownInThePhonesOwnTimeZone() {
        TimeZone.setDefault(TimeZone.getTimeZone("UTC"))
        val utc = formatDateTime(context(), now / 1000)
        TimeZone.setDefault(TimeZone.getTimeZone("Asia/Tokyo"))
        val tokyo = formatDateTime(context(), now / 1000)
        assertTrue(utc, utc.endsWith(" 2:13\u202fPM") || utc.endsWith(" 2:13 PM") || utc.endsWith(" 14:13"))
        assertTrue(tokyo, tokyo.endsWith(" 11:13\u202fPM") || tokyo.endsWith(" 11:13 PM") || tokyo.endsWith(" 23:13"))
    }

    @Test
    fun aHugeDateFromAnotherDeviceIsStillShown() {
        assertTrue("9999" in formatDateTime(context(), Long.MAX_VALUE) || "10000" in formatDateTime(context(), Long.MAX_VALUE))
        assertTrue(formatDateTime(context(), -5).isNotBlank())
    }

    @Test
    fun timeAgoUsesTheLargestWholeUnit() {
        assertEquals("now", formatRelativeTime(context(), now, now))
        assertEquals("now", formatRelativeTime(context(), now + minute, now))
        assertEquals("40 sec. ago", formatRelativeTime(context(), now - 40_000, now))
        assertEquals("2 min. ago", formatRelativeTime(context(), now - 2 * minute - 1, now))
        assertEquals("3 hr. ago", formatRelativeTime(context(), now - 200 * minute, now))
        assertEquals("2 days ago", formatRelativeTime(context(), now - 2 * 1440 * minute, now))
    }

    @Test
    fun timeLeftUsesTheLargestWholeUnit() {
        assertEquals("in 57 min.", formatExpiry(context(), now + 57 * minute, now))
        assertEquals("in 3 hr.", formatExpiry(context(), now + 180 * minute, now))
    }

    @Test
    fun aTimeThatHasPassedIsNotShownAsStillToCome() {
        compose.setContent { Text(expiresText(R.string.app_expires_in, System.currentTimeMillis() - 1)) }
        compose.onNodeWithText(context().getString(R.string.connections_permissions_expired)).assertExists()
    }

    @Test
    fun timesFollowTheLanguageOfThePhone() {
        assertEquals("vor 2 Min.", formatRelativeTime(context(Locale.GERMANY), now - 2 * minute, now))
        assertEquals("in 57 Min.", formatExpiry(context(Locale.GERMANY), now + 57 * minute, now))
    }
}
