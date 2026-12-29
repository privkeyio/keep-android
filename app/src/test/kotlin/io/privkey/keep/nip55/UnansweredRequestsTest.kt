package io.privkey.keep.nip55

import io.privkey.keep.uniffi.Nip55RequestType.GET_PUBLIC_KEY
import io.privkey.keep.uniffi.Nip55RequestType.NIP44_DECRYPT
import io.privkey.keep.uniffi.Nip55RequestType.SIGN_EVENT
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UnansweredRequestsTest {
    private var time = 0L
    private val timers = mutableListOf<Pair<Long, () -> Unit>>()
    private val notified = mutableListOf<String>()
    private val requests = UnansweredRequests(
        graceMs = 4,
        quietMs = 100,
        now = { time },
        schedule = { wait, check -> timers += (time + wait) to check },
        notify = { app, type -> notified += "$app ${type.name}" },
    )
    private val screen = Any()

    private fun advance(ms: Long) {
        val end = time + ms
        while (true) {
            val next = timers.filter { it.first <= end }.minByOrNull { it.first } ?: break
            timers.remove(next)
            time = next.first
            next.second()
        }
        time = end
    }

    @Test
    fun aRequestNoScreenOpenedForIsNotifiedOnceTheWaitIsOver() {
        requests.needsApproval(APP, SIGN_EVENT, "a")
        advance(3)
        assertTrue(notified.isEmpty())
        advance(1)
        assertEquals(listOf("$APP SIGN_EVENT"), notified)
    }

    @Test
    fun aRequestItsScreenOpenedForIsNot() {
        requests.needsApproval(APP, SIGN_EVENT, "a")
        requests.screenShows(screen, APP, SIGN_EVENT, "a")
        requests.screenClosed(screen)
        advance(50)
        assertTrue(notified.isEmpty())
    }

    @Test
    fun anotherAppsScreenDoesNotHideTheRequest() {
        requests.needsApproval(APP, SIGN_EVENT, "a")
        requests.screenShows(screen, OTHER, SIGN_EVENT, "a")
        advance(4)
        assertEquals(listOf("$APP SIGN_EVENT"), notified)
    }

    @Test
    fun requestsOpenedOneAfterAnotherAreNotNotified() {
        listOf("a", "b", "c").forEach { requests.needsApproval(APP, SIGN_EVENT, it) }
        listOf("a", "b", "c").forEach {
            val each = Any()
            requests.screenShows(each, APP, SIGN_EVENT, it)
            advance(20)
            requests.screenClosed(each)
            advance(2)
        }
        advance(50)
        assertTrue(notified.isEmpty())
    }

    @Test
    fun aRequestLeftOverWhenTheScreenClosesIsNotified() {
        requests.needsApproval(APP, SIGN_EVENT, "a")
        requests.needsApproval(APP, NIP44_DECRYPT, "b")
        requests.screenShows(screen, APP, SIGN_EVENT, "a")
        advance(20)
        assertTrue(notified.isEmpty())
        requests.screenClosed(screen)
        advance(4)
        assertEquals(listOf("$APP NIP44_DECRYPT"), notified)
    }

    @Test
    fun aRepeatOfTheRequestOnScreenIsNotNotified() {
        requests.screenShows(screen, APP, SIGN_EVENT, "a")
        requests.needsApproval(APP, SIGN_EVENT, "a")
        requests.screenClosed(screen)
        advance(50)
        assertTrue(notified.isEmpty())
    }

    @Test
    fun aPublicKeyRequestMatchesWhateverTheAppPutInIt() {
        requests.needsApproval(APP, GET_PUBLIC_KEY, "")
        requests.screenShows(screen, APP, GET_PUBLIC_KEY, "login")
        requests.screenClosed(screen)
        advance(50)
        assertTrue(notified.isEmpty())
    }

    @Test
    fun anAppIsNotifiedAboutAtMostOncePerQuietPeriod() {
        repeat(20) {
            requests.needsApproval(APP, SIGN_EVENT, "$it")
            advance(4)
        }
        assertEquals(1, notified.size)
        requests.needsApproval(OTHER, SIGN_EVENT, "a")
        advance(4)
        assertEquals("one app must not use up another's", 2, notified.size)
        advance(100)
        requests.needsApproval(APP, SIGN_EVENT, "later")
        advance(4)
        assertEquals(3, notified.size)
    }

    @Test
    fun aRepeatedRequestIsLoggedOncePerQuietPeriod() {
        assertTrue(requests.shouldLog(APP, SIGN_EVENT))
        assertFalse(requests.shouldLog(APP, SIGN_EVENT))
        assertTrue(requests.shouldLog(APP, NIP44_DECRYPT))
        assertTrue(requests.shouldLog(OTHER, SIGN_EVENT))
        advance(100)
        assertTrue(requests.shouldLog(APP, SIGN_EVENT))
    }

    @Test
    fun aResetForgetsWaitingRequestsAndNamesTheAppsNotifiedAbout() {
        requests.needsApproval(APP, SIGN_EVENT, "a")
        advance(4)
        requests.needsApproval(OTHER, SIGN_EVENT, "a")
        assertEquals(setOf(APP), requests.reset())
        advance(50)
        assertEquals(1, notified.size)
    }

    private companion object {
        const val APP = "com.example.app"
        const val OTHER = "com.example.other"
    }
}
