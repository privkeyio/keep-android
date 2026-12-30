package io.privkey.keep.nip55

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.MainActivity
import io.privkey.keep.uniffi.Nip55Request
import io.privkey.keep.uniffi.Nip55RequestType
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** The approval screen must ask about exactly what the app sent, and answer the wait for it. */
@RunWith(AndroidJUnit4::class)
class Nip55RequestContentTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val app = context.applicationContext as KeepMobileApp
    private val caller = InstrumentationRegistry.getInstrumentation().context.packageName
    private val notifications = context.getSystemService(NotificationManager::class.java)

    @Before
    fun allowNotifications() = InstrumentationRegistry.getInstrumentation().uiAutomation
        .grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)

    @After
    fun forget() {
        app.unansweredRequests.reset()
        notifications.cancel(caller, UnansweredRequestNotifier.NOTIFICATION_ID)
    }

    private fun intent(type: String, body: String, extras: Map<String, String>) = Intent(context, Nip55Activity::class.java).apply {
        action = Intent.ACTION_VIEW
        data = Uri.parse("nostrsigner:$body")
        putExtra("type", type)
        extras.forEach { (name, value) -> putExtra(name, value) }
        putExtra("nip55_nonce", app.getCallerVerificationStore()!!.generateNonce(caller))
    }

    private fun shown(type: String, body: String, extras: Map<String, String> = emptyMap()): Nip55Request {
        lateinit var request: Nip55Request
        ActivityScenario.launchActivityForResult<Nip55Activity>(intent(type, body, extras)).use { scenario ->
            scenario.onActivity { activity ->
                request = Nip55Activity::class.java.getDeclaredField("request")
                    .apply { isAccessible = true }.get(activity) as Nip55Request
            }
        }
        return request
    }

    @Test
    fun contentReachesTheScreenWhole() {
        val notes = listOf("how are you? fine", "gm #nostr", "50%25 off + tax", "caf\u00e9 \ud83d\ude80")
            .map { """{"kind":1,"content":"$it","tags":[["t","a?b#c"]],"created_at":1}""" }
        for (note in notes) {
            assertEquals("sent as it is", note, shown("sign_event", note).content)
            assertEquals("sent encoded", note, shown("sign_event", Uri.encode(note)).content)
        }
        val nip04 = "q2hlbGxv+/8=?iv=AAECAwQFBgcICQoLDA0ODw=="
        assertEquals(nip04, shown("nip04_decrypt", nip04).content)
        assertEquals(nip04, shown("nip04_decrypt", Uri.encode(nip04)).content)
        assertEquals("a b", shown("nip44_encrypt", "a%20b?type=nip44_encrypt").content)
    }

    @Test
    fun theTypeTheAppSentIsKept() {
        // Valid base64, which the core alone would read as a public key request.
        val request = shown("nip44_encrypt", "dGVzdA==")
        assertEquals(Nip55RequestType.NIP44_ENCRYPT, request.requestType)
        assertEquals("dGVzdA==", request.content)
    }

    @Test
    fun aLoginIsShownWhateverElseTheAppSends() {
        fun permissions(count: Int) = List(count) { """{"type":"sign_event","kind":$it}""" }.joinToString(",", "[", "]")
        val usable = permissions(100)
        assertTrue(usable.length > 2048)
        val request = shown("get_public_key", "", mapOf("permissions" to usable, "current_user" to "npub1other"))
        assertEquals(Nip55RequestType.GET_PUBLIC_KEY, request.requestType)
        assertEquals(usable, request.permissions)
        assertNull("no account to match yet", request.currentUser)
        assertNull("too long to use", shown("get_public_key", "", mapOf("permissions" to permissions(400))).permissions)
        assertEquals("ab", shown("nip44_encrypt", "hi", mapOf("current_user" to "ab")).currentUser)
    }

    // The core throws on half of a character, which on the screen would end the app and its services.
    @Test
    fun aRequestWithABrokenCharacter_isRefused() {
        val half = "\uD800"
        val extras = mapOf("pubkey" to half, "id" to half, "permissions" to half, "current_user" to half, "data" to half)
        for ((name, value) in extras) {
            val type = if (name == "permissions") "get_public_key" else "nip44_encrypt"
            val body = if (name == "data") "" else "hi"
            ActivityScenario.launchActivityForResult<Nip55Activity>(intent(type, body, mapOf(name to value))).use {
                assertNotNull(name, it.result.resultData?.getStringExtra("error"))
            }
        }
    }

    @Test
    fun aRequestAnsweredOnScreenIsNotNotifiedAndAnotherIs() {
        val nip04 = "q2hlbGxv+/8=?iv=AAECAwQFBgcICQoLDA0ODw=="
        app.unansweredRequests.needsApproval(caller, Nip55RequestType.NIP04_DECRYPT, nip04)
        shown("nip04_decrypt", nip04)
        assertFalse("answered on screen", notified(UnansweredRequestNotifier.GRACE_MS + 3_000))

        app.unansweredRequests.needsApproval(caller, Nip55RequestType.NIP04_DECRYPT, "other")
        shown("nip04_decrypt", nip04)
        assertTrue("never opened", notified(UnansweredRequestNotifier.GRACE_MS + 6_000))
    }

    @Test
    fun aScreenLeftOpenInTheBackgroundDoesNotSilenceTheApp() {
        ActivityScenario.launchActivityForResult<Nip55Activity>(intent("nip04_decrypt", "a", emptyMap())).use { scenario ->
            app.unansweredRequests.needsApproval(caller, Nip55RequestType.NIP04_DECRYPT, "b")
            assertFalse("the screen is up", notified(UnansweredRequestNotifier.GRACE_MS + 3_000))
            scenario.moveToState(Lifecycle.State.CREATED)
            assertTrue("left with Home", notified(UnansweredRequestNotifier.GRACE_MS + 6_000))

            app.unansweredRequests.reset()
            scenario.moveToState(Lifecycle.State.RESUMED)
            notifications.cancel(caller, UnansweredRequestNotifier.NOTIFICATION_ID)
            // A canceled notification stays listed for a moment.
            val deadline = System.currentTimeMillis() + 5_000
            while (showing() && System.currentTimeMillis() < deadline) Thread.sleep(50)
            app.unansweredRequests.needsApproval(caller, Nip55RequestType.NIP04_DECRYPT, "c")
            assertFalse("the screen is up again", notified(UnansweredRequestNotifier.GRACE_MS + 3_000))
        }
    }

    @Test
    fun aTapSurvivesRecreationWhileItWaits() {
        val onboarding = app.getOnboardingStore()!!
        val wasCompleted = onboarding.isCompleted()
        val requested = MainActivity::class.java.getDeclaredMethod("getAppRequested").apply { isAccessible = true }
        try {
            onboarding.setCompleted(false)
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                scenario.onActivity {
                    InstrumentationRegistry.getInstrumentation().callActivityOnNewIntent(
                        it,
                        Intent().setClassName(context, UnansweredRequestNotifier.SHOW_APP_ALIAS)
                            .putExtra(UnansweredRequestNotifier.EXTRA_PACKAGE, caller)
                    )
                    assertEquals(caller, requested(it))
                }
                scenario.recreate()
                scenario.onActivity { assertEquals(caller, requested(it)) }
            }
        } finally {
            onboarding.setCompleted(wasCompleted)
        }
    }

    @Test
    fun aLongBodyIsReadQuickly() {
        val body = "%41".repeat(60_000) + "{"
        val started = SystemClock.elapsedRealtime()
        assertEquals(body, requestContent("nostrsigner:$body"))
        val took = SystemClock.elapsedRealtime() - started
        assertTrue("took $took ms", took < 1_000)
    }

    @Test
    fun aNoticeFromBeforeARestartIsCleared() {
        app.unansweredRequests.needsApproval(caller, Nip55RequestType.NIP04_DECRYPT, "a")
        assertTrue(notified(UnansweredRequestNotifier.GRACE_MS + 6_000))
        UnansweredRequestNotifier(context).cancelAll()
        val deadline = SystemClock.elapsedRealtime() + 3_000
        while (showing() && SystemClock.elapsedRealtime() < deadline) Thread.sleep(100)
        assertFalse(showing())
    }

    private fun showing() = notifications.activeNotifications.any { it.tag == caller }

    private fun notified(withinMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + withinMs
        while (System.currentTimeMillis() < deadline) {
            if (showing()) return true
            Thread.sleep(100)
        }
        return false
    }
}
