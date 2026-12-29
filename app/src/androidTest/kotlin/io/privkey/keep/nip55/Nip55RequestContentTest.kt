package io.privkey.keep.nip55

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.uniffi.Nip55Request
import io.privkey.keep.uniffi.Nip55RequestType
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    private fun intent(type: String, body: String) = Intent(context, Nip55Activity::class.java).apply {
        action = Intent.ACTION_VIEW
        data = Uri.parse("nostrsigner:$body")
        putExtra("type", type)
        putExtra("nip55_nonce", app.getCallerVerificationStore()!!.generateNonce(caller))
    }

    private fun shown(type: String, body: String): Nip55Request {
        lateinit var request: Nip55Request
        ActivityScenario.launchActivityForResult<Nip55Activity>(intent(type, body)).use { scenario ->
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
    fun aRequestAnsweredOnScreenIsNotNotifiedAndAnotherIs() {
        val nip04 = "q2hlbGxv+/8=?iv=AAECAwQFBgcICQoLDA0ODw=="
        app.unansweredRequests.needsApproval(caller, Nip55RequestType.NIP04_DECRYPT, nip04)
        shown("nip04_decrypt", nip04)
        assertFalse("answered on screen", notified(UnansweredRequestNotifier.GRACE_MS + 3_000))

        app.unansweredRequests.needsApproval(caller, Nip55RequestType.NIP04_DECRYPT, "other")
        shown("nip04_decrypt", nip04)
        assertTrue("never opened", notified(UnansweredRequestNotifier.GRACE_MS + 6_000))
    }

    private fun notified(withinMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + withinMs
        while (System.currentTimeMillis() < deadline) {
            if (notifications.activeNotifications.any { it.tag == caller }) return true
            Thread.sleep(100)
        }
        return false
    }
}
