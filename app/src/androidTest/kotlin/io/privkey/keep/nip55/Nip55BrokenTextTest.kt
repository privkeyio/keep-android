package io.privkey.keep.nip55

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.uniffi.nip55SignableEventKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The core throws on half of a character, which on the approval screen would end the app and the
 * services in it. One test for each text an app can send, as the first to fail ends the run.
 */
@RunWith(AndroidJUnit4::class)
class Nip55BrokenTextTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val callers = (context.applicationContext as KeepMobileApp).getCallerVerificationStore()!!
    private val half = "\uD800"

    // The core cannot read this link, so the extras are used.
    private val noBody = "?type=other"

    private fun intent(type: String, body: String, extras: Map<String, String>) = Intent(context, Nip55Activity::class.java).apply {
        action = Intent.ACTION_VIEW
        data = Uri.parse("nostrsigner:$body")
        putExtra("type", type)
        putExtra("nip55_nonce", callers.generateNonce(InstrumentationRegistry.getInstrumentation().context.packageName))
        extras.forEach { (name, value) -> putExtra(name, value) }
    }

    private fun refused(type: String, body: String, vararg extras: Pair<String, String>) =
        ActivityScenario.launchActivityForResult<Nip55Activity>(intent(type, body, extras.toMap())).use {
            // Not the message for a locked app, a stopped signer or an unknown caller.
            assertEquals("Request failed", it.result.resultData?.getStringExtra("error"))
        }

    @Test fun pubkey() = refused("nip44_encrypt", "hi", "pubkey" to half)

    @Test fun id() = refused("nip44_encrypt", "hi", "id" to half)

    @Test fun permissions() = refused("get_public_key", "hi", "permissions" to half)

    @Test fun currentUser() = refused("nip44_encrypt", "hi", "current_user" to half)

    @Test fun returnType() = refused("nip44_encrypt", "hi", "returnType" to half)

    @Test fun compressionType() = refused("nip44_encrypt", "hi", "compressionType" to half)

    @Test fun callbackUrl() = refused("nip44_encrypt", "hi", "callbackUrl" to "https://example.com/$half")

    @Test fun data() = refused("nip44_encrypt", noBody, "data" to half)

    @Test fun event() = refused("sign_event", noBody, "data" to """{"kind":22242,"content":"$half","tags":[["relay","wss://a.example"]]}""")

    @Test fun link() = refused("nip44_encrypt", "hi $half")

    @Test fun scope() = refused("nip44v3_encrypt", "hi", "kind" to "1", "scope" to half)

    @Test
    fun nonce() {
        ActivityScenario.launchActivityForResult<Nip55Activity>(intent("nip44_encrypt", "hi", mapOf("nip55_nonce" to half))).close()
        assertEquals(CallerVerificationStore.NonceResult.Invalid, callers.consumeNonce(half))
    }

    // Escaped, it is valid text until the event is read, so the screen can open. It cannot be signed.
    @Test
    fun anEventWithAnEscapedHalf_isNoEventToTheCore() {
        val id = "ab".repeat(32)
        assertEquals(1u, nip55SignableEventKind("""{"kind":1,"content":"","tags":[["e","$id","wss://a.example"]]}"""))
        assertNull(nip55SignableEventKind("""{"kind":1,"content":"","tags":[["e","$id","\ud800"]]}"""))
    }
}
