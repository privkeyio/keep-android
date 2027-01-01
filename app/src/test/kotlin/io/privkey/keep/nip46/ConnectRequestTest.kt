package io.privkey.keep.nip46

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The same answers as the core's parse_permission_string. */
class ConnectRequestTest {

    private fun granted(permissions: String) = connectRequest(permissions)?.granted
    private fun words(permissions: String) = connectRequest(permissions)?.words

    @Test
    fun `naming nothing is not a request for something`() {
        listOf(null, "", " , ,").forEach { assertNull(connectRequest(it)) }
    }

    @Test
    fun `every method the core grants is named`() {
        val all = "nip44v3_decrypt,nip44v3_encrypt,nip44_decrypt,nip44_encrypt,nip04_decrypt,nip04_encrypt,sign_event,get_public_key"
        assertEquals(all.split(',').toSet(), granted(all)?.toSet())
        assertNull(words(all))
    }

    @Test
    fun `the public key comes with anything`() {
        assertEquals(listOf("get_public_key", "nip04_encrypt"), granted("nip04_encrypt"))
        assertEquals(listOf("get_public_key"), granted("something_new"))
    }

    @Test
    fun `a named kind asks for signing and is told in the app's words`() {
        assertEquals(listOf("get_public_key", "sign_event"), granted("sign_event:1,sign_event:"))
        assertEquals("sign_event:1, sign_event:", words("sign_event:1,sign_event:"))
    }

    @Test
    fun `names are matched whole and as the core trims them`() {
        assertEquals(listOf("get_public_key", "nip44_decrypt"), granted("\u0085nip44_decrypt\u0085"))
        assertEquals(listOf("get_public_key", "nip44_decrypt"), granted("\u2003nip44_decrypt\n"))
        assertEquals(listOf("get_public_key"), granted("SIGN_EVENT,nip44_decrypt\u200B,xsign_event:1"))
    }
}
