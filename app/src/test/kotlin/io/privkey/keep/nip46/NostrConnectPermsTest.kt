package io.privkey.keep.nip46

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NostrConnectPermsTest {

    @Test
    fun getPublicKeyIsGrantedButNotOffered() {
        assertEquals(
            listOf("sign_event", "nip44_encrypt"),
            offeredNostrconnectMethods(listOf("get_public_key", "sign_event", "nip44_encrypt")),
        )
        assertEquals(emptyList<String>(), offeredNostrconnectMethods(listOf("get_public_key")))
        assertEquals("get_public_key", approvedNostrconnectPerms(offeredNostrconnectMethods(listOf("get_public_key")), emptySet()))
    }

    @Test
    fun aKeptSubsetIsGrantedWithGetPublicKey() {
        assertEquals(
            "get_public_key,sign_event",
            approvedNostrconnectPerms(listOf("sign_event", "nip44_encrypt"), setOf("sign_event"))
        )
    }

    // An approval naming nothing would be read as the default grant, so it always names get_public_key.
    @Test
    fun keepingNothingStillGrantsOnlyGetPublicKey() {
        assertEquals("get_public_key", approvedNostrconnectPerms(listOf("sign_event", "nip44_encrypt"), emptySet()))
        assertEquals("get_public_key", approvedNostrconnectPerms(emptyList(), emptySet()))
    }

    @Test
    fun grantedOrderFollowsTheOfferedList() {
        assertEquals(
            "get_public_key,sign_event,nip04_decrypt",
            approvedNostrconnectPerms(
                listOf("sign_event", "nip44_encrypt", "nip04_decrypt"),
                linkedSetOf("nip04_decrypt", "sign_event")
            )
        )
    }

    @Test
    fun aNameWithNothingVisibleIsUnknown() {
        assertNull(nostrconnectDisplayName(null))
        assertNull(nostrconnectDisplayName("   "))
        assertNull(nostrconnectDisplayName("\u3164\u3164"))
        assertNull(nostrconnectDisplayName("\u115F\u1160"))
        assertNull(nostrconnectDisplayName("\u0301\u0302"))
        assertNull(nostrconnectDisplayName("\u202E\u200B"))
        assertEquals("Damus", nostrconnectDisplayName(" Da\u202Emus "))
        assertEquals("7", nostrconnectDisplayName("7"))
    }

    // A revoke read under the config lock before the cache admits the client.
    @Test
    fun aRevokeBeforeTheAcceptDoesNotBlockIt() {
        val pk = "a".repeat(64)
        assertTrue(admitsNostrconnectClient(listOf(pk.uppercase()), pk, generation = 5, everyClientRevokedAt = 5, clientRevokedAt = 4))
    }

    @Test
    fun aRevokeAfterTheAcceptWins() {
        val pk = "a".repeat(64)
        assertFalse(admitsNostrconnectClient(emptyList(), pk, generation = 5, everyClientRevokedAt = 0, clientRevokedAt = null))
        assertFalse(admitsNostrconnectClient(listOf(pk), pk, generation = 5, everyClientRevokedAt = 0, clientRevokedAt = 6))
        assertFalse(admitsNostrconnectClient(listOf(pk), pk, generation = 5, everyClientRevokedAt = 6, clientRevokedAt = null))
    }

    @Test
    fun aRevokeOfAnotherClientDoesNotCount() {
        val pk = "a".repeat(64)
        assertTrue(admitsNostrconnectClient(listOf("b".repeat(64), pk), pk, generation = 5, everyClientRevokedAt = 0, clientRevokedAt = null))
    }
}
