package io.privkey.keep.nip46

import io.privkey.keep.uniffi.BunkerClientState
import io.privkey.keep.uniffi.BunkerStatus
import io.privkey.keep.uniffi.ConnectAuthorization
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Coverage for [isNewPairing], the security-critical decision
 * on whether a completed NIP-46 connect lets a new client past the request gate.
 * Only explicit-consent reasons do; an auto-approved connect must not, so a
 * future core that fires on_connect without a secret/prompt cannot silently grant
 * a client standing authorization, and neither must a client coming back on its grant.
 */
class IsNewPairingTest {

    @Test
    fun secretMatchedIsAPairing() {
        assertTrue(isNewPairing(ConnectAuthorization.SECRET_MATCHED))
    }

    @Test
    fun userApprovedIsAPairing() {
        assertTrue(isNewPairing(ConnectAuthorization.USER_APPROVED))
    }

    @Test
    fun autoApprovedIsNotAPairing() {
        assertFalse(isNewPairing(ConnectAuthorization.AUTO_APPROVED))
    }

    @Test
    fun onlyARunningBunkerSaysAClientMayNeedToPairAgain() {
        assertTrue(mayNeedToPairAgain(BunkerStatus.RUNNING, BunkerClientState.LISTED_NOT_LIVE))
        assertFalse(mayNeedToPairAgain(BunkerStatus.RUNNING, BunkerClientState.LIVE))
        (BunkerStatus.entries - BunkerStatus.RUNNING).forEach {
            assertFalse(mayNeedToPairAgain(it, BunkerClientState.LISTED_NOT_LIVE))
        }
    }

    @Test
    fun aPairedClientIsLetIn() {
        val cache = mutableSetOf("other")
        assertTrue(admitPaired("client", cache) { false })
        assertEquals(setOf("other", "client"), cache)
    }

    @Test
    fun aClientRevokedBeforeItsConnectIsReportedIsNotLetIn() {
        val cache = mutableSetOf("other")
        assertFalse(admitPaired("client", cache) { true })
        assertEquals(setOf("other"), cache)
    }

    // The revoke emptied the cache before the client was added to it.
    @Test
    fun aRevokeThatLandsWhileTheClientIsAddedTakesItOut() {
        val cache = mutableSetOf("other")
        assertFalse(admitPaired("client", cache) { "client" in cache })
        assertEquals(setOf("other"), cache)
    }

    @Test
    fun readmittedIsNotAPairing() {
        assertFalse(isNewPairing(ConnectAuthorization.READMITTED))
    }
}
