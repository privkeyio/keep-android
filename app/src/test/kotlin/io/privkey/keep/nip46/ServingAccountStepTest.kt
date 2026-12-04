package io.privkey.keep.nip46

import io.privkey.keep.nip46.BunkerService.Companion.ServingAccountStep
import io.privkey.keep.nip46.BunkerService.Companion.servingAccountStep
import io.privkey.keep.uniffi.BunkerConfigInfo
import org.junit.Assert.assertEquals
import org.junit.Test

class ServingAccountStepTest {

    private val served = "ab".repeat(32)
    private val other = "cd".repeat(32)

    private fun config(enabled: Boolean, account: String?) =
        BunkerConfigInfo(enabled = enabled, authorizedClients = emptyList(), account = account)

    @Test
    fun theServedAccountStillOnIsKept() {
        assertEquals(ServingAccountStep.Keep, servingAccountStep(config(true, served), served, attempt = 0))
        assertEquals(ServingAccountStep.Keep, servingAccountStep(config(true, served.uppercase()), served, attempt = 0))
    }

    @Test
    fun anotherAccountWithItsBunkerOnIsBoundTo() {
        assertEquals(ServingAccountStep.Rebind(other), servingAccountStep(config(true, other), served, attempt = 0))
    }

    @Test
    fun aBunkerTurnedOffStops() {
        assertEquals(ServingAccountStep.Stop, servingAccountStep(config(false, served), served, attempt = 0))
        assertEquals(ServingAccountStep.Stop, servingAccountStep(config(false, other), served, attempt = 0))
    }

    @Test
    fun noActiveAccountStops() {
        assertEquals(ServingAccountStep.Stop, servingAccountStep(config(true, null), served, attempt = 0))
    }

    // A config that will not read may be a passing fault, so it is not taken for a switch.
    @Test
    fun anUnreadableConfigIsRetriedThenFails() {
        assertEquals(ServingAccountStep.Retry, servingAccountStep(null, served, attempt = 0))
        assertEquals(ServingAccountStep.Retry, servingAccountStep(null, served, attempt = 4))
        assertEquals(ServingAccountStep.Fail, servingAccountStep(null, served, attempt = 5))
    }
}
