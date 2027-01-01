package io.privkey.keep

import javax.crypto.Cipher
import javax.crypto.NullCipher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** A connect the user asked for says why it failed, and builds nothing without an unlocked cipher. */
class RelayConnectTest {

    private val errors = mutableListOf<String>()
    private val connected = mutableListOf<Cipher>()
    private val cipher: Cipher = NullCipher()

    @Test
    fun aFailedConnectReportsItsError() = runTest {
        run(connectError = "Connection failed")
        assertEquals(listOf("Connection failed"), errors)
    }

    @Test
    fun aSuccessfulConnectUsesTheUnlockedCipherAndReportsNothing() = runTest {
        run()
        assertEquals(listOf(cipher), connected)
        assertEquals(emptyList<String>(), errors)
    }

    @Test
    fun aCancelledPromptConnectsAndReportsNothing() = runTest {
        run(authed = null)
        assertEquals(emptyList<Cipher>(), connected)
        assertEquals(emptyList<String>(), errors)
    }

    @Test
    fun aMissingCipherIsReported() = runTest {
        run(getCipher = { null })
        assertEquals(emptyList<Cipher>(), connected)
        assertEquals(listOf(UNAVAILABLE), errors)
    }

    @Test
    fun aBiometricThatIsNotReadyIsReported() = runTest {
        run(getCipher = { throw BiometricHelper.BiometricNotReadyException("Not enrolled") })
        assertEquals(emptyList<Cipher>(), connected)
        assertEquals(listOf("Not enrolled"), errors)
    }

    @Test
    fun aConnectIsOfferedOnlyWithAShareAndRelays() {
        val relays = listOf("wss://relay.example.com")
        assertTrue(canConnectRelays(hasShare = true, relays = relays))
        assertFalse(canConnectRelays(hasShare = true, relays = emptyList()))
        assertFalse(canConnectRelays(hasShare = false, relays = relays))
    }

    private suspend fun run(
        getCipher: suspend () -> Cipher? = { cipher },
        authed: Cipher? = cipher,
        connectError: String? = null
    ) = connectWithBiometric(
        getCipher = getCipher,
        cipherUnavailableMessage = UNAVAILABLE,
        authenticate = { _, result -> result(authed) },
        connect = { used, result ->
            connected += used
            result(connectError == null, connectError)
        },
        onError = { errors += it }
    )

    private companion object {
        const val UNAVAILABLE = "Cipher unavailable"
    }
}
