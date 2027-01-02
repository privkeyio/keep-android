package io.privkey.keep.nip55

import androidx.biometric.BiometricPrompt
import io.privkey.keep.BiometricHelper.BiometricException
import org.junit.Assert.assertEquals
import org.junit.Test

/** Only a prompt the user closed or left goes unexplained. */
class AuthenticationErrorTest {

    private fun error(code: Int) = authenticationError(BiometricException(code, ""))

    @Test
    fun leavingThePromptIsNotAFault() =
        assertEquals(AUTHENTICATION_FAILED, error(BiometricPrompt.ERROR_CANCELED))

    @Test
    fun tooManyTriesAreALockout() {
        assertEquals("biometric_lockout", error(BiometricPrompt.ERROR_LOCKOUT))
        assertEquals("biometric_lockout", error(BiometricPrompt.ERROR_LOCKOUT_PERMANENT))
    }

    @Test
    fun aBrokenSensorIsExplained() {
        assertEquals("biometric_failed", error(BiometricPrompt.ERROR_HW_UNAVAILABLE))
        assertEquals("biometric_failed", error(BiometricPrompt.ERROR_TIMEOUT))
        assertEquals("biometric_failed", authenticationError(IllegalStateException()))
    }
}
