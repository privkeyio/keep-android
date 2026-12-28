package io.privkey.keep

import javax.crypto.Cipher
import kotlin.coroutines.cancellation.CancellationException

/** Whether a connect can succeed, so one the app offers does not prompt for a biometric only to fail. */
internal fun canConnectRelays(hasShare: Boolean, relays: List<String>): Boolean =
    hasShare && relays.isNotEmpty()

/**
 * A connect the user asked for: unlock the share with a biometric, then build the node with it.
 * Building the node loads the share, so there is no connecting without the unlocked cipher.
 * Every failure reaches [onError]. A cancelled prompt is not one, and ends quietly.
 */
internal suspend fun connectWithBiometric(
    getCipher: suspend () -> Cipher?,
    cipherUnavailableMessage: String,
    authenticate: (Cipher, (Cipher?) -> Unit) -> Unit,
    connect: (Cipher, (Boolean, String?) -> Unit) -> Unit,
    onError: (String) -> Unit
) {
    val cipher = try {
        getCipher()
    } catch (e: CancellationException) {
        throw e
    } catch (e: BiometricHelper.BiometricNotReadyException) {
        onError(e.message ?: cipherUnavailableMessage)
        return
    }
    if (cipher == null) {
        onError(cipherUnavailableMessage)
        return
    }
    authenticate(cipher) { authedCipher ->
        if (authedCipher != null) {
            connect(authedCipher) { _, error -> error?.let(onError) }
        }
    }
}
