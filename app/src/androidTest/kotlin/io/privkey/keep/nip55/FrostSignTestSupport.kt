package io.privkey.keep.nip55

import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.uniffi.KeepMobile
import org.junit.Assert.assertEquals
import org.junit.AssumptionViolatedException
import javax.crypto.Cipher

object FrostSignTestSupport {

    // Shares the app's own alias and prefs rather than an isolated sandbox, on purpose: a
    // share imported here is the one the app's storage then reads, and the alias created
    // here without auth is the one the app's storage reuses, which is how the
    // BunkerRevokeE2ETest harness gets a share key usable without a biometric (see
    // testharness/nip46probe/README.md). It and the app's storage exist side by side, so
    // both rely on key creation being serialized across instances (#638).
    fun noAuthStorage(): AndroidKeystoreStorage {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        return AndroidKeystoreStorage(context, requireUserAuth = false)
    }

    fun importShareNoAuth(
        mobile: KeepMobile,
        storage: AndroidKeystoreStorage,
        exportData: String,
        requestId: String,
    ) {
        val existing = mobile.getShareInfo()
        if (existing != null) {
            if (existing.groupPubkey == FrostSignFixture.EXPECTED_GROUP_PUBKEY) return
            throw AssumptionViolatedException(
                "Device holds an unexpected share (group=${existing.groupPubkey}); refusing to " +
                    "delete it. Manually clear the device before running this test."
            )
        }
        withCipher(storage, requestId, storage.getCipherForEncryption()) {
            mobile.importShare(exportData, FrostSignFixture.PASSPHRASE, "test")
        }
    }

    fun initializeWithDecryptContext(
        mobile: KeepMobile,
        storage: AndroidKeystoreStorage,
        requestId: String,
        relay: String = FrostSignFixture.RELAY,
    ) {
        withCipher(storage, requestId, requireNotNull(storage.getCipherForDecryption()) { "decryption cipher must not be null" }) {
            mobile.initialize(listOf(relay))
        }
    }

    /** Runs [block] with [cipher] staged as the keystore context the core reads for [requestId]. */
    fun <T> withCipher(storage: AndroidKeystoreStorage, requestId: String, cipher: Cipher, block: () -> T): T {
        storage.setPendingCipher(requestId, cipher)
        storage.setRequestIdContext(requestId)
        try {
            return block()
        } finally {
            storage.clearRequestIdContext()
            storage.clearPendingCipher(requestId)
        }
    }

    // Fails loudly when the device holds a share from a different group than the
    // committed fixture (e.g. left over from a prior run or another test), instead
    // of letting the round fail later as an opaque peer/timeout error.
    fun assertFixtureShareLoaded(mobile: KeepMobile): String {
        val groupPubkey = requireNotNull(mobile.getShareInfo()) { "ShareInfo must not be null" }.groupPubkey
        assertEquals(
            "Loaded share must match the committed fixture group pubkey",
            FrostSignFixture.EXPECTED_GROUP_PUBKEY,
            groupPubkey
        )
        return groupPubkey
    }
}
