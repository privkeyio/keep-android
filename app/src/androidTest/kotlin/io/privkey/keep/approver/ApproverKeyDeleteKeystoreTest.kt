package io.privkey.keep.approver

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

// A test alias, not the approver's own, so a paired debug build keeps its key.
@RunWith(AndroidJUnit4::class)
class ApproverKeyDeleteKeystoreTest {

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    @After
    fun teardown() {
        keyStore().deleteEntry(ALIAS)
    }

    @Test
    fun theApproverKeyIsGoneOnceDeleteReportsIt() {
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .build()
            )
        }.generateKeyPair()
        assertTrue(keyStore().containsAlias(ALIAS))

        assertTrue(ApproverKey.deleteFrom(ALIAS, ::keyStore))
        assertFalse(keyStore().containsAlias(ALIAS))
    }

    @Test
    fun deletingWithNoKeyReportsItGone() {
        assertFalse(keyStore().containsAlias(ALIAS))
        assertTrue(ApproverKey.deleteFrom(ALIAS, ::keyStore))
    }

    private companion object {
        const val ALIAS = "keep_approver_p256_delete_test"
    }
}
