package io.privkey.keep.approver

import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.cert.Certificate
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApproverKeyDeleteTest {

    private class FakeSpi(private val failDelete: Boolean, private val ignoreDelete: Boolean) : KeyStoreSpi() {
        val aliases = mutableSetOf("keep_approver_p256")

        override fun engineDeleteEntry(alias: String) {
            if (failDelete) throw KeyStoreException("refused")
            if (!ignoreDelete) aliases.remove(alias)
        }

        override fun engineContainsAlias(alias: String) = alias in aliases
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(aliases)
        override fun engineSize() = aliases.size
        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
        override fun engineGetKey(alias: String, password: CharArray?): Key? = null
        override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
        override fun engineGetCertificate(alias: String): Certificate? = null
        override fun engineGetCreationDate(alias: String): Date? = null
        override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<out Certificate>?) = Unit
        override fun engineSetKeyEntry(alias: String, key: ByteArray, chain: Array<out Certificate>?) = Unit
        override fun engineSetCertificateEntry(alias: String, cert: Certificate) = Unit
        override fun engineIsKeyEntry(alias: String) = alias in aliases
        override fun engineIsCertificateEntry(alias: String) = false
        override fun engineGetCertificateAlias(cert: Certificate): String? = null
        override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
    }

    private class FakeKeyStore(spi: KeyStoreSpi) : KeyStore(spi, null, "fake")

    private fun store(spi: FakeSpi): KeyStore = FakeKeyStore(spi).apply { load(null, null) }

    @Test
    fun aDeletedKeyIsReportedGone() {
        val spi = FakeSpi(failDelete = false, ignoreDelete = false)
        assertTrue(ApproverKey.deleteFrom { store(spi) })
        assertTrue(spi.aliases.isEmpty())
    }

    @Test
    fun aRefusedDeleteIsReported() {
        assertFalse(ApproverKey.deleteFrom { store(FakeSpi(failDelete = true, ignoreDelete = false)) })
    }

    @Test
    fun aKeyStillPresentAfterTheDeleteIsReported() {
        assertFalse(ApproverKey.deleteFrom { store(FakeSpi(failDelete = false, ignoreDelete = true)) })
    }

    @Test
    fun aKeystoreThatWillNotOpenIsReported() {
        assertFalse(ApproverKey.deleteFrom { throw KeyStoreException("unavailable") })
    }
}
