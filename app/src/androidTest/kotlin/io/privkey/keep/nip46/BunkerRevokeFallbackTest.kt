package io.privkey.keep.nip46

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.nip55.FrostSignTestSupport.withCipher
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.SecureStorage
import io.privkey.keep.uniffi.ShareMetadataInfo
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore

/**
 * A revoke the core could not finish may not be saved by the core either, when its storage
 * fails, so the account's next start is told to revoke every client from a copy kept apart.
 */
@RunWith(AndroidJUnit4::class)
class BunkerRevokeFallbackTest {

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val markers = context.getSharedPreferences(BunkerService.BUNKER_MARKERS_PREFS, Context.MODE_PRIVATE)
    private lateinit var keystore: AndroidKeystoreStorage
    private lateinit var storage: FailingWrites
    private lateinit var mobile: KeepMobile
    private var savedMarks: Set<String>? = null

    private class FailingWrites(private val inner: AndroidKeystoreStorage) : SecureStorage by inner {
        @Volatile var failing = false

        override fun storeShareByKey(key: String, data: ByteArray, metadata: ShareMetadataInfo) {
            if (failing) throw KeepMobileException.StorageException("write refused by the test")
            inner.storeShareByKey(key, data, metadata)
        }

        override fun deleteShareByKey(key: String) {
            if (failing) throw KeepMobileException.StorageException("write refused by the test")
            inner.deleteShareByKey(key)
        }
    }

    @Before
    fun setup() {
        savedMarks = markers.getStringSet(BunkerService.KEY_REVOKE_ALL_ACCOUNTS, null)?.toSet()
        check(markers.edit().remove(BunkerService.KEY_REVOKE_ALL_ACCOUNTS).commit())
        keystore = AndroidKeystoreStorage(context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX)
        storage = FailingWrites(keystore)
        mobile = KeepMobile(storage)
        withCipher(keystore, "revoke-fallback", keystore.getCipherForEncryption()) { mobile.importNsec(TEST_NSEC.toByteArray(), "revoke-fallback") }
    }

    @After
    fun teardown() {
        mobile.destroy()
        val restore = markers.edit()
        savedMarks?.let { restore.putStringSet(BunkerService.KEY_REVOKE_ALL_ACCOUNTS, it) } ?: restore.remove(BunkerService.KEY_REVOKE_ALL_ACCOUNTS)
        check(restore.commit())
        File(context.dataDir, "shared_prefs").listFiles().orEmpty()
            .filter { it.name.endsWith("$SUFFIX.xml") }
            .forEach { context.deleteSharedPreferences(it.name.removeSuffix(".xml")) }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList().filter { it.startsWith(ALIAS) }.forEach { keyStore.deleteEntry(it) }
    }

    @Test
    fun aRevokeTheCoreCouldNotSaveIsOwedAtTheNextStart() = runBlocking {
        val account = requireNotNull(mobile.getBunkerConfig().account)
        storage.failing = true
        val failure = runCatching { BunkerService.revokeClients(context, mobile, account, listOf(CLIENT)) }.exceptionOrNull()
        storage.failing = false

        assertTrue("got $failure", failure is KeepMobileException)
        assertEquals(setOf(account.lowercase()), BunkerService.earlierRevokeAllAccounts(context))
    }

    @Test
    fun aRevokeThatLandsOwesNothing() = runBlocking {
        val account = requireNotNull(mobile.getBunkerConfig().account)
        BunkerService.revokeClients(context, mobile, account, listOf(CLIENT))
        assertTrue(BunkerService.earlierRevokeAllAccounts(context).isEmpty())
    }

    private companion object {
        // The NIP-19 test vector key: public, used only in this test's own storage.
        const val TEST_NSEC = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
        const val SUFFIX = "_revoke_fallback_test"
        const val ALIAS = "keep_frost_share$SUFFIX"
        val CLIENT = "cd".repeat(32)
    }
}
