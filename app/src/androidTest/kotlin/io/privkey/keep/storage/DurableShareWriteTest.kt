package io.privkey.keep.storage

import android.content.Context
import android.system.ErrnoException
import android.system.OsConstants
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.ShareMetadataInfo
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore

// A commit() that returned true can still be rolled back by a power loss until the
// directory holding the prefs file is synced, so every write the storage commits syncs it
// before it reports success.
@RunWith(AndroidJUnit4::class)
class DurableShareWriteTest {

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun storage(sync: (File) -> Unit = ::fsyncDir) =
        AndroidKeystoreStorage(
            context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX, syncPrefsDirectory = sync
        )

    @After
    fun teardown() {
        val name = storage().sharePrefsNameFor(KEY)
        context.deleteSharedPreferences(name)
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            .deleteEntry(KeystoreEncryptedPrefs.keyAliasFor(name))
    }

    @Test
    fun aWriteSyncsThePrefsDirectoryOnceTheValueIsStored() {
        val seenAtSync = mutableListOf<ByteArray?>()
        val dirs = mutableSetOf<File>()
        lateinit var store: AndroidKeystoreStorage
        store = storage { dir ->
            dirs += dir
            seenAtSync += runCatching { store.loadShareByKey(KEY) }.getOrNull()
        }

        store.storeShareByKey(KEY, DATA, metadata())

        assertEquals(setOf(File(context.dataDir, "shared_prefs")), dirs)
        assertArrayEquals(DATA, seenAtSync.lastOrNull())
    }

    @Test
    fun aDeleteSyncsThePrefsDirectory() {
        var syncs = 0
        val store = storage { syncs++ }
        store.storeShareByKey(KEY, DATA, metadata())
        val before = syncs

        store.deleteShareByKey(KEY)

        assertTrue("no sync after the delete", syncs > before)
        assertFalse(runCatching { store.loadShareByKey(KEY) }.isSuccess)
    }

    @Test
    fun aFailedDirectorySyncFailsTheWrite() {
        val store = storage { throw ErrnoException("fsync", OsConstants.EIO) }

        val result = runCatching { store.storeShareByKey(KEY, DATA, metadata()) }

        assertTrue("got ${result.exceptionOrNull()}", result.exceptionOrNull() is KeepMobileException.StorageException)
    }

    @Test
    fun theRealDirectorySyncSucceedsAndTheWriteReadsBack() {
        val store = storage()

        store.storeShareByKey(KEY, DATA, metadata())

        assertArrayEquals(DATA, store.loadShareByKey(KEY))
    }

    private fun metadata() = ShareMetadataInfo(
        name = "durable",
        identifier = 1u,
        threshold = 1u,
        totalShares = 1u,
        groupPubkey = ByteArray(32),
        didBackup = false,
    )

    private companion object {
        const val ALIAS = "durable_share_write_test"
        const val SUFFIX = "_durable_write_test"
        const val KEY = "__keep_durable_write_test"
        val DATA = byteArrayOf(1, 2, 3, 4)
    }
}
