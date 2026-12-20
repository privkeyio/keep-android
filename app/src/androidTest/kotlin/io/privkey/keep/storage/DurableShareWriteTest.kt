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
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore

// A commit() that returned true can still be rolled back by a power loss until the
// directory holding the prefs file is synced, so every share and metadata write syncs it
// before it reports success.
@RunWith(AndroidJUnit4::class)
class DurableShareWriteTest {

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val stores = mutableListOf<AndroidKeystoreStorage>()

    private fun storage(sync: ((File) -> Unit)? = null) =
        (if (sync == null) {
            AndroidKeystoreStorage(context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX)
        } else {
            AndroidKeystoreStorage(
                context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX, syncPrefsDirectory = sync
            )
        }).also { stores += it }

    @After
    fun teardown() {
        stores.forEach { context.deleteSharedPreferences(it.sharePrefsNameFor(KEY)) }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList().filter { it.startsWith(ALIAS) }.forEach { keyStore.deleteEntry(it) }
    }

    @Test
    fun aMetadataWriteSyncsThePrefsDirectoryAfterItsFileIsWritten() {
        val synced = mutableListOf<File>()
        lateinit var store: AndroidKeystoreStorage
        store = storage { dir ->
            assertTrue(File(dir, "${store.sharePrefsNameFor(KEY)}.xml").exists())
            synced += dir
        }

        store.storeShareByKey(KEY, DATA, metadata())

        assertEquals(listOf(File(context.dataDir, "shared_prefs")), synced)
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
