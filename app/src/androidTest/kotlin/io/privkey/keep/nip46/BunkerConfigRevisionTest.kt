package io.privkey.keep.nip46

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.nip55.FrostSignTestSupport.withCipher
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.uniffi.BunkerConfigInfo
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore

/**
 * The core can list a client outside the app's config lock, as a nostrconnect accept does,
 * so a save built on an older read must not drop it. A change is made only for the account
 * it was read for.
 */
@RunWith(AndroidJUnit4::class)
class BunkerConfigRevisionTest {

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var storage: AndroidKeystoreStorage
    private lateinit var mobile: KeepMobile

    @Before
    fun setup() {
        storage = AndroidKeystoreStorage(context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX)
        mobile = KeepMobile(storage)
        withCipher(storage, "bunker-revision-test", storage.getCipherForEncryption()) { mobile.importNsec(TEST_NSEC.toByteArray(), "bunker-revision-test") }
        mobile.saveBunkerConfig(BunkerConfigInfo(false, listOf(FIRST)))
    }

    @After
    fun teardown() {
        mobile.destroy()
        // Every file this storage wrote, the account and its per-account bunker record included.
        File(context.dataDir, "shared_prefs").listFiles().orEmpty()
            .filter { it.name.endsWith("$SUFFIX.xml") }
            .forEach { context.deleteSharedPreferences(it.name.removeSuffix(".xml")) }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList().filter { it.startsWith(ALIAS) }.forEach { keyStore.deleteEntry(it) }
    }

    @Test
    fun aSaveFromAnOlderReadIsRefused() {
        val read = mobile.getBunkerConfig()
        mobile.saveBunkerConfig(BunkerConfigInfo(false, listOf(FIRST, LISTED_SINCE)))
        assertThrows(KeepMobileException.BunkerConfigChanged::class.java) {
            mobile.saveBunkerConfig(read.copy(enabled = true))
        }
        assertEquals(listOf(FIRST, LISTED_SINCE), mobile.getBunkerConfig().authorizedClients)
    }

    // The core may have listed the client in a pairing that spent the link it was given.
    @Test
    fun aSaveWithNoReadBehindItCannotDropAClient() {
        assertThrows(KeepMobileException.BunkerConfigChanged::class.java) {
            mobile.saveBunkerConfig(BunkerConfigInfo(false, emptyList()))
        }
        assertEquals(listOf(FIRST), mobile.getBunkerConfig().authorizedClients)
    }

    @Test
    fun aToggleRacingAListingKeepsTheNewClient() = runBlocking {
        var runs = 0
        val saved = BunkerConfigStore.update(mobile, mobile.getBunkerConfig().account) { current ->
            if (runs++ == 0) mobile.saveBunkerConfig(BunkerConfigInfo(false, listOf(FIRST, LISTED_SINCE)))
            current.copy(enabled = true)
        }
        assertEquals("the toggle ran again on a fresh read", 2, runs)
        assertEquals(listOf(FIRST, LISTED_SINCE), saved.authorizedClients)
        val stored = mobile.getBunkerConfig()
        assertEquals(true, stored.enabled)
        assertEquals(listOf(FIRST, LISTED_SINCE), stored.authorizedClients)
    }

    @Test
    fun aListThatKeepsChangingGivesUp() = runBlocking {
        var runs = 0
        assertThrows(KeepMobileException.BunkerConfigChanged::class.java) {
            runBlocking {
                BunkerConfigStore.update(mobile, mobile.getBunkerConfig().account) { current ->
                    runs++
                    mobile.saveBunkerConfig(mobile.getBunkerConfig().copy(authorizedClients = listOf(FIRST, "%064x".format(runs + 10))))
                    current.copy(enabled = true)
                }
            }
        }
        assertEquals(3, runs)
        assertEquals(false, mobile.getBunkerConfig().enabled)
    }

    @Test
    fun aChangeForAnotherAccountIsRefusedAndChangesNothing() = runBlocking {
        val before = mobile.getBunkerConfig()
        var ran = false
        assertThrows(KeepMobileException.BunkerConfigChanged::class.java) {
            runBlocking { BunkerConfigStore.update(mobile, "ee".repeat(32)) { ran = true; it.copy(enabled = true) } }
        }
        assertThrows(KeepMobileException.BunkerConfigChanged::class.java) {
            runBlocking { BunkerConfigStore.update(mobile, null) { ran = true; it.copy(enabled = true) } }
        }
        assertEquals("the change is not even computed", false, ran)
        assertEquals(before.enabled, mobile.getBunkerConfig().enabled)
        assertEquals(before.authorizedClients, mobile.getBunkerConfig().authorizedClients)
    }

    private companion object {
        // The NIP-19 test vector key: public, used only in this test's own storage.
        const val TEST_NSEC = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
        const val SUFFIX = "_bunker_revision_test"
        const val ALIAS = "keep_frost_share$SUFFIX"
        val FIRST = "%064x".format(1)
        val LISTED_SINCE = "%064x".format(2)
    }
}
