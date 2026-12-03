package io.privkey.keep.nip46

import android.content.Context
import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.nip55.FrostSignTestSupport.withCipher
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.storage.KeystoreEncryptedPrefs
import io.privkey.keep.uniffi.BunkerHandler
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.LegacyBunkerMarks
import io.privkey.keep.uniffi.LegacyMarkAdoption
import io.privkey.keep.uniffi.ShareMetadataInfo
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore

/**
 * The marks from before the bunker was per account are handed to the core, which applies them to
 * the account it moved the old bunker settings to, not to whichever account starts first, and
 * are dropped here once it holds them.
 */
@RunWith(AndroidJUnit4::class)
class LegacyBunkerMarksTest {

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val markers = context.getSharedPreferences(BunkerService.BUNKER_MARKERS_PREFS, Context.MODE_PRIVATE)
    private lateinit var storage: AndroidKeystoreStorage
    private lateinit var mobile: KeepMobile
    private var savedMarkers: Map<String, *> = emptyMap<String, Any>()
    private var savedDenylist: Set<String> = emptySet()

    @Before
    fun setup() {
        savedMarkers = markers.all.toMap()
        savedDenylist = Nip46ClientStore.getDenylist(context)
        storage = AndroidKeystoreStorage(context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX)
        mobile = KeepMobile(storage)
        check(markers.edit().putBoolean(BunkerService.KEY_REVOKE_ALL_ON_START, true).remove(BunkerService.KEY_ROTATED_FOR_EARLIER_REVOKES).commit())
        Nip46ClientStore.setDenylistForTest(context, setOf(REVOKED))
    }

    @After
    fun teardown() {
        BunkerService.resetRevokeAllMarkForTest()
        mobile.destroy()
        val restore = markers.edit().clear()
        savedMarkers.forEach { (k, v) -> if (v is Boolean) restore.putBoolean(k, v) else if (v is String) restore.putString(k, v) }
        @Suppress("UNCHECKED_CAST")
        savedMarkers.forEach { (k, v) -> if (v is Set<*>) restore.putStringSet(k, v as Set<String>) }
        restore.commit()
        Nip46ClientStore.setDenylistForTest(context, savedDenylist)
        File(context.dataDir, "shared_prefs").listFiles().orEmpty()
            .filter { it.name.endsWith("$SUFFIX.xml") }
            .forEach { context.deleteSharedPreferences(it.name.removeSuffix(".xml")) }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList().filter { it.startsWith(ALIAS) }.forEach { keyStore.deleteEntry(it) }
    }

    private fun import(nsec: String, name: String): String =
        withCipher(storage, name, storage.getCipherForEncryption()) { mobile.importNsec(nsec.toByteArray(), name) }.groupPubkey

    private fun activate(account: String) =
        withCipher(storage, "legacy-marks-activate", requireNotNull(storage.getCipherForShareDecryption(account))) {
            mobile.setActiveShare(account)
        }

    private fun storeLegacyConfig() {
        val json = JSONObject().put("enabled", true).put("authorized_clients", JSONArray(listOf(CLIENT)))
        storage.storeShareByKey(CONFIG_KEY, json.toString().toByteArray(), ShareMetadataInfo("bunker_config", 0u, 0u, 0u, ByteArray(0), false))
    }

    // Stored, then made undecryptable, so it is there but will not load.
    private fun storeUnloadable(key: String) {
        storage.storeShareByKey(key, "{}".toByteArray(), ShareMetadataInfo("bunker_config", 0u, 0u, 0u, ByteArray(0), false))
        val prefs = KeystoreEncryptedPrefs.create(context, storage.sharePrefsNameFor(key))
        check(prefs.edit().putString(SHARE_DATA, Base64.encodeToString(ByteArray(64) { 7 }, Base64.NO_WRAP)).commit())
    }

    private fun assertMarksDropped() {
        assertFalse(markers.contains(BunkerService.KEY_REVOKE_ALL_ON_START))
        assertTrue(markers.getBoolean(BunkerService.KEY_ROTATED_FOR_EARLIER_REVOKES, false))
        assertTrue(Nip46ClientStore.getDenylist(context).isEmpty())
    }

    private fun assertMarksKept() {
        assertTrue(markers.getBoolean(BunkerService.KEY_REVOKE_ALL_ON_START, false))
        assertFalse(markers.contains(BunkerService.KEY_ROTATED_FOR_EARLIER_REVOKES))
        assertEquals(setOf(REVOKED), Nip46ClientStore.getDenylist(context))
    }

    private fun adoptAgain(): LegacyMarkAdoption =
        BunkerHandler(mobile).use { it.adoptLegacyBunkerMarks(LegacyBunkerMarks(revokeAll = true, rotate = true)) }

    @Test
    fun theMarksGoToTheAccountTheOldSettingsMovedToWhicheverStarts() {
        storeLegacyConfig()
        val owner = import(OWNER_NSEC, "legacy-marks-owner")
        assertEquals("the old settings move to the only account", listOf(CLIENT), mobile.getBunkerConfig().authorizedClients)
        val other = import(OTHER_NSEC, "legacy-marks-other")
        activate(other)
        assertEquals(owner, BunkerHandler(mobile).use { it.legacyBunkerOwner() })

        BunkerService.adoptLegacyMarks(context, mobile)
        assertMarksDropped()
        assertNull(BunkerHandler(mobile).use { it.legacyBunkerOwner() })
        activate(owner)
        assertTrue("the owner's clients are revoked", mobile.getBunkerConfig().authorizedClients.isEmpty())
        // Marks a power loss brings back find nothing left to apply them to.
        assertEquals(LegacyMarkAdoption.NothingToApply, adoptAgain())
    }

    @Test
    fun theOwnersOwnStartIsRotated() {
        storeLegacyConfig()
        import(OWNER_NSEC, "legacy-marks-own")
        assertEquals(listOf(CLIENT), mobile.getBunkerConfig().authorizedClients)

        BunkerService.adoptLegacyMarks(context, mobile)
        assertTrue(mobile.getBunkerConfig().authorizedClients.isEmpty())
        assertMarksDropped()
    }

    // The old settings are there but will not decrypt, so they cannot move: the marks stay, and
    // the start fails rather than serve what the old settings held.
    @Test
    fun oldSettingsThatWillNotReadKeepTheMarks() {
        storeLegacyConfig()
        storeUnloadable(CONFIG_KEY)
        import(OWNER_NSEC, "legacy-marks-unreadable")

        assertThrows(KeepMobileException::class.java) { BunkerService.adoptLegacyMarks(context, mobile) }
        assertMarksKept()
    }

    // A plan the core stored that will not load keeps the marks, and the user's reset replaces
    // it with a revoke of every account, after which nothing is left to apply.
    @Test
    fun aPlanThatWillNotLoadKeepsTheMarksUntilTheUserResets() {
        import(OWNER_NSEC, "legacy-marks-plan")
        assertFalse(mobile.getBunkerConfig().enabled)
        storeUnloadable(PLAN_KEY)

        assertThrows(KeepMobileException.BunkerLegacyMarksUnreadable::class.java) { BunkerService.adoptLegacyMarks(context, mobile) }
        assertMarksKept()

        BunkerService.resetLegacyMarks(context, mobile)
        BunkerService.adoptLegacyMarks(context, mobile)
        assertMarksDropped()
        assertEquals(LegacyMarkAdoption.NothingToApply, adoptAgain())
    }

    @Test
    fun aResetWithNoPlanChangesNothing() {
        import(OWNER_NSEC, "legacy-marks-no-plan")
        BunkerService.resetLegacyMarks(context, mobile)
        assertMarksKept()
    }

    // A denylist that does not parse may have held revoked clients, so the rotation stays owed.
    @Test
    fun aDenylistThatWillNotParseStillOwesTheRotation() {
        assertTrue(Nip46ClientStore.hasEarlierRevokes(context))
        Nip46ClientStore.setRawDenylistForTest(context, "not json")
        assertTrue(Nip46ClientStore.hasEarlierRevokes(context))
        Nip46ClientStore.setDenylistForTest(context, emptySet())
        assertFalse(Nip46ClientStore.hasEarlierRevokes(context))
        Nip46ClientStore.clearDenylist(context)
        assertFalse(Nip46ClientStore.hasEarlierRevokes(context))
    }

    @Test
    fun withNoOldSettingsTheMarksGoUnapplied() {
        import(OWNER_NSEC, "legacy-marks-none")
        assertNull(BunkerHandler(mobile).use { it.legacyBunkerOwner() })

        BunkerService.adoptLegacyMarks(context, mobile)
        assertMarksDropped()
    }

    private companion object {
        const val SUFFIX = "_legacy_marks_test"
        const val ALIAS = "keep_frost_share$SUFFIX"
        const val CONFIG_KEY = "__keep_bunker_config_v1"
        const val SHARE_DATA = "share_data"
        const val PLAN_KEY = "__keep_bunker_legacy_marks_pending_v1"
        val CLIENT = "ab".repeat(32)
        val REVOKED = "cd".repeat(32)
        // The two NIP-19 test vector keys: public, used only in this test's own storage.
        const val OWNER_NSEC = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
        const val OTHER_NSEC = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99"
    }
}
