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
 * The marks from before the bunker was per account go to the account the core moved the old
 * bunker settings to, not to whichever account starts first, and are dropped when there is no
 * such account.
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

    @Test
    fun theMarksWaitForTheAccountTheOldSettingsMovedTo() {
        val json = JSONObject().put("enabled", true).put("authorized_clients", JSONArray(listOf(CLIENT)))
        storage.storeShareByKey(CONFIG_KEY, json.toString().toByteArray(), ShareMetadataInfo("bunker_config", 0u, 0u, 0u, ByteArray(0), false))
        val owner = import(OWNER_NSEC, "legacy-marks-owner")
        assertEquals("the old settings move to the only account", listOf(CLIENT), mobile.getBunkerConfig().authorizedClients)
        val other = import(OTHER_NSEC, "legacy-marks-other")
        activate(other)
        assertEquals(owner, BunkerHandler(mobile).use { it.legacyBunkerOwner() })

        assertFalse(BunkerService.applyLegacyMarks(context, mobile, other, storage::heldAccountKeys))
        assertTrue("another account's start leaves the revoke-all mark", markers.getBoolean(BunkerService.KEY_REVOKE_ALL_ON_START, false))
        assertEquals(setOf(REVOKED), Nip46ClientStore.getDenylist(context))

        activate(owner)
        assertEquals(listOf(CLIENT), mobile.getBunkerConfig().authorizedClients)
        assertTrue("the owner's start rotates for the earlier revokes", BunkerService.applyLegacyMarks(context, mobile, owner, storage::heldAccountKeys))
        assertTrue("and revokes every client the old settings held", mobile.getBunkerConfig().authorizedClients.isEmpty())
        assertFalse(markers.contains(BunkerService.KEY_REVOKE_ALL_ON_START))
        assertTrue(markers.getBoolean(BunkerService.KEY_ROTATED_FOR_EARLIER_REVOKES, false))
        assertTrue(Nip46ClientStore.getDenylist(context).isEmpty())
        assertNull(BunkerHandler(mobile).use { it.legacyBunkerOwner() })
    }

    // The old settings are there but will not decrypt, so they cannot move: the marks stay, and
    // the start fails rather than serve what the old settings held.
    @Test
    fun oldSettingsThatWillNotReadKeepTheMarks() {
        val json = JSONObject().put("enabled", true).put("authorized_clients", JSONArray(listOf(CLIENT)))
        storage.storeShareByKey(CONFIG_KEY, json.toString().toByteArray(), ShareMetadataInfo("bunker_config", 0u, 0u, 0u, ByteArray(0), false))
        val prefs = KeystoreEncryptedPrefs.create(context, storage.sharePrefsNameFor(CONFIG_KEY))
        check(prefs.edit().putString(SHARE_DATA, Base64.encodeToString(ByteArray(64) { 7 }, Base64.NO_WRAP)).commit())
        val account = import(OWNER_NSEC, "legacy-marks-unreadable")

        assertThrows(KeepMobileException::class.java) { BunkerService.applyLegacyMarks(context, mobile, account, storage::heldAccountKeys) }
        assertTrue(markers.getBoolean(BunkerService.KEY_REVOKE_ALL_ON_START, false))
        assertFalse(markers.contains(BunkerService.KEY_ROTATED_FOR_EARLIER_REVOKES))
        assertEquals(setOf(REVOKED), Nip46ClientStore.getDenylist(context))
    }

    // The old settings moved, but the core lost to which account: every account the device
    // held, set-aside ones included, takes a revoke-all mark for its next start.
    @Test
    fun whenTheOwnerIsLostEveryAccountIsMarked() {
        val owner = import(OWNER_NSEC, "legacy-marks-lost-a")
        val other = import(OTHER_NSEC, "legacy-marks-lost-b")
        storage.storeShareByKey(OWNER_KEY, "not json".toByteArray(), ShareMetadataInfo("bunker_legacy_owner", 0u, 0u, 0u, ByteArray(0), false))
        assertThrows(KeepMobileException.BunkerLegacyOwnerUnreadable::class.java) { BunkerHandler(mobile).use { it.legacyBunkerOwner() } }
        check(markers.edit().remove(BunkerService.KEY_REVOKE_ALL_ACCOUNTS).commit())
        storage.quarantineShareByKey(owner)
        assertEquals("a set-aside share counts as held", setOf(other, owner), storage.heldAccountKeys())

        assertTrue(BunkerService.applyLegacyMarks(context, mobile, other, storage::heldAccountKeys))
        for (account in listOf(owner, other)) assertTrue(account, RevokeAllMark(markers).isSet(account))
        assertFalse(RevokeAllMark(markers).isSet(NOT_HELD))
        assertFalse(markers.contains(BunkerService.KEY_REVOKE_ALL_ON_START))
        assertTrue(Nip46ClientStore.getDenylist(context).isEmpty())
        assertThrows("the unreadable owner record stays", KeepMobileException.BunkerLegacyOwnerUnreadable::class.java) {
            BunkerHandler(mobile).use { it.legacyBunkerOwner() }
        }
        assertFalse("with the marks dropped there is nothing left to apply", BunkerService.applyLegacyMarks(context, mobile, other, storage::heldAccountKeys))

        // A power loss that rolls the marker file back to before the start brings the old mark
        // back and loses the per-account ones; the next start marks every account again.
        check(markers.edit().clear().putBoolean(BunkerService.KEY_REVOKE_ALL_ON_START, true).commit())
        assertTrue(BunkerService.applyLegacyMarks(context, mobile, other, storage::heldAccountKeys))
        for (account in listOf(owner, other)) assertTrue(account, RevokeAllMark(markers).isSet(account))
    }

    // A held list that cannot be read keeps everything for a later start.
    @Test
    fun whenTheOwnerIsLostAndTheAccountsCannotBeReadTheMarksStay() {
        val account = import(OWNER_NSEC, "legacy-marks-lost-unread")
        storage.storeShareByKey(OWNER_KEY, "not json".toByteArray(), ShareMetadataInfo("bunker_legacy_owner", 0u, 0u, 0u, ByteArray(0), false))

        assertThrows(IllegalStateException::class.java) {
            BunkerService.applyLegacyMarks(context, mobile, account) { throw IllegalStateException("registry unreadable") }
        }
        assertTrue(markers.getBoolean(BunkerService.KEY_REVOKE_ALL_ON_START, false))
        assertEquals(setOf(REVOKED), Nip46ClientStore.getDenylist(context))
        assertThrows(KeepMobileException.BunkerLegacyOwnerUnreadable::class.java) { BunkerHandler(mobile).use { it.legacyBunkerOwner() } }
    }

    @Test
    fun withNoOldSettingsTheMarksGoUnapplied() {
        val account = import(OWNER_NSEC, "legacy-marks-none")
        assertNull(BunkerHandler(mobile).use { it.legacyBunkerOwner() })

        assertFalse(BunkerService.applyLegacyMarks(context, mobile, account, storage::heldAccountKeys))
        assertFalse(markers.contains(BunkerService.KEY_REVOKE_ALL_ON_START))
        assertTrue(Nip46ClientStore.getDenylist(context).isEmpty())
    }

    private companion object {
        const val SUFFIX = "_legacy_marks_test"
        const val ALIAS = "keep_frost_share$SUFFIX"
        const val CONFIG_KEY = "__keep_bunker_config_v1"
        const val SHARE_DATA = "share_data"
        const val OWNER_KEY = "__keep_bunker_legacy_owner_v1"
        val NOT_HELD = "12".repeat(32)
        val CLIENT = "ab".repeat(32)
        val REVOKED = "cd".repeat(32)
        // The two NIP-19 test vector keys: public, used only in this test's own storage.
        const val OWNER_NSEC = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
        const val OTHER_NSEC = "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99"
    }
}
