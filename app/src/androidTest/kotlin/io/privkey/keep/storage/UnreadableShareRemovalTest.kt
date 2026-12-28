package io.privkey.keep.storage

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.AccountActions
import io.privkey.keep.LostShareDiscard
import io.privkey.keep.uniffi.BunkerDiscardRefusal
import io.privkey.keep.uniffi.RelayConfigInfo
import io.privkey.keep.uniffi.ShareMetadataInfo
import org.json.JSONArray
import org.json.JSONObject
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.QuarantineDiscard
import io.privkey.keep.uniffi.ShareProbe
import io.privkey.keep.uniffi.ShareRegistryRead
import io.privkey.keep.uniffi.ShareStoreStatus
import io.privkey.keep.uniffi.UnreadableShareRemoval
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import android.system.Os
import android.util.Base64
import javax.crypto.Cipher

@RunWith(AndroidJUnit4::class)
class UnreadableShareRemovalTest {

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private lateinit var storage: AndroidKeystoreStorage
    private lateinit var mobile: KeepMobile
    private val created = mutableSetOf<String>()
    private var nodeDrops = 0

    @Before
    fun setup() {
        storage = AndroidKeystoreStorage(context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX)
        mobile = KeepMobile(storage)
    }

    @After
    fun teardown() {
        scope.cancel()
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        created.forEach { group ->
            val _ = runCatching { mobile.deleteShareByKey(group) }
            storage.shareKeyAliases(group).forEach { keyStore.deleteEntry(it) }
            context.deleteSharedPreferences(storage.sharePrefsNameFor(group))
        }
        context.deleteSharedPreferences(MULTI_PREFS)
        keyStore.aliases().toList().filter { it.startsWith(ALIAS) }.forEach { keyStore.deleteEntry(it) }
    }

    private fun <T> withCipher(cipher: Cipher, block: () -> T): T {
        val requestId = "unreadable-removal-test-${System.nanoTime()}"
        storage.setPendingCipher(requestId, cipher)
        storage.setRequestIdContext(requestId)
        try {
            return block()
        } finally {
            storage.clearRequestIdContext()
            storage.clearPendingCipher(requestId)
        }
    }

    private fun import(export: String): String {
        val info = withCipher(storage.getCipherForEncryption()) { mobile.importShare(export, PASSPHRASE, "removal-test") }
        created += info.groupPubkey
        return info.groupPubkey
    }

    private fun share(): String =
        mobile.frostGenerate(2u.toUShort(), 2u.toUShort(), "removal-test", PASSPHRASE).shares.first().exportData

    private fun breakShare(group: String) {
        val prefsName = storage.sharePrefsNameFor(group)
        val raw = rawPrefs(context, prefsName)
        val before = raw.all.keys.toSet()
        KeystoreEncryptedPrefs.create(context, prefsName).edit().remove(GROUP_PUBKEY).commit()
        val groupName = (before - raw.all.keys.toSet()).single()
        raw.edit().putString(groupName, "not-a-stored-value").commit()
    }

    private fun actions() = AccountActions(
        keepMobile = mobile,
        storage = storage,
        coroutineScope = scope,
        appContext = context,
        onBiometricRequest = { _, _, cipher, onResult -> onResult(cipher) },
        onAccountSwitched = {},
        onShareActivated = {},
        onAccountDeleted = {},
        onLiveNodeDropped = { nodeDrops++ },
        onStateChanged = {},
    )

    private fun <T> await(start: ((T) -> Unit) -> Unit): T {
        val done = CompletableDeferred<T>()
        start { done.complete(it) }
        return runBlocking { withTimeout(60_000) { done.await() } }
    }

    private fun remove(group: String): UnreadableShareRemoval? =
        await { actions().removeUnreadableShare(group, null, it) }

    private fun restore(group: String): Boolean = await { actions().restoreQuarantinedShare(group, it) }

    private fun discardResult(group: String): LostShareDiscard = await { actions().discardLostShare(group, null, it) }

    private fun discard(group: String): QuarantineDiscard? = (discardResult(group) as? LostShareDiscard.Finished)?.outcome

    private fun loseKeys(group: String) {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        storage.shareKeyAliases(group).forEach { keyStore.deleteEntry(it) }
    }

    private fun registered(): Int = (storage.readShareRegistry() as ShareRegistryRead.Readable).shares.size

    @Test
    fun aShareWhoseKeysAreGoneIsSetAsideRestoredAndDiscarded() {
        val export = share()
        val group = import(export)
        breakShare(group)
        loseKeys(group)
        assertEquals(ShareStoreStatus.SomeUnreadable(listOf(group)), mobile.shareStoreStatus())
        assertEquals(ShareProbe.Lost, storage.probeShareByKey(group))

        assertTrue(remove(group) is UnreadableShareRemoval.Removed)
        assertEquals(1, nodeDrops)
        assertEquals(ShareStoreStatus.Readable, mobile.shareStoreStatus())
        assertEquals(listOf(group), mobile.listQuarantinedShares())
        assertEquals(0, registered())
        assertTrue("a set-aside share is not written over", runCatching { import(export) }.isFailure)
        assertEquals(listOf(group), mobile.listQuarantinedShares())

        assertTrue(restore(group))
        assertEquals(emptyList<String>(), mobile.listQuarantinedShares())
        assertEquals(ShareStoreStatus.SomeUnreadable(listOf(group)), mobile.shareStoreStatus())

        assertTrue(remove(group) is UnreadableShareRemoval.Removed)
        assertTrue(discard(group) is QuarantineDiscard.Discarded)
        assertEquals("each set-aside and the discard drop the live node", 3, nodeDrops)
        assertEquals(emptyList<String>(), mobile.listQuarantinedShares())
        assertEquals(ShareStoreStatus.Readable, mobile.shareStoreStatus())
        assertEquals(group, import(export))
        assertEquals(1, registered())
    }

    // The only account's key is lost and set aside, so none is active. Bunker settings from
    // before accounts are still there, and the relay config that names their account will not
    // read, so the share's discard is held back. Once those settings are discarded for no
    // account it goes through, and the relay config is left as it was.
    @Test
    fun aDiscardHeldBackByOldBunkerSettingsGoesThroughOnceTheyAreDiscarded() {
        val group = import(share())
        mobile.saveRelayConfig(null, RelayConfigInfo(listOf(CUSTOM_RELAY), emptyList(), emptyList()))
        created += GLOBAL_RELAY_CONFIG
        breakShare(group)
        loseKeys(group)
        assertTrue(remove(group) is UnreadableShareRemoval.Removed)
        assertEquals(null, storage.getActiveShareKey())
        writeOldBunkerConfig()
        val relayPrefs = storage.sharePrefsNameFor(GLOBAL_RELAY_CONFIG)
        val relayData = KeystoreEncryptedPrefs.create(context, relayPrefs).getString(SHARE_DATA, null)!!
        corruptExistingValue(context, relayPrefs, SHARE_DATA) { it.putString(SHARE_DATA, relayData) }
        val relaysStored = rawPrefs(context, relayPrefs).all
        mobile = KeepMobile(storage)

        assertEquals(LostShareDiscard.BlockedByOldBunkerSettings, discardResult(group))
        assertEquals(LostShareDiscard.BlockedByOldBunkerSettings, discardResult(group))
        assertEquals("a blocked discard keeps the share set aside", listOf(group), mobile.listQuarantinedShares())

        val actions = actions()
        var unlocked: String? = null
        val discarded = runBlocking {
            actions.authorizeAndDiscardOldBunkerSettings { expected -> unlocked = expected; true to null }
        }
        assertEquals("the prompt unlocks the one share set aside", group, unlocked)
        assertTrue(discarded!!.isSuccess)
        assertTrue("the old settings are gone", rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all.isEmpty())

        assertTrue(discard(group) is QuarantineDiscard.Discarded)
        assertEquals(emptyList<String>(), mobile.listQuarantinedShares())
        assertEquals("the relay config is not touched", relaysStored, rawPrefs(context, relayPrefs).all)
    }

    // With two lost shares set aside and nothing held, either may own the old bunker settings,
    // so the core refuses to discard them for no account. Nothing is deleted, and the lost
    // share's discard stays held back.
    @Test
    fun oldBunkerSettingsAreKeptWhileAnotherSetAsideShareMayOwnThem() {
        val group = import(share())
        val other = import(share())
        mobile.saveRelayConfig(null, RelayConfigInfo(listOf(CUSTOM_RELAY), emptyList(), emptyList()))
        created += GLOBAL_RELAY_CONFIG
        for (g in listOf(group, other)) {
            breakShare(g)
            loseKeys(g)
            assertTrue(remove(g) is UnreadableShareRemoval.Removed)
        }
        assertEquals(null, storage.getActiveShareKey())
        writeOldBunkerConfig()
        val relayPrefs = storage.sharePrefsNameFor(GLOBAL_RELAY_CONFIG)
        val relayData = KeystoreEncryptedPrefs.create(context, relayPrefs).getString(SHARE_DATA, null)!!
        corruptExistingValue(context, relayPrefs, SHARE_DATA) { it.putString(SHARE_DATA, relayData) }
        mobile = KeepMobile(storage)
        val oldSettings = rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all

        assertEquals(LostShareDiscard.BlockedByOldBunkerSettings, discardResult(group))
        assertEquals(BunkerDiscardRefusal.OTHER_SHARE_SET_ASIDE, refusalOfDiscardForNoAccount())
        assertEquals("the core names no share it would not probe", null, runBlocking { actions().oldSettingsProbeTarget() })

        assertEquals("the old settings are kept", oldSettings, rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all)
        assertEquals(LostShareDiscard.BlockedByOldBunkerSettings, discardResult(group))
        assertEquals(setOf(group, other), mobile.listQuarantinedShares().toSet())
    }

    // The only share set aside still loads, so the old bunker settings may be its own. The
    // core refuses to discard them until it is restored, and nothing is deleted.
    @Test
    fun oldBunkerSettingsAreKeptWhileTheSetAsideShareStillLoads() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        assertTrue(storage.probeShareByKey(group) is ShareProbe.Loads)
        writeOldBunkerConfigWithUnreadableRelays()
        mobile = KeepMobile(storage)
        val oldSettings = rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all

        assertEquals(BunkerDiscardRefusal.RESTORE_SET_ASIDE_FIRST, refusalOfDiscardForNoAccount(group))
        assertEquals("the old settings are kept", oldSettings, rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all)
        assertEquals(listOf(group), mobile.listQuarantinedShares())
    }

    // The app names the set-aside share it unlocked, but the one set aside is another, as when
    // the list changed while the owner confirmed. The core refuses before any probe, so a
    // cipher unlocked for the wrong share is never used, and the old settings are kept.
    @Test
    fun oldBunkerSettingsAreKeptWhenTheSetAsideShareIsNotTheOneNamed() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        writeOldBunkerConfigWithUnreadableRelays()
        mobile = KeepMobile(storage)
        val oldSettings = rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all
        val another = "ab".repeat(32)
        assertTrue(another != group)

        assertEquals(BunkerDiscardRefusal.SET_ASIDE_SHARE_CHANGED, refusalOfDiscardForNoAccount(another))
        assertEquals("the old settings are kept", oldSettings, rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all)
        assertEquals(listOf(group), mobile.listQuarantinedShares())
    }

    // The app saw nothing set aside, but a share was set aside by the time of the discard, so
    // the prompt unlocked no key for it. The core refuses before any probe.
    @Test
    fun oldBunkerSettingsAreKeptWhenAShareWasSetAsideAfterTheAppLooked() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        writeOldBunkerConfigWithUnreadableRelays()
        mobile = KeepMobile(storage)
        val oldSettings = rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all
        assertEquals("the core names the share it would probe", group, runBlocking { actions().oldSettingsProbeTarget() })

        assertEquals(BunkerDiscardRefusal.SET_ASIDE_SHARE_CHANGED, refusalOfDiscardForNoAccount(null))
        assertEquals("the old settings are kept", oldSettings, rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all)
        assertEquals(listOf(group), mobile.listQuarantinedShares())
    }

    // The owner confirmed the discard for the one share set aside, with no account active, and
    // an account was selected before it ran. The confirmation does not cover that account, so
    // the core refuses and the app asks again.
    @Test
    fun oldBunkerSettingsAreKeptWhenAnAccountIsSelectedAfterTheAppLooked() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        writeOldBunkerConfigWithUnreadableRelays()
        mobile = KeepMobile(storage)
        assertEquals("the core names the share it would probe", group, runBlocking { actions().oldSettingsProbeTarget() })

        val selected = import(share())
        storage.setActiveShareKey(selected)
        assertEquals("a retry asks no share unlock", null, runBlocking { actions().oldSettingsProbeTarget() })
        val oldSettings = rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all

        assertEquals(BunkerDiscardRefusal.SET_ASIDE_SHARE_CHANGED, refusalOfDiscardForNoAccount(group))
        assertEquals("the old settings are kept", oldSettings, rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all)
        assertEquals(listOf(group), mobile.listQuarantinedShares())
    }

    // The set-aside list cannot be read, so which share the discard would probe cannot be told.
    // The discard fails with the fault and the owner is not asked to unlock anything.
    @Test
    fun aSetAsideListThatCannotBeReadFailsTheDiscardWithoutAPrompt() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        writeOldBunkerConfigWithUnreadableRelays()
        corruptExistingValue(context, MULTI_PREFS, "quarantined_share_keys") {
            it.putStringSet("quarantined_share_keys", setOf(group))
        }
        mobile = KeepMobile(storage)
        val oldSettings = rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all

        var asked = false
        val discarded = runBlocking { actions().authorizeAndDiscardOldBunkerSettings { asked = true; true to null } }
        assertFalse("no prompt without a probe target", asked)
        assertTrue(discarded!!.exceptionOrNull() is KeepMobileException.StorageException)
        assertEquals("the old settings are kept", oldSettings, rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all)
    }

    // The only share set aside cannot be checked, as when its file's own key will not
    // open it, so whether it owns the old bunker settings cannot be told. They are kept.
    @Test
    fun oldBunkerSettingsAreKeptWhileTheSetAsideShareCannotBeChecked() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        val fileKey = "keep_prefs_${storage.sharePrefsNameFor(group)}"
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(fileKey)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(KeyGenParameterSpec.Builder(fileKey, KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA256).build())
        }.generateKeyPair()
        assertEquals(ShareProbe.Unknown, storage.probeShareByKey(group))
        writeOldBunkerConfigWithUnreadableRelays()
        mobile = KeepMobile(storage)
        val oldSettings = rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all

        assertEquals(BunkerDiscardRefusal.SET_ASIDE_SHARE_UNCHECKED, refusalOfDiscardForNoAccount(group))
        assertEquals("the old settings are kept", oldSettings, rawPrefs(context, storage.sharePrefsNameFor(OLD_BUNKER_CONFIG)).all)
        assertEquals(listOf(group), mobile.listQuarantinedShares())
    }

    // Old bunker settings whose account cannot be told, as the global relay config that
    // would name it does not read, so a discard that is not refused deletes them.
    private fun writeOldBunkerConfigWithUnreadableRelays() {
        mobile.saveRelayConfig(null, RelayConfigInfo(listOf(CUSTOM_RELAY), emptyList(), emptyList()))
        created += GLOBAL_RELAY_CONFIG
        writeOldBunkerConfig()
        val relayPrefs = storage.sharePrefsNameFor(GLOBAL_RELAY_CONFIG)
        val relayData = KeystoreEncryptedPrefs.create(context, relayPrefs).getString(SHARE_DATA, null)!!
        corruptExistingValue(context, relayPrefs, SHARE_DATA) { it.putString(SHARE_DATA, relayData) }
    }

    private fun refusalOfDiscardForNoAccount(expectedSetAside: String? = null): BunkerDiscardRefusal? {
        val error = runCatching { runBlocking { actions().discardOldBunkerSettings(null, null, expectedSetAside) } }.exceptionOrNull()
        return (error as? KeepMobileException.BunkerDiscardRefused)?.reason
            ?: throw AssertionError("expected a typed refusal, got $error")
    }

    private fun writeOldBunkerConfig() {
        val json = JSONObject().put("enabled", true).put("authorized_clients", JSONArray(listOf("ab".repeat(32))))
        storage.storeShareByKey(OLD_BUNKER_CONFIG, json.toString().toByteArray(), ShareMetadataInfo("bunker_config", 0u, 0u, 0u, ByteArray(0), false))
        created += OLD_BUNKER_CONFIG
    }

    @Test
    fun aShareWhoseCiphertextFailsItsTagIsSetAside() {
        val group = import(share())
        val prefs = KeystoreEncryptedPrefs.create(context, storage.sharePrefsNameFor(group))
        assertTrue(prefs.edit().putString(SHARE_DATA, Base64.encodeToString(ByteArray(64) { 7 }, Base64.NO_WRAP)).commit())
        breakShare(group)
        assertEquals(ShareProbe.Lost, storage.probeShareByKey(group))

        assertTrue(remove(group) is UnreadableShareRemoval.Removed)
        assertEquals(listOf(group), mobile.listQuarantinedShares())
    }

    @Test
    fun aListedUnreadableShareWhoseSecretLoadsIsKept() {
        val group = import(share())
        breakShare(group)
        assertEquals(ShareStoreStatus.SomeUnreadable(listOf(group)), mobile.shareStoreStatus())
        assertTrue(storage.probeShareByKey(group) is ShareProbe.Loads)

        assertEquals(UnreadableShareRemoval.Recoverable, remove(group))
        assertEquals(ShareStoreStatus.SomeUnreadable(listOf(group)), mobile.shareStoreStatus())
        assertEquals(0, nodeDrops)
        assertEquals(emptyList<String>(), mobile.listQuarantinedShares())
    }

    @Test
    fun aShareThatReadsIsNotSetAside() {
        val group = import(share())

        assertEquals(UnreadableShareRemoval.Readable, remove(group))

        assertEquals(1, registered())
        assertEquals(0, nodeDrops)
        assertEquals(ShareStoreStatus.Readable, mobile.shareStoreStatus())
    }

    // The share file's own key no longer loads, so its ciphertext cannot be read and
    // whether the secret is lost cannot be told. It stays listed.
    @Test
    fun aShareWhoseFileWillNotOpenIsKeptUnverified() {
        val group = import(share())
        val fileKey = "keep_prefs_${storage.sharePrefsNameFor(group)}"
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(fileKey)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(KeyGenParameterSpec.Builder(fileKey, KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA256).build())
        }.generateKeyPair()
        assertEquals(ShareStoreStatus.SomeUnreadable(listOf(group)), mobile.shareStoreStatus())

        assertEquals(UnreadableShareRemoval.Unverified, remove(group))
        assertEquals(ShareStoreStatus.SomeUnreadable(listOf(group)), mobile.shareStoreStatus())
        assertEquals(emptyList<String>(), mobile.listQuarantinedShares())
    }

    @Test
    fun aSetAsideShareThatLoadsIsNotDiscarded() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        assertEquals(listOf(group), mobile.listQuarantinedShares())

        assertEquals(QuarantineDiscard.Readable, discard(group))
        assertEquals(0, nodeDrops)
        assertEquals(listOf(group), mobile.listQuarantinedShares())
        assertTrue(storage.probeShareByKey(group) is ShareProbe.Loads)

        assertTrue(restore(group))
        assertEquals(1, registered())
        assertEquals(ShareStoreStatus.Readable, mobile.shareStoreStatus())
    }

    // Whether a set-aside share whose file will not open is lost cannot be told, so the
    // discard keeps it, leaves the node alone and reports that.
    @Test
    fun aSetAsideShareThatCannotBeCheckedIsNotDiscarded() {
        val group = import(share())
        val fileKey = "keep_prefs_${storage.sharePrefsNameFor(group)}"
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(fileKey)
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").apply {
            initialize(KeyGenParameterSpec.Builder(fileKey, KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA256).build())
        }.generateKeyPair()
        storage.quarantineShareByKey(group)

        assertEquals(QuarantineDiscard.Unverified, discard(group))
        assertEquals(0, nodeDrops)
        assertEquals(listOf(group), mobile.listQuarantinedShares())
    }

    private fun setAsideWithEmptiedRecord(): String {
        val group = import(share())
        storage.quarantineShareByKey(group)
        assertTrue(rawPrefs(context, storage.sharePrefsNameFor(group)).edit().clear().commit())
        return group
    }

    private fun recordFile(group: String) = File(context.dataDir, "shared_prefs/${storage.sharePrefsNameFor(group)}.xml")

    private fun assertKeptUnverified(group: String) {
        assertEquals(ShareProbe.Unknown, storage.probeShareByKey(group))
        assertEquals(QuarantineDiscard.Unverified, discard(group))
        assertEquals(0, nodeDrops)
        assertTrue(group in mobile.listQuarantinedShares())
    }

    // A discard that emptied the record but failed before deregistering it leaves the
    // share's key behind with nothing to open. A retry finishes the discard.
    @Test
    fun aSetAsideShareWhoseRecordWasEmptiedIsDiscarded() {
        val group = setAsideWithEmptiedRecord()
        assertEquals(ShareProbe.Lost, storage.probeShareByKey(group))

        assertTrue(discard(group) is QuarantineDiscard.Discarded)
        assertEquals(1, nodeDrops)
        assertEquals(emptyList<String>(), mobile.listQuarantinedShares())
        assertEquals(0, registered())
    }

    // An empty file is what a write leaves only with its backup beside it, and without
    // one it holds nothing.
    @Test
    fun aSetAsideShareWhoseRecordFileIsEmptyIsDiscarded() {
        val group = setAsideWithEmptiedRecord()
        recordFile(group).writeText("")
        assertEquals(ShareProbe.Lost, storage.probeShareByKey(group))

        assertTrue(discard(group) is QuarantineDiscard.Discarded)
        assertEquals(emptyList<String>(), mobile.listQuarantinedShares())
    }

    @Test
    fun aSetAsideShareWhoseRecordFileIsGoneIsDiscarded() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        assertTrue(context.deleteSharedPreferences(storage.sharePrefsNameFor(group)))
        assertEquals(ShareProbe.Lost, storage.probeShareByKey(group))

        assertTrue(discard(group) is QuarantineDiscard.Discarded)
        assertEquals(emptyList<String>(), mobile.listQuarantinedShares())
    }

    // The disk check reads a path it builds itself. Where SharedPreferences still holds
    // the record, as it would if that path were wrong, the share is not called empty.
    @Test
    fun aRecordSharedPreferencesStillHoldsIsNotCalledEmpty() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        assertTrue(recordFile(group).delete())

        assertTrue(storage.probeShareByKey(group) is ShareProbe.Loads)
        assertEquals(QuarantineDiscard.Readable, discard(group))
        assertEquals(listOf(group), mobile.listQuarantinedShares())
    }

    // A failure to look reads as a missing file through File.exists, which must not count.
    @Test
    fun aRecordThatCannotBeLookedForIsNotCalledEmpty() {
        val group = setAsideWithEmptiedRecord()
        assertTrue(recordFile(group).delete())
        val dir = recordFile(group).parentFile!!.path
        val mode = Os.stat(dir).st_mode and 0x1ff
        Os.chmod(dir, mode and 0x49.inv())
        try {
            assertEquals(ShareProbe.Unknown, storage.probeShareByKey(group))
        } finally {
            Os.chmod(dir, mode)
        }
    }

    @Test
    fun aSetAsideShareWithOnlyItsIvLeftIsNotDiscarded() {
        val group = import(share())
        storage.quarantineShareByKey(group)
        assertTrue(KeystoreEncryptedPrefs.create(context, storage.sharePrefsNameFor(group)).edit().remove(SHARE_DATA).commit())

        assertKeptUnverified(group)
    }

    // SharedPreferences reads a file it cannot parse as empty, so the probe has to read
    // the file itself before calling the record gone.
    @Test
    fun aSetAsideShareWhoseRecordFileWillNotParseIsNotDiscarded() {
        val unloadables = listOf(
            "<map><string name=",
            "<record><string name=\"k\">v</string></record>",
            "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>",
        )
        for (unloadable in unloadables) {
            val group = setAsideWithEmptiedRecord()
            recordFile(group).writeText(unloadable)

            // The discard asks for the share's cipher first, which opens the file.
            storage.cipherForShareProbe(group)
            assertKeptUnverified(group)
            assertEquals(unloadable, recordFile(group).readText())
        }
    }

    // A backup is the write SharedPreferences restores when it next loads the file, so
    // the empty file beside it says nothing about the record.
    @Test
    fun aRecordWithAPendingBackupIsNotCalledEmpty() {
        val group = setAsideWithEmptiedRecord()
        val backup = File(recordFile(group).path + ".bak")
        backup.writeText("<map><string name=\"k\">v</string></map>")

        try {
            assertEquals(ShareProbe.Unknown, storage.probeShareByKey(group))
        } finally {
            backup.delete()
        }
    }

    @Test
    fun discardingAShareThatIsNotSetAsideChangesNothing() {
        val group = import(share())

        assertEquals(QuarantineDiscard.NotSetAside, discard(group))
        assertEquals(1, registered())
        assertEquals(0, nodeDrops)
    }

    @Test
    fun theProbeAnswersUnknownForKeysThatAreNotShares() {
        assertEquals(ShareProbe.Unknown, storage.probeShareByKey(""))
    }

    private companion object {
        const val SUFFIX = "_unreadable_removal_test"
        const val ALIAS = "keep_frost_share$SUFFIX"
        const val MULTI_PREFS = "keep_multi_share_prefs$SUFFIX"
        const val GROUP_PUBKEY = "share_group_pubkey"
        const val SHARE_DATA = "share_data"
        const val PASSPHRASE = "unreadable-removal-test-passphrase"
        const val OLD_BUNKER_CONFIG = "__keep_bunker_config_v1"
        const val GLOBAL_RELAY_CONFIG = "__keep_relay_config_global"
        const val CUSTOM_RELAY = "wss://relay.example.com"
    }
}
