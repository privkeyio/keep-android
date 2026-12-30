package io.privkey.keep.nip46

import android.content.Context
import android.util.Base64
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.AccountActions
import io.privkey.keep.nip55.FrostSignTestSupport.withCipher
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.storage.KeystoreEncryptedPrefs
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.BunkerStatus
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.ShareMetadataInfo
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.security.KeyStore

/**
 * Bunker settings saved before per-account state that will not decrypt hold the bunker back.
 * The bunker screen offers a retry and a discard, and the discard runs only once the owner
 * confirms it.
 */
@RunWith(AndroidJUnit4::class)
class BunkerLegacyRecordUnreadableTest {

    @get:Rule
    val compose = createComposeRule()

    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var storage: AndroidKeystoreStorage
    private lateinit var mobile: KeepMobile
    private lateinit var account: String

    @Before
    fun setup() {
        storage = AndroidKeystoreStorage(context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX)
        mobile = KeepMobile(storage)
        val json = JSONObject().put("enabled", true).put("authorized_clients", JSONArray(listOf(CLIENT)))
        storage.storeShareByKey(CONFIG_KEY, json.toString().toByteArray(), ShareMetadataInfo("bunker_config", 0u, 0u, 0u, ByteArray(0), false))
        // Ciphertext that fails its tag: stored, but it will not decrypt.
        val prefs = KeystoreEncryptedPrefs.create(context, storage.sharePrefsNameFor(CONFIG_KEY))
        check(prefs.edit().putString(SHARE_DATA, Base64.encodeToString(ByteArray(64) { 7 }, Base64.NO_WRAP)).commit())
        account = withCipher(storage, "bunker-legacy-test", storage.getCipherForEncryption()) {
            mobile.importNsec(TEST_NSEC.toByteArray(), "bunker-legacy-test")
        }.groupPubkey
    }

    @After
    fun teardown() {
        // Not destroyed here. The screen may still be reading its client list on another
        // thread, and a core object used after it is destroyed crashes the process.
        File(context.dataDir, "shared_prefs").listFiles().orEmpty()
            .filter { it.name.endsWith("$SUFFIX.xml") }
            .forEach { context.deleteSharedPreferences(it.name.removeSuffix(".xml")) }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList().filter { it.startsWith(ALIAS) }.forEach { keyStore.deleteEntry(it) }
    }

    @Test
    fun theDiscardRunsOnlyOnceTheOwnerConfirmsIt() {
        assertThrows(KeepMobileException.BunkerLegacyRecordUnreadable::class.java) { mobile.getBunkerConfig() }
        var allow = false
        var asked = 0
        compose.setContent {
            KeepAndroidTheme {
                BunkerScreen(
                    mobile, null, BunkerStatus.STOPPED,
                    onToggleBunker = { _, _ -> }, onDismiss = {},
                    discardOldSettings = {
                        val actions = actions()
                        actions.authorizeAndDiscardOldBunkerSettings { expected ->
                            assertEquals("with an account active no share is probed", null, expected)
                            asked++
                            allow to null
                        }
                    },
                )
            }
        }
        awaitText(UNREADABLE)

        compose.onNodeWithText("Try again").performClick()
        compose.waitForIdle()
        awaitText(UNREADABLE)

        compose.onNodeWithText("Discard old bunker settings").performClick()
        compose.onNodeWithText("Cancel").performClick()
        compose.waitForIdle()
        assertEquals("a cancelled dialog asks for nothing", 0, asked)

        compose.onNodeWithText("Discard old bunker settings").performClick()
        compose.onNode(hasText("Discard") and hasAnyAncestor(isDialog())).performClick()
        compose.waitUntil(10_000) { asked == 1 }
        compose.waitForIdle()
        assertThrows("a refused confirmation discards nothing", KeepMobileException.BunkerLegacyRecordUnreadable::class.java) { mobile.getBunkerConfig() }
        awaitText(UNREADABLE)

        allow = true
        compose.onNodeWithText("Discard old bunker settings").performClick()
        compose.onNode(hasText("Discard") and hasAnyAncestor(isDialog())).performClick()
        compose.waitUntil(10_000) { compose.onAllNodesWithText(UNREADABLE, substring = true).fetchSemanticsNodes().isEmpty() }
        assertEquals(2, asked)
        val config = mobile.getBunkerConfig()
        assertEquals(account, config.account)
        assertFalse("the discarded settings are not carried over", config.enabled)
        assertTrue(config.authorizedClients.isEmpty())
    }

    private fun actions() = AccountActions(
        keepMobile = mobile,
        storage = storage,
        coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default),
        appContext = context,
        onBiometricRequest = { _, _, cipher, onResult -> onResult(cipher) },
        onAccountSwitched = {},
        onShareActivated = {},
        onAccountDeleted = {},
        onLiveNodeDropped = {},
        onStateChanged = {},
    )

    private fun awaitText(text: String) =
        compose.waitUntil(10_000) { compose.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty() }

    private companion object {
        const val SUFFIX = "_bunker_legacy_test"
        const val ALIAS = "keep_frost_share$SUFFIX"
        const val CONFIG_KEY = "__keep_bunker_config_v1"
        const val SHARE_DATA = "share_data"
        val CLIENT = "ab".repeat(32)
        const val UNREADABLE = "Bunker settings saved by an earlier version of Keep cannot be read"
        // The NIP-19 test vector key: public, used only in this test's own storage.
        const val TEST_NSEC = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5"
    }
}
