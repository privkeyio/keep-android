package io.privkey.keep

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.RelayConfigInfo
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore
import java.util.concurrent.CopyOnWriteArrayList

/**
 * A switch saves the outgoing account's relays from what the app last read. Before any read
 * there is nothing to save, and the stored relays must stay as they are.
 */
@RunWith(AndroidJUnit4::class)
class AccountSwitchRelaysTest {

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var storage: AndroidKeystoreStorage
    private lateinit var mobile: KeepMobile
    private val created = mutableListOf<String>()
    private val activeWhen = CopyOnWriteArrayList<Pair<String, String?>>()

    @Before
    fun setup() {
        storage = AndroidKeystoreStorage(context, requireUserAuth = false, keystoreAlias = ALIAS, prefsSuffix = SUFFIX)
        mobile = KeepMobile(storage)
        repeat(2) { importNewGroup(it) }
        storage.setActiveShareKey(created[0])
        mobile.saveRelayConfig(created[0], RelayConfigInfo(STORED, emptyList(), emptyList()))
    }

    @After
    fun teardown() {
        created.forEach { val _ = runCatching { mobile.deleteShareByKey(it) } }
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        keyStore.aliases().toList().filter { it.startsWith(ALIAS) }.forEach { keyStore.deleteEntry(it) }
    }

    @Test
    fun aSwitchBeforeTheRelaysWereReadKeepsTheStoredRelays() {
        switchTo(created[1], currentRelays = null)
        assertEquals(created[1], storage.getActiveShareKey())
        assertEquals(STORED, mobile.getRelayConfig(created[0]).frostRelays)
    }

    @Test
    fun aSwitchAfterTheRelaysWereReadSavesThem() {
        switchTo(created[1], currentRelays = EDITED)
        assertEquals(created[1], storage.getActiveShareKey())
        assertEquals(EDITED, mobile.getRelayConfig(created[0]).frostRelays)
    }

    @Test
    fun aSwitchClearsBeforeAndAfterTheKeyChanges() {
        switchTo(created[1], currentRelays = null)
        assertEquals(listOf("switched" to created[0], "activated" to created[1]), activeWhen.toList())
    }

    private fun switchTo(key: String, currentRelays: List<String>?) {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val dismissed = CompletableDeferred<Unit>()
        try {
            val actions = AccountActions(
                keepMobile = mobile,
                storage = storage,
                coroutineScope = scope,
                appContext = context,
                onBiometricRequest = { _, _, cipher, onResult -> onResult(cipher) },
                onAccountSwitched = { activeWhen += "switched" to storage.getActiveShareKey() },
                onShareActivated = { activeWhen += "activated" to storage.getActiveShareKey() },
                onAccountDeleted = {},
                onLiveNodeDropped = {},
                onStateChanged = {},
            )
            actions.setCurrentRelays(currentRelays)
            val account = storage.listAllShares().map { it.toAccountInfo() }.single { it.groupPubkeyHex == key }
            actions.switchAccount(account) { dismissed.complete(Unit) }
            runBlocking { withTimeout(60_000) { dismissed.await() } }
        } finally {
            scope.cancel()
        }
    }

    private fun importNewGroup(i: Int) {
        val export = mobile.frostGenerate(2u.toUShort(), 2u.toUShort(), "switch-$i", "switch-$i")
            .shares.first().exportData
        val requestId = "switch-relays-${System.nanoTime()}"
        storage.setPendingCipher(requestId, storage.getCipherForEncryption())
        storage.setRequestIdContext(requestId)
        try {
            created += mobile.importShare(export, "switch-$i", "switch-$i").groupPubkey
        } finally {
            storage.clearRequestIdContext()
            storage.clearPendingCipher(requestId)
        }
    }

    private companion object {
        const val SUFFIX = "_switch_relays_test"
        const val ALIAS = "keep_frost_share$SUFFIX"
        val STORED = listOf("wss://stored.example/")
        val EDITED = listOf("wss://edited.example/")
    }
}
