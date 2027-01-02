package io.privkey.keep.nip55

import androidx.compose.ui.test.performClick
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.lifecycle.Lifecycle
import androidx.room.Room
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.R
import io.privkey.keep.storage.KeystoreEncryptedPrefs
import io.privkey.keep.storage.PrefRead
import io.privkey.keep.storage.corruptExistingValue
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.StorageRead
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Approvals saved under one account when the wipe on a switch to another one fails. */
@RunWith(AndroidJUnit4::class)
class ApprovalOwnerTest {

    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createEmptyComposeRule()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val app = context.applicationContext as KeepMobileApp
    private val caller = InstrumentationRegistry.getInstrumentation().context.packageName
    private val store = app.getPermissionStore() ?: error("permission store not initialized")
    private val callers = app.getCallerVerificationStore() ?: error("caller store not initialized")

    private val database = Nip55Database.getInstance(context)
    private val storeField = KeepMobileApp::class.java.getDeclaredField("permissionStore").apply { isAccessible = true }
    private val callersField = KeepMobileApp::class.java.getDeclaredField("callerVerificationStore").apply { isAccessible = true }
    private val wipeLock = KeepMobileApp::class.java.getDeclaredField("approvalWipeLock").apply { isAccessible = true }.get(app) as Mutex
    private val choiceField = KeepMobileApp::class.java.getDeclaredField("manualPolicyChoice").apply { isAccessible = true }
    private val originalChoice = choiceField.get(app)
    private val originalActiveAccount = AppSignPolicyOverrides.activeAccount
    private var active: String? = "account-a"

    // Whose approvals these are can still be read, but they cannot be deleted.
    private val brokenStore by lazy {
        PermissionStore(
            Room.inMemoryDatabaseBuilder(context, Nip55Database::class.java).build().apply {
                runBlocking { permissionDao().setOwner(Nip55ApprovalOwner(account = "account-a")) }
                openHelper.writableDatabase.execSQL("DROP TABLE nip55_permissions")
            }
        )
    }

    @Before
    fun setup() {
        runBlocking { database.permissionDao().deleteOwner() }
        AppSignPolicyOverrides.activeAccount = { active }
        assertTrue(usable())
        assertEquals("account-a", owner())
        saveApproval()
    }

    @After
    fun teardown() {
        storeField.set(app, store)
        callersField.set(app, callers)
        choiceField.set(app, originalChoice)
        context.deleteSharedPreferences(MARKERS)
        AppSignPolicyOverrides.activeAccount = originalActiveAccount
        runBlocking {
            store.revokeAllForApp(caller)
            database.permissionDao().deleteOwner()
        }
        callers.untrustPackage(caller)
    }

    private fun saveApproval() {
        runBlocking { store.grantPermission(caller, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER) }
        callers.trustPackage(caller, callers.getPackageSignatureHash(caller)!!)
    }

    private fun usable() = runBlocking { app.approvalsUsable() }

    private fun owner() = runBlocking { database.permissionDao().getOwner() }

    private fun saved() = runBlocking { store.getPermissionsForCaller(caller) }

    private fun isTrusted() = callers.verifyOrTrust(caller) is CallerVerificationStore.VerificationResult.Verified

    private fun awaitUsable() {
        val deadline = System.currentTimeMillis() + 10_000
        while (!usable()) {
            assertTrue("the wipe was not retried", System.currentTimeMillis() < deadline)
            Thread.sleep(50)
        }
    }

    /** Asks, and waits for the wipe that starts in the background to have failed too. */
    private fun refusedAndRetried(wiped: PermissionStore) {
        val before = wiped.revocationMark(caller)
        assertFalse("a wipe that fails must not hand the approvals over", usable())
        val deadline = System.currentTimeMillis() + 10_000
        // The mark moves while the lock is held, so the lock free after that is the retry done.
        while (wiped.revocationMark(caller) == before || wipeLock.isLocked) {
            assertTrue("the wipe was not retried", System.currentTimeMillis() < deadline)
            Thread.sleep(20)
        }
    }

    private fun switchWithAFailedWipe() {
        storeField.set(app, brokenStore)
        runBlocking { app.clearApprovals() }
        active = "account-b"
        runBlocking { app.clearApprovals() }
        refusedAndRetried(brokenStore)
        storeField.set(app, store)
        assertEquals("the failed wipe left the approval behind", 1, saved().size)
    }

    @Test
    fun approvalsLeftByAFailedWipeAreWipedBeforeTheNextAccountUsesThem() {
        switchWithAFailedWipe()
        assertFalse(usable())
        awaitUsable()
        assertEquals("account-b", owner())
        assertTrue(saved().isEmpty())
        assertFalse(isTrusted())
    }

    @Test
    fun theManualChoiceEndsWhenTheWipeSucceedsAndNotBefore() {
        val markers = context.getSharedPreferences(MARKERS, Context.MODE_PRIVATE)
        check(markers.edit().putString(ManualPolicyChoice.MARKER, ManualPolicyChoice.State.PENDING.name).commit())
        val choice = ManualPolicyChoice(markers) { StorageRead.Absent }
        choiceField.set(app, choice)
        switchWithAFailedWipe()
        assertEquals("an allow is still there to ask about", ManualPolicyChoice.State.PENDING, choice.state.value)
        assertFalse(usable())
        awaitUsable()
        assertEquals(ManualPolicyChoice.State.DONE, choice.state.value)
    }

    @Test
    fun trustThatCannotBeClearedStaysUnusableUnderTheNextAccount() {
        callersField.set(app, null)
        active = "account-b"
        runBlocking { app.clearApprovals() }
        assertTrue(saved().isEmpty())
        assertEquals("account-a", owner())
        refusedAndRetried(store)
        assertTrue("the failed clear left the trust behind", isTrusted())

        callersField.set(app, callers)
        assertFalse(usable())
        awaitUsable()
        assertFalse(isTrusted())
    }

    @Test
    fun aWipeThatClearsNothingStillStopsALateApproval() {
        val approvedAt = store.revocationMark(caller)
        callersField.set(app, null)
        storeField.set(app, brokenStore)
        val brokenMark = brokenStore.revocationMark(caller)
        runBlocking { app.clearApprovals() }
        assertNotEquals("the wipe must mark even when nothing can be deleted", brokenMark, brokenStore.revocationMark(caller))
        storeField.set(app, store)
        runBlocking { app.clearApprovals() }
        assertNotEquals("the wipe must mark even when trust cannot be cleared", approvedAt, store.revocationMark(caller))
    }

    @Test
    fun aSwitchThatWipesHandsOverToTheNewAccount() {
        runBlocking { app.clearApprovals() }
        assertEquals("not the new account's until the wipe after activation", "account-a", owner())
        assertTrue(saved().isEmpty())
        assertFalse(isTrusted())
        active = "account-b"
        runBlocking { app.clearApprovals() }
        assertEquals("account-b", owner())
        assertTrue(usable())
    }

    @Test
    fun anAccountThatCannotBeReadRefusesWithoutWiping() {
        active = null
        assertFalse(usable())
        Thread.sleep(500)
        active = "account-a"
        assertTrue(usable())
        assertEquals(1, saved().size)
        assertTrue(isTrusted())
    }

    @Test
    fun anAccountThatCannotBeReadIsNotTakenForNoAccount() {
        val prefs = KeystoreEncryptedPrefs.create(context, ACCOUNTS)
        assertEquals("needs an install with no account", PrefRead.Absent, prefs.readString(POINTER))
        runBlocking { database.permissionDao().deleteOwner() }
        active = null
        assertTrue(usable())
        try {
            assertTrue(prefs.edit().putString(POINTER, "account-a").commit())
            corruptExistingValue(context, ACCOUNTS, POINTER) { it.putString(POINTER, "account-a") }
            assertFalse(usable())
            assertNull(owner())
        } finally {
            prefs.edit().remove(POINTER).commit()
        }
        assertEquals(1, saved().size)
    }

    @Test
    fun anOwnerThatCannotBeReadRefusesWithoutWiping() {
        val unreadable = Room.inMemoryDatabaseBuilder(context, Nip55Database::class.java).build()
        unreadable.openHelper.writableDatabase.execSQL("DROP TABLE nip55_approval_owner")
        storeField.set(app, PermissionStore(unreadable))
        runBlocking { unreadable.permissionDao().insertPermission(savedRow()) }
        assertFalse(usable())
        Thread.sleep(500)
        assertEquals(1, runBlocking { unreadable.permissionDao().getForCaller(caller, System.currentTimeMillis()) }.size)
        assertTrue(isTrusted())
    }

    @Test
    fun wipingWithNoAccountLeftLetsTheNextOneStart() {
        active = null
        runBlocking { app.clearApprovals() }
        assertNull(owner())
        assertTrue(usable())
        active = "account-b"
        assertTrue(usable())
        assertEquals("account-b", owner())
    }

    @Test
    fun aRequestIsRefusedWhileTheApprovalsAreAnotherAccounts() {
        active = "account-b"
        ActivityScenario.launchActivityForResult<Nip55Activity>(request()).use { scenario ->
            val close = hasText(context.getString(R.string.connections_nip55_close))
            compose.waitUntil(10_000) { compose.onAllNodes(close).fetchSemanticsNodes().isNotEmpty() }
            compose.onNode(close).performClick()
            assertEquals(STORE_UNAVAILABLE_MESSAGE, scenario.result.resultData.getStringExtra("error"))
            // Closing a scenario whose activity is still finishing itself stalls for 45 seconds.
            compose.waitUntil(10_000) { scenario.state == Lifecycle.State.DESTROYED }
        }
        awaitUsable()
        ActivityScenario.launchActivityForResult<Nip55Activity>(request()).use {
            val approve = context.getString(R.string.connections_nip55_approve)
            compose.waitUntil(10_000) { compose.onAllNodes(hasText(approve)).fetchSemanticsNodes().isNotEmpty() }
        }
        assertTrue(saved().isEmpty())
    }

    private fun savedRow() = saved().single().copy(id = 0)

    private fun request() = Intent(context, Nip55Activity::class.java).apply {
        action = Intent.ACTION_VIEW
        data = Uri.parse("nostrsigner:")
        putExtra("type", "get_public_key")
        putExtra("id", "owner")
    }

    private companion object {
        const val MARKERS = "approval_owner_test_markers"
        const val ACCOUNTS = "keep_multi_share_prefs"
        const val POINTER = "active_share_key"
    }
}
