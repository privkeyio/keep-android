package io.privkey.keep.nip55

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.nip55.ManualPolicyChoice.State
import io.privkey.keep.storage.SignPolicySelectionPrefs
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.SignPolicySelection
import io.privkey.keep.uniffi.SignPolicySelectionStorage
import io.privkey.keep.uniffi.SignPolicyStore
import io.privkey.keep.uniffi.StorageRead
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** Who is asked about Manual, and how their requests are treated until they answer. */
@RunWith(AndroidJUnit4::class)
class ManualPolicyChoiceTest {

    @get:Rule
    val auditAnchor = AuditAnchorIsolation()

    private class Storage : SignPolicySelectionStorage {
        val values = mutableMapOf<String, String>()
        var unreadable = false
        var saves = true
        var onSave: () -> Unit = {}
        override fun load(key: String): StorageRead =
            if (unreadable) StorageRead.Unavailable else values[key]?.let { StorageRead.Found(it) } ?: StorageRead.Absent
        override fun save(key: String, value: String): Boolean {
            onSave()
            if (saves) values[key] = value
            return saves
        }
        override fun remove(key: String): Boolean = values.remove(key).let { true }
    }

    private class UnsavedMarkers(private val real: SharedPreferences) : SharedPreferences by real {
        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor by real.edit() {
            override fun putString(key: String?, value: String?) = this
            override fun commit() = false
        }
    }

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val originalActiveAccount = AppSignPolicyOverrides.activeAccount
    private val storage = Storage()
    private val core = SignPolicyStore(storage)
    private lateinit var database: Nip55Database
    private lateinit var permissions: PermissionStore
    private lateinit var markers: SharedPreferences

    @Before
    fun setup() {
        markers = context.getSharedPreferences(MARKERS, Context.MODE_PRIVATE)
        check(markers.edit().clear().commit())
        database = Room.inMemoryDatabaseBuilder(context, Nip55Database::class.java).allowMainThreadQueries().build()
        permissions = PermissionStore(database)
        AppSignPolicyOverrides.activeAccount = { "ab".repeat(32) }
    }

    @After
    fun teardown() {
        AppSignPolicyOverrides.activeAccount = originalActiveAccount
        database.close()
        context.deleteSharedPreferences(MARKERS)
    }

    private fun choice(markers: SharedPreferences = this.markers) = ManualPolicyChoice(markers) { storage.load(SignPolicySelectionPrefs.GLOBAL_POLICY_KEY) }

    private suspend fun allow(pkg: String, type: Nip55RequestType = Nip55RequestType.SIGN_EVENT, kind: Int? = 1) =
        permissions.grantPermission(pkg, type, kind, PermissionDuration.FOREVER)

    private suspend fun evaluated() = choice().also { it.evaluate(core, permissions) }

    private suspend fun policyFor(pkg: String, choice: ManualPolicyChoice) =
        AppSignPolicyOverrides.effectivePolicy(core, permissions, pkg, choice)

    /** Without this nobody is ever asked, and saved permissions silently stop working. */
    @Test
    fun theChoiceIsEvaluatedWhenKeepStarts() = runBlocking {
        val started = (context as KeepMobileApp).getManualPolicyChoice()!!
        withTimeout(10_000) {
            @Suppress("ControlFlowWithEmptyBody")
            while (!started.awaitEvaluation()) { }
        }
    }

    @Test
    fun aSavedAllowUnderManualOrNoPolicyIsAskedAboutAndKeepsWorkingUntilThen() = runBlocking {
        allow(APP)
        val unset = evaluated()
        assertEquals("a policy never set reads as Manual", State.PENDING, unset.state.value)
        assertEquals(SignPolicySelection.BASIC, policyFor(APP, unset))
        assertEquals("the state is kept", State.PENDING, choice().state.value)

        check(markers.edit().clear().commit())
        core.setGlobalPolicy(SignPolicySelection.MANUAL)
        assertEquals(State.PENDING, evaluated().state.value)
    }

    @Test
    fun nothingToAskAboutEndsIt() = runBlocking {
        allow(APP, Nip55RequestType.GET_PUBLIC_KEY, null)
        permissions.denyPermission(APP, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER)
        allow(PINNED)
        AppSignPolicyOverrides.setOverride(core, permissions, PINNED, SignPolicySelection.MANUAL)
        assertEquals("a public key, a deny and an app with its own policy", State.DONE, evaluated().state.value)

        check(markers.edit().clear().commit())
        allow(APP)
        core.setGlobalPolicy(SignPolicySelection.BASIC)
        assertEquals("under Basic saved permissions go on working", State.DONE, evaluated().state.value)
    }

    @Test
    fun anUnreadablePolicyAsksEachTimeAndIsLookedAtAgain() = runBlocking {
        allow(APP)
        storage.unreadable = true
        val choice = evaluated()
        assertEquals(State.NOT_EVALUATED, choice.state.value)
        assertEquals(SignPolicySelection.MANUAL, policyFor(APP, choice))

        storage.unreadable = false
        choice.evaluate(core, permissions)
        assertEquals(State.PENDING, choice.state.value)

        storage.unreadable = true
        assertEquals("a fault while pending is Manual too", SignPolicySelection.MANUAL, policyFor(APP, choice))
    }

    @Test
    fun anAppWithItsOwnManualIsNeverLoosened() = runBlocking {
        allow(APP)
        allow(PINNED)
        AppSignPolicyOverrides.setOverride(core, permissions, PINNED, SignPolicySelection.MANUAL)
        val choice = evaluated()
        assertEquals(setOf(APP), choice.affectedPermissions(core, permissions).keys)
        assertEquals(SignPolicySelection.MANUAL, policyFor(PINNED, choice))
        assertEquals(SignPolicySelection.BASIC, policyFor(APP, choice))
    }

    @Test
    fun onlyASavedAnswerEndsIt() = runBlocking {
        allow(APP)
        val choice = evaluated()
        storage.saves = false
        assertFalse(choice.choose(core, SignPolicySelection.BASIC))
        assertEquals(State.PENDING, choice.state.value)
        assertTrue(choice.unconfirmed)

        storage.saves = true
        assertTrue(choice.choose(core, SignPolicySelection.MANUAL))
        assertFalse(choice.unconfirmed)
        assertEquals(State.DONE, choice.state.value)
        assertEquals(SignPolicySelection.MANUAL, policyFor(APP, choice))
        assertEquals("the saved allow is kept", 1, permissions.getPermissionsForCaller(APP).size)
        assertEquals("it is not asked again", State.DONE, evaluated().state.value)
    }

    // Killed between the two writes, "always ask" must not come back as Basic.
    @Test
    fun alwaysAskIsRecordedBeforeThePolicy() = runBlocking {
        allow(APP)
        val choice = evaluated()
        var recorded: State? = null
        storage.onSave = { recorded = choice().state.value }
        assertTrue(choice.choose(core, SignPolicySelection.MANUAL))
        assertEquals(State.DONE, recorded)
    }

    @Test
    fun alwaysAskThatCannotBeRecordedIsNotSaidToBeSaved() = runBlocking {
        allow(APP)
        val _ = evaluated()
        val choice = choice(UnsavedMarkers(markers))
        assertFalse(choice.choose(core, SignPolicySelection.MANUAL))
        assertEquals("the question stays open", State.PENDING, choice.state.value)
        assertEquals("the policy itself is still tightened", SignPolicySelection.MANUAL, core.globalPolicy())
    }

    @Test
    fun keepingThemIsNotAskedAgainWhenKeepStoppedWhileSaving() = runBlocking {
        allow(APP)
        val _ = evaluated()
        core.setGlobalPolicy(SignPolicySelection.BASIC)
        assertEquals(State.PENDING, choice().state.value)
        assertEquals(State.DONE, evaluated().state.value)
    }

    @Test
    fun aRequestThatArrivesFirstWaitsForTheEvaluation() = runBlocking {
        allow(APP)
        val choice = choice()
        val policy = async(Dispatchers.IO) { policyFor(APP, choice) }
        delay(200)
        choice.evaluate(core, permissions)
        assertEquals(SignPolicySelection.BASIC, policy.await())
    }

    @Test
    fun itIsAnnouncedOnceAndWithdrawnWhenAnswered() = runBlocking {
        allow(APP)
        val recorded = mutableListOf<State>()
        fun started() = ManualPolicyChoice(markers, recorded::add) { storage.load(SignPolicySelectionPrefs.GLOBAL_POLICY_KEY) }
        val _ = started().also { it.evaluate(core, permissions) }
        val next = started().also { it.evaluate(core, permissions) }
        assertEquals("not again at the next start", listOf(State.PENDING), recorded)
        assertTrue(next.choose(core, SignPolicySelection.BASIC))
        assertEquals(listOf(State.PENDING, State.DONE), recorded)
    }

    @Test
    fun theNoticeIsPostedAndWithdrawn() {
        InstrumentationRegistry.getInstrumentation().uiAutomation
            .grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        val notifier = UnansweredRequestNotifier(context)
        val manager = context.getSystemService(NotificationManager::class.java)
        fun awaitPosted(expected: Boolean) {
            fun posted() = manager.activeNotifications.any { it.id == UnansweredRequestNotifier.MANUAL_CHOICE_ID }
            val deadline = SystemClock.elapsedRealtime() + 5_000
            while (posted() != expected && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(50)
            assertEquals(expected, posted())
        }
        try {
            notifier.postManualChoice()
            awaitPosted(true)
            notifier.cancelManualChoice()
            awaitPosted(false)
        } finally {
            manager.cancel(UnansweredRequestNotifier.MANUAL_CHOICE_ID)
        }
    }

    @Test
    fun anOverrideKnownToOneSideOnlyIsListedUntilItIsChosenAgain() = runBlocking {
        allow(APP)
        AppSignPolicyOverrides.setOverride(core, permissions, PINNED, SignPolicySelection.BASIC)
        permissions.setAppSignPolicyOverride(ROW_ONLY, 1)
        allow(CORE_ONLY)
        assertTrue(core.setAppOverride("ab".repeat(32), CORE_ONLY, SignPolicySelection.BASIC))
        assertEquals(listOf(CORE_ONLY, ROW_ONLY), AppSignPolicyOverrides.unconfirmed(core, permissions))
        assertTrue(AppSignPolicyOverrides.alwaysAsks(core, permissions, CORE_ONLY, null))

        AppSignPolicyOverrides.setOverride(core, permissions, CORE_ONLY, SignPolicySelection.BASIC)
        AppSignPolicyOverrides.setOverride(core, permissions, ROW_ONLY, null)
        assertEquals(emptyList<String>(), AppSignPolicyOverrides.unconfirmed(core, permissions))
        assertFalse(AppSignPolicyOverrides.alwaysAsks(core, permissions, CORE_ONLY, null))
    }

    @Test
    fun aBunkerClientIsNotSaidToAlwaysAsk() = runBlocking {
        assertTrue(AppSignPolicyOverrides.alwaysAsks(core, permissions, APP, null))
        assertFalse(AppSignPolicyOverrides.alwaysAsks(core, permissions, "nip46:" + "cd".repeat(32), null))
    }

    @Test
    fun aRequestBeforeTheEvaluationIsAskedAbout() = runBlocking {
        allow(APP)
        assertEquals(SignPolicySelection.MANUAL, policyFor(APP, choice()))
    }

    private companion object {
        const val MARKERS = "manual_choice_test_markers"
        const val APP = "com.example.follows"
        const val PINNED = "com.example.pinned"
        const val ROW_ONLY = "com.example.row"
        const val CORE_ONLY = "com.example.core"
    }
}
