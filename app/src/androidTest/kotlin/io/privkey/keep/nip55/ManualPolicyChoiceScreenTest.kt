package io.privkey.keep.nip55

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isSelectable
import androidx.compose.ui.test.isSelected
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.privkey.keep.R
import io.privkey.keep.nip55.ManualPolicyChoice.State
import io.privkey.keep.storage.SignPolicy
import io.privkey.keep.storage.SignPolicySelectionPrefs
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.SignPolicySelection
import io.privkey.keep.uniffi.SignPolicySelectionStorage
import io.privkey.keep.uniffi.SignPolicyStore
import io.privkey.keep.uniffi.StorageRead
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

@RunWith(AndroidJUnit4::class)
class ManualPolicyChoiceScreenTest {

    @get:Rule
    val compose = createComposeRule()

    @get:Rule
    val auditAnchor = AuditAnchorIsolation()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val originalActiveAccount = AppSignPolicyOverrides.activeAccount
    private val values = ConcurrentHashMap<String, String>()

    @Volatile
    private var saves = true

    // Reads of the global policy, and of an app's own, wait for these.
    @Volatile
    private var globalReads = CountDownLatch(0)

    @Volatile
    private var appReads = CountDownLatch(0)
    private val appReadsBegun = AtomicInteger()
    private val appReadsDone = AtomicInteger()

    /** Holds the saves of one value until it is let go. */
    private class Hold {
        val reached = CountDownLatch(1)
        val letGo = CountDownLatch(1)
    }
    private val holds = ConcurrentHashMap<String, Hold>()

    // Without a commit the value is served from memory, but is not on disk.
    @Volatile
    private var commits = true
    private val core = SignPolicyStore(object : SignPolicySelectionStorage {
        override fun load(key: String): StorageRead {
            val global = key == SignPolicySelectionPrefs.GLOBAL_POLICY_KEY
            if (!global) appReadsBegun.incrementAndGet()
            check((if (global) globalReads else appReads).await(20, TimeUnit.SECONDS))
            if (!global) appReadsDone.incrementAndGet()
            return values[key]?.let { StorageRead.Found(it) } ?: StorageRead.Absent
        }
        override fun save(key: String, value: String): Boolean {
            holds[value]?.run {
                reached.countDown()
                check(letGo.await(20, TimeUnit.SECONDS))
            }
            if (saves) values[key] = value
            return saves && commits
        }
        override fun remove(key: String): Boolean = values.remove(key).let { true }
    })

    @Volatile
    private var markersSave = true

    private inner class FlakyMarkers(private val real: SharedPreferences) : SharedPreferences by real {
        override fun edit(): SharedPreferences.Editor = if (markersSave) real.edit() else object : SharedPreferences.Editor by real.edit() {
            override fun putString(key: String?, value: String?) = this
            override fun commit() = false
        }
    }

    private lateinit var database: Nip55Database
    private lateinit var permissions: PermissionStore
    private lateinit var choice: ManualPolicyChoice

    @Volatile
    private var closed = false

    @Volatile
    private var opened: String? = null

    @Before
    fun setup() {
        val markers = context.getSharedPreferences(MARKERS, Context.MODE_PRIVATE)
        check(markers.edit().clear().commit())
        database = Room.inMemoryDatabaseBuilder(context, Nip55Database::class.java).build()
        permissions = PermissionStore(database)
        AppSignPolicyOverrides.activeAccount = { "ab".repeat(32) }
        choice = ManualPolicyChoice(FlakyMarkers(markers)) {
            values[SignPolicySelectionPrefs.GLOBAL_POLICY_KEY]?.let { StorageRead.Found(it) } ?: StorageRead.Absent
        }
        runBlocking {
            permissions.grantPermission(APP, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER)
            choice.evaluate(core, permissions)
        }
        assertEquals(State.PENDING, choice.state.value)
    }

    @After
    fun teardown() {
        // The lock outlives this test, and is let go on its clock.
        holds.values.forEach { it.letGo.countDown() }
        globalReads.countDown()
        compose.waitUntil(10_000) { !globalPolicyAccess.isLocked }
        AppSignPolicyOverrides.activeAccount = originalActiveAccount
        database.close()
        context.deleteSharedPreferences(MARKERS)
    }

    private fun text(id: Int) = context.getString(id)
    private fun option(id: Int) = compose.onNode(isSelectable() and hasText(text(id)))
    private fun saveButton() = compose.onNodeWithText(text(R.string.manual_choice_save)).performScrollTo()

    private fun show() {
        compose.setContent {
            KeepAndroidTheme { ManualPolicyChoiceScreen(choice, core, permissions) { closed = true } }
        }
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(text(R.string.manual_choice_save)).fetchSemanticsNodes().isNotEmpty()
        }
    }

    @Test
    fun itNamesWhatIsAffectedAndSelectsNothing() {
        show()
        compose.onNodeWithText(APP).assertExists()
        compose.onNodeWithText(EventKind.displayName(context, 1), substring = true).assertExists()
        option(R.string.manual_choice_ask).assertIsNotSelected()
        option(R.string.manual_choice_keep).assertIsNotSelected()
        saveButton().assertIsNotEnabled()
    }

    @Test
    fun eachAnswerSavesItsPolicy() {
        show()
        option(R.string.manual_choice_keep).performScrollTo().performClick()
        saveButton().performClick()
        compose.waitUntil(10_000) { closed }
        assertEquals(SignPolicySelection.BASIC, core.globalPolicy())
        assertEquals(State.DONE, choice.state.value)
    }

    @Test
    fun anAnswerThatIsNotSavedStaysOpenAndCanBeRetried() {
        saves = false
        show()
        option(R.string.manual_choice_keep).performScrollTo().performClick()
        saveButton().performClick()
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(text(R.string.manual_choice_failed)).fetchSemanticsNodes().isNotEmpty()
        }
        assertFalse(closed)
        assertEquals(State.PENDING, choice.state.value)

        saves = true
        saveButton().assertIsEnabled().performClick()
        compose.waitUntil(10_000) { closed }
        assertEquals(State.DONE, choice.state.value)
        assertEquals(SignPolicySelection.BASIC, core.globalPolicy())
    }

    @Test
    fun decidingLaterChangesNothing() {
        show()
        compose.onNodeWithText(text(R.string.manual_choice_later)).performScrollTo().performClick()
        compose.waitUntil(10_000) { closed }
        assertEquals(State.PENDING, choice.state.value)
        assertEquals(emptySet<String>(), values.keys.toSet())
    }

    private fun showSettings() {
        compose.setContent {
            KeepAndroidTheme {
                SignPolicyScreen(core, permissions, choice, { opened = "choice" }, listOf(APP), { opened = it }) { closed = true }
            }
        }
        compose.waitUntil(10_000) { compose.onAllNodes(isSelected()).fetchSemanticsNodes().isNotEmpty() }
    }

    private fun policy(id: Int) = compose.onNode(isSelectable() and hasText(text(id)))
    private fun awaitText(id: Int) = compose.waitUntil(10_000) {
        compose.onAllNodesWithText(text(id)).fetchSemanticsNodes().isNotEmpty()
    }

    @Test
    fun settingsOfferTheOpenChoiceAndPickingManualAnswersIt() {
        showSettings()
        compose.onNodeWithText(text(R.string.manual_choice_open)).performClick()
        compose.runOnIdle { assertEquals("choice", opened) }
        compose.onNodeWithText(APP).performScrollTo().performClick()
        compose.runOnIdle { assertEquals(APP, opened) }

        policy(R.string.sign_policy_manual).performScrollTo().performClick()
        compose.waitUntil(10_000) { choice.state.value == State.DONE }
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(text(R.string.manual_choice_card)).fetchSemanticsNodes().isEmpty()
        }
        assertEquals(SignPolicySelection.MANUAL, core.globalPolicy())
    }

    @Test
    fun leavingManualFirstNamesWhatIsApprovedAgain() {
        runBlocking { check(choice.choose(core, SignPolicySelection.MANUAL)) }
        showSettings()
        policy(R.string.sign_policy_basic).performScrollTo().performClick()
        awaitText(R.string.sign_policy_resume_title)
        compose.onNodeWithText(EventKind.displayName(context, 1), substring = true).assertExists()
        assertEquals("nothing changes until confirmed", SignPolicySelection.MANUAL, core.globalPolicy())
        compose.onNodeWithText(text(R.string.common_cancel)).performClick()
        compose.waitForIdle()
        assertEquals(SignPolicySelection.MANUAL, core.globalPolicy())

        policy(R.string.sign_policy_basic).performScrollTo().performClick()
        awaitText(R.string.sign_policy_resume_confirm)
        compose.onNodeWithText(text(R.string.sign_policy_resume_confirm)).performClick()
        compose.waitUntil(10_000) { core.globalPolicy() == SignPolicySelection.BASIC }
    }

    @Test
    fun settingsShowThePolicyChosenOverThem() {
        showSettings()
        policy(R.string.sign_policy_manual).assertIsSelected()
        runBlocking { check(choice.choose(core, SignPolicySelection.BASIC)) }
        compose.waitUntil(10_000) {
            compose.onAllNodes(isSelected() and hasText(text(R.string.sign_policy_basic))).fetchSemanticsNodes().isNotEmpty()
        }
        policy(R.string.sign_policy_manual).assertIsNotSelected()
    }

    @Test
    fun thePolicyCannotBeChangedBeforeItIsRead() {
        runBlocking { check(choice.choose(core, SignPolicySelection.AUTO)) }
        globalReads = CountDownLatch(1)
        compose.setContent {
            KeepAndroidTheme { SignPolicyScreen(core, permissions, choice, {}, emptyList(), {}) {} }
        }
        compose.waitForIdle()
        SignPolicy.entries.forEach { policy(it.displayNameRes).assertIsNotEnabled().assertIsNotSelected() }
        globalReads.countDown()
        compose.waitUntil(10_000) { compose.onAllNodes(isSelected()).fetchSemanticsNodes().isNotEmpty() }
        policy(R.string.sign_policy_auto).assertIsSelected().assertIsEnabled()
    }

    @Test
    fun aLaterTapWinsOverOneStillBeingChecked() {
        runBlocking { check(choice.choose(core, SignPolicySelection.MANUAL)) }
        showSettings()
        appReads = CountDownLatch(1)
        val before = appReadsDone.get()
        val begun = appReadsBegun.get()
        policy(R.string.sign_policy_basic).performScrollTo().performClick()
        compose.waitUntil(10_000) { appReadsBegun.get() > begun }
        policy(R.string.sign_policy_manual).performScrollTo().performClick()
        appReads.countDown()
        compose.waitUntil(10_000) { appReadsDone.get() > before }
        SystemClock.sleep(500)
        compose.waitForIdle()
        compose.onNodeWithText(text(R.string.sign_policy_resume_title)).assertDoesNotExist()
        assertEquals(SignPolicySelection.MANUAL, core.globalPolicy())
    }

    /** Picks Basic, after holding the next save of each of [policies]. */
    private fun holdSaves(vararg policies: SignPolicySelection): List<Hold> = runBlocking {
        policies.map {
            check(choice.choose(core, it))
            Hold().also { hold -> pending += values.getValue(SignPolicySelectionPrefs.GLOBAL_POLICY_KEY) to hold }
        }.also {
            check(choice.choose(core, SignPolicySelection.BASIC))
            holds.putAll(pending)
        }
    }
    private val pending = mutableListOf<Pair<String, Hold>>()

    // The save before it ends on the test's own clock, which only runs while compose is waited for.
    private fun reach(hold: Hold) = compose.waitUntil(10_000) { hold.reached.count == 0L }

    @Test
    fun aSlowerEarlierSaveDoesNotReplaceALaterChoice() {
        val (auto, manual) = holdSaves(SignPolicySelection.AUTO, SignPolicySelection.MANUAL)
        showSettings()
        policy(R.string.sign_policy_auto).performScrollTo().performClick()
        reach(auto)
        policy(R.string.sign_policy_manual).performScrollTo().performClick()
        auto.letGo.countDown()
        reach(manual)
        compose.waitForIdle()
        policy(R.string.sign_policy_manual).assertIsSelected()
        policy(R.string.sign_policy_basic).performScrollTo().performClick()
        manual.letGo.countDown()
        awaitText(R.string.sign_policy_resume_title)
        compose.waitUntil(10_000) { core.globalPolicy() == SignPolicySelection.MANUAL }
    }

    @Test
    fun aPickStillWaitingLandsAfterTheScreenIsLeft() {
        val (auto) = holdSaves(SignPolicySelection.AUTO)
        var shown by mutableStateOf(true)
        compose.setContent {
            KeepAndroidTheme { if (shown) SignPolicyScreen(core, permissions, choice, {}, emptyList(), {}) {} }
        }
        compose.waitUntil(10_000) { compose.onAllNodes(isSelected()).fetchSemanticsNodes().isNotEmpty() }
        policy(R.string.sign_policy_auto).performScrollTo().performClick()
        reach(auto)
        policy(R.string.sign_policy_manual).performScrollTo().performClick()
        shown = false
        compose.waitForIdle()
        auto.letGo.countDown()
        compose.waitUntil(10_000) { core.globalPolicy() == SignPolicySelection.MANUAL }
    }

    /** Picks Auto, whose save is held, then Basic, which waits for it. */
    private fun leaveBasicWaiting(auto: Hold) {
        policy(R.string.sign_policy_auto).performScrollTo().performClick()
        reach(auto)
        policy(R.string.sign_policy_basic).performScrollTo().performClick()
        compose.waitForIdle()
    }

    private fun assertManualStays() {
        compose.waitUntil(10_000) { core.globalPolicy() == SignPolicySelection.MANUAL }
        SystemClock.sleep(500)
        compose.waitForIdle()
        assertEquals(SignPolicySelection.MANUAL, core.globalPolicy())
    }

    @Test
    fun aPickLeftWaitingCannotLandAfterOneMadeInReopenedSettings() {
        val (auto) = holdSaves(SignPolicySelection.AUTO)
        var opening by mutableStateOf(1)
        compose.setContent {
            KeepAndroidTheme { key(opening) { SignPolicyScreen(core, permissions, choice, {}, emptyList(), {}) {} } }
        }
        compose.waitUntil(10_000) { compose.onAllNodes(isSelected()).fetchSemanticsNodes().isNotEmpty() }
        leaveBasicWaiting(auto)
        opening = 2
        compose.waitForIdle()
        SystemClock.sleep(500)
        compose.waitForIdle()
        policy(R.string.sign_policy_manual).assertIsNotEnabled()

        auto.letGo.countDown()
        compose.waitUntil(10_000) { compose.onAllNodes(isSelected()).fetchSemanticsNodes().isNotEmpty() }
        policy(R.string.sign_policy_basic).assertIsSelected()
        policy(R.string.sign_policy_manual).performScrollTo().performClick()
        assertManualStays()
    }

    @Test
    fun aPickLeftWaitingCannotLandAfterTheChoiceIsAnswered() {
        val (auto) = holdSaves(SignPolicySelection.AUTO)
        var choosing by mutableStateOf(false)
        compose.setContent {
            KeepAndroidTheme {
                if (choosing) ManualPolicyChoiceScreen(choice, core, permissions) { closed = true }
                else SignPolicyScreen(core, permissions, choice, {}, emptyList(), {}) {}
            }
        }
        compose.waitUntil(10_000) { compose.onAllNodes(isSelected()).fetchSemanticsNodes().isNotEmpty() }
        leaveBasicWaiting(auto)
        choosing = true
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(text(R.string.manual_choice_save)).fetchSemanticsNodes().isNotEmpty()
        }
        option(R.string.manual_choice_ask).performScrollTo().performClick()
        saveButton().performClick()
        SystemClock.sleep(500)
        compose.waitForIdle()
        auto.letGo.countDown()
        compose.waitUntil(10_000) { closed }
        assertManualStays()
    }

    @Test
    fun aPolicyThatMayNotBeSavedSaysSoUntilItIs() {
        runBlocking { check(choice.choose(core, SignPolicySelection.AUTO)) }
        showSettings()
        commits = false
        policy(R.string.sign_policy_manual).performScrollTo().performClick()
        awaitText(R.string.sign_policy_not_saved)
        assertFalse("memory is no proof", runBlocking { choice.choose(core, SignPolicySelection.MANUAL) })

        commits = true
        policy(R.string.sign_policy_manual).performScrollTo().performClick()
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(text(R.string.sign_policy_not_saved)).fetchSemanticsNodes().isEmpty()
        }
        SystemClock.sleep(500)
        compose.waitForIdle()
        compose.onNodeWithText(text(R.string.sign_policy_not_saved)).assertDoesNotExist()
    }

    @Test
    fun aChoiceMadeInSettingsThatIsNotSavedSaysSo() {
        markersSave = false
        showSettings()
        policy(R.string.sign_policy_manual).performScrollTo().performClick()
        awaitText(R.string.manual_choice_failed)
        assertEquals(State.PENDING, choice.state.value)

        markersSave = true
        policy(R.string.sign_policy_manual).performScrollTo().performClick()
        compose.waitUntil(10_000) { choice.state.value == State.DONE }
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText(text(R.string.manual_choice_failed)).fetchSemanticsNodes().isEmpty()
        }
    }

    @Test
    fun aRelayPermissionSaysWhichRelays() {
        runBlocking {
            for (relay in listOf("wss://relay.example.com", RELAY_WILDCARD)) {
                permissions.grantPermission(APP, Nip55RequestType.SIGN_EVENT, KIND_NIP42_AUTH, PermissionDuration.FOREVER, relay)
            }
        }
        show()
        compose.onNodeWithText("wss://relay.example.com", substring = true).assertExists()
        compose.onNodeWithText(text(R.string.connections_nip55_relay_scope_all), substring = true).assertExists()
    }

    @Test
    fun anAppsLabelCannotHideItsPackage() {
        assertEquals("Notes\n$APP", labelWithPackage("Notes", APP))
        assertEquals("Mail (com.mail)\n$APP", labelWithPackage("Mail\u202E (com.mail)\n", APP))
        assertEquals(APP, labelWithPackage("\u200B", APP))
        assertEquals(APP, labelWithPackage(null, APP))
    }

    private fun unusedNotes() =
        compose.onAllNodesWithText(text(R.string.connections_permission_unused_manual)).fetchSemanticsNodes().size

    @Test
    fun savedAllowsAreMarkedUnusedOnceManualIsChosen() {
        runBlocking {
            permissions.grantPermission(APP, Nip55RequestType.GET_PUBLIC_KEY, null, PermissionDuration.FOREVER)
            permissions.denyPermission(APP, Nip55RequestType.NIP44_DECRYPT, null, PermissionDuration.FOREVER)
        }
        var all by mutableStateOf(false)
        compose.setContent {
            KeepAndroidTheme {
                if (all) {
                    PermissionsManagementScreen(permissions, core, choice) {}
                } else {
                    AppPermissionsScreen(APP, permissions, core, choice) {}
                }
            }
        }
        awaitText(R.string.connections_app_permissions_header)
        compose.waitForIdle()
        assertEquals("they are still used while the choice is open", 0, unusedNotes())

        runBlocking { check(choice.choose(core, SignPolicySelection.MANUAL)) }
        compose.waitUntil(10_000) { unusedNotes() == 1 }
        all = true
        awaitText(R.string.connections_permissions_revoke_all_header)
        compose.waitUntil(10_000) { unusedNotes() == 1 }
    }

    @Test
    fun theListOfAllPermissionsFollowsAChoiceMadeOverIt() {
        compose.setContent { KeepAndroidTheme { PermissionsManagementScreen(permissions, core, choice) {} } }
        awaitText(R.string.connections_permissions_revoke_all_header)
        compose.waitForIdle()
        assertEquals(0, unusedNotes())
        runBlocking { check(choice.choose(core, SignPolicySelection.MANUAL)) }
        compose.waitUntil(10_000) { unusedNotes() == 1 }
    }

    private companion object {
        const val MARKERS = "manual_choice_screen_test_markers"
        const val APP = "com.example.follows"
    }
}
