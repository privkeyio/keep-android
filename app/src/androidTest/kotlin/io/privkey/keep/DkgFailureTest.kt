package io.privkey.keep

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.nip55.FrostSignTestSupport
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.DkgConfig
import io.privkey.keep.uniffi.DkgParticipant
import io.privkey.keep.uniffi.DkgProgressCallback
import io.privkey.keep.uniffi.DkgProgressUpdate
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.NoHandle
import io.privkey.keep.uniffi.PendingShareInfo
import io.privkey.keep.uniffi.ShareInfo
import io.privkey.keep.uniffi.truncateStr
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class DkgFailureTest {

    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val config = DkgConfig(
        groupName = "Family Wallet",
        threshold = 2u,
        participants = 3u,
        ourIndex = 1u,
        relays = listOf("wss://relay.invalid"),
        roster = (1..3).map { DkgParticipant(it.toUShort(), it.toString().repeat(64)) }
    )

    @After
    fun clearWarning() {
        leftGroupWarning.value = null
    }

    private fun text(id: Int, vararg args: Any) = context.getString(id, *args)
    private fun name(index: Int) = "$index (${truncateStr(index.toString().repeat(64), 8u, 6u)})"
    private fun message(e: Exception, stage: DkgFailureStage = DkgFailureStage.STARTED) = dkgFailureMessage(context, e, stage, config)
    private fun paragraphs(vararg parts: String) = parts.joinToString("\n\n")

    @Test
    fun aDeviceOnAnotherVersionIsNamed() {
        assertEquals(
            paragraphs(
                text(R.string.create_group_failed_version, name(2)),
                text(R.string.create_group_failed_nothing_created),
                text(R.string.create_group_failed_new_codes)
            ),
            message(KeepMobileException.DkgVersionMismatch(2u))
        )
    }

    @Test
    fun aTimeoutTellsSilentDevicesFromOnesWhoseAnswerWasRefused() {
        assertEquals(
            paragraphs(
                text(R.string.create_group_failed_missing, name(2)),
                text(R.string.create_group_failed_refused, name(3)),
                text(R.string.create_group_failed_nothing_created),
                text(R.string.create_group_failed_new_codes)
            ),
            message(KeepMobileException.DkgTimedOut(listOf(2u, 3u), listOf(3u), sendIncomplete = false, othersMayHaveFinished = false))
        )
    }

    // A relay can replay an old confirmation, so the device it came from is not blamed.
    @Test
    fun aRefusedConfirmationPointsToTheRelays() {
        assertEquals(
            paragraphs(
                text(R.string.create_group_failed_missing, name(2)),
                text(R.string.create_group_failed_confirmation_refused, name(3)),
                text(R.string.create_group_failed_others_may_have_it, "Family Wallet"),
                text(R.string.create_group_failed_new_codes)
            ),
            message(KeepMobileException.DkgTimedOut(listOf(2u, 3u), listOf(3u), sendIncomplete = false, othersMayHaveFinished = true))
        )
    }

    // Nobody is missing, so only this phone's own send can have failed.
    @Test
    fun aTimeoutWithNobodyMissingIsAboutThisPhone() {
        assertEquals(
            paragraphs(
                text(R.string.create_group_failed_not_sent),
                text(R.string.create_group_failed_others_may_have_it, "Family Wallet"),
                text(R.string.create_group_failed_new_codes)
            ),
            message(KeepMobileException.DkgTimedOut(emptyList(), emptyList(), sendIncomplete = true, othersMayHaveFinished = true))
        )
    }

    @Test
    fun aTimeoutWithSomeoneMissingAlsoSaysWhatThisPhoneCouldNotSend() {
        assertEquals(
            paragraphs(
                text(R.string.create_group_failed_missing, name(2)),
                text(R.string.create_group_failed_not_sent),
                text(R.string.create_group_failed_nothing_created),
                text(R.string.create_group_failed_new_codes)
            ),
            message(KeepMobileException.DkgTimedOut(listOf(2u), emptyList(), sendIncomplete = true, othersMayHaveFinished = false))
        )
    }

    @Test
    fun aTimeoutThatNamesNobodyStillGivesAReason() {
        assertTrue(
            message(KeepMobileException.DkgTimedOut(emptyList(), emptyList(), sendIncomplete = false, othersMayHaveFinished = false))
                .startsWith(text(R.string.create_group_failed_not_sent))
        )
    }

    @Test
    fun aDeviceAskingForALegacyWalletIsNamed() {
        assertEquals(
            paragraphs(
                text(R.string.create_group_failed_legacy, name(3)),
                text(R.string.create_group_failed_nothing_created),
                text(R.string.create_group_failed_new_codes)
            ),
            message(KeepMobileException.DkgLegacyChaincode(3u))
        )
    }

    @Test
    fun aCancelSaysWhetherTheOthersMayHaveTheGroup() {
        assertTrue(message(KeepMobileException.DkgCanceled(true)).contains(text(R.string.create_group_failed_others_may_have_it, "Family Wallet")))
        assertTrue(message(KeepMobileException.DkgCanceled(false)).contains(text(R.string.create_group_failed_nothing_created)))
    }

    @Test
    fun aMismatchedConfirmationSaysTheOthersMayHaveTheGroup() {
        val mismatch = KeepMobileException.DkgTranscriptMismatch(3u)
        assertTrue(dkgOthersMayHaveGroup(mismatch))
        assertEquals(
            paragraphs(
                text(R.string.create_group_failed_mismatch),
                text(R.string.create_group_failed_others_may_have_it, "Family Wallet"),
                text(R.string.create_group_failed_new_codes)
            ),
            message(mismatch)
        )
    }

    // A kept share means the group is good, whatever the error, so nothing may say to remove it.
    @Test
    fun aKeptShareIsToBeRecoveredWhateverFailed() {
        val said = text(R.string.create_group_failed_share_kept)
        assertEquals(said, message(KeepMobileException.StorageException("x"), DkgFailureStage.SHARE_KEPT))
        assertEquals(said, message(KeepMobileException.WalletChainMismatch("ab"), DkgFailureStage.SHARE_KEPT))
    }

    @Test
    fun aRunThatNeverStartedKeepsTheCodes() {
        assertEquals(
            paragraphs(text(R.string.create_group_failed_no_relay), text(R.string.create_group_failed_same_codes)),
            message(KeepMobileException.DkgNoRelayReachable(), DkgFailureStage.NOT_STARTED)
        )
    }

    @Test
    fun aChangedCertificateNamesTheRelay() {
        assertEquals(
            paragraphs(text(R.string.create_group_failed_pin, "relay.example.com"), text(R.string.create_group_failed_same_codes)),
            message(KeepMobileException.CertificatePinMismatch("relay.example.com", "a", "b"), DkgFailureStage.NOT_STARTED)
        )
    }

    // Another try with the same codes would only fail the same way.
    @Test
    fun anErrorThatWouldRepeatOffersNoRetryBeforeTheStart() {
        for ((e, said) in listOf(
            KeepMobileException.StorageException("x") to R.string.create_group_failed_storage,
            KeepMobileException.InvalidInput("x") to R.string.create_group_failed_proxy,
            KeepMobileException.FrostException("call frost_dkg_begin") to R.string.create_group_failed
        )) {
            assertFalse("$e", dkgCanRetry(e, DkgFailureStage.NOT_STARTED))
            assertEquals(paragraphs(text(said), text(R.string.create_group_failed_new_codes)), message(e, DkgFailureStage.NOT_STARTED))
        }
    }

    @Test
    fun theStageFollowsTheStartAndTheKeptShare() {
        val timedOut = KeepMobileException.DkgTimedOut(listOf(2u), emptyList(), sendIncomplete = false, othersMayHaveFinished = false)
        val storage = KeepMobileException.StorageException("x")
        assertEquals(DkgFailureStage.NOT_STARTED, dkgFailureStage(storage, started = false, shareWaits = null))
        assertEquals(DkgFailureStage.SHARE_KEPT, dkgFailureStage(storage, started = true, shareWaits = true))
        assertEquals(DkgFailureStage.STARTED, dkgFailureStage(storage, started = true, shareWaits = false))
        assertEquals(DkgFailureStage.SHARE_UNKNOWN, dkgFailureStage(storage, started = true, shareWaits = null))
        assertEquals(DkgFailureStage.STARTED, dkgFailureStage(timedOut, started = true, shareWaits = null))
        assertEquals(
            DkgFailureStage.STARTED,
            dkgFailureStage(KeepMobileException.DkgTranscriptMismatch(3u), started = true, shareWaits = null)
        )
        assertEquals(text(R.string.create_group_failed_share_unknown), message(storage, DkgFailureStage.SHARE_UNKNOWN))
        assertFalse(dkgCanRetry(KeepMobileException.NetworkException("x"), DkgFailureStage.STARTED))
    }

    @Test
    fun aRunThatStartedAndFailedOffersNoRetryAndWarnsOfTheOthers() {
        val error = runOn(StartedCore(KeepMobileException.DkgCanceled(true), waits = false))
        assertFalse(error.canRetry)
        assertTrue(error.othersMayHaveGroup)
        assertEquals(message(KeepMobileException.DkgCanceled(true)), error.message)
        // Retryable by its type, so only the start tells that the key is spent.
        assertFalse(runOn(StartedCore(KeepMobileException.NetworkException("x"), waits = false)).canRetry)
    }

    @Test
    fun aRunThatKeptItsSharePointsToRecovery() {
        val error = runOn(StartedCore(KeepMobileException.StorageException("x"), waits = true))
        assertEquals(text(R.string.create_group_failed_share_kept), error.message)
        assertFalse(error.canRetry)
        assertFalse(error.othersMayHaveGroup)
    }

    // The core drops keys by group name, so a new key made now could be removed by the run before it.
    @Test
    fun noKeyIsMadeAndNoRunIsAddedWhileOneIsRunning() {
        val release = CountDownLatch(1)
        val core = StartedCore(KeepMobileException.DkgCanceled(false), waits = false, release)
        withActions(core) { actions, storage ->
            val end = CompletableDeferred<CreateGroupState>()
            assertTrue(actions.createGroup(config, "g", storage.getCipherForEncryption()) { if (it is CreateGroupState.Error) end.complete(it) })
            try {
                assertThrows(GroupCreationRunningException::class.java) { actions.dkgBegin("g") }
                withActions(core) { others, _ ->
                    assertThrows(GroupCreationRunningException::class.java) { others.dkgBegin("g") }
                }
                assertFalse(actions.createGroup(config, "g", storage.getCipherForEncryption()) { error("a refused run posts nothing") })
            } finally {
                release.countDown()
            }
            val _ = runBlocking { withTimeout(30_000) { end.await() } }
            awaitIdle()
        }
    }

    @Test
    fun aFailureUpdateIsLeftToTheErrorThatFollows() {
        val seen = CopyOnWriteArrayList<CreateGroupState>()
        val _ = runOn(StartedCore(KeepMobileException.DkgCanceled(false), waits = false), seen)
        assertTrue(seen.any { it is CreateGroupState.Running })
        assertTrue("$seen", seen.none { it is CreateGroupState.Running && it.update is DkgProgressUpdate.Failed })
    }

    @Test
    fun aFailureUpdateIsShownInTheAppsWords() {
        compose.setContent { KeepAndroidTheme { DkgRunView(CreateGroupState.Running(DkgProgressUpdate.Failed("raw")), {}, {}) {} } }
        compose.onNodeWithText(text(R.string.create_group_failed)).assertIsDisplayed()
        compose.onNodeWithText("raw", substring = true).assertDoesNotExist()
    }

    // A changed language or text size recreates the activity while the core runs on.
    @Test
    fun aRunWhoseActivityIsGoneStillWarnsOfTheOthers() {
        val release = CountDownLatch(1)
        val storage = FrostSignTestSupport.noAuthStorage()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val core = StartedCore(KeepMobileException.DkgCanceled(true), waits = false, release)
        val actions = actionsOn(core, storage, scope)
        val watched = WatchedGroupRun()
        try {
            compose.runOnUiThread {
                assertTrue(watched.start { onState -> actions.createGroup(config, "g", storage.getCipherForEncryption(), onState) })
            }
            compose.waitUntil(30_000) { (watched.state as? CreateGroupState.Running)?.update is DkgProgressUpdate.Started }
            scope.cancel()
            compose.runOnUiThread { watched.abandon() }
            assertNull(leftGroupWarning.value)
        } finally {
            release.countDown()
        }
        awaitIdle()
        compose.waitUntil(30_000) { leftGroupWarning.value != null }
        assertEquals(message(KeepMobileException.DkgCanceled(true)), leftGroupWarning.value)
    }

    @Test
    fun onlyItsButtonClearsTheWarningOfALeftRun() {
        var shown = false
        compose.setContent { KeepAndroidTheme { shown = leftGroupWarningDialog() } }
        compose.waitForIdle()
        assertFalse(shown)

        leftGroupWarning.value = "others"
        compose.onNodeWithText("others").assertIsDisplayed()
        compose.onNodeWithText(text(R.string.create_group_left_title)).assertIsDisplayed()
        assertTrue(shown)
        pressBackOnDialog()
        compose.waitForIdle()
        assertEquals("others", leftGroupWarning.value)

        compose.onNodeWithText(text(R.string.account_ok)).performClick()
        compose.waitForIdle()
        assertNull(leftGroupWarning.value)
        assertFalse(shown)
    }

    @Test
    fun aLeftRunKeepsOnlyTheWarningAboutOthers() {
        val warning = CreateGroupState.Error("others", othersMayHaveGroup = true)
        val watched = WatchedGroupRun()
        lateinit var post: (CreateGroupState) -> Unit
        fun begin() = assertTrue(watched.start { post = it; true })

        begin()
        post(warning)
        assertEquals(warning, watched.state)
        watched.dismiss()
        assertNull("the owner has seen it", leftGroupWarning.value)

        begin()
        watched.dismiss()
        post(CreateGroupState.Error("nothing"))
        post(CreateGroupState.Success("g", "ab"))
        assertEquals(CreateGroupState.Idle, watched.state)
        assertNull(leftGroupWarning.value)
        post(warning)
        assertEquals("others", leftGroupWarning.value)

        begin()
        post(CreateGroupState.Error("more", othersMayHaveGroup = true))
        watched.abandon()
        assertEquals(paragraphs("others", "more"), leftGroupWarning.value)
    }

    @Test
    fun aRefusedRunLeavesTheOneBeforeItWatched() {
        val watched = WatchedGroupRun()
        lateinit var post: (CreateGroupState) -> Unit
        assertTrue(watched.start { post = it; true })
        assertFalse(watched.start { false })
        post(CreateGroupState.Success("g", "ab"))
        assertEquals(CreateGroupState.Success("g", "ab"), watched.state)
    }

    /** A core whose run starts, spending the key, and then fails with [failure]. */
    private class StartedCore(
        private val failure: KeepMobileException,
        private val waits: Boolean,
        private val release: CountDownLatch = CountDownLatch(0)
    ) : KeepMobile(NoHandle) {
        override fun frostRunDkg(
            config: DkgConfig,
            name: String,
            passphrase: String,
            timeoutSecs: ULong,
            progress: DkgProgressCallback
        ): ShareInfo {
            progress.onProgress(DkgProgressUpdate.Started(1u))
            check(release.await(30, TimeUnit.SECONDS))
            progress.onProgress(DkgProgressUpdate.Failed("raw"))
            throw failure
        }

        override fun frostDkgBegin(groupName: String) = "ab"
        override fun hasShare() = false
        override fun pendingDkgShare() = if (waits) PendingShareInfo("g", "ab", true) else null
    }

    // A run lets go only after it has reported.
    private fun awaitIdle() = runBlocking { withTimeout(30_000) { while (groupCreationRunning.get()) delay(20) } }

    private fun runOn(core: KeepMobile, seen: MutableList<CreateGroupState> = mutableListOf()): CreateGroupState.Error {
        var error: CreateGroupState.Error? = null
        withActions(core) { actions, storage ->
            val end = CompletableDeferred<CreateGroupState>()
            assertTrue(actions.createGroup(config, "g", storage.getCipherForEncryption()) {
                seen += it
                if (it !is CreateGroupState.Running) end.complete(it)
            })
            error = runBlocking { withTimeout(30_000) { end.await() } } as CreateGroupState.Error
            awaitIdle()
        }
        return error!!
    }

    private fun withActions(core: KeepMobile, block: (AccountActions, AndroidKeystoreStorage) -> Unit) {
        val storage = FrostSignTestSupport.noAuthStorage()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            block(actionsOn(core, storage, scope), storage)
        } finally {
            scope.cancel()
        }
    }

    private fun actionsOn(core: KeepMobile, storage: AndroidKeystoreStorage, scope: CoroutineScope) = AccountActions(
        keepMobile = core,
        storage = storage,
        coroutineScope = scope,
        appContext = context,
        onBiometricRequest = { _, _, cipher, onResult -> onResult(cipher) },
        onAccountSwitched = {},
        onShareActivated = {},
        onAccountDeleted = {},
        onLiveNodeDropped = {},
        onStateChanged = {}
    )

    @Test
    fun tryAgainIsOfferedOnlyWhileTheCodesStillWork() {
        var retries = 0
        compose.setContent {
            KeepAndroidTheme { DkgRunView(CreateGroupState.Error("not started", canRetry = true), {}, {}, retryError = "locked") { retries++ } }
        }
        compose.onNodeWithText("locked").assertIsDisplayed()
        compose.onNodeWithText(text(R.string.create_group_retry)).performClick()
        compose.runOnIdle { assertEquals(1, retries) }
    }

    @Test
    fun aUsedKeyOffersNoRetry() {
        compose.setContent { KeepAndroidTheme { DkgRunView(CreateGroupState.Error("started"), {}, {}) {} } }
        compose.onNodeWithText("started").assertIsDisplayed()
        compose.onNodeWithText(text(R.string.create_group_retry)).assertDoesNotExist()
    }

    // The core itself, with a relay whose name never resolves: the reason shows, and the same codes run again.
    @Test
    fun noReachableRelayIsReportedAndTheSameCodesCanRunAgain() {
        val storage = FrostSignTestSupport.noAuthStorage()
        val mobile = KeepMobile(storage)
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val actions = actionsOn(mobile, storage, scope)
        try {
            val group = "dkg-failure-test"
            val ours = actions.dkgBegin(group)
            val config = DkgConfig(
                groupName = group,
                threshold = 2u,
                participants = 2u,
                ourIndex = 1u,
                relays = listOf("wss://relay.invalid"),
                roster = listOf(DkgParticipant(1u, ours), DkgParticipant(2u, "2".repeat(64)))
            )
            repeat(2) {
                val end = CompletableDeferred<CreateGroupState>()
                assertTrue(actions.createGroup(config, group, storage.getCipherForEncryption()) { state ->
                    if (state !is CreateGroupState.Running) end.complete(state)
                })
                val error = runBlocking { withTimeout(60_000) { end.await() } } as CreateGroupState.Error
                assertEquals(message(KeepMobileException.DkgNoRelayReachable(), DkgFailureStage.NOT_STARTED), error.message)
                assertTrue(error.canRetry)
                awaitIdle()
            }
            assertFalse("nothing is left to recover", mobile.pendingDkgShare() != null)
        } finally {
            scope.cancel()
            mobile.destroy()
        }
    }
}
