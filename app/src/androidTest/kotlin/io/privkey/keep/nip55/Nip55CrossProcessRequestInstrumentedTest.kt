package io.privkey.keep.nip55

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.view.View
import android.view.ViewGroup
import android.view.inspector.WindowInspector
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.core.content.ContextCompat
import androidx.core.view.children
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.MainActivity
import io.privkey.keep.R
import io.privkey.keep.pressBackOnDialog
import io.privkey.keep.storage.PinRecord
import io.privkey.keep.storage.PinStore
import io.privkey.keep.storage.PrefRead
import io.privkey.keep.storage.RelayAuthWhitelistStore
import io.privkey.keep.storage.SignPolicy
import io.privkey.keep.storage.corruptExistingValue
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.SignPolicySelection
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.After
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Cross-process coverage of the NIP-55 provider's post-caller-gate branches (gh #374).
 *
 * The in-process suite ([Nip55RequestMappingInstrumentedTest]) can only reach the
 * same-UID fail-closed denial: getVerifiedCaller() rejects Process.myUid(). To reach the
 * real request-handling branches (malformed request, per-app DENY reject, rate-limit)
 * the query must come from a DISTINCTLY-SIGNED, dedicated-UID caller that keep has
 * pinned via TOFU. A tiny standalone client APK (io.privkey.keeptest.queryclient,
 * testharness/nip55queryclient) supplies that caller: on launch it runs
 * ContentResolver.query against keep's provider and broadcasts the resulting cursor's
 * columns + row0 back to this test.
 *
 * Trust is bootstrapped in-process: the test pins the client's signing-certificate hash
 * into CallerVerificationStore (the same TOFU seam a first-use UI approval would write),
 * so the client's query passes getVerifiedCaller() (cross-process UID, single package,
 * matching signature) and lands on the branch under test. The pin is REVOKED in @After
 * (untrustPackage restores the client to untrusted), so it does not persist after the run
 * and does not widen the device's caller-trust set; re-running is safe.
 *
 * Out of scope (documented, not faked):
 *  - The AUTO_APPROVE / ALLOW success cursors require a provisioned signing key + a
 *    BIOMETRIC_STRONG prompt; the FirstUseRequiresApproval path requires the interactive
 *    TOFU approval UI. Those are not the malformed/rejected branches this issue targets.
 *  - The "timed-out" acceptance branch (provider runWithTimeout -> rejectedCursor with
 *    deny_timeout / deny_velocity_timeout) is deferred: it is not deterministically
 *    reachable from a cross-process caller without injecting artificial delay into the
 *    provider, which would add flakiness for no additional contract coverage (tracked in #389).
 *  - The front-door rate-limit errorCursor ("Too many requests...") is not
 *    deterministically reachable from a single cross-process caller: the per-request
 *    caller verification that runs BEFORE the 30 req/s check (getPackageSignatureHash ->
 *    PackageManager.getPackageInfo with signing certs, serialized in system_server)
 *    caps a single caller's effective arrival rate at ~18 req/s on these devices, below
 *    the limiter threshold. Measured, not assumed (a 16-thread x N burst on the fast
 *    invalid-pubkey path never produced the limiter cursor). The limiter itself is
 *    covered by the Rust unit tests for Nip55RequestRateLimiter.
 */
@RunWith(AndroidJUnit4::class)
class Nip55CrossProcessRequestInstrumentedTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private fun app(): KeepMobileApp = context.applicationContext as KeepMobileApp

    private val clientPkg = "io.privkey.keeptest.queryclient"
    private val clientActivity = "$clientPkg.QueryActivity"
    private val resultAction = "io.privkey.keeptest.QUERY_RESULT"

    // The result broadcast receiver must be exported to receive the cross-UID reply, so a
    // predictable, source-visible reqid would let any co-installed app forge a QUERY_RESULT
    // and make the test assert a false PASS without keep's provider ever being hit. Each run
    // uses an unguessable nonce so a spoofer cannot pre-know the reqid to match. The client
    // echoes back whatever reqid it was launched with.
    private val runNonce = java.util.UUID.randomUUID().toString()
    private fun rid(label: String) = "$runNonce-$label"

    // Reference SHA-256 of the client APK's DER-encoded signing certificate for the
    // debug keystore that produced the originally-proven APK. Documented as a sanity
    // reference only: the test never depends on it -- it reads the installed client's
    // live hash at runtime (see @Before), so any machine's debug keystore works.
    private val referenceSignatureHash =
        "08552f38836b2bbaf8e2fa5199056ce484dcb5caf42ce58bf4e54d2a2ca1b8c5"

    @Before
    fun pinClientTrust() {
        val manual = InstrumentationRegistry.getArguments().getString(MANUAL_ARG)
        assumeTrue(
            "manual-only cross-process test; pass -e $MANUAL_ARG 1 " +
                "(build+install the client from testharness/nip55queryclient first)",
            manual == "1"
        )

        val store = app().getCallerVerificationStore()
        assertNotNull("CallerVerificationStore must be initialized", store)

        // keep can only read the client's signing hash AFTER the client has interacted
        // with keep's provider (package visibility). Drive one throwaway query to
        // establish that visibility; an untrusted caller just gets an error cursor here.
        // ActivityNotFoundException => the client APK is not installed, which fails the run.
        try {
            runClientQuery(
                rid("prime"), "io.privkey.keep.SIGN_EVENT",
                arrayOf("""{"kind":1,"content":"gm","tags":[]}""", "", "")
            )
        } catch (e: android.content.ActivityNotFoundException) {
            // The flag says the client is meant to be there, as it is in CI, so a missing
            // one fails rather than skips: a skip would read as green.
            fail(
                "cross-process client $clientPkg not installed; build it with " +
                    "testharness/nip55queryclient/build.sh and `adb install -r " +
                    "testharness/nip55queryclient/out/queryclient.apk`, then rerun"
            )
        }

        // Now read the live hash via the exact production path keep uses at query time.
        val live = store!!.getPackageSignatureHash(clientPkg)
        assertNotNull(
            "live signing hash for $clientPkg unavailable (client not installed/visible); " +
                "reinstall testharness/nip55queryclient/out/queryclient.apk and rerun",
            live
        )
        android.util.Log.i(
            "KEEPQC-TEST",
            "live client sig hash = $live (reference = $referenceSignatureHash)"
        )
        // Pin the client's ACTUAL live hash as the TOFU-trusted signature; keep recomputes
        // the same value from its own PackageManager when the real test query arrives.
        store.trustPackage(clientPkg, live!!)
    }

    @After
    fun revokeClientTrust() {
        // Revoke the harness client's TOFU pin so it does not persist past the run and
        // does not widen the device's caller-trust set. Safe even if @Before was skipped.
        app().getCallerVerificationStore()?.untrustPackage(clientPkg)
    }

    private data class Report(val cols: List<String>, val row0: String, val raw: String)

    private fun parse(raw: String): Report {
        val m = Regex("cols=\\[(.*?)\\] row0=\\[(.*)\\]$").find(raw)
            ?: throw AssertionError("Client did not return a cursor row (past-gate failure?): $raw")
        val cols = m.groupValues[1].split(",").filter { it.isNotEmpty() }
        return Report(cols, m.groupValues[2], raw)
    }

    private fun runClientQuery(
        reqid: String,
        authority: String,
        projection: Array<String>?,
        repeat: Int = 1,
        threads: Int = 1,
        collect: Boolean = false
    ): String {
        val latch = CountDownLatch(1)
        val captured = arrayOfNulls<String>(1)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context?, i: Intent?) {
                if (i?.getStringExtra("reqid") == reqid) {
                    captured[0] = i.getStringExtra("result")
                    latch.countDown()
                }
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(resultAction), ContextCompat.RECEIVER_EXPORTED
        )
        try {
            val intent = Intent().apply {
                setClassName(clientPkg, clientActivity)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                putExtra("reqid", reqid)
                putExtra("authority", authority)
                putExtra("repeat", repeat)
                putExtra("threads", threads)
                putExtra("collect", collect)
                if (projection != null) putExtra("projection", projection)
            }
            context.startActivity(intent)
            assertTrue(
                "Timed out waiting for client result reqid=$reqid",
                latch.await(30, TimeUnit.SECONDS)
            )
            return captured[0] ?: throw AssertionError("Null result payload for reqid=$reqid")
        } finally {
            context.unregisterReceiver(receiver)
        }
    }

    // --- Checkpoint + malformed: trusted caller past the gate hits request validation ---

    @Test
    fun crossProcess_invalidPubkey_mapsToErrorCursor() {
        val projection = arrayOf(
            """{"kind":1,"content":"gm","tags":[]}""",
            "a".repeat(129), // > MAX_PUBKEY_LENGTH (128)
            ""
        )
        val r = parse(runClientQuery(rid("badpubkey"), "io.privkey.keep.SIGN_EVENT", projection))
        // Proves we are PAST the caller gate: a same-UID/untrusted caller would get the
        // "error"/"Request denied" cursor before any pubkey validation.
        assertEquals("Malformed request must map to the error-cursor contract", listOf("error"), r.cols)
        assertEquals("Invalid public key", r.row0)
    }

    // --- Another account's approvals: refused and wiped, never used ---

    @Test
    fun crossProcess_approvalsOfAnotherAccount_areRefusedAndWiped() {
        val store = app().getPermissionStore()!!
        val dao = Nip55Database.getInstance(context).permissionDao()
        val original = AppSignPolicyOverrides.activeAccount
        try {
            AppSignPolicyOverrides.activeAccount = { "account-a" }
            runBlocking {
                dao.setOwner(Nip55ApprovalOwner(account = "account-a"))
                store.denyPermission(clientPkg, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER)
            }
            val projection = arrayOf("""{"kind":1,"content":"gm","tags":[]}""", "", "")
            assertEquals(listOf("rejected"), parse(runClientQuery(rid("owner-a"), "io.privkey.keep.SIGN_EVENT", projection)).cols)

            AppSignPolicyOverrides.activeAccount = { "account-b" }
            val r = parse(runClientQuery(rid("owner-b"), "io.privkey.keep.SIGN_EVENT", projection))
            assertEquals(listOf("error"), r.cols)
            assertEquals(STORE_UNAVAILABLE_MESSAGE, r.row0)
            val deadline = System.currentTimeMillis() + 10_000
            while (runBlocking { dao.getOwner() } != "account-b" && System.currentTimeMillis() < deadline) Thread.sleep(50)
            assertEquals("the wipe must have run", "account-b", runBlocking { dao.getOwner() })
            assertTrue(runBlocking { store.getPermissionsForCaller(clientPkg) }.isEmpty())
        } finally {
            AppSignPolicyOverrides.activeAccount = original
            runBlocking {
                store.revokeAllForApp(clientPkg)
                dao.deleteOwner()
            }
        }
    }

    // Half of a character makes every core call throw. Only a refusal may reach the caller.
    @Test
    fun crossProcess_brokenText_mapsToErrorCursor() {
        val half = "\uD800"
        val event = """{"kind":1,"content":"gm","tags":[]}"""
        val requests = mapOf(
            "content" to ("SIGN_EVENT" to arrayOf(half, "", "")),
            "pubkey" to ("NIP44_ENCRYPT" to arrayOf("hi", half, "")),
            "user" to ("SIGN_EVENT" to arrayOf(event, "", half)),
            "scope" to ("NIP44_V3_ENCRYPT" to arrayOf("hi", "ab".repeat(32), "", "1", half))
        )
        for ((name, request) in requests) {
            val r = parse(runClientQuery(rid("half-$name"), "io.privkey.keep.${request.first}", request.second))
            assertEquals(name, listOf("error"), r.cols)
            assertEquals(name, "Invalid request", r.row0)
        }
    }

    // --- Rejected: a per-app DENY decision maps to the rejected-cursor contract ---

    @Test
    fun crossProcess_perAppDeny_mapsToRejectedCursor() {
        val store = app().getPermissionStore()!!
        try {
            runBlocking {
                // Force the manual-review path (not auto-sign) then a persistent DENY.
                // Inside the try so a throw mid-setup still hits the finally and leaves
                // no persistent app settings behind.
                store.setAppSignPolicyOverride(clientPkg, SignPolicy.MANUAL.ordinal)
                store.denyPermission(clientPkg, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER)
            }
            val projection = arrayOf("""{"kind":1,"content":"gm","tags":[]}""", "", "")
            val r = parse(runClientQuery(rid("deny"), "io.privkey.keep.SIGN_EVENT", projection))
            // The "rejected" cursor is emitted by several branches (DENY, velocity, timeout,
            // expiry); the shape is identical, so this asserts the rejected-cursor contract
            // rather than proving the DENY branch specifically. It is deterministic here: this
            // is the first query after clearAppSettings, with an explicit persistent DENY set.
            assertEquals("DENY must map to the rejected-cursor contract", listOf("rejected"), r.cols)
            assertEquals("true", r.row0)
        } finally {
            runBlocking {
                store.revokePermission(clientPkg)
                store.clearAppSettings(clientPkg)
            }
        }
    }

    // --- Expired: the refusal retires the caller and nothing else ---

    // The full expiry sweep makes a keystore commit per expired package, so running it
    // on this path let any caller make every request pay for every other app. Another
    // expired app's row and grant surviving the request shows the sweep stayed off it.
    // Whether the caller's row goes depends on the core override clear, which needs an
    // active account, so that part is covered by the store-level test.
    @Test
    fun crossProcess_expiredApp_rejectsAndRetiresOnlyItself() {
        val store = app().getPermissionStore()!!
        val settings = Nip55Database.getInstance(context).appSettingsDao()
        val now = System.currentTimeMillis()
        fun expired(pkg: String) = Nip55AppSettings(
            callerPackage = pkg,
            expiresAt = now - 1_000L,
            signPolicyOverride = null,
            createdAt = now - 2_000L,
            createdAtElapsed = 0L,
            durationMs = null
        )
        try {
            runBlocking {
                store.grantPermission(clientPkg, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER)
                store.denyPermission(clientPkg, Nip55RequestType.NIP44_ENCRYPT, null, PermissionDuration.FOREVER)
                store.grantPermission(OTHER_EXPIRED_PKG, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER)
                settings.insertOrUpdate(expired(clientPkg))
                settings.insertOrUpdate(expired(OTHER_EXPIRED_PKG))
            }

            val r = parse(runClientQuery(rid("expired"), "io.privkey.keep.SIGN_EVENT", signProjection))

            assertEquals("an expired app must get the rejected-cursor contract", listOf("rejected"), r.cols)
            runBlocking {
                assertEquals(
                    "the caller's grant must be revoked",
                    null,
                    store.getPermissionDecision(clientPkg, Nip55RequestType.SIGN_EVENT, 1)
                )
                assertEquals(
                    "a refusal is not part of what the window granted",
                    PermissionDecision.DENY,
                    store.getPermissionDecision(clientPkg, Nip55RequestType.NIP44_ENCRYPT, null)
                )
                assertTrue("another app's row must be left to the sweeps", store.isAppExpired(OTHER_EXPIRED_PKG))
                assertEquals(
                    "and so must its grant",
                    PermissionDecision.ALLOW,
                    store.getPermissionDecision(OTHER_EXPIRED_PKG, Nip55RequestType.SIGN_EVENT, 1)
                )
            }
        } finally {
            runBlocking {
                for (pkg in listOf(clientPkg, OTHER_EXPIRED_PKG)) {
                    store.revokePermission(pkg)
                    store.clearAppSettings(pkg)
                }
            }
        }
    }

    // --- Gates ahead of the request: each refuses an external caller outright ---

    private val signProjection = arrayOf("""{"kind":1,"content":"gm","tags":[]}""", "", "")

    @Test
    fun crossProcess_killSwitch_refuses() {
        val mobile = app().getKeepMobile()!!
        try {
            mobile.setKillSwitch(true)
            val r = parse(runClientQuery(rid("kill"), "io.privkey.keep.SIGN_EVENT", signProjection))
            assertEquals(listOf("error"), r.cols)
            assertEquals("Signing is disabled (kill switch is active)", r.row0)
        } finally {
            mobile.setKillSwitch(false)
        }
    }

    @Test
    fun crossProcess_lockedPin_asksForTheScreen() {
        val pins = requireNoPin()
        try {
            // Unlocked, this refusal would answer, so no answer shows that the lock came first.
            runBlocking { app().getPermissionStore()!!.denyPermission(clientPkg, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER) }
            assertEquals(listOf("rejected"), parse(runClientQuery(rid("nopin"), "io.privkey.keep.SIGN_EVENT", signProjection)).cols)
            assertTrue(pins.setPin(TEST_PIN))
            pins.invalidateSession()
            val raw = runClientQuery(rid("pin"), "io.privkey.keep.SIGN_EVENT", signProjection)
            assertTrue("no answer tells the app to open Keep, which asks for the PIN: $raw", raw.endsWith("cursor=null"))
        } finally {
            runBlocking { app().getPermissionStore()!!.revokeAllForApp(clientPkg) }
            pins.disablePin(TEST_PIN)
            assertEquals("the PIN must be gone for the tests after this", PinRecord.NOT_SET, pins.pinRecord())
        }
    }

    @Test
    fun crossProcess_lockedPin_givesNoNoticeForARelayTheUserRefused() {
        InstrumentationRegistry.getInstrumentation().uiAutomation
            .grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        val manager = context.getSystemService(android.app.NotificationManager::class.java)
        fun notified(waitMs: Long): Boolean {
            val deadline = System.currentTimeMillis() + waitMs
            while (System.currentTimeMillis() < deadline) {
                if (manager.activeNotifications.any { it.tag == clientPkg }) return true
                Thread.sleep(200)
            }
            return false
        }
        val store = app().getPermissionStore()!!
        val pins = requireNoPin()
        app().unansweredRequests.reset()
        manager.cancel(clientPkg, UnansweredRequestNotifier.NOTIFICATION_ID)
        try {
            runBlocking { store.denyPermission(clientPkg, Nip55RequestType.SIGN_EVENT, RELAY_AUTH_KIND, PermissionDuration.FOREVER, RELAY_HOST) }
            assertTrue(pins.setPin(TEST_PIN))
            pins.invalidateSession()
            assertTrue(rawRelayAuthQuery("lockedrelay").endsWith("cursor=null"))
            assertFalse("refused for this relay", notified(UnansweredRequestNotifier.GRACE_MS + 2_000))

            // The control: a request nobody refused does lead to one.
            assertTrue(runClientQuery(rid("lockedother"), "io.privkey.keep.SIGN_EVENT", signProjection).endsWith("cursor=null"))
            assertTrue("not refused", notified(15_000))
        } finally {
            runBlocking { store.revokeAllForApp(clientPkg) }
            pins.disablePin(TEST_PIN)
            app().unansweredRequests.reset()
            manager.cancel(clientPkg, UnansweredRequestNotifier.NOTIFICATION_ID)
            assertEquals("the PIN must be gone for the tests after this", PinRecord.NOT_SET, pins.pinRecord())
        }
    }

    // A PIN record that will not decrypt must still lock: read as "no PIN", it would
    // let a background app sign on a device whose owner set one. The hash is what is
    // broken, since a broken flag beside a usable hash still reads as a set PIN.
    @Test
    fun crossProcess_unreadablePinRecord_refuses() {
        val pins = requireNoPin()
        try {
            assertTrue(pins.setPin(TEST_PIN))
            pins.invalidateSession()
            val hash = requireNotNull(rawPinHash())
            corruptExistingValue(context, PinStore.PREFS_NAME, PIN_HASH) { it.putString(PIN_HASH, hash) }
            val r = parse(runClientQuery(rid("pinbad"), "io.privkey.keep.SIGN_EVENT", signProjection))
            assertEquals(listOf("error"), r.cols)
            assertEquals(LOCKED, r.row0)
        } finally {
            pins.clearPin()
            assertEquals("the PIN must be gone for the tests after this", PinRecord.NOT_SET, pins.pinRecord())
        }
    }

    private fun rawPinHash(): String? =
        io.privkey.keep.storage.KeystoreEncryptedPrefs.create(context, PinStore.PREFS_NAME).getString(PIN_HASH, null)

    // An app holding a standing grant for relay auth must not have it honored while
    // the relay-auth list cannot be read, since that list may exclude the relay.
    @Test
    fun crossProcess_unreadableRelayAuthList_rejectsRelayAuth() {
        val before = latestAuditId()
        val r = withRelayAuthGrant(listUnreadable = true) { relayAuthQuery("relayauth") }
        assertEquals("an unreadable list must reject relay auth", listOf("rejected"), r.cols)
        // The rejected cursor carries no reason and a timeout produces it too, so the
        // audit row this request wrote is what shows the relay-auth gate refused it.
        assertEquals("deny_relay_whitelist", latestDecision(after = before))
    }

    // The control: the same grant and list, readable, is not rejected. Without a signing
    // key the approval it leads to fails, which is still not a rejection.
    @Test
    fun crossProcess_readableRelayAuthList_doesNotReject() {
        val r = withRelayAuthGrant(listUnreadable = false) { relayAuthQuery("relayauthok") }
        assertTrue("a readable list holding the relay must not reject: ${r.raw}", r.cols != listOf("rejected"))
    }

    private fun relayAuthQuery(label: String) = parse(rawRelayAuthQuery(label))

    private fun rawRelayAuthQuery(label: String): String {
        val event = """{"kind":22242,"content":"","tags":[["relay","wss://$RELAY_HOST"],["challenge","c"]]}"""
        return runClientQuery(rid(label), "io.privkey.keep.SIGN_EVENT", arrayOf(event, "", ""))
    }

    private fun <T> withRelayAuthGrant(listUnreadable: Boolean, block: () -> T): T {
        val store = app().getPermissionStore()!!
        val relays = app().reopenRelayAuthWhitelistStore()
        assertEquals("refusing to touch an existing relay-auth list", PrefRead.Found(emptyList<String>()), relays.readHosts())
        // Manual asks whatever is granted, so the grant is only used under another policy.
        val policies = app().getSignPolicyStore()!!
        val originalPolicy = policies.globalPolicy()
        val originalActiveAccount = AppSignPolicyOverrides.activeAccount
        AppSignPolicyOverrides.activeAccount = { "ab".repeat(32) }
        try {
            check(policies.setGlobalPolicy(SignPolicySelection.BASIC))
            runBlocking {
                store.grantPermission(clientPkg, Nip55RequestType.SIGN_EVENT, RELAY_AUTH_KIND, PermissionDuration.FOREVER, RELAY_HOST)
            }
            assertTrue(relays.add("wss://$RELAY_HOST") is RelayAuthWhitelistStore.AddResult.Added)
            if (listUnreadable) {
                corruptExistingValue(context, RelayAuthWhitelistStore.PREFS_NAME, RELAY_HOSTS) {
                    it.putStringSet(RELAY_HOSTS, setOf(RELAY_HOST))
                }
            }
            return block()
        } finally {
            check(policies.setGlobalPolicy(originalPolicy))
            AppSignPolicyOverrides.activeAccount = originalActiveAccount
            assertTrue("the relay-auth list must be cleared for the tests after this", relays.clear())
            runBlocking {
                store.revokePermission(clientPkg)
                store.clearAppSettings(clientPkg)
                // The query recorded the approvals as the test account's, which no other test uses.
                app().clearApprovals()
            }
        }
    }

    // The client never opens the approval screen, so the user hears of the request from Keep.
    @Test
    fun crossProcess_requestNeedingApproval_isLoggedAndNotified() {
        InstrumentationRegistry.getInstrumentation().uiAutomation
            .grantRuntimePermission(context.packageName, android.Manifest.permission.POST_NOTIFICATIONS)
        val manager = context.getSystemService(android.app.NotificationManager::class.java)
        val since = System.currentTimeMillis()
        try {
            val raw = runClientQuery(rid("unanswered"), "io.privkey.keep.SIGN_EVENT", signProjection)
            assertTrue("the request must go to the user: $raw", raw.endsWith("cursor=null"))
            val entry = awaitLog(app().getEventLogStore()!!, since) {
                it.source == clientPkg && it.message.contains("needs your approval")
            }
            assertNotNull("the request must be logged", entry)
            assertTrue("no event content in the log: ${entry!!.message}", !entry.message.contains("gm"))

            val deadline = System.currentTimeMillis() + 15_000
            var posted = manager.activeNotifications.firstOrNull { it.tag == clientPkg }
            while (posted == null && System.currentTimeMillis() < deadline) {
                Thread.sleep(200)
                posted = manager.activeNotifications.firstOrNull { it.tag == clientPkg }
            }
            assertNotNull("the request must be notified about", posted)
            val extras = posted!!.notification.extras
            val shown = "${extras.getCharSequence("android.title")} ${extras.getCharSequence("android.text")}"
            assertTrue("no event content in the notification: $shown", !shown.contains("gm"))

            // Tapping it opens that app's page. The activity is exported, so an app Keep did
            // not notify about must not open one.
            val onboarding = app().getOnboardingStore()!!
            val wasCompleted = onboarding.isCompleted()
            try {
                onboarding.setCompleted(true)
                context.startActivity(
                    Intent(context, MainActivity::class.java)
                        .putExtra(UnansweredRequestNotifier.EXTRA_PACKAGE, "com.example.forged")
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                )
                assertScreenShows("the main screen must open", context.getString(R.string.settings_kill_switch_title))
                assertTrue("a forged request must open nothing", !screenShows("com.example.forged", 2_000))

                // An account being created must survive the tap. Its words are already on paper.
                press(R.string.share_cards_create_account)
                assertScreenShows("account creation must open", context.getString(R.string.create_account_generated_hint))
                press(R.string.common_next)
                assertScreenShows("the words must show", context.getString(R.string.create_account_seed_warning))
                val words = screenTexts()
                assertTrue("the words must be readable here", words.size > 12)

                posted.notification.contentIntent.send()
                assertScreenShows("the tap must open the app's page", clientPkg)
                pressBackOnDialog()
                val deadline = System.currentTimeMillis() + 10_000
                while (screenTexts() != words && System.currentTimeMillis() < deadline) Thread.sleep(200)
                assertTrue("Back must return to the same words", words == screenTexts())
            } finally {
                onboarding.setCompleted(wasCompleted)
            }
        } finally {
            manager.cancel(clientPkg, UnansweredRequestNotifier.NOTIFICATION_ID)
        }
    }

    private fun screenShows(text: String, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (screenTexts().any { text in it }) return true
            Thread.sleep(200)
        }
        return false
    }

    private fun assertScreenShows(message: String, text: String) {
        val shown = screenShows(text, 10_000)
        assertTrue("$message, but it shows ${screenTexts()}", shown)
    }

    // Read from Keep's own windows. The accessibility tree of the active window can be
    // another window's, such as a notification popping up, or an outdated copy.
    private fun <T> onScreen(block: (List<SemanticsNode>) -> T): T {
        val result = AtomicReference<T>()
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            val roots = WindowInspector.getGlobalWindowViews().filter { it.isAttachedToWindow }.flatMap(::composeRoots)
            result.set(block(roots.flatMap { nodes(it.semanticsOwner.rootSemanticsNode) }))
        }
        return result.get()
    }

    private fun composeRoots(view: View): List<ViewRootForTest> =
        listOfNotNull(view as? ViewRootForTest) +
            ((view as? ViewGroup)?.children?.flatMap { composeRoots(it) }?.toList() ?: emptyList())

    private fun nodes(node: SemanticsNode): List<SemanticsNode> = listOf(node) + node.children.flatMap(::nodes)

    private fun texts(node: SemanticsNode) = node.config.getOrNull(SemanticsProperties.Text).orEmpty().map { it.text }

    private fun screenTexts(): List<String> = onScreen { all -> all.flatMap(::texts) }

    private fun press(label: Int) {
        val text = context.getString(label)
        val pressed = onScreen { all ->
            all.firstOrNull { text in texts(it) && SemanticsActions.OnClick in it.config }
                ?.config?.get(SemanticsActions.OnClick)?.action?.invoke()
        }
        assertEquals("press $text on ${screenTexts()}", true, pressed)
    }

    // An opted-in caller whose limit state will not decrypt: the core rewrites it as reached
    // and the request goes to the user, and the pause is in the event log in every build.
    @Test
    fun crossProcess_unreadableLimitState_pausesAutoSigningAndLogsIt() {
        val safeguards = app().getAutoSigningSafeguards()!!
        val log = app().getEventLogStore()!!
        val daily = "daily_:$clientPkg"
        val since = System.currentTimeMillis()
        try {
            safeguards.setOptedIn(clientPkg, true)
            assertTrue(AndroidSigningRateLimiterStorage(context).save(daily, "x"))
            corruptExistingValue(context, LIMITER_PREFS, daily) { it.putString(daily, "x") }

            val raw = runClientQuery(rid("limits"), "io.privkey.keep.SIGN_EVENT", signProjection)
            assertTrue("a paused caller goes to the user, not signed for: $raw", raw.endsWith("cursor=null"))
            val entry = awaitLog(log, since) { it.source == clientPkg && it.level == EventLogLevel.WARN.name }
            assertNotNull("the pause must be logged", entry)
            assertEquals(EventLogLevel.WARN.name, entry!!.level)
            assertTrue(entry.message, entry.message.contains("paused until"))
        } finally {
            safeguards.clearOptIn(clientPkg)
            app().getSigningRateLimiter()?.clearCoolingOff(clientPkg)
        }
    }

    private fun awaitLog(log: EventLogStore, since: Long, match: (EventLogEntry) -> Boolean): EventLogEntry? {
        val deadline = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < deadline) {
            runBlocking { log.getRecent(50) }.firstOrNull { it.timestamp >= since && match(it) }?.let { return it }
            Thread.sleep(200)
        }
        return null
    }

    private fun latestAuditId(): Long = runBlocking {
        app().getPermissionStore()!!.getAuditLog(limit = 1).firstOrNull()?.id ?: 0L
    }

    private fun latestDecision(after: Long): String? = runBlocking {
        app().getPermissionStore()!!.getAuditLog(limit = 20)
            .firstOrNull { it.callerPackage == clientPkg && it.id > after }?.decision
    }

    // These tests set a PIN and then remove it, so they refuse to run over one already
    // set rather than replace the owner's.
    private fun requireNoPin(): PinStore {
        val pins = app().reopenPinStore()
        assertEquals("refusing to replace an existing PIN", PinRecord.NOT_SET, pins.pinRecord())
        return pins
    }

    companion object {
        const val TEST_PIN = "2580"
        const val LOCKED = "Keep is locked, please unlock it first"
        const val PIN_HASH = "pin_hash"
        const val RELAY_HOSTS = "relay_auth_whitelist_hosts"
        const val RELAY_AUTH_KIND = 22242
        const val RELAY_HOST = "relay.example.com"
        const val OTHER_EXPIRED_PKG = "io.privkey.keeptest.otherexpired"
        const val LIMITER_PREFS = "nip55_rate_limiter"

        // Opt-in gate (mirrors FrostSignFixture.MANUAL_ARG): every test method reports
        // SKIPPED unless invoked with -e crossProcessManual 1, so a local run without the
        // harness client stays green. CI builds and installs the client and sets it.
        const val MANUAL_ARG = "crossProcessManual"
    }
}
