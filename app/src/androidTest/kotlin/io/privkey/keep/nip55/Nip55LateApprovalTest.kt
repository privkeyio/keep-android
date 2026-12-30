package io.privkey.keep.nip55

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.R
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.storage.KeystoreEncryptedPrefs
import io.privkey.keep.uniffi.Nip55DeclaredPermission
import io.privkey.keep.uniffi.Nip55Handler
import io.privkey.keep.uniffi.Nip55Request
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.Nip55Response
import io.privkey.keep.uniffi.NoHandle
import io.privkey.keep.uniffi.SignPolicySelection
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** An approval that is still being answered when the user disconnects the app. */
@RunWith(AndroidJUnit4::class)
class Nip55LateApprovalTest {

    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createEmptyComposeRule()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val app = context.applicationContext as KeepMobileApp
    // The instrumentation APK is what the activity sees as its caller.
    private val caller = InstrumentationRegistry.getInstrumentation().context.packageName
    private val permissions get() = app.getPermissionStore() ?: error("permission store not initialized")
    private val callers get() = app.getCallerVerificationStore() ?: error("caller store not initialized")

    private val policies get() = app.getSignPolicyStore() ?: error("policy store not initialized")
    private lateinit var originalPolicy: SignPolicySelection
    private val originalActiveAccount = AppSignPolicyOverrides.activeAccount

    @Before
    fun setup() {
        // Manual saves no allow but the public key's, and no account reads as Manual.
        AppSignPolicyOverrides.activeAccount = { "ab".repeat(32) }
        originalPolicy = policies.globalPolicy()
        check(policies.setGlobalPolicy(SignPolicySelection.BASIC))
        // The approval checks the answer against the share's group key.
        KeystoreEncryptedPrefs.create(context, SHARE_PREFS).edit()
            .putString("share_data", "share-bytes")
            .putString("share_iv", "iv")
            .putString("share_name", "account")
            .putInt("share_index", 1)
            .putInt("share_threshold", 2)
            .putInt("share_total", 3)
            .putString("share_group_pubkey", GROUP_B64)
            .commit()
    }

    @After
    fun teardown() {
        context.deleteSharedPreferences(SHARE_PREFS)
        runBlocking { permissions.revokeAllForApp(caller) }
        check(policies.setGlobalPolicy(originalPolicy))
        AppSignPolicyOverrides.activeAccount = originalActiveAccount
        // The approvals above were recorded as the test account's, which no other test uses.
        runBlocking { app.clearApprovals() }
    }

    // The screen offers no such choice under Manual, but the policy can change while it is open.
    @Test
    fun underManualOnlyThePublicKeyIsSaved() {
        assumeTrue("the test caller is already trusted", isFirstUse())
        check(policies.setGlobalPolicy(SignPolicySelection.MANUAL))
        try {
            approve(thenDisconnect = false)
            ActivityScenario.launchActivityForResult<Nip55Activity>(connectIntent("manual")).use { scenario ->
                scenario.onActivity { activity ->
                    runBlocking {
                        activity.recordGrantAndTrust(
                            permissions, caller, permissions.revocationMark(caller), note(), 1, PermissionDuration.FOREVER
                        )
                    }
                }
            }
            assertEquals(
                listOf(Nip55RequestType.GET_PUBLIC_KEY.name),
                runBlocking { permissions.getPermissionsForCaller(caller) }.map { it.requestType }
            )
        } finally {
            callers.untrustPackage(caller)
        }
    }

    @Test
    fun anApprovalAnsweredAfterADisconnectSavesNothing() {
        assumeTrue("the test caller is already trusted", isFirstUse())
        try {
            approve(thenDisconnect = true)
            assertTrue(runBlocking { permissions.getPermissionsForCaller(caller) }.isEmpty())
            assertTrue("trust must not be saved either", isFirstUse())

            approve(thenDisconnect = false)
            assertEquals(
                setOf(Nip55RequestType.GET_PUBLIC_KEY.name, Nip55RequestType.NIP44_ENCRYPT.name),
                runBlocking { permissions.getPermissionsForCaller(caller) }.map { it.requestType }.toSet()
            )
            assertTrue(!isFirstUse())

            runBlocking { app.clearApprovals() }
            assertTrue(runBlocking { permissions.getPermissionsForCaller(caller) }.isEmpty())
            assertTrue("trust must be cleared with the permissions", isFirstUse())
        } finally {
            callers.untrustPackage(caller)
        }
    }

    @Test
    fun theScreenFollowsThePolicyInForce() {
        assumeTrue("the test caller is already trusted", isFirstUse())
        for ((policy, offer) in listOf(
            SignPolicySelection.BASIC to R.string.connections_nip55_remember_choice,
            SignPolicySelection.MANUAL to R.string.connections_nip55_remember_denial,
        )) {
            check(policies.setGlobalPolicy(policy))
            val intent = connectIntent("offer-$policy").apply {
                data = Uri.parse("nostrsigner:${Uri.encode(note().content)}")
                putExtra("type", "sign_event")
            }
            ActivityScenario.launchActivityForResult<Nip55Activity>(intent).use {
                compose.waitUntil(10_000) {
                    compose.onAllNodes(hasText(context.getString(R.string.connections_nip55_approve)))
                        .fetchSemanticsNodes().isNotEmpty()
                }
                compose.onNode(hasText(context.getString(offer))).assertExists("not offered under $policy")
            }
        }
    }

    // Signing needs a live node and a fingerprint, so this drives the step that saves the choice.
    @Test
    fun rememberingOneKindDoesNotAllowOthers() {
        assumeTrue("the test caller is already trusted", isFirstUse())
        try {
            ActivityScenario.launchActivityForResult<Nip55Activity>(connectIntent("one-kind")).use { scenario ->
                scenario.onActivity { activity ->
                    runBlocking {
                        activity.recordGrantAndTrust(
                            permissions, caller, permissions.revocationMark(caller), note(), 1, PermissionDuration.FOREVER
                        )
                    }
                }
            }
            assertEquals(
                listOf(Nip55RequestType.SIGN_EVENT.name to 1),
                runBlocking { permissions.getPermissionsForCaller(caller) }.map { it.requestType to it.eventKind }
            )
        } finally {
            callers.untrustPackage(caller)
        }
    }

    @Test
    fun rejectingAnEventWhoseKindCannotBeReadSavesNothing() {
        assumeTrue("the test caller is already trusted", isFirstUse())
        rejectForever("""{"kind":1,"content":"how are you""")
        assertTrue(runBlocking { permissions.getPermissionsForCaller(caller) }.isEmpty())

        rejectForever("""{"kind":1,"content":"gm","tags":[]}""")
        assertEquals(
            listOf(Nip55RequestType.SIGN_EVENT.name to 1),
            runBlocking { permissions.getPermissionsForCaller(caller) }.map { it.requestType to it.eventKind }
        )
    }

    private fun rejectForever(event: String) {
        val intent = connectIntent("reject").apply {
            data = Uri.parse("nostrsigner:" + Uri.encode(event))
            putExtra("type", "sign_event")
        }
        ActivityScenario.launchActivityForResult<Nip55Activity>(intent).use { scenario ->
            val reject = context.getString(R.string.connections_nip55_reject)
            compose.waitUntil(10_000) { compose.onAllNodes(hasText(reject)).fetchSemanticsNodes().isNotEmpty() }
            scenario.onActivity { activity ->
                Nip55Activity::class.java
                    .getDeclaredMethod("handleReject", PermissionDuration::class.java, RelayAuthScope::class.java)
                    .apply { isAccessible = true }
                    .invoke(activity, PermissionDuration.FOREVER, null)
            }
            compose.waitUntil(10_000) { scenario.state == Lifecycle.State.DESTROYED }
        }
    }

    private fun note() = Nip55Request(
        requestType = Nip55RequestType.SIGN_EVENT,
        content = """{"kind":1,"content":"gm","tags":[]}""",
        pubkey = null,
        returnType = "signature",
        compressionType = "none",
        callbackUrl = null,
        id = null,
        currentUser = null,
        permissions = null,
        kind = null,
        scope = null
    )

    private fun isFirstUse() =
        callers.verifyOrTrust(caller) is CallerVerificationStore.VerificationResult.FirstUseRequiresApproval

    private fun connectIntent(id: String) = Intent(context, Nip55Activity::class.java).apply {
        action = Intent.ACTION_VIEW
        data = Uri.parse("nostrsigner:")
        putExtra("nip55_nonce", callers.generateNonce(caller))
        putExtra("type", "get_public_key")
        putExtra("id", id)
    }

    private fun approve(thenDisconnect: Boolean) {
        ActivityScenario.launchActivityForResult<Nip55Activity>(connectIntent("late-$thenDisconnect")).use { scenario ->
            val approve = context.getString(R.string.connections_nip55_approve)
            compose.waitUntil(10_000) { compose.onAllNodes(hasText(approve)).fetchSemanticsNodes().isNotEmpty() }
            scenario.onActivity { activity ->
                set(activity, "handler", AnsweringHandler())
                set(activity, "storage", AndroidKeystoreStorage(context, requireUserAuth = false, prefsSuffix = SUFFIX))
                clearRisk(activity)
                // The answer is delivered on this thread, so it waits for this block to end.
                Nip55Activity::class.java
                    .getDeclaredMethod("handleApprove", PermissionDuration::class.java, List::class.java, RelayAuthScope::class.java)
                    .apply { isAccessible = true }
                    .invoke(activity, PermissionDuration.FOREVER, listOf(Nip55DeclaredPermission(Nip55RequestType.NIP44_ENCRYPT, null)), null)
                if (thenDisconnect) runBlocking { permissions.revokeAllForApp(caller) }
            }
            assertEquals(GROUP_HEX, scenario.result.resultData.getStringExtra("result"))
            // Closing a scenario whose activity is still finishing itself stalls for 45 seconds.
            compose.waitUntil(10_000) { scenario.state == Lifecycle.State.DESTROYED }
        }
    }

    // Many requests within a minute, as other tests here send, ask for a fingerprint.
    private fun clearRisk(activity: Nip55Activity) {
        val gate = Nip55Activity::class.java.getDeclaredField("gate\$delegate").apply { isAccessible = true }.get(activity) as Lazy<*>
        (gate.value as BatchConsentGate<*, *>).pending.forEach { item ->
            checkNotNull(item).javaClass.getDeclaredField("risk").apply { isAccessible = true }.set(item, null)
        }
    }

    private fun set(activity: Nip55Activity, field: String, value: Any) =
        Nip55Activity::class.java.getDeclaredField(field).apply { isAccessible = true }.set(activity, value)

    private class AnsweringHandler : Nip55Handler(NoHandle) {
        override fun handleRequest(request: Nip55Request, callerId: String) =
            Nip55Response(result = GROUP_HEX, event = null, error = null, id = request.id, rejected = false)
    }

    private companion object {
        const val SUFFIX = "_late_approval_test"
        const val SHARE_PREFS = "keep_secure_prefs$SUFFIX"
        const val GROUP_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        const val GROUP_HEX = "0000000000000000000000000000000000000000000000000000000000000000"
    }
}
