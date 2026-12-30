package io.privkey.keep.nip55

import android.content.Context
import android.database.Cursor
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.storage.SignPolicySelectionPrefs
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.Nip55Handler
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.SignPolicySelection
import io.privkey.keep.uniffi.SignPolicySelectionStorage
import io.privkey.keep.uniffi.SignPolicyStore
import io.privkey.keep.uniffi.SigningRateLimiter
import io.privkey.keep.uniffi.SigningRateLimiterStorage
import io.privkey.keep.uniffi.StorageRead
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/**
 * Deterministic coverage of the provider's timed-out branch (gh #389, deferred from #374).
 *
 * The cross-process suite ([Nip55CrossProcessRequestInstrumentedTest]) cannot reach the
 * runWithTimeout -> rejectedCursor mapping without injecting real wall-clock delay. Here the
 * SAME null-result branch is driven by draining the provider's concurrentRequestSemaphore:
 * runWithTimeout finds no permit in its short wait and returns null. The background decision
 * (decideBackgroundRequest) gathers the velocity check-and-record first, so a drained
 * semaphore surfaces as a velocity timeout, which the Rust orchestrator maps to
 * deny_velocity_timeout and the provider returns as the rejected cursor. The individual
 * per-gate timeout branches (velocity / permission lookup) are unit-tested in the orchestrator
 * (keep-mobile nip55_decision); here we assert the provider's end-to-end timeout -> rejected
 * and permits -> fall-to-UI mappings. No sleeps, no flakiness.
 */
@RunWith(AndroidJUnit4::class)
class Nip55ProviderTimeoutInstrumentedTest {

    @get:Rule
    val auditAnchor = AuditAnchorIsolation()

    private lateinit var database: Nip55Database
    private lateinit var store: PermissionStore
    private lateinit var provider: Nip55ContentProvider

    private val app: KeepMobileApp get() = ApplicationProvider.getApplicationContext()
    private val pkg = "io.privkey.keeptest.timeoutcaller"
    private val content = """{"kind":1,"content":"gm","tags":[]}"""

    @Before
    fun setup() {
        database = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext(),
            Nip55Database::class.java
        ).allowMainThreadQueries().build()
        store = PermissionStore(database)
        provider = Nip55ContentProvider()
    }

    @After
    fun teardown() {
        database.close()
    }

    private fun semaphore(): Semaphore {
        val f = Nip55ContentProvider::class.java.getDeclaredField("concurrentRequestSemaphore")
        f.isAccessible = true
        return f.get(provider) as Semaphore
    }

    private fun invokeDecide(): Cursor? {
        val mobile = KeepMobile(FrostSignTestSupport.noAuthStorage())
        val handler = Nip55Handler(mobile)
        // Kotlin mangles a method's JVM name when its signature carries a value-class
        // parameter (here v3Kind: UInt?), appending "-<hash>". Match on the base name so
        // the lookup survives that mangling.
        val m = Nip55ContentProvider::class.java.declaredMethods.first {
            it.name.substringBefore('-') == "decideBackgroundRequest"
        }
        m.isAccessible = true
        try {
            return m.invoke(
                provider, app, store, handler, pkg, Nip55RequestType.SIGN_EVENT,
                content, null, 1, null, null, null
            ) as Cursor?
        } finally {
            handler.destroy()
            mobile.destroy()
        }
    }

    private fun assertRejected(cursor: Cursor?) {
        assertTrue("timed-out branch must return a cursor", cursor != null)
        assertEquals(listOf("rejected"), cursor!!.columnNames.toList())
        assertTrue(cursor.moveToFirst())
        assertEquals("true", cursor.getString(0))
    }

    @Test
    fun decision_timedOut_mapsToRejectedCursor() {
        // Drained semaphore -> the velocity check-and-record returns null -> the orchestrator
        // maps that to deny_velocity_timeout -> rejected cursor (fail closed).
        semaphore().drainPermits()
        assertRejected(invokeDecide())
    }

    @Test
    fun decision_withPermits_fallsToUi() {
        // Contrast: permits available -> a fresh caller under the default MANUAL policy has no
        // standing decision, i.e. RequireUi, which the background path returns as a null cursor.
        // Proves the rejection above comes from the timed-out branch, not from stored data.
        assertNull(invokeDecide())
    }

    // While the Manual choice is open the policy reads as Basic, which an opt-in would sign under.
    @Test
    fun anOptInApprovesNothingWhileTheManualChoiceIsOpen() = withTheManualChoiceOpen { policies, choice, limits ->
        val optIns = checkNotNull(app.getAutoSigningSafeguards())
        try {
            optIns.setOptedIn(pkg, true)
            assertNull("asked about, as under Manual", invokeDecide())
            assertTrue("the opt-in does not count", limits.isEmpty())

            runBlocking { check(choice.choose(policies, SignPolicySelection.AUTO)) }
            assertNotNull("the opt-in counts again once answered", invokeDecide())
            assertTrue(limits.isNotEmpty())
        } finally {
            check(optIns.clearOptIn(pkg))
        }
    }

    // The same saved Allow, answered without a screen until the owner picks to be asked each time.
    @Test
    fun aSavedAllowIsUsedUntilManualIsChosenAndNotAfter() = withTheManualChoiceOpen { policies, choice, _ ->
        runBlocking { store.grantPermission(pkg, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER) }
        assertNotNull("used while the choice is open", invokeDecide())

        runBlocking { check(choice.choose(policies, SignPolicySelection.MANUAL)) }
        assertNull("Manual asks", invokeDecide())
        assertEquals("the saved Allow is kept", 1, runBlocking { store.getPermissionsForCaller(pkg) }.size)

        runBlocking { check(choice.choose(policies, SignPolicySelection.BASIC)) }
        assertNotNull("used again under Basic", invokeDecide())
    }

    private fun withTheManualChoiceOpen(block: (SignPolicyStore, ManualPolicyChoice, Map<String, String>) -> Unit) {
        val values = ConcurrentHashMap<String, String>()
        val policies = SignPolicyStore(object : SignPolicySelectionStorage {
            override fun load(key: String) = values[key]?.let { StorageRead.Found(it) } ?: StorageRead.Absent
            override fun save(key: String, value: String): Boolean = values.put(key, value).let { true }
            override fun remove(key: String): Boolean = values.remove(key).let { true }
        })
        val markers = app.getSharedPreferences("provider_test_markers", Context.MODE_PRIVATE)
        check(markers.edit().putString(ManualPolicyChoice.MARKER, ManualPolicyChoice.State.PENDING.name).commit())
        val choice = ManualPolicyChoice(markers) { policiesRead(values) }
        // Only an opt-in that counts is checked against the limits, which shows that it did.
        val limits = ConcurrentHashMap<String, String>()
        val limiter = SigningRateLimiter(object : SigningRateLimiterStorage {
            override fun load(key: String) = limits[key]?.let { StorageRead.Found(it) } ?: StorageRead.Absent
            override fun save(key: String, value: String): Boolean = limits.put(key, value).let { true }
            override fun remove(key: String): Boolean = limits.remove(key).let { true }
            override fun clear(): Boolean = limits.clear().let { true }
        })
        val fields = listOf("signPolicyStore" to policies, "manualPolicyChoice" to choice, "signingRateLimiter" to limiter).map { (name, value) ->
            KeepMobileApp::class.java.getDeclaredField(name).apply { isAccessible = true }.let { Triple(it, it.get(app), value) }
        }
        val originalActiveAccount = AppSignPolicyOverrides.activeAccount
        AppSignPolicyOverrides.activeAccount = { "ab".repeat(32) }
        try {
            fields.forEach { (field, _, value) -> field.set(app, value) }
            block(policies, choice, limits)
        } finally {
            fields.forEach { (field, original, _) -> field.set(app, original) }
            AppSignPolicyOverrides.activeAccount = originalActiveAccount
            app.deleteSharedPreferences("provider_test_markers")
        }
    }

    private fun policiesRead(values: Map<String, String>): StorageRead =
        values[SignPolicySelectionPrefs.GLOBAL_POLICY_KEY]?.let { StorageRead.Found(it) } ?: StorageRead.Absent

    // An app may query from as many threads as it likes, and a lookup that finds no room
    // counts as Manual, which would ask a Basic user about what they already allowed.
    @Test
    fun aBurstReadsThePolicyThatWasChosen() {
        val policies = SignPolicyStore(object : SignPolicySelectionStorage {
            private val values = ConcurrentHashMap<String, String>()
            override fun load(key: String) = values[key]?.let { StorageRead.Found(it) } ?: StorageRead.Absent
            override fun save(key: String, value: String): Boolean = values.put(key, value).let { true }
            override fun remove(key: String): Boolean = values.remove(key).let { true }
        })
        check(policies.setGlobalPolicy(SignPolicySelection.BASIC))
        val originalActiveAccount = AppSignPolicyOverrides.activeAccount
        AppSignPolicyOverrides.activeAccount = { "ab".repeat(32) }
        val binderThreads = 15
        val start = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(binderThreads)
        try {
            val read = List(binderThreads) {
                pool.submit<List<SignPolicySelection?>> {
                    start.await()
                    List(20) { provider.runWithTimeout { AppSignPolicyOverrides.effectivePolicy(policies, store, pkg) } }
                }
            }
            start.countDown()
            val counts = read.flatMap { it.get(60, TimeUnit.SECONDS) }.groupingBy { it }.eachCount()
            assertEquals(mapOf<SignPolicySelection?, Int>(SignPolicySelection.BASIC to binderThreads * 20), counts)
        } finally {
            pool.shutdownNow()
            AppSignPolicyOverrides.activeAccount = originalActiveAccount
        }
    }
}
