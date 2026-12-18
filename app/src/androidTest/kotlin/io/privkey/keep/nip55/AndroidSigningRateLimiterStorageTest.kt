package io.privkey.keep.nip55

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import android.os.SystemClock
import io.privkey.keep.uniffi.AutoSignDecision
import io.privkey.keep.uniffi.SigningRateLimiter
import io.privkey.keep.uniffi.StorageRead
import io.privkey.keep.storage.KeystoreEncryptedPrefs
import java.io.File
import java.security.KeyStore
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AndroidSigningRateLimiterStorageTest {

    private lateinit var context: Context
    private lateinit var storage: AndroidSigningRateLimiterStorage

    @Before
    fun setup() {
        context = ApplicationProvider.getApplicationContext()
        storage = AndroidSigningRateLimiterStorage(context)
        storage.clear()
    }

    @After
    fun teardown() {
        storage.clear()
    }

    @Test
    fun saveThenLoadReturnsStoredValue() {
        storage.save("com.example.app", "counter=3;cooloff=0")
        assertEquals(StorageRead.Found("counter=3;cooloff=0"), storage.load("com.example.app"))
    }

    @Test
    fun saveOverwritesExistingValue() {
        storage.save("com.example.app", "counter=3")
        storage.save("com.example.app", "counter=4")
        assertEquals(StorageRead.Found("counter=4"), storage.load("com.example.app"))
    }

    @Test
    fun distinctKeysRoundTripIndependently() {
        storage.save("com.example.a", "counter=1")
        storage.save("com.example.b", "counter=2")

        assertEquals(StorageRead.Found("counter=1"), storage.load("com.example.a"))
        assertEquals(StorageRead.Found("counter=2"), storage.load("com.example.b"))
    }

    @Test
    fun loadOfAbsentKeyReturnsNull() {
        assertEquals(StorageRead.Absent, storage.load("com.example.missing"))
    }

    @Test
    fun removeThenLoadReturnsNull() {
        storage.save("com.example.app", "counter=1")
        storage.remove("com.example.app")
        assertEquals(StorageRead.Absent, storage.load("com.example.app"))
    }

    @Test
    fun removeLeavesOtherKeysIntact() {
        storage.save("com.example.a", "counter=1")
        storage.save("com.example.b", "counter=2")

        storage.remove("com.example.a")

        assertEquals(StorageRead.Absent, storage.load("com.example.a"))
        assertEquals(StorageRead.Found("counter=2"), storage.load("com.example.b"))
    }

    @Test
    fun removeOfAbsentKeyIsNoOp() {
        storage.save("com.example.a", "counter=1")
        storage.remove("com.example.missing")
        assertEquals(StorageRead.Found("counter=1"), storage.load("com.example.a"))
    }

    // clear_cooling_off discards these results today, so this is about the store
    // being truthful rather than about a caller acting on it: the same editor
    // backs the sign-policy selection, whose remove() the core does consume, and
    // a store that reports "I cannot see it" as "it is gone" would leave a
    // cooling-off entry on disk to enforce again once lookup recovered. Names
    // here are hashed with a per-file derivation key, so the state where a miss
    // settles nothing is a file holding entries from a key that is gone, which
    // is what taking the stored key away from them stages.
    @Test
    fun removeIsRefusedWhenAbsenceCannotBeEstablished() {
        storage.save("com.example.a", "counter=1")
        val basePrefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        assertTrue(
            "backing prefs must receive entries; empty means prefs-name drift",
            basePrefs.all.isNotEmpty()
        )
        assertTrue("the store must have persisted a derivation key", basePrefs.contains(HMAC_KEY_PREF))
        basePrefs.edit().remove(HMAC_KEY_PREF).commit()

        // A fresh adapter, so it mints a key over entries it cannot name.
        val reopened = AndroidSigningRateLimiterStorage(context)
        assertFalse(
            "a removal that could not determine absence must report false",
            reopened.remove("com.example.missing")
        )
        assertTrue(
            "a removal that found its entry must still report true",
            reopened.save("com.example.b", "counter=2").let { reopened.remove("com.example.b") }
        )
    }

    @Test
    fun clearWipesAllEntries() {
        storage.save("com.example.a", "counter=1")
        storage.save("com.example.b", "counter=2")
        assertEquals(StorageRead.Found("counter=1"), storage.load("com.example.a"))
        assertEquals(StorageRead.Found("counter=2"), storage.load("com.example.b"))

        storage.clear()

        assertEquals(StorageRead.Absent, storage.load("com.example.a"))
        assertEquals(StorageRead.Absent, storage.load("com.example.b"))
    }

    @Test
    fun savedValueSurvivesFreshAdapterInstance() {
        storage.save("com.example.app", "counter=7")

        val reopened = AndroidSigningRateLimiterStorage(context)
        assertEquals(StorageRead.Found("counter=7"), reopened.load("com.example.app"))
    }

    @Test
    fun storedEntriesAreEncryptedAtRest() {
        storage.save("com.example.app", "counter=3;cooloff=0")

        val basePrefs = context.getSharedPreferences("nip55_rate_limiter", Context.MODE_PRIVATE)
        assertTrue(
            "backing prefs must receive encrypted entries; empty means prefs-name drift or a no-write regression",
            basePrefs.all.isNotEmpty()
        )
        for ((key, value) in basePrefs.all) {
            assertFalse(key.contains("com.example.app"))
            assertFalse(value.toString().contains("com.example.app"))
            assertFalse(value.toString().contains("counter=3;cooloff=0"))
            assertFalse(value.toString().contains("counter=3"))
        }
    }

    @Test
    fun emptyValueRoundTripsAsEmptyNotNull() {
        storage.save("com.example.app", "")
        assertEquals(StorageRead.Found(""), storage.load("com.example.app"))
    }

    @Test
    fun clearPersistsAcrossInstances() {
        storage.save("com.example.app", "counter=1")
        storage.clear()

        val reopened = AndroidSigningRateLimiterStorage(context)
        assertEquals(StorageRead.Absent, reopened.load("com.example.app"))
    }

    // The three-state read is the point of this backend. Absent means "no usage
    // yet" and lets the core start a fresh window; Unavailable means "unknown"
    // and makes it refuse. Conflating them is what removes the rate ceiling.

    @Test
    fun aPresentButUndecryptableEntryReadsUnavailableNotAbsent() {
        // Identify the target by what a write adds, not by excluding known names:
        // the registry is itself stored under a hash, so filtering on its
        // plaintext name does not exclude it and the corruption can land on the
        // registry instead, leaving the entry readable and the test green for the
        // wrong reason.
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        storage.save("com.example.anchor", "counter=0")
        val before = raw.all.keys.toSet()
        storage.save("com.example.app", "counter=1")
        val added = raw.all.keys.toSet() - before
        assertEquals("expected exactly one new stored entry", 1, added.size)

        // Corrupt the stored ciphertext in place, leaving the key itself intact,
        // so the entry is still present but can no longer be decrypted. Reporting
        // Absent here would restart the package's window on every request.
        raw.edit().putString(added.first(), "not-valid-ciphertext").commit()

        assertEquals(
            StorageRead.Unavailable,
            AndroidSigningRateLimiterStorage(context).load("com.example.app")
        )
    }

    // A file that no longer parses loads as empty. Every one of the package's limit keys
    // has to read as unknown then, never as unused, or the core starts fresh windows
    // instead of rewriting the state as full, and corrupting the file resets the limits.
    // On a file of its own: dropping the platform's cached copy of the real one would leave
    // the app's own store reading a map that no longer matches the disk.
    @Test
    fun aCorruptedFileReadsEveryLimitKeyUnavailable() {
        val pkg = "com.example.app"
        val keys = listOf("cooled_off_", "cooled_off_elapsed_", "hourly_", "daily_").map { "$it:$pkg" }
        try {
            val own = AndroidSigningRateLimiterStorage(context, CORRUPT_PREFS)
            keys.forEach { assertTrue(own.save(it, "1")) }
            val file = File(context.dataDir, "shared_prefs/$CORRUPT_PREFS.xml")
            val written = file.readText()
            assertTrue("the entries must have reached the file", written.length > 40)

            context.deleteSharedPreferences(CORRUPT_PREFS)
            file.writeText(written.substring(0, written.length / 2))

            val reopened = AndroidSigningRateLimiterStorage(context, CORRUPT_PREFS)
            keys.forEach { assertEquals(it, StorageRead.Unavailable, reopened.load(it)) }
            val decision = SigningRateLimiter(reopened).checkAndRecord(
                pkg, SystemClock.elapsedRealtime().toULong(), System.currentTimeMillis().toULong()
            )
            assertFalse("a corrupted file must not allow auto-signing", decision is AutoSignDecision.Allowed)
        } finally {
            context.deleteSharedPreferences(CORRUPT_PREFS)
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                .deleteEntry(KeystoreEncryptedPrefs.keyAliasFor(CORRUPT_PREFS))
        }
    }

    // The account-switch wipe fails its step on a false here, so a true must mean
    // the previous account's usage is gone.
    @Test
    fun clearAllReportsTheWipeAndDropsTheUsage() {
        val limiter = SigningRateLimiter(storage)
        val pkg = "com.example.app"
        limiter.checkAndRecord(pkg, SystemClock.elapsedRealtime().toULong(), System.currentTimeMillis().toULong())
        assertEquals(1u, limiter.getUsageStats(pkg, SystemClock.elapsedRealtime().toULong(), System.currentTimeMillis().toULong()).hourlyCount)

        assertTrue(limiter.clearAll())

        val after = SigningRateLimiter(AndroidSigningRateLimiterStorage(context))
        assertEquals(0u, after.getUsageStats(pkg, SystemClock.elapsedRealtime().toULong(), System.currentTimeMillis().toULong()).hourlyCount)
    }

    @Test
    fun safeguardsClearAllReportsTheWipeAndDropsTheOptIn() {
        try {
            val safeguards = AutoSigningSafeguards(context)
            safeguards.setOptedIn("com.example.app", true)
            assertTrue(safeguards.isOptedIn("com.example.app"))

            assertTrue(safeguards.clearAll())

            assertFalse(AutoSigningSafeguards(context).isOptedIn("com.example.app"))
        } finally {
            context.deleteSharedPreferences("nip55_auto_signing")
        }
    }

    @Test
    fun aNeverWrittenKeyReadsAbsentSoTheWindowCanStartFresh() {
        assertEquals(StorageRead.Absent, storage.load("com.example.never.written"))
    }

    companion object {
        private const val PREFS_NAME = "nip55_rate_limiter"
        private const val CORRUPT_PREFS = "nip55_rate_limiter_corrupt_test"

        /** The one entry the encrypted store keeps under its literal name. */
        private const val HMAC_KEY_PREF = "__hmac_key__"
    }
}
