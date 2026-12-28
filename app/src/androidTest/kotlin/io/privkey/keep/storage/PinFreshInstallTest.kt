package io.privkey.keep.storage

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * The first open of a store also opens its legacy form, which leaves two keysets in the
 * file. They were taken for entries of a lost key, so the first PIN on a fresh install was
 * saved and reported as failed, and turning it off was too.
 */
@RunWith(AndroidJUnit4::class)
class PinFreshInstallTest {
    private val context: Context = ApplicationProvider.getApplicationContext()

    @Before
    fun setup() = reset()

    @After
    fun reset() {
        for (name in listOf(PinStore.PREFS_NAME, PREFS)) {
            context.deleteSharedPreferences(name)
            rawPrefs(context, "keep_migration_markers").edit().remove("${name}_migrated_v1").commit()
        }
    }

    @Test
    fun theFirstPinOnAFreshInstallReportsThatItWasSaved() {
        val pins = PinStore(context)
        assertEquals("the legacy open has to leave its keysets", 2, rawPrefs(context, PinStore.PREFS_NAME).all.size)
        assertSetsAndDisables(pins)
    }

    @Test
    fun aFileAlreadyMarkedByAnEarlierVersionReportsTheTruthToo() {
        rawPrefs(context, PinStore.PREFS_NAME).edit().putString("entry_of_a_lost_key", "x").commit()
        KeystoreEncryptedPrefs.create(context, PinStore.PREFS_NAME).edit().putInt("failed_attempts", 0).commit()
        assertTrue(rawPrefs(context, PinStore.PREFS_NAME).contains(MARKER))
        assertSetsAndDisables(PinStore(context))
    }

    @Test
    fun legacyKeysetsDoNotMakeRemovingAnAbsentKeyFail() {
        val prefs = LegacyPrefsMigration.migrateIfNeeded(context, PREFS, KeystoreEncryptedPrefs.create(context, PREFS))
        assertEquals(2, rawPrefs(context, PREFS).all.size)
        assertTrue(prefs.edit().putString("a", "b").commit())
        assertFalse(rawPrefs(context, PREFS).contains(MARKER))
        assertTrue(prefs.edit().remove("never_written").commit())
    }

    @Test
    fun aRealEntryBesideTheKeysetsStillMakesItFail() {
        val prefs = LegacyPrefsMigration.migrateIfNeeded(context, PREFS, KeystoreEncryptedPrefs.create(context, PREFS))
        rawPrefs(context, PREFS).edit().putString("entry_of_a_lost_key", "x").commit()
        assertTrue(prefs.edit().putString("a", "b").commit())
        assertFalse(prefs.edit().remove("never_written").commit())
    }

    @Test
    fun aKeyThatDidNotPersistCertifiesNoRemoval() {
        val dir = File(context.dataDir, "shared_prefs")
        val fallenBack = KeystoreEncryptedPrefs.create(context, PREFS)
        try {
            assertTrue(dir.setWritable(false))
            assertFalse(fallenBack.edit().putString("a", "b").commit())
        } finally {
            assertTrue(dir.setWritable(true))
        }
        assertTrue(KeystoreEncryptedPrefs.create(context, PREFS).edit().putString("live", "1").commit())
        assertFalse("the entry is live under a key this instance does not have", fallenBack.edit().remove("live").commit())
    }

    private fun assertSetsAndDisables(pins: PinStore) {
        assertTrue("saved, so it has to say so", pins.setPin(PIN))
        assertEquals(PinRecord.SET, PinStore(context).pinRecord())
        assertTrue("disabled, so it has to say so", pins.disablePin(PIN))
        assertEquals(PinRecord.NOT_SET, PinStore(context).pinRecord())
    }

    private companion object {
        const val PREFS = "pin_fresh_install_test"
        const val MARKER = "__stranded_epoch__"
        const val PIN = "2580"
    }
}
