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
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.nip55.AutoSigningSafeguards
import io.privkey.keep.nip55.CallerVerificationStore
import io.privkey.keep.nip55.PermissionDuration
import io.privkey.keep.uniffi.Nip55RequestType
import kotlinx.coroutines.runBlocking
import java.io.File
import java.security.KeyStore

/**
 * SharedPreferences loads a file it cannot parse as an empty map. A store opened over
 * such a file must not write its own key over it, which would replace whatever the
 * file held, while a file left empty still opens, since it holds nothing to lose.
 */
@RunWith(AndroidJUnit4::class)
class KeystoreEncryptedPrefsUnloadableFileTest {

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    private val file get() = File(context.dataDir, "shared_prefs/$PREFS_NAME.xml")

    @Before
    fun setup() = clear()

    @After
    fun teardown() = clear()

    private fun clear() {
        context.deleteSharedPreferences(PREFS_NAME)
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(KeystoreEncryptedPrefs.keyAliasFor(PREFS_NAME))
    }

    private fun stage(content: String) {
        file.parentFile!!.mkdirs()
        file.writeText(content)
    }

    @Test
    fun aFileThatWillNotParseIsNotWrittenOver() {
        stage("<map><string name=")
        val prefs = KeystoreEncryptedPrefs.create(context, PREFS_NAME)

        assertEquals(PrefRead.Unreadable, prefs.readString("k"))
        assertEquals("<map><string name=", file.readText())
    }

    @Test
    fun aDamagedPinFileIsNotReadAsNoPin() {
        val markers = rawPrefs(context, "keep_migration_markers")
        val marker = "${PinStore.PREFS_NAME}_migrated_v1"
        val pinFile = File(context.dataDir, "shared_prefs/${PinStore.PREFS_NAME}.xml")
        context.deleteSharedPreferences(PinStore.PREFS_NAME)
        try {
            PinStore(context).setPin("2580")
            assertEquals(PinRecord.SET, PinStore(context).pinRecord())
            val damaged = pinFile.readText().dropLast(40)
            context.deleteSharedPreferences(PinStore.PREFS_NAME)
            pinFile.writeText(damaged)
            markers.edit().remove(marker).commit()

            val pins = PinStore(context)

            assertEquals(PinRecord.UNREADABLE, pins.pinRecord())
            assertTrue(pins.requiresAuthentication())
            assertEquals(damaged, pinFile.readText())
            assertFalse("a file that did not load has not been migrated", markers.getBoolean(marker, false))

            assertTrue(pins.clearPin())
            pins.refreshSession()
            assertEquals(PinRecord.NOT_SET, PinStore(context).pinRecord())
            assertFalse(pinFile.readText() == damaged)
            pins.setPin("2580")
            assertEquals(PinRecord.SET, PinStore(context).pinRecord())
        } finally {
            context.deleteSharedPreferences(PinStore.PREFS_NAME)
            (context.applicationContext as KeepMobileApp).reopenPinStore()
        }
    }

    @Test
    fun readingALegacySwitchLeavesADamagedFileAloneToo() {
        val damaged = "<map><string name="
        stage(damaged)
        val prefs = KeystoreEncryptedPrefs.create(context, PREFS_NAME)

        assertEquals(PrefRead.Unreadable, LegacyPrefsMigration.readBooleanForMigration(context, PREFS_NAME, "k", prefs))
        assertEquals(damaged, file.readText())
    }

    @Test
    fun discardingADamagedFileReplacesIt() {
        stage("<map><string name=")
        assertTrue(KeystoreEncryptedPrefs.discard(context, PREFS_NAME))
        assertTrue(KeystoreEncryptedPrefs.holdsNoEntries(context, PREFS_NAME))
    }

    @Test
    fun aFileThatLoadedIsNotReset() {
        assertTrue(KeystoreEncryptedPrefs.create(context, PREFS_NAME).edit().putString("k", "v").commit())
        // Loaded and good in memory, while a second look finds the file half written.
        file.writeText("<map><string name=")
        assertFalse(KeystoreEncryptedPrefs.startResetIfDamaged(context, PREFS_NAME) { error("must not reset") })
        assertEquals(PrefRead.Found("v"), KeystoreEncryptedPrefs.create(context, PREFS_NAME).readString("k"))
    }

    @Test
    fun aFileThatCannotBeReadIsNotReset() {
        assertTrue(file.mkdirs())
        try {
            assertFalse(KeystoreEncryptedPrefs.startResetIfDamaged(context, PREFS_NAME) { error("must not reset") })
        } finally {
            assertTrue(file.delete())
        }
    }

    @Test
    fun aResetThatCannotFinishIsStillOwed() {
        stage("<map><string name=")
        val failed = runCatching { KeystoreEncryptedPrefs.resetIfDamaged(context, PREFS_NAME) { error("not saved") } }
        assertTrue(failed.isFailure)
        assertEquals("nothing is reset before what has to go first", "<map><string name=", file.readText())

        assertTrue(KeystoreEncryptedPrefs.startResetIfDamaged(context, PREFS_NAME))
        assertTrue("owed until finished", KeystoreEncryptedPrefs.startResetIfDamaged(context, PREFS_NAME))
        val prefs = KeystoreEncryptedPrefs.create(context, PREFS_NAME)
        assertTrue(prefs.edit().putString("k", "v").commit())
        assertTrue("the note is not an entry of a lost key", prefs.edit().remove("never_written").commit())
        KeystoreEncryptedPrefs.finishReset(context, PREFS_NAME)
        assertFalse(KeystoreEncryptedPrefs.startResetIfDamaged(context, PREFS_NAME))
    }

    @Test
    fun losingWhoWasApprovedDropsWhatWasSavedForThem() {
        val app = context.applicationContext as KeepMobileApp
        val caller = InstrumentationRegistry.getInstrumentation().context.packageName
        val trustFile = File(context.dataDir, "shared_prefs/${CallerVerificationStore.PREFS_NAME}.xml")
        val callers = app.getCallerVerificationStore()!!
        callers.trustPackage(caller, callers.getPackageSignatureHash(caller)!!)
        runBlocking { app.getPermissionStore()!!.grantPermission(caller, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER) }
        AutoSigningSafeguards(context).setOptedIn(caller, true)
        context.deleteSharedPreferences(CallerVerificationStore.PREFS_NAME)
        trustFile.writeText("<map><string name=")

        KeepMobileApp::class.java.getDeclaredMethod("initializePermissionStore").apply { isAccessible = true }.invoke(app)

        assertTrue(runBlocking { app.getPermissionStore()!!.getPermissionsForCaller(caller) }.isEmpty())
        assertFalse(app.getAutoSigningSafeguards()!!.isOptedIn(caller))
        assertTrue(app.getCallerVerificationStore()!!.verifyOrTrust(caller) is CallerVerificationStore.VerificationResult.FirstUseRequiresApproval)
    }

    @Test
    fun damagedSettingsWithSafeDefaultsAreResetRatherThanRaising() {
        val markers = rawPrefs(context, "keep_migration_markers")
        val names = listOf(
            "keep_auto_start", "keep_foreground_service", "keep_onboarding", "keep_biometric_timeout",
        )
        // Marked is every launch after the first, and unmarked is a first one.
        for (marked in listOf(true, false)) {
            for (name in names) {
                context.deleteSharedPreferences(name)
                File(context.dataDir, "shared_prefs/$name.xml").writeText("<map><string name=")
                markers.edit().putBoolean("${name}_migrated_v1", marked).commit()
            }
            try {
                assertFalse(AutoStartStore(context).isEnabled())
                AutoStartStore(context).setEnabled(true)
                assertTrue(AutoStartStore(context).isEnabled())
                assertFalse(ForegroundServiceStore(context).isEnabled())
                assertFalse(OnboardingStore(context).isCompleted())
                val timeout = BiometricTimeoutStore(context)
                assertEquals(BiometricTimeoutStore.TIMEOUT_EVERY_TIME, timeout.getTimeout())
                assertTrue("a lock that may have been on stays on", timeout.isLockOnLaunchEnabled())
            } finally {
                names.forEach { context.deleteSharedPreferences(it) }
            }
        }
    }

    @Test
    fun anEmptyFileStillOpens() {
        stage("")
        val prefs = KeystoreEncryptedPrefs.create(context, PREFS_NAME)

        assertTrue(prefs.edit().putString("k", "v").commit())
        assertEquals(PrefRead.Found("v"), prefs.readString("k"))
    }

    private companion object {
        const val PREFS_NAME = "keep_unloadable_file_test"
    }
}
