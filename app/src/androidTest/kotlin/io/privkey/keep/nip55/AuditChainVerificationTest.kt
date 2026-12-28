package io.privkey.keep.nip55

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.privkey.keep.storage.KeystoreEncryptedPrefs
import io.privkey.keep.storage.PrefRead
import io.privkey.keep.storage.corruptStoredValue
import io.privkey.keep.storage.forgetWriteProbe
import io.privkey.keep.storage.writeAndFindStoredName
import io.privkey.keep.uniffi.Nip55RequestType
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * DESTRUCTIVE: this suite operates on the production audit log. verifyAuditChain
 * reads the Keystore-backed HMAC key and audit anchor wired up only by
 * Nip55Database.getInstance, so setup/teardown call PermissionStore.clearAuditLog()
 * on the real on-device database. Running these tests wipes any existing audit-log
 * entries on the device/emulator. Do not point this at a device whose audit log
 * you need to keep.
 */
@RunWith(AndroidJUnit4::class)
class AuditChainVerificationTest {

    private lateinit var database: Nip55Database
    private lateinit var store: PermissionStore

    private val context: Context get() = ApplicationProvider.getApplicationContext()

    @Before
    fun setup() = runBlocking {
        // Must use the production singleton, not Room.inMemoryDatabaseBuilder like the
        // sibling store tests: getInstance is what wires up the Keystore-backed HMAC key
        // and audit anchor that verifyAuditChain reads. An in-memory DB has neither.
        database = Nip55Database.getInstance(context)
        store = PermissionStore(database)
        store.clearAuditLog()
    }

    @After
    fun teardown() = runBlocking {
        // Rewrites the anchor entry readably and drops the four an earlier version kept,
        // which is what undoes the staged faults below.
        if (::store.isInitialized) store.clearAuditLog()
        forgetWriteProbe(context, DB_PREFS)
    }

    /**
     * Stages the fault the anchor reads could not distinguish: an entry that is on disk
     * and will not decrypt.
     *
     * Names are stored hashed, so the entry is identified by being the one a write adds,
     * which means dropping it first. [rewrite] has to put back what was there, since the
     * anchor is read as a pair.
     */
    private fun corruptStored(key: String, rewrite: () -> Unit) {
        KeystoreEncryptedPrefs.create(context, DB_PREFS).edit().remove(key).commit()
        corruptStoredValue(context, DB_PREFS, writeAndFindStoredName(context, DB_PREFS, rewrite))
    }

    private fun prefs() = KeystoreEncryptedPrefs.create(context, DB_PREFS)

    /** Corrupts the one anchor entry in place, holding [entry] until then. */
    private fun corruptAnchorEntry(entry: String = checkNotNull(prefs().getString(KEY_STATE, null))) {
        corruptStored(KEY_STATE) { prefs().edit().putString(KEY_STATE, entry).commit() }
    }

    /** Replaces the one entry with the four an earlier version kept, for the current anchor. */
    private fun stageEarlierFourEntries(tamper: Boolean?, clearPending: Boolean? = null) {
        val anchor = checkNotNull(Nip55Database.readAuditAnchorState().anchor)
        val editor = prefs().edit()
            .remove(KEY_STATE)
            .putLong(KEY_ANCHOR_COUNT, anchor.entryCount)
            .putString(KEY_ANCHOR_HASH, anchor.latestEntryHash)
        tamper?.let { editor.putBoolean(KEY_TAMPER, it) }
        clearPending?.let { editor.putBoolean(KEY_CLEAR_PENDING, it) }
        editor.commit()
    }

    private fun assertMovedToTheOneEntry() {
        assertTrue("the write must leave the one entry", prefs().contains(KEY_STATE))
        for (key in listOf(KEY_ANCHOR_COUNT, KEY_ANCHOR_HASH, KEY_TAMPER, KEY_CLEAR_PENDING)) {
            assertFalse("$key must be dropped in the same commit", prefs().contains(key))
        }
    }

    @Test
    fun logOperationProducesVerifiableChain() = runBlocking {
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = true)
        store.logOperation("com.test.app", Nip55RequestType.GET_PUBLIC_KEY, null, "allow", wasAutomatic = false)
        store.logOperation("com.other.app", Nip55RequestType.SIGN_EVENT, 4, "deny", wasAutomatic = false)

        assertEquals(3, store.getAuditLog(10).size)
        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())
    }

    @Test
    fun keyExportProducesVerifiableChain() = runBlocking {
        store.logKeyExport(AUDIT_OP_EXPORT_NCRYPTSEC)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        store.logKeyExport(AUDIT_OP_EXPORT_SHARE)

        val entries = store.getAuditLog(10)
        assertEquals(3, entries.size)
        // The self-initiated export entries chain in with the same tamper-evident HMAC.
        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())
        val exports = entries.filter { it.callerPackage == SELF_CALLER }
        assertEquals(2, exports.size)
        assertTrue(exports.any { it.requestType == AUDIT_OP_EXPORT_NCRYPTSEC })
        assertTrue(exports.any { it.requestType == AUDIT_OP_EXPORT_SHARE })
    }

    @Test
    fun tamperedAuditRowBreaksChain() = runBlocking {
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = true)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)

        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())

        // Tamper a MIDDLE row, not the tail: the flagged id must then differ from the
        // latest id, so this proves the walk pinpoints the corrupted entry rather than
        // just echoing the chain tail. Mutate it out-of-band (bypassing the write seam,
        // leaving its stale entryHash) so the Rust walk recomputes a mismatch; the
        // unchanged tail keeps the anchor consistent, so detection can only come from
        // the Rust HMAC walk, whose flagged id resolveChainVerification returns verbatim.
        val rows = store.getAuditLog(10).sortedBy { it.id }
        val tampered = rows[rows.size / 2]
        database.openHelper.writableDatabase.execSQL(
            "UPDATE nip55_audit_log SET decision = 'deny' WHERE id = ?",
            arrayOf<Any?>(tampered.id)
        )

        val flaggedId = when (val result = store.verifyAuditChain()) {
            is ChainVerificationResult.Tampered -> result.entryId
            is ChainVerificationResult.Broken -> result.entryId
            else -> throw AssertionError("expected Tampered/Broken but was $result")
        }
        assertEquals(tampered.id, flaggedId)
        // Guard that this really tampered a non-tail row, so the assertion above proves
        // pinpointing and not a tail-id echo.
        assertTrue(tampered.id != rows.last().id)
    }

    @Test
    fun aLogOfSeveralPagesVerifiesAndATamperedRowOnALaterPageIsPinpointed() = runBlocking {
        val total = AuditLogWriter.AUDIT_PAGE_SIZE * 2 + 3
        store.logOperation("com.first.app", Nip55RequestType.SIGN_EVENT, 7, "allow", wasAutomatic = false)
        repeat(total - 2) {
            store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        }
        store.logOperation("com.last.app", Nip55RequestType.SIGN_EVENT, 7, "allow", wasAutomatic = false)
        assertEquals(total, store.getAuditLogCount())

        // Familiarity is built from the paged walk, so rows on the first and last pages count.
        assertTrue(store.hasSignedKindBefore("com.first.app", 7))
        assertTrue(store.hasSignedKindBefore("com.last.app", 7))
        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())

        val rows = store.getAuditLog(total).sortedBy { it.id }
        val tampered = rows[AuditLogWriter.AUDIT_PAGE_SIZE + 5]
        database.openHelper.writableDatabase.execSQL(
            "UPDATE nip55_audit_log SET decision = 'deny' WHERE id = ?",
            arrayOf<Any?>(tampered.id)
        )

        assertEquals(ChainVerificationResult.Tampered(tampered.id), store.verifyAuditChain())
    }

    @Test
    fun aRowForgedAtTheLowestPossibleIdIsNotSkipped() = runBlocking {
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())

        database.openHelper.writableDatabase.execSQL(
            "INSERT INTO nip55_audit_log (id, timestamp, callerPackage, requestType, eventKind, decision, wasAutomatic, previousHash, entryHash, requestId) " +
                "VALUES (?, 0, 'com.forged.app', 'SIGN_EVENT', 1, 'allow', 0, NULL, '', NULL)",
            arrayOf<Any?>(Long.MIN_VALUE)
        )

        val result = store.verifyAuditChain()
        assertTrue(
            "expected a forged row to fail verification but was $result",
            result !is ChainVerificationResult.Valid && result !is ChainVerificationResult.PartiallyVerified
        )
    }

    @Test
    fun anUnreadableAnchorEntryIsTamperRatherThanAnUnpinnedChain() = runBlocking {
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())

        corruptAnchorEntry()

        // Read as an absence this would be rows with no anchor, which is tamper too, but
        // the fault itself has to be what flags it.
        val result = store.verifyAuditChain()
        assertTrue("expected Tampered but was $result", result is ChainVerificationResult.Tampered)
    }

    @Test
    fun aRecordedTamperCannotBeDeletedApartFromTheAnchor() = runBlocking {
        // Tamper is caught at the next write, which then re-pins the anchor to the live
        // table, so the anchor alone no longer evidences anything and the flag is all that
        // is left. It is held in the one entry with the anchor, so there is no flag entry
        // to delete on its own.
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        database.openHelper.writableDatabase.execSQL("DELETE FROM nip55_audit_log WHERE id = (SELECT MAX(id) FROM nip55_audit_log)")
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        assertTrue("the write must have caught the truncation", Nip55Database.readAuditAnchorState().flagged)

        assertFalse("no flag entry is left to delete", prefs().contains(KEY_TAMPER))

        val result = store.verifyAuditChain()
        assertTrue("expected Tampered but was $result", result is ChainVerificationResult.Tampered)
    }

    @Test
    fun anUnreadableEntryCarryingAPendingClearDoesNotCompleteIt() = runBlocking {
        // A clear marker inside an entry that will not decrypt is not acted on. Acting on
        // it resets the anchor against an empty table, which is exactly the state a full
        // truncation leaves and the only state where the anchor still holds the evidence.
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        database.openHelper.writableDatabase.execSQL("DELETE FROM nip55_audit_log")
        val anchor = Nip55Database.readAuditAnchorState().anchor
        corruptAnchorEntry(encodeAuditAnchorState(anchor, flagged = false, clearPending = true))

        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)

        val result = store.verifyAuditChain()
        assertTrue("expected Tampered but was $result", result is ChainVerificationResult.Tampered)
    }

    @Test
    fun theClearMarkerWritesCarryAnUnreadableEntryAsTheFlag() = runBlocking {
        // A clear whose transaction fails sets and then drops the marker over whatever it
        // read. Over an unreadable entry both writes must keep the fault, or the pair
        // leaves no anchor and no flag, which reads as a chain never pinned.
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        corruptAnchorEntry()

        Nip55Database.setAuditClearPending()
        Nip55Database.clearAuditClearPending()

        val state = Nip55Database.readAuditAnchorState()
        assertTrue("the fault must be written down as the flag", state.flagged)
        assertFalse(state.clearPending)
    }

    private fun removeStored(vararg keys: String) {
        val editor = KeystoreEncryptedPrefs.create(context, DB_PREFS).edit()
        keys.forEach { editor.remove(it) }
        editor.commit()
    }

    @Test
    fun anUnreadableAnchorEntryIsRecordedInTheStickyFlag() = runBlocking {
        // The verify pass is where this one is seen when no write follows, and it has to
        // write the fault down where the next write keeps it.
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        corruptAnchorEntry()

        val result = store.verifyAuditChain()
        assertTrue("expected Tampered but was $result", result is ChainVerificationResult.Tampered)
        assertTrue("the fault has to be recorded where it is sticky", Nip55Database.readAuditAnchorState().flagged)
    }

    @Test
    fun theEvidenceOutlivesTheRewriteOfTheEntryThatCarriedIt() = runBlocking {
        // One write observes the corrupted entry, and the anchor advance after it replaces
        // the entry with a readable one, which has to carry the tamper flag forward.
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        corruptAnchorEntry()

        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        assertTrue("the rewritten entry must be readable", prefs().readString(KEY_STATE) is PrefRead.Found)

        val result = store.verifyAuditChain()
        assertTrue("expected Tampered but was $result", result is ChainVerificationResult.Tampered)
    }

    @Test
    fun aFaultSurvivesTheResetThatFinishesAnInterruptedClear() = runBlocking {
        // A clear whose anchor reset was lost to a crash leaves a readable pending marker
        // over an empty table, and the reconcile that finishes it rewrites the anchor
        // readably. A fault seen by the read before it has to outlive that, or the
        // reconcile erases the only evidence of it before anything records it. Only the
        // four entries an earlier version kept can hold a readable marker beside a fault.
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        database.openHelper.writableDatabase.execSQL("DELETE FROM nip55_audit_log")
        stageEarlierFourEntries(tamper = null, clearPending = true)
        corruptStored(KEY_TAMPER) { prefs().edit().putBoolean(KEY_TAMPER, false).commit() }

        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)

        assertTrue(
            "the reset rewrote the entry that carried the fault, so only the flag is left",
            Nip55Database.readAuditAnchorState().flagged
        )
    }

    @Test
    fun deletingTheAnchorEntryAfterATruncationIsTamperNotAFreshStart() = runBlocking {
        // Every sanctioned write leaves an anchor beside its rows, so rows with none mean
        // the entry was deleted. Trusting the table then would pin a truncated tail as the
        // whole history.
        repeat(3) { store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false) }
        val newest = store.getAuditLog(10).maxBy { it.id }
        database.openHelper.writableDatabase.execSQL("DELETE FROM nip55_audit_log WHERE id = ?", arrayOf<Any?>(newest.id))
        removeStored(KEY_STATE, KEY_ANCHOR_COUNT, KEY_ANCHOR_HASH, KEY_TAMPER, KEY_CLEAR_PENDING)

        val result = store.verifyAuditChain()
        assertTrue("expected Tampered but was $result", result is ChainVerificationResult.Tampered)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        assertTrue("the next write must record it", Nip55Database.readAuditAnchorState().flagged)
    }

    @Test
    fun theLaunchPruneFlagsRowsWithNoAnchor() = runBlocking {
        // An install upgraded straight from before the anchor looks the same as one whose
        // anchor was deleted, so it is flagged too, and clearing the log is the way out.
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        removeStored(KEY_STATE, KEY_ANCHOR_COUNT, KEY_ANCHOR_HASH, KEY_TAMPER, KEY_CLEAR_PENDING)

        store.cleanupExpired()

        assertTrue(Nip55Database.readAuditAnchorState().flagged)
        store.clearAuditLog()
        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())
    }

    @Test
    fun anAnchoredLogCountsAKindAsSignedBefore() = runBlocking {
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        assertTrue(store.hasSignedKindBefore("com.test.app", 1))
    }

    @Test
    fun rowsWithNoAnchorDoNotCountAKindAsSignedBefore() = runBlocking {
        // Otherwise deleting the anchor entry beside forged rows would lift the first-kind
        // risk factor for the forging app.
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        removeStored(KEY_STATE, KEY_ANCHOR_COUNT, KEY_ANCHOR_HASH, KEY_TAMPER, KEY_CLEAR_PENDING)
        assertFalse(store.hasSignedKindBefore("com.test.app", 1))
    }

    @Test
    fun aCrashAfterTheFirstInsertIsHealedNotFlagged() = runBlocking {
        // Rolls the anchor back to the empty pin the first append writes before its row,
        // which is what a crash between the insert and the advance leaves. The pin itself
        // is covered by theFirstAppendPinsAnEmptyAnchorBeforeItsRow.
        removeStored(KEY_STATE, KEY_ANCHOR_COUNT, KEY_ANCHOR_HASH, KEY_TAMPER, KEY_CLEAR_PENDING)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        Nip55Database.setAuditAnchor(AuditAnchor("", 0L))

        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())
        assertFalse(Nip55Database.readAuditAnchorState().flagged)
    }

    @Test
    fun anAppendOverAnEmptiedTableDoesNotRepinItsAnchor() = runBlocking {
        // The pin is written again over an empty anchor, never over one that counts rows,
        // or wiping the table would erase the evidence the anchor holds.
        repeat(2) { store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false) }
        database.openHelper.writableDatabase.execSQL("DELETE FROM nip55_audit_log")

        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)

        assertTrue(Nip55Database.readAuditAnchorState().flagged)
    }

    @Test
    fun aFileHoldingEntriesFromTheOldestVersionsStillTakesItsFirstAppend() = runBlocking {
        // Such a file is marked for good, and removing an absent key from it reports failure.
        val cached = Nip55Database::class.java.getDeclaredField("auditPrefs").apply { isAccessible = true }
        val live = cached.get(null)
        val raw = context.getSharedPreferences(DB_PREFS, Context.MODE_PRIVATE)
        raw.edit().putString("__stranded_epoch__", "1").commit()
        try {
            cached.set(null, null)
            assertFalse("the file has to be marked", prefs().edit().remove("never_written").commit())
            store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
            assertEquals(1, store.getAuditLogCount())
            assertTrue(Nip55Database.resetAuditAnchor())
        } finally {
            raw.edit().remove("__stranded_epoch__").commit()
            cached.set(null, live)
        }
    }

    @Test
    fun theFirstAppendPinsAnEmptyAnchorBeforeItsRow() = runBlocking {
        // An append that fails inside its transaction leaves whatever was pinned before
        // it, which has to be an anchor, or a crash after a first insert reads as tamper.
        removeStored(KEY_STATE, KEY_ANCHOR_COUNT, KEY_ANCHOR_HASH, KEY_TAMPER, KEY_CLEAR_PENDING)
        val failed = runCatching {
            AuditLogWriter(database).append(
                buildLog = { error("the transaction fails before a row is built") },
                extraInTransaction = { error("interrupted") },
            )
        }
        assertTrue(failed.isFailure)

        assertEquals(0, store.getAuditLogCount())
        assertEquals(AuditAnchor("", 0L), Nip55Database.readAuditAnchorState().anchor)
    }

    @Test
    fun anEmptyLogWithNoAnchorIsValidAndItsFirstAppendIsAnchored() = runBlocking {
        removeStored(KEY_STATE, KEY_ANCHOR_COUNT, KEY_ANCHOR_HASH, KEY_TAMPER, KEY_CLEAR_PENDING)
        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())

        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)

        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())
        assertEquals(1L, Nip55Database.readAuditAnchorState().anchor?.entryCount)
    }

    @Test
    fun anUpgradedInstallCarriesItsTamperFlagIntoTheOneEntry() = runBlocking {
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        stageEarlierFourEntries(tamper = true)
        assertTrue("the earlier entries are read while the one entry is absent", Nip55Database.readAuditAnchorState().flagged)

        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)

        assertMovedToTheOneEntry()
        assertTrue(Nip55Database.readAuditAnchorState().flagged)
        val result = store.verifyAuditChain()
        assertTrue("expected Tampered but was $result", result is ChainVerificationResult.Tampered)
    }

    @Test
    fun anUpgradedInstallWithNoTamperMovesOverValid() = runBlocking {
        // The steady state of every install in the field: an anchor and no flag entry.
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)
        stageEarlierFourEntries(tamper = null)
        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())

        store.logOperation("com.test.app", Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false)

        assertMovedToTheOneEntry()
        assertEquals(ChainVerificationResult.Valid, store.verifyAuditChain())
        assertEquals(3L, Nip55Database.readAuditAnchorState().anchor?.entryCount)
    }

    private companion object {
        // Mirrors of the names PermissionDatabase stores these under. A rename there
        // leaves the fault staged on an entry nothing reads, which fails these loudly.
        const val DB_PREFS = "nip55_db_prefs"
        const val KEY_ANCHOR_COUNT = "audit_anchor_count"
        const val KEY_ANCHOR_HASH = "audit_anchor_hash"
        const val KEY_TAMPER = "audit_tamper_detected"
        const val KEY_CLEAR_PENDING = "audit_clear_pending"
        const val KEY_STATE = "audit_anchor_state"
    }
}
