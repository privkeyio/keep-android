package io.privkey.keep.nip46

import io.privkey.keep.nip46.BunkerService.Companion.LegacyMarksStartStep
import io.privkey.keep.nip46.BunkerService.Companion.legacyMarksStartStep
import io.privkey.keep.uniffi.KeepMobileException
import org.junit.Assert.assertEquals
import org.junit.Test

class LegacyMarksStartStepTest {

    private val pending = KeepMobileException.BunkerLegacyMarksPending()
    private val unreadable = KeepMobileException.BunkerLegacyMarksUnreadable()
    private val storage = KeepMobileException.StorageException("registry unreadable")

    @Test
    fun aPendingPlanTheAdoptFinishedIsRetried() {
        assertEquals(LegacyMarksStartStep.RETRY, legacyMarksStartStep(pending, adopted = true, attempt = 0))
    }

    @Test
    fun aPlanThatWillNotLoadIsRetriedThenOffersTheReset() {
        assertEquals(LegacyMarksStartStep.RETRY, legacyMarksStartStep(unreadable, adopted = false, attempt = 4))
        assertEquals(LegacyMarksStartStep.STUCK, legacyMarksStartStep(unreadable, adopted = false, attempt = 5))
    }

    @Test
    fun anAdoptThatFailsOtherwiseFailsTheStart() {
        assertEquals(LegacyMarksStartStep.FAIL, legacyMarksStartStep(storage, adopted = false, attempt = 0))
    }

    // Its write keeps failing, which a reset cannot help, so the start fails without the card.
    @Test
    fun aPlanStillPendingAfterTheRetriesFailsTheStart() {
        assertEquals(LegacyMarksStartStep.FAIL, legacyMarksStartStep(pending, adopted = true, attempt = 5))
    }
}
