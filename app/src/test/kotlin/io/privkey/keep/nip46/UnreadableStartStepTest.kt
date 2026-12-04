package io.privkey.keep.nip46

import io.privkey.keep.nip46.BunkerService.Companion.UnreadableStartStep
import io.privkey.keep.nip46.BunkerService.Companion.unreadableStartStep
import io.privkey.keep.uniffi.KeepMobileException
import org.junit.Assert.assertEquals
import org.junit.Test

class UnreadableStartStepTest {

    private val pending = KeepMobileException.BunkerLegacyMarksPending()
    private val unreadable = KeepMobileException.BunkerLegacyMarksUnreadable()
    private val revokesUnreadable = KeepMobileException.BunkerRevokesUnreadable()
    private val storage = KeepMobileException.StorageException("registry unreadable")

    @Test
    fun aPendingPlanTheAdoptFinishedIsRetried() {
        assertEquals(UnreadableStartStep.RETRY, unreadableStartStep(pending, adopted = true, attempt = 0))
    }

    @Test
    fun aPlanThatWillNotLoadIsRetriedThenOffersTheReset() {
        assertEquals(UnreadableStartStep.RETRY, unreadableStartStep(unreadable, adopted = false, attempt = 4))
        assertEquals(UnreadableStartStep.STUCK, unreadableStartStep(unreadable, adopted = false, attempt = 5))
    }

    @Test
    fun owedRevokesThatWillNotLoadAreRetriedThenOfferTheReset() {
        assertEquals(UnreadableStartStep.RETRY, unreadableStartStep(revokesUnreadable, adopted = false, attempt = 4))
        assertEquals(UnreadableStartStep.STUCK, unreadableStartStep(revokesUnreadable, adopted = false, attempt = 5))
    }

    @Test
    fun anAdoptThatFailsOtherwiseFailsTheStart() {
        assertEquals(UnreadableStartStep.FAIL, unreadableStartStep(storage, adopted = false, attempt = 0))
    }

    // Its write keeps failing, which a reset cannot help, so the start fails without the card.
    @Test
    fun aPlanStillPendingAfterTheRetriesFailsTheStart() {
        assertEquals(UnreadableStartStep.FAIL, unreadableStartStep(pending, adopted = true, attempt = 5))
    }
}
