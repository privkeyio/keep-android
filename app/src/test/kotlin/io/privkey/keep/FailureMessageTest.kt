package io.privkey.keep

import io.privkey.keep.uniffi.KeepMobileException
import org.junit.Assert.assertEquals
import org.junit.Test

class FailureMessageTest {

    @Test
    fun oldBunkerSettingsThatWillNotReadPointToBunker() {
        assertEquals(LEGACY, failureMessage(KeepMobileException.BunkerLegacyRecordUnreadable(), FALLBACK, LEGACY))
    }

    @Test
    fun anyOtherFailureGetsTheGeneralMessage() {
        assertEquals(FALLBACK, failureMessage(KeepMobileException.BunkerConfigChanged(), FALLBACK, LEGACY))
        assertEquals(FALLBACK, failureMessage(IllegalStateException("x"), FALLBACK, LEGACY))
    }

    private companion object {
        const val FALLBACK = 1
        const val LEGACY = 2
    }
}
