package io.privkey.keep

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SeedWordFieldTest {

    @Test
    fun anEmptyFieldIsNotAnError() {
        assertTrue(canBecomeSeedWord(""))
    }

    @Test
    fun aWordOnTheListIsAccepted() {
        assertTrue(canBecomeSeedWord("abandon"))
        assertTrue(canBecomeSeedWord("zoo"))
    }

    @Test
    fun aPrefixStillBeingTypedIsAccepted() {
        assertTrue(canBecomeSeedWord("aban"))
        assertTrue(canBecomeSeedWord("z"))
    }

    @Test
    fun aWordNoTypingCanCompleteIsFlagged() {
        assertFalse(canBecomeSeedWord("abandonx"))
        assertFalse(canBecomeSeedWord("qq"))
        assertFalse(canBecomeSeedWord("xyz"))
    }
}
