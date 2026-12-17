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

    @Test
    fun aFocusedFieldIsMarkedOnlyWhenNoTypingCanCompleteIt() {
        assertFalse(isNotASeedWord("aban", focused = true))
        assertTrue(isNotASeedWord("qq", focused = true))
        assertFalse(isNotASeedWord("", focused = true))
    }

    @Test
    fun anUnfocusedFieldIsMarkedUnlessItHoldsAWholeWord() {
        assertTrue(isNotASeedWord("aban", focused = false))
        assertTrue(isNotASeedWord("qq", focused = false))
        assertFalse(isNotASeedWord("abandon", focused = false))
        assertFalse(isNotASeedWord("", focused = false))
    }
}
