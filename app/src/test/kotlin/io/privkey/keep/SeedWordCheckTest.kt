package io.privkey.keep

import io.privkey.keep.ui.components.keyAlong
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SeedWordCheckTest {

    private val phrase = BIP39_WORD_LIST.take(12)

    @Test
    fun asksForThreeDifferentWordsInOrder() {
        repeat(200) {
            val questions = seedWordQuestions(phrase)
            val positions = questions.map { it.position }
            assertEquals(3, positions.distinct().size)
            assertEquals(positions.sorted(), positions)
            questions.forEach {
                assertEquals(phrase[it.position], it.answer)
                assertEquals(4, it.choices.distinct().size)
                assertEquals(1, it.choices.count(it::accepts))
                assertTrue("a full phrase needs no other words", phrase.containsAll(it.choices))
            }
        }
    }

    @Test
    fun everyPositionIsAskedAbout() {
        val asked = (1..200).flatMap { seedWordQuestions(phrase).map { it.position } }
        assertEquals(phrase.indices.toSet(), asked.toSet())
    }

    @Test
    fun aPhraseThatRepeatsOneWordStillHasFourChoices() {
        seedWordQuestions(List(12) { "all" }).forEach {
            assertEquals(4, it.choices.distinct().size)
            assertTrue(it.accepts("all"))
            assertEquals(1, it.choices.count(it::accepts))
        }
    }

    @Test
    fun noAnswerIsNotAccepted() {
        assertFalse(seedWordQuestions(phrase).first().accepts(null))
    }

    @Test
    fun aTapTurnsTheKeyItLandsOn() {
        // The round ends of the keys lie at the lower left, the bottom and the lower right.
        assertEquals(0, keyAlong(-156f, 90f))
        assertEquals(1, keyAlong(0f, 180f))
        assertEquals(2, keyAlong(156f, 90f))
        // The teeth are at the other end.
        assertEquals(0, keyAlong(156f, -90f))
        assertEquals(1, keyAlong(0f, -180f))
        assertEquals(2, keyAlong(-156f, -90f))
    }
}
