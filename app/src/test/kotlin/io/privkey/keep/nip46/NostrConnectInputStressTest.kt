package io.privkey.keep.nip46

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class NostrConnectInputStressTest {

    private fun StringBuilder.appendCodePoint(cp: Int): StringBuilder = append(String(Character.toChars(cp)))

    private fun String.hasLoneSurrogate(): Boolean =
        indices.any { i ->
            val c = this[i]
            (c.isHighSurrogate() && (i + 1 >= length || !this[i + 1].isLowSurrogate())) ||
                (c.isLowSurrogate() && (i == 0 || !this[i - 1].isHighSurrogate()))
        }

    // The core caps a name at 50 chars (code points), and so does the app's sanitizer, so a name
    // the core let through is never cut inside a surrogate pair.
    @Test
    fun aCoreCappedNameIsNotCutInsideASurrogatePair() {
        val name = "a" + "𝐀".repeat(49)
        assertEquals(50, name.codePointCount(0, name.length))
        val shown = nostrconnectDisplayName(name)
        assertNotNull(shown)
        assertFalse("lone surrogate in ${shown!!.map { "%04X".format(it.code) }}", shown.hasLoneSurrogate())
    }

    @Test
    fun aCoreCappedNameOfAstralLettersIsShownWhole() {
        val name = "𐐀".repeat(30)
        assertEquals(name, nostrconnectDisplayName(name))
    }

    @Test
    fun displayNameNeverThrowsAndNeverReturnsBlank() {
        val rnd = Random(6451)
        repeat(20_000) {
            val name = buildString {
                repeat(rnd.nextInt(0, 60)) { append(rnd.nextInt(0, 0x10000).toChar()) }
            }
            val shown = nostrconnectDisplayName(name)
            if (shown != null) assertTrue(shown.isNotBlank())
        }
    }

    @Test
    fun noNonAsciiCharCaseFoldsOntoAHexDigit() {
        val hex = "0123456789abcdefABCDEF"
        val folding = (0x80..0xFFFF).map { it.toChar() }.filter { c ->
            hex.any { h -> c.toString().equals(h.toString(), ignoreCase = true) }
        }
        assertTrue("chars that would match a listed hex key: $folding", folding.isEmpty())
    }

    @Test
    fun aListedEntryOnlyMatchesTheWholeKey() {
        val pk = "ab".repeat(32)
        for (entry in listOf(" $pk", "$pk ", pk.dropLast(1), pk + "0", "", "\u0000$pk")) {
            assertFalse(entry, admitsNostrconnectClient(listOf(entry), pk, 0, 0, null))
        }
        assertTrue(admitsNostrconnectClient(listOf(pk.uppercase()), pk, 0, 0, null))
    }

    @Test
    fun generationBoundaries() {
        val pk = "a".repeat(64)
        assertTrue(admitsNostrconnectClient(listOf(pk), pk, generation = 7, everyClientRevokedAt = 7, clientRevokedAt = 7))
        assertFalse(admitsNostrconnectClient(listOf(pk), pk, generation = 7, everyClientRevokedAt = 8, clientRevokedAt = 0))
        assertTrue(admitsNostrconnectClient(listOf(pk), pk, generation = Long.MAX_VALUE, everyClientRevokedAt = Long.MAX_VALUE, clientRevokedAt = null))
        assertFalse(admitsNostrconnectClient(listOf(pk), pk, generation = -1, everyClientRevokedAt = 0, clientRevokedAt = null))
        val many = List(100_000) { "%064x".format(it) } + pk
        assertTrue(admitsNostrconnectClient(many, pk, 0, 0, null))
    }
}
