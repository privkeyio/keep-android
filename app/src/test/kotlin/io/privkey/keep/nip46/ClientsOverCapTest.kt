package io.privkey.keep.nip46

import org.junit.Assert.assertEquals
import org.junit.Test

class ClientsOverCapTest {

    private val full = List(BunkerService.MAX_AUTHORIZED_CLIENTS) { "%064x".format(it) }

    @Test
    fun aListWithinTheCapHasNothingOverIt() {
        assertEquals(emptyList<String>(), BunkerService.clientsOverCap(full))
    }

    @Test
    fun theOldestClientsPastTheCapAreOverIt() {
        assertEquals(listOf(A, B), BunkerService.clientsOverCap(listOf(A, B) + full))
    }

    private companion object {
        const val A = "aa00000000000000000000000000000000000000000000000000000000000000"
        const val B = "bb00000000000000000000000000000000000000000000000000000000000000"
    }
}
