package io.privkey.keep.nip55

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.privkey.keep.uniffi.Nip55RequestType
import kotlinx.coroutines.runBlocking
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class UnnamedKindApprovalTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @After
    fun cleanUp() {
        context.deleteDatabase(NAME)
    }

    private fun <T> open(block: suspend (Nip55Database) -> T): T {
        val database = Nip55Database.builder(context, NAME, SupportOpenHelperFactory(ByteArray(32) { 7 })).build()
        return try {
            runBlocking { block(database) }
        } finally {
            database.close()
        }
    }

    private fun row(app: String, type: Nip55RequestType, kind: Int, decision: String) = Nip55Permission(
        callerPackage = app, requestType = type.name, eventKind = kind, decision = decision, expiresAt = null, createdAt = 1
    )

    @Test
    fun opening_dropsOnlyApprovalsToSignThatNameNoKind() {
        val kept = listOf(
            row("a", Nip55RequestType.SIGN_EVENT, 1, "allow"),
            row("a", Nip55RequestType.NIP44_ENCRYPT, EVENT_KIND_GENERIC, "allow"),
            row("b", Nip55RequestType.SIGN_EVENT, EVENT_KIND_GENERIC, "deny"),
            row("c", Nip55RequestType.SIGN_EVENT, EVENT_KIND_GENERIC, "ask")
        )
        val dropped = listOf(
            row("a", Nip55RequestType.SIGN_EVENT, EVENT_KIND_GENERIC, "allow"),
            row("d", Nip55RequestType.SIGN_EVENT, EVENT_KIND_GENERIC, "ALLOW")
        )
        open { database ->
            (kept + dropped).forEach { database.permissionDao().insertPermission(it) }
            assertEquals(PermissionDecision.ALLOW, PermissionStore(database).getPermissionDecision("a", Nip55RequestType.SIGN_EVENT, 7))
        }

        open { database ->
            val left = database.permissionDao().getAll().map { it.copy(id = 0) }
            assertEquals(kept.toSet(), left.toSet())
            val store = PermissionStore(database)
            assertNull("a kind never named asks again", store.getPermissionDecision("a", Nip55RequestType.SIGN_EVENT, 7))
            assertEquals(PermissionDecision.ALLOW, store.getPermissionDecision("a", Nip55RequestType.SIGN_EVENT, 1))
            assertEquals(PermissionDecision.DENY, store.getPermissionDecision("b", Nip55RequestType.SIGN_EVENT, 7))
        }
    }

    private companion object {
        const val NAME = "unnamed_kind_approval_test.db"
    }
}
