package io.privkey.keep.nip55

import androidx.room.Room
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.uniffi.Nip55ChainStatus
import io.privkey.keep.uniffi.nip55VerifyAuditChain
import kotlinx.coroutines.runBlocking
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

// Each schema in app/schemas is the one an installed app was left with at that version.
// A database is built from it on SQLCipher, then opened through Room with the app's
// migrations, which runs them and validates the result against the current entities.
// room-testing's MigrationTestHelper is not used: its schema reader needs a newer
// kotlinx.serialization than the app ships, and a test must not change the app's.
@RunWith(AndroidJUnit4::class)
class Nip55DatabaseMigrationTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val factory = SupportOpenHelperFactory(ByteArray(32) { it.toByte() })
    private val names = mutableListOf<String>()
    private val opened = mutableListOf<Nip55Database>()

    init {
        System.loadLibrary("sqlcipher")
    }

    @After
    fun cleanUp() {
        opened.forEach { it.close() }
        names.forEach { context.deleteDatabase(it) }
    }

    private fun createAt(version: Int, seed: (SupportSQLiteDatabase) -> Unit = {}): String {
        val name = "migration_test_v$version.db".also { names += it }
        context.deleteDatabase(name)
        val schema = instrumentation.context.assets
            .open("io.privkey.keep.nip55.Nip55Database/$version.json")
            .bufferedReader().use { JSONObject(it.readText()) }
            .getJSONObject("database")
        val statements = buildList {
            val entities = schema.getJSONArray("entities")
            for (i in 0 until entities.length()) {
                val entity = entities.getJSONObject(i)
                val table = entity.getString("tableName")
                add(entity.getString("createSql").replace("\${TABLE_NAME}", table))
                val indices = entity.optJSONArray("indices") ?: continue
                for (j in 0 until indices.length()) {
                    add(indices.getJSONObject(j).getString("createSql").replace("\${TABLE_NAME}", table))
                }
            }
            val setup = schema.getJSONArray("setupQueries")
            for (i in 0 until setup.length()) add(setup.getString(i))
        }
        val config = SupportSQLiteOpenHelper.Configuration.builder(context)
            .name(name)
            .callback(object : SupportSQLiteOpenHelper.Callback(version) {
                override fun onCreate(db: SupportSQLiteDatabase) = statements.forEach(db::execSQL)
                override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) =
                    error("a fresh database is not upgraded")
            })
            .build()
        factory.create(config).use { helper -> seed(helper.writableDatabase) }
        return name
    }

    private fun migrate(name: String): SupportSQLiteDatabase {
        val database = Room.databaseBuilder(context, Nip55Database::class.java, name)
            .openHelperFactory(factory)
            .addMigrations(*Nip55Database.MIGRATIONS)
            .build()
            .also { opened += it }
        return database.openHelper.writableDatabase
    }

    @Test
    fun everyEarlierVersionMigratesToTheCurrentSchema() {
        for (version in 1 until LATEST) {
            val db = migrate(createAt(version))
            assertEquals("from version $version", LATEST, db.version)
        }
    }

    private fun seedLegacyAudit(db: SupportSQLiteDatabase, rows: Int) = db.execSQL(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < $rows) " +
            "INSERT INTO nip55_audit_log (id, timestamp, callerPackage, requestType, eventKind, decision, wasAutomatic) " +
            "SELECT i, i, 'com.example.a', 'SIGN_EVENT', 1, 'allow', 0 FROM n"
    )

    private fun verifyMigratedAuditChain(): Nip55ChainStatus {
        val entries = runBlocking { opened.last().auditLogDao().getPage(Int.MAX_VALUE, 0) }
            .sortedBy { it.id }
            .map { it.toRustAuditEntry() }
        return nip55VerifyAuditChain(entries, ByteArray(32) { 7 })
    }

    // v0.3.0 kept 30 days of audit rows with no cap, all of them from before the hash chain.
    @Test
    fun aLegacyAuditLogOverTheVerifierCapKeepsItsNewest1024Rows() {
        val db = migrate(createAt(3) { seedLegacyAudit(it, 1030) })
        db.query("SELECT COUNT(*), MIN(id), MAX(id) FROM nip55_audit_log").use { c ->
            c.moveToNext()
            assertEquals(1024, c.getInt(0))
            assertEquals(7, c.getInt(1))
            assertEquals(1030, c.getInt(2))
        }
        assertEquals(Nip55ChainStatus.PartiallyVerified(1024u), verifyMigratedAuditChain())
    }

    @Test
    fun aLegacyAuditLogAtTheCapIsLeftWhole() {
        val db = migrate(createAt(3) { seedLegacyAudit(it, 1024) })
        db.query("SELECT COUNT(*), MIN(id) FROM nip55_audit_log").use { c ->
            c.moveToNext()
            assertEquals(1024, c.getInt(0))
            assertEquals(1, c.getInt(1))
        }
        assertEquals(Nip55ChainStatus.PartiallyVerified(1024u), verifyMigratedAuditChain())
    }

    // v0.3.0 shipped version 3, where a grant could have no event kind, two such grants for
    // one caller and request type did not collide on the unique index, and its lookup
    // returned the highest id among them. Each caller keeps that row, allow or deny.
    @Test
    fun grantsWithoutAKindFromVersion3KeepTheRowV030Enforced() {
        val name = createAt(3) { db ->
            db.execSQL("INSERT INTO nip55_permissions (id, callerPackage, requestType, eventKind, decision, expiresAt, createdAt) VALUES (1, 'com.example.a', 'GET_PUBLIC_KEY', NULL, 'deny', NULL, 100)")
            db.execSQL("INSERT INTO nip55_permissions (id, callerPackage, requestType, eventKind, decision, expiresAt, createdAt) VALUES (2, 'com.example.a', 'GET_PUBLIC_KEY', NULL, 'allow', NULL, 200)")
            db.execSQL("INSERT INTO nip55_permissions (id, callerPackage, requestType, eventKind, decision, expiresAt, createdAt) VALUES (3, 'com.example.a', 'SIGN_EVENT', 1, 'allow', NULL, 300)")
            db.execSQL("INSERT INTO nip55_permissions (id, callerPackage, requestType, eventKind, decision, expiresAt, createdAt) VALUES (4, 'com.example.b', 'GET_PUBLIC_KEY', NULL, 'allow', NULL, 400)")
            db.execSQL("INSERT INTO nip55_permissions (id, callerPackage, requestType, eventKind, decision, expiresAt, createdAt) VALUES (5, 'com.example.b', 'GET_PUBLIC_KEY', NULL, 'deny', NULL, 500)")
            // A deleted grant leaves its id in the sequence, and it must not be handed out again.
            db.execSQL("INSERT INTO nip55_permissions (id, callerPackage, requestType, eventKind, decision, expiresAt, createdAt) VALUES (9, 'com.example.c', 'GET_PUBLIC_KEY', NULL, 'allow', NULL, 900)")
            db.execSQL("DELETE FROM nip55_permissions WHERE id = 9")
            db.execSQL("INSERT INTO nip55_audit_log (timestamp, callerPackage, requestType, eventKind, decision, wasAutomatic) VALUES (400, 'com.example.a', 'GET_PUBLIC_KEY', NULL, 'allow', 0)")
        }

        val db = migrate(name)
        db.query("SELECT id, requestType, eventKind, decision FROM nip55_permissions ORDER BY id").use { c ->
            assertEquals(3, c.count)
            c.moveToNext()
            assertEquals(2, c.getInt(0))
            assertEquals(-1, c.getInt(2))
            assertEquals("allow", c.getString(3))
            c.moveToNext()
            assertEquals(3, c.getInt(0))
            assertEquals(1, c.getInt(2))
            c.moveToNext()
            assertEquals(5, c.getInt(0))
            assertEquals(-1, c.getInt(2))
            assertEquals("a later deny is kept over an earlier allow", "deny", c.getString(3))
        }
        db.query("SELECT eventKind FROM nip55_audit_log").use { c ->
            c.moveToNext()
            assertEquals(-1, c.getInt(0))
        }
        db.execSQL("INSERT INTO nip55_permissions (callerPackage, requestType, eventKind, decision, expiresAt, createdAt, createdAtElapsed, durationMs, relay) VALUES ('com.example.d', 'SIGN_EVENT', 1, 'allow', NULL, 1000, 0, NULL, '')")
        db.query("SELECT MAX(id) FROM nip55_permissions").use { c ->
            c.moveToNext()
            assertEquals("ids keep counting past the deleted grant", 10, c.getInt(0))
        }
    }

    @Test
    fun rowsFromVersion7SurviveAndGainTheirDefaults() {
        val name = createAt(7) { db ->
            db.execSQL(
                "INSERT INTO nip55_permissions (callerPackage, requestType, eventKind, decision, expiresAt, createdAt, createdAtElapsed, durationMs) " +
                    "VALUES ('com.example.a', 'SIGN_EVENT', 1, 'allow', NULL, 100, 5, NULL)"
            )
            db.execSQL(
                "INSERT INTO nip55_permissions (callerPackage, requestType, eventKind, decision, expiresAt, createdAt, createdAtElapsed, durationMs) " +
                    "VALUES ('com.example.a', 'SIGN_EVENT', 22242, 'allow', NULL, 100, 5, NULL)"
            )
            db.execSQL(
                "INSERT INTO nip55_audit_log (timestamp, callerPackage, requestType, eventKind, decision, wasAutomatic, previousHash, entryHash) " +
                    "VALUES (200, 'com.example.a', 'SIGN_EVENT', 1, 'allow', 1, NULL, 'h1')"
            )
            db.execSQL(
                "INSERT INTO nip55_app_settings (callerPackage, expiresAt, signPolicyOverride, createdAt, createdAtElapsed, durationMs) " +
                    "VALUES ('com.example.a', NULL, 2, 100, 5, NULL)"
            )
        }

        val db = migrate(name)
        db.query("SELECT eventKind, relay FROM nip55_permissions ORDER BY eventKind").use { c ->
            assertEquals(2, c.count)
            c.moveToNext()
            assertEquals(1, c.getInt(0))
            assertEquals("", c.getString(1))
            c.moveToNext()
            assertEquals(22242, c.getInt(0))
            assertEquals("a blanket kind 22242 grant becomes the all-relays wildcard", "*", c.getString(1))
        }
        db.query("SELECT entryHash, requestId FROM nip55_audit_log").use { c ->
            assertEquals(1, c.count)
            c.moveToNext()
            assertEquals("h1", c.getString(0))
            assertNull(c.getString(1))
        }
        db.query("SELECT signPolicyOverride FROM nip55_app_settings WHERE callerPackage = 'com.example.a'").use { c ->
            assertEquals(1, c.count)
            c.moveToNext()
            assertEquals(2, c.getInt(0))
        }
        db.execSQL("INSERT INTO event_log (timestamp, category, level, source, message) VALUES (300, 'RELAY', 'INFO', 's', 'm')")
        db.query("SELECT COUNT(*) FROM event_log").use { c ->
            c.moveToNext()
            assertEquals(1, c.getInt(0))
        }
    }

    @Test
    fun approvalsFromVersion10KeepTheirRowsWithNoOwnerRecorded() {
        val db = migrate(createAt(10) {
            it.execSQL(
                "INSERT INTO nip55_permissions (callerPackage, requestType, eventKind, decision, expiresAt, createdAt, createdAtElapsed, durationMs, relay) " +
                    "VALUES ('com.example.a', 'SIGN_EVENT', 1, 'allow', NULL, 100, 5, NULL, '')"
            )
        })
        db.query("SELECT (SELECT COUNT(*) FROM nip55_permissions), (SELECT COUNT(*) FROM nip55_approval_owner)").use { c ->
            c.moveToNext()
            assertEquals(1, c.getInt(0))
            assertEquals(0, c.getInt(1))
        }
    }

    private companion object {
        const val LATEST = 11
    }
}
