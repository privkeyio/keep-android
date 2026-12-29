package io.privkey.keep.nip55

import androidx.room.*

@Dao
interface Nip55PermissionDao {
    @Query("""
        SELECT * FROM nip55_permissions
        WHERE callerPackage = :callerPackage
        AND requestType = :requestType
        AND eventKind = :eventKind
        AND relay = :relay
        ORDER BY eventKind DESC
        LIMIT 1
    """)
    suspend fun getPermission(callerPackage: String, requestType: String, eventKind: Int, relay: String): Nip55Permission?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertPermission(permission: Nip55Permission)

    @Query("""
        DELETE FROM nip55_permissions WHERE
        (expiresAt IS NOT NULL AND expiresAt <= :now)
        OR (expiresAt IS NOT NULL AND :now < createdAt)
        OR (createdAtElapsed > 0 AND durationMs IS NOT NULL AND (createdAtElapsed + durationMs) <= :nowElapsed)
        OR (createdAtElapsed > 0 AND durationMs IS NOT NULL AND createdAtElapsed > :nowElapsed)
        OR (createdAtElapsed <= 0 AND durationMs IS NOT NULL AND (createdAt + durationMs) <= :now)
        OR (createdAtElapsed <= 0 AND durationMs IS NOT NULL AND :now < createdAt)
    """)
    suspend fun deleteExpired(now: Long = System.currentTimeMillis(), nowElapsed: Long = android.os.SystemClock.elapsedRealtime())

    @Query("DELETE FROM nip55_permissions WHERE callerPackage = :callerPackage")
    suspend fun deleteForCaller(callerPackage: String)

    // Everything the app's expiry window granted, but neither a refusal nor an explicit
    // "always ask": both are standing instructions about the app rather than part of the
    // time-boxed grant, both are written only by the user's own toggle with no expiry of
    // their own, and an ASK row blocks the policy auto-approve, so deleting it would hand
    // back an auto-approve the user had switched off. LOWER() to match the core's to_ascii_lowercase rather than
    // because the column holds mixed case; every writer stores lowercase, since
    // PermissionDecision.toString() is overridden to name.lowercase().
    @Query("DELETE FROM nip55_permissions WHERE callerPackage = :callerPackage AND LOWER(decision) NOT IN ('deny', 'ask')")
    suspend fun deleteGrantsForCaller(callerPackage: String)

    @Query("SELECT * FROM nip55_permissions WHERE LOWER(decision) = 'allow' AND expiresAt IS NULL AND durationMs IS NULL")
    suspend fun getUnboundedAllows(): List<Nip55Permission>

    @Query("SELECT * FROM nip55_permissions WHERE LOWER(decision) = 'allow'")
    suspend fun getAllows(): List<Nip55Permission>

    // Bounds the lifetime only, and only while the row is still the unbounded allow it was
    // read as, so a decision the user changed since is left as it stands.
    @Query("""
        UPDATE nip55_permissions SET expiresAt = :expiresAt, durationMs = :durationMs
        WHERE id = :id AND LOWER(decision) = 'allow' AND expiresAt IS NULL AND durationMs IS NULL
    """)
    suspend fun boundUnboundedAllow(id: Long, expiresAt: Long, durationMs: Long): Int

    @Query("DELETE FROM nip55_permissions WHERE callerPackage LIKE 'nip46:%'")
    suspend fun deleteNip46Permissions()

    @Query("DELETE FROM nip55_permissions WHERE callerPackage = :callerPackage AND requestType = :requestType")
    suspend fun deleteForCallerAndType(callerPackage: String, requestType: String)

    @Query("SELECT * FROM nip55_permissions ORDER BY createdAt DESC")
    suspend fun getAll(): List<Nip55Permission>

    @Query("""
        SELECT DISTINCT callerPackage FROM nip55_permissions WHERE
        (expiresAt IS NULL OR expiresAt > :now)
        AND (expiresAt IS NULL OR :now >= createdAt)
        AND (createdAtElapsed <= 0 OR durationMs IS NULL OR (createdAtElapsed + durationMs) > :nowElapsed)
        AND (createdAtElapsed <= 0 OR durationMs IS NULL OR createdAtElapsed <= :nowElapsed)
        AND (createdAtElapsed > 0 OR durationMs IS NULL OR (createdAt + durationMs) > :now)
        AND (createdAtElapsed > 0 OR durationMs IS NULL OR :now >= createdAt)
    """)
    suspend fun getAllCallerPackages(now: Long, nowElapsed: Long = android.os.SystemClock.elapsedRealtime()): List<String>

    @Query("""
        SELECT * FROM nip55_permissions WHERE callerPackage = :callerPackage
        AND (expiresAt IS NULL OR expiresAt > :now)
        AND (expiresAt IS NULL OR :now >= createdAt)
        AND (createdAtElapsed <= 0 OR durationMs IS NULL OR (createdAtElapsed + durationMs) > :nowElapsed)
        AND (createdAtElapsed <= 0 OR durationMs IS NULL OR createdAtElapsed <= :nowElapsed)
        AND (createdAtElapsed > 0 OR durationMs IS NULL OR (createdAt + durationMs) > :now)
        AND (createdAtElapsed > 0 OR durationMs IS NULL OR :now >= createdAt)
        ORDER BY createdAt DESC
    """)
    suspend fun getForCaller(callerPackage: String, now: Long, nowElapsed: Long = android.os.SystemClock.elapsedRealtime()): List<Nip55Permission>

    @Query("""
        SELECT COUNT(*) FROM nip55_permissions WHERE callerPackage = :callerPackage
        AND (expiresAt IS NULL OR expiresAt > :now)
        AND (expiresAt IS NULL OR :now >= createdAt)
        AND (createdAtElapsed <= 0 OR durationMs IS NULL OR (createdAtElapsed + durationMs) > :nowElapsed)
        AND (createdAtElapsed <= 0 OR durationMs IS NULL OR createdAtElapsed <= :nowElapsed)
        AND (createdAtElapsed > 0 OR durationMs IS NULL OR (createdAt + durationMs) > :now)
        AND (createdAtElapsed > 0 OR durationMs IS NULL OR :now >= createdAt)
    """)
    suspend fun getPermissionCountForCaller(callerPackage: String, now: Long, nowElapsed: Long = android.os.SystemClock.elapsedRealtime()): Int

    @Query("DELETE FROM nip55_permissions WHERE callerPackage = :callerPackage AND requestType = :requestType AND eventKind = :eventKind")
    suspend fun deleteForCallerAndTypeAndEventKind(callerPackage: String, requestType: String, eventKind: Int)

    @Query("DELETE FROM nip55_permissions WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("SELECT DISTINCT callerPackage FROM nip55_permissions ORDER BY callerPackage")
    suspend fun getDistinctCallers(): List<String>

    @Query("UPDATE nip55_permissions SET decision = :decision WHERE id = :id")
    suspend fun updateDecision(id: Long, decision: String): Int

    // Moving a row to allow can tighten its lifetime, which has to land with the
    // decision rather than after it: a row that is allow with its old unbounded
    // lifetime is the thing being prevented, so the two are one write.
    @Query("""
        UPDATE nip55_permissions
        SET decision = :decision, expiresAt = :expiresAt, createdAt = :createdAt,
            createdAtElapsed = :createdAtElapsed, durationMs = :durationMs
        WHERE id = :id
    """)
    suspend fun updateDecisionWithLifetime(
        id: Long,
        decision: String,
        expiresAt: Long?,
        createdAt: Long,
        createdAtElapsed: Long,
        durationMs: Long?
    ): Int

    // A flip offers no duration, so a row moved to deny or ask drops whatever
    // lifetime it was carrying rather than inheriting one nobody chose. An
    // expiring refusal is swept by deleteExpired, which has no decision filter,
    // and the resolver skips an expired row whatever its decision, so a bound
    // left here ends the refusal rather than the grant. A deny the user time-boxed
    // at the prompt is a different thing and is not written through here.
    @Query("UPDATE nip55_permissions SET decision = :decision, expiresAt = NULL, durationMs = NULL WHERE id = :id")
    suspend fun updateDecisionClearingLifetime(id: Long, decision: String): Int

    @Query("SELECT * FROM nip55_permissions WHERE id = :id")
    suspend fun getById(id: Long): Nip55Permission?

    @Query("DELETE FROM nip55_permissions")
    suspend fun deleteAll()

    @Query("SELECT account FROM nip55_approval_owner")
    suspend fun getOwner(): String?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun setOwner(owner: Nip55ApprovalOwner)

    @Query("DELETE FROM nip55_approval_owner")
    suspend fun deleteOwner()
}

@Dao
interface Nip55AuditLogDao {
    @Insert
    suspend fun insert(log: Nip55AuditLog): Long

    @Query("SELECT * FROM nip55_audit_log ORDER BY timestamp DESC LIMIT :limit")
    suspend fun getRecent(limit: Int = 100): List<Nip55AuditLog>

    @Query("SELECT * FROM nip55_audit_log WHERE callerPackage = :callerPackage ORDER BY timestamp DESC LIMIT :limit")
    suspend fun getForCaller(callerPackage: String, limit: Int = 100): List<Nip55AuditLog>

    @Query("DELETE FROM nip55_audit_log WHERE timestamp < :before")
    suspend fun deleteOlderThan(before: Long)

    @Query("SELECT MAX(timestamp) FROM nip55_audit_log WHERE callerPackage = :callerPackage AND decision = 'allow'")
    suspend fun getLastUsedTime(callerPackage: String): Long?

    @Query("SELECT * FROM nip55_audit_log ORDER BY timestamp DESC LIMIT :limit OFFSET :offset")
    suspend fun getPage(limit: Int, offset: Int): List<Nip55AuditLog>

    @Query("SELECT * FROM nip55_audit_log WHERE callerPackage = :callerPackage ORDER BY timestamp DESC LIMIT :limit OFFSET :offset")
    suspend fun getPageForCaller(callerPackage: String, limit: Int, offset: Int): List<Nip55AuditLog>

    @Query("SELECT DISTINCT callerPackage FROM nip55_audit_log ORDER BY callerPackage")
    suspend fun getDistinctCallers(): List<String>

    @Query("""
        SELECT MAX(timestamp) FROM nip55_audit_log
        WHERE callerPackage = :callerPackage
        AND requestType = :requestType
        AND eventKind = :eventKind
        AND decision = 'allow'
    """)
    suspend fun getLastUsedTimeForPermission(callerPackage: String, requestType: String, eventKind: Int): Long?

    @Query("SELECT COUNT(*) FROM nip55_audit_log WHERE callerPackage = :packageName AND timestamp >= :since")
    suspend fun countSince(packageName: String, since: Long): Int

    @Query("SELECT entryHash FROM nip55_audit_log ORDER BY id DESC LIMIT 1")
    suspend fun getLastEntryHash(): String?

    @Query("SELECT previousHash FROM nip55_audit_log ORDER BY id DESC LIMIT 1")
    suspend fun getLastPreviousHash(): String?

    // A null cursor is the first page, so no id, not even Long.MIN_VALUE, is left out.
    @Query("SELECT * FROM nip55_audit_log WHERE :afterId IS NULL OR id > :afterId ORDER BY id ASC LIMIT :limit")
    suspend fun getPageAfter(afterId: Long?, limit: Int): List<Nip55AuditLog>

    @Query("SELECT COUNT(*) FROM nip55_audit_log")
    suspend fun getCount(): Int

    @Query("DELETE FROM nip55_audit_log")
    suspend fun deleteAll()
}

@Dao
interface VelocityDao {
    @Insert
    suspend fun insert(entry: VelocityEntry)

    @Query("SELECT COUNT(*) FROM velocity_tracker WHERE packageName = :packageName AND timestamp >= :since")
    suspend fun countSince(packageName: String, since: Long): Int

    @Query("DELETE FROM velocity_tracker WHERE timestamp < :before")
    suspend fun deleteOlderThan(before: Long)

    @Query("SELECT MIN(timestamp) FROM velocity_tracker WHERE packageName = :packageName AND timestamp >= :since")
    suspend fun getOldestInWindow(packageName: String, since: Long): Long?

    @Query("DELETE FROM velocity_tracker")
    suspend fun deleteAll()
}

@Dao
interface Nip55AppSettingsDao {
    @Query("SELECT * FROM nip55_app_settings WHERE callerPackage = :callerPackage")
    suspend fun getSettings(callerPackage: String): Nip55AppSettings?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOrUpdate(settings: Nip55AppSettings)

    @Query("DELETE FROM nip55_app_settings WHERE callerPackage = :callerPackage")
    suspend fun delete(callerPackage: String)

    @Query("""
        DELETE FROM nip55_app_settings WHERE callerPackage = :callerPackage
        AND createdAt = :createdAt AND createdAtElapsed = :createdAtElapsed
    """)
    suspend fun deleteIfUnchanged(callerPackage: String, createdAt: Long, createdAtElapsed: Long)

    @Query("""
        SELECT callerPackage FROM nip55_app_settings WHERE
        (expiresAt IS NOT NULL AND expiresAt <= :now)
        OR (expiresAt IS NOT NULL AND :now < createdAt)
        OR (createdAtElapsed > 0 AND durationMs IS NOT NULL AND (createdAtElapsed + durationMs) <= :nowElapsed)
        OR (createdAtElapsed > 0 AND durationMs IS NOT NULL AND createdAtElapsed > :nowElapsed)
        OR (createdAtElapsed <= 0 AND durationMs IS NOT NULL AND (createdAt + durationMs) <= :now)
        OR (createdAtElapsed <= 0 AND durationMs IS NOT NULL AND :now < createdAt)
    """)
    suspend fun getExpiredPackages(now: Long = System.currentTimeMillis(), nowElapsed: Long = android.os.SystemClock.elapsedRealtime()): List<String>

    @Query("""
        DELETE FROM nip55_app_settings WHERE
        (expiresAt IS NOT NULL AND expiresAt <= :now)
        OR (expiresAt IS NOT NULL AND :now < createdAt)
        OR (createdAtElapsed > 0 AND durationMs IS NOT NULL AND (createdAtElapsed + durationMs) <= :nowElapsed)
        OR (createdAtElapsed > 0 AND durationMs IS NOT NULL AND createdAtElapsed > :nowElapsed)
        OR (createdAtElapsed <= 0 AND durationMs IS NOT NULL AND (createdAt + durationMs) <= :now)
        OR (createdAtElapsed <= 0 AND durationMs IS NOT NULL AND :now < createdAt)
    """)
    suspend fun deleteExpired(now: Long = System.currentTimeMillis(), nowElapsed: Long = android.os.SystemClock.elapsedRealtime())

    @Query("SELECT * FROM nip55_app_settings")
    suspend fun getAll(): List<Nip55AppSettings>

    @Query("DELETE FROM nip55_app_settings")
    suspend fun deleteAll()
}
