package io.privkey.keep.nip55

import android.os.SystemClock
import androidx.annotation.StringRes
import androidx.room.*
import io.privkey.keep.R
import io.privkey.keep.uniffi.Nip55RequestType

enum class PermissionDecision(@param:StringRes val displayNameRes: Int) {
    ALLOW(R.string.permission_decision_allow),
    DENY(R.string.permission_decision_deny),
    ASK(R.string.permission_decision_ask);

    companion object {
        fun fromString(value: String): PermissionDecision = when (value.lowercase()) {
            "allow" -> ALLOW
            "deny" -> DENY
            "ask" -> ASK
            else -> DENY
        }
    }

    override fun toString(): String = name.lowercase()
}

const val EVENT_KIND_GENERIC = -1

// Reserved caller sentinel for self-initiated key-management events in the activity
// log (e.g. key export). Not a valid Android package name, so it cannot collide with
// a real external caller.
const val SELF_CALLER = "self"

// Activity-log requestType values for self-initiated key-management operations.
const val AUDIT_OP_EXPORT_NCRYPTSEC = "EXPORT_NCRYPTSEC"
const val AUDIT_OP_EXPORT_SHARE = "EXPORT_SHARE"
const val AUDIT_OP_ACCOUNT_SWITCH = "ACCOUNT_SWITCH"
const val AUDIT_OP_ACCOUNT_DELETE = "ACCOUNT_DELETE"

// Written with the request id of an automatic approval whose caller was told it was
// refused, after that approval's row, so the approval does not count as signed.
const val AUDIT_DECISION_ABANDONED = "abandoned"

// Relay scope sentinels for kind-22242 (NIP-42) grants. RELAY_NONE is used for all
// other grants, where the relay dimension is not meaningful.
const val RELAY_NONE = ""
const val RELAY_WILDCARD = "*"

// NIP-42 relay authentication event kind; the only kind that carries relay scope.
const val KIND_NIP42_AUTH = 22242

// A relay auth stored with no relay would answer every relay auth whose relay cannot
// be read, so a choice about one is never remembered.
internal fun rememberedDuration(requestType: Nip55RequestType, eventKind: Int?, relay: String, duration: PermissionDuration): PermissionDuration =
    if (isRelayAuth(requestType, eventKind) && relay == RELAY_NONE || isUnreadableEvent(requestType, eventKind)) PermissionDuration.JUST_THIS_TIME else duration

// A batch offers no relay scope to pick, so a batch choice about a relay auth is
// never remembered either.
internal fun batchDuration(requestType: Nip55RequestType, eventKind: Int?, duration: PermissionDuration): PermissionDuration =
    if (isRelayAuth(requestType, eventKind) || isUnreadableEvent(requestType, eventKind)) PermissionDuration.JUST_THIS_TIME else duration

// A choice about an event whose kind cannot be read would be stored for every kind, so
// it is only ever answered once.
internal fun isUnreadableEvent(requestType: Nip55RequestType, eventKind: Int?): Boolean =
    requestType == Nip55RequestType.SIGN_EVENT && eventKind == null

// Only a sign_event carries a relay auth. A NIP-44 v3 request names a kind too, but
// it is an encryption, not an event to sign.
internal fun isRelayAuth(requestType: Nip55RequestType, eventKind: Int?): Boolean =
    requestType == Nip55RequestType.SIGN_EVENT && eventKind == KIND_NIP42_AUTH

// User's chosen scope when approving a kind-22242 (NIP-42) auth request.
enum class RelayAuthScope { SPECIFIC, ALL }

@Entity(
    tableName = "nip55_permissions",
    indices = [Index(value = ["callerPackage", "requestType", "eventKind", "relay"], unique = true)]
)
data class Nip55Permission(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val callerPackage: String,
    val requestType: String,
    val eventKind: Int = EVENT_KIND_GENERIC,
    // Relay scope for kind-22242 (NIP-42) grants: a specific host[:port], the
    // wildcard "*" (all relays), or "" where relay is not meaningful.
    val relay: String = RELAY_NONE,
    val decision: String,
    val expiresAt: Long?,
    val createdAt: Long,
    val createdAtElapsed: Long = 0,
    val durationMs: Long? = null
) {
    fun isExpired(): Boolean = isExpired(
        currentElapsed = SystemClock.elapsedRealtime(),
        currentTimeMillis = System.currentTimeMillis()
    )

    // Includes the core's cap on an allow for a sensitive kind, keyed on the row's own kind.
    fun isExpired(currentElapsed: Long, currentTimeMillis: Long): Boolean =
        io.privkey.keep.uniffi.nip55PermissionExpired(toStoredPermission(), eventKindOrNull, currentElapsed, currentTimeMillis)

    val permissionDecision: PermissionDecision
        get() = PermissionDecision.fromString(decision)

    val eventKindOrNull: Int?
        get() = if (eventKind == EVENT_KIND_GENERIC) null else eventKind
}

@Entity(
    tableName = "nip55_audit_log",
    indices = [
        Index(value = ["callerPackage", "eventKind"]),
        Index(value = ["callerPackage", "timestamp"])
    ]
)
data class Nip55AuditLog(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long,
    val callerPackage: String,
    val requestType: String,
    val eventKind: Int?,
    val decision: String,
    val wasAutomatic: Boolean,
    val previousHash: String? = null,
    val entryHash: String = "",
    val requestId: String? = null
)

@Entity(
    tableName = "velocity_tracker",
    indices = [Index(value = ["packageName", "timestamp"])]
)
data class VelocityEntry(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val packageName: String,
    val timestamp: Long,
    val eventKind: Int?
)

/** The account the saved approvals belong to. Never more than the one row. */
@Entity(tableName = "nip55_approval_owner")
data class Nip55ApprovalOwner(
    @PrimaryKey val id: Int = 0,
    val account: String
)

@Entity(tableName = "nip55_app_settings")
data class Nip55AppSettings(
    @PrimaryKey val callerPackage: String,
    val expiresAt: Long?,
    val signPolicyOverride: Int?,
    val createdAt: Long,
    val createdAtElapsed: Long = 0,
    val durationMs: Long? = null
) {
    fun isExpired(): Boolean = isExpired(
        currentElapsed = SystemClock.elapsedRealtime(),
        currentTimeMillis = System.currentTimeMillis()
    )

    fun isExpired(currentElapsed: Long, currentTimeMillis: Long): Boolean =
        isTimestampExpired(expiresAt, createdAt, createdAtElapsed, durationMs, currentElapsed, currentTimeMillis)
}

sealed class VelocityResult {
    data object Allowed : VelocityResult()
    data class Blocked(val reason: String, val resetAt: Long) : VelocityResult()
}

sealed class ChainVerificationResult {
    data object Valid : ChainVerificationResult()
    data class PartiallyVerified(val legacyEntriesSkipped: Int) : ChainVerificationResult()
    data class Truncated(val entryId: Long) : ChainVerificationResult()
    data class Broken(val entryId: Long) : ChainVerificationResult()
    data class Tampered(val entryId: Long) : ChainVerificationResult()
}

enum class PermissionDuration(val millis: Long?, @param:StringRes val displayNameRes: Int) {
    JUST_THIS_TIME(null, R.string.permission_duration_just_this_time),
    ONE_MINUTE(60 * 1000L, R.string.permission_duration_one_minute),
    FIVE_MINUTES(5 * 60 * 1000L, R.string.permission_duration_five_minutes),
    TEN_MINUTES(10 * 60 * 1000L, R.string.permission_duration_ten_minutes),
    ONE_HOUR(60 * 60 * 1000L, R.string.permission_duration_one_hour),
    ONE_DAY(24 * 60 * 60 * 1000L, R.string.permission_duration_one_day),
    FOREVER(null, R.string.permission_duration_forever);

    @Deprecated("Use monotonic time via durationMs field instead")
    fun expiresAt(): Long? = millis?.let { System.currentTimeMillis() + it }

    val shouldPersist: Boolean
        get() = this != JUST_THIS_TIME
}

enum class AppExpiryDuration(val millis: Long?, @param:StringRes val displayNameRes: Int) {
    FIVE_MINUTES(5 * 60 * 1000L, R.string.app_expiry_five_minutes),
    ONE_HOUR(60 * 60 * 1000L, R.string.app_expiry_one_hour),
    ONE_DAY(24 * 60 * 60 * 1000L, R.string.app_expiry_one_day),
    ONE_WEEK(7 * 24 * 60 * 60 * 1000L, R.string.app_expiry_one_week),
    NEVER(null, R.string.app_expiry_never);

    @Deprecated("Use monotonic time via durationMs field instead")
    fun expiresAt(): Long? = millis?.let { System.currentTimeMillis() + it }
}

data class ConnectedAppInfo(
    val packageName: String,
    val permissionCount: Int,
    val lastUsedTime: Long?,
    val expiresAt: Long?
)

// Expiry policy lives in Rust (`keep-mobile/src/nip55_policy.rs`); Android only
// supplies the wall and monotonic clock readings.
internal fun isTimestampExpired(
    expiresAt: Long?,
    createdAt: Long,
    createdAtElapsed: Long,
    durationMs: Long?,
    currentElapsed: Long,
    currentTimeMillis: Long
): Boolean = io.privkey.keep.uniffi.nip55TimestampExpired(
    expiresAt,
    createdAt,
    createdAtElapsed,
    durationMs,
    currentElapsed,
    currentTimeMillis
)
