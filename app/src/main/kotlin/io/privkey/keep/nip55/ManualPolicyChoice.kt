package io.privkey.keep.nip55

import android.content.SharedPreferences
import android.util.Log
import io.privkey.keep.BuildConfig
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.SignPolicySelection
import io.privkey.keep.uniffi.SignPolicyStore
import io.privkey.keep.uniffi.StorageRead
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

private const val TAG = "ManualPolicyChoice"

/**
 * One read or write of the global policy at a time, in the order they were asked for. It
 * outlives the screens, so a pick still waiting when one is left cannot land after a later one.
 */
internal val globalPolicyAccess = Mutex()

/**
 * The one-time choice for users on Manual whose saved permissions were still approving
 * requests: Manual now always asks, so they pick whether to keep using them.
 *
 * Until they answer, an app that follows the global policy is treated as under Basic, which
 * is what it had. Anything that cannot be read counts as Manual and is looked at again later,
 * so a fault costs a prompt and never the question.
 */
class ManualPolicyChoice(
    private val markers: SharedPreferences,
    private val onRecorded: (State) -> Unit = {},
    private val readGlobal: () -> StorageRead,
) {
    enum class State { NOT_EVALUATED, PENDING, DONE }

    private val lock = Mutex()
    private val _state = MutableStateFlow(
        // A missing or unknown marker is not evaluated, never done.
        State.entries.firstOrNull { it.name == runCatching { markers.getString(MARKER, null) }.getOrNull() }
            ?: State.NOT_EVALUATED
    )
    val state: StateFlow<State> = _state.asStateFlow()
    private val attempted = MutableStateFlow(false)

    /** Whether the last answer may not be on disk. The preferences may still serve it from memory. */
    @Volatile
    var unconfirmed = false
        private set

    /** Whether the user put the choice off, which holds until Keep is started again. */
    @Volatile
    var postponed = false

    /** Decides once whether the choice is needed. Run after the override migrations. */
    suspend fun evaluate(core: SignPolicyStore, permissions: PermissionStore) = lock.withLock {
        try {
            if (_state.value == State.DONE || readGlobal() == StorageRead.Unavailable) return@withLock
            val manual = core.globalPolicy() == SignPolicySelection.MANUAL
            // Still open under another policy only when Keep stopped while saving the answer.
            if (_state.value == State.PENDING && manual) return@withLock
            val needed = manual &&
                affectedPermissions(core, permissions).isNotEmpty()
            record(if (needed) State.PENDING else State.DONE)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) Log.w(TAG, "Could not evaluate the choice; retrying later", e)
        } finally {
            attempted.value = true
        }
    }

    /** Tries again when the startup evaluation has run and something could not be read. */
    suspend fun evaluateAgain(core: SignPolicyStore, permissions: PermissionStore) {
        val _ = attempted.first { it }
        evaluate(core, permissions)
    }

    /**
     * The live allows of apps that follow the global policy, by app. The public key is left
     * out, as Manual still honors a saved allow for it. Throws when one cannot be read.
     */
    suspend fun affectedPermissions(
        core: SignPolicyStore,
        permissions: PermissionStore,
    ): Map<String, List<Nip55Permission>> =
        permissions.getAllPermissions()
            .filter {
                it.permissionDecision == PermissionDecision.ALLOW &&
                    it.requestType != Nip55RequestType.GET_PUBLIC_KEY.name &&
                    !it.callerPackage.startsWith("nip46:") &&
                    !it.isExpired()
            }
            .groupBy { it.callerPackage }
            .filterKeys { AppSignPolicyOverrides.followsGlobal(core, permissions, it) }

    /**
     * Saves [policy] as the global one and ends the choice. False when either may not have
     * saved.
     *
     * Manual ends the choice first: with the choice still open at the next start it would be
     * read as Basic, and saved permissions the user stopped would approve again.
     */
    suspend fun choose(core: SignPolicyStore, policy: SignPolicySelection): Boolean = lock.withLock {
        val manual = policy == SignPolicySelection.MANUAL
        // After a failed save the preferences serve a value from memory that may not be on disk.
        val alreadyManual = manual && !unconfirmed && readGlobal() != StorageRead.Unavailable && core.globalPolicy() == policy
        unconfirmed = true
        val ended = !manual || persisted(State.DONE)
        val saved = runCatching { core.setGlobalPolicy(policy) }.getOrDefault(false) || alreadyManual
        unconfirmed = !(ended && saved)
        if (manual) {
            if (ended) enter(State.DONE)
        } else if (saved) {
            record(State.DONE)
        }
        ended && saved
    }

    /** Ends the choice with nothing left to ask about, such as after every permission was wiped. */
    suspend fun nothingLeft() = lock.withLock { record(State.DONE) }

    /**
     * [global] as it applies to an app that follows it, which is Basic in place of Manual
     * until the choice is made.
     */
    fun applied(global: SignPolicySelection): AppliedPolicy {
        if (global != SignPolicySelection.MANUAL) return AppliedPolicy(global)
        val state = _state.value
        val usesSaved = state == State.PENDING && readGlobal() != StorageRead.Unavailable
        return AppliedPolicy(if (usesSaved) SignPolicySelection.BASIC else global, state)
    }

    /** Waits briefly for the evaluation at startup. Whether the choice's state is now known. */
    suspend fun awaitEvaluation(): Boolean {
        val _ = withTimeoutOrNull(EVALUATION_WAIT_MS) { attempted.first { it } }
        return _state.value != State.NOT_EVALUATED
    }

    private fun persisted(state: State): Boolean = markers.edit().putString(MARKER, state.name).commit()

    private fun record(state: State) {
        if (!persisted(state) && BuildConfig.DEBUG) {
            Log.w(TAG, "The choice's state may not be saved; it is worked out again at the next start")
        }
        enter(state)
    }

    private fun enter(state: State) {
        _state.value = state
        onRecorded(state)
    }

    internal companion object {
        const val MARKER = "keep_sign_policy_manual_choice"
        private const val EVALUATION_WAIT_MS = 1_000L
    }
}
