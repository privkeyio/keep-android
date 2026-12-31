package io.privkey.keep

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import android.util.Log
import android.widget.Toast
import androidx.annotation.StringRes
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.uniffi.BunkerHandler
import io.privkey.keep.uniffi.DkgConfig
import io.privkey.keep.uniffi.DkgProgressCallback
import io.privkey.keep.uniffi.DkgProgressUpdate
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.PendingShareInfo
import io.privkey.keep.uniffi.RelayConfigInfo
import io.privkey.keep.uniffi.ShareInfo
import io.privkey.keep.uniffi.QuarantineDiscard
import io.privkey.keep.uniffi.UnreadableShareRemoval
import io.privkey.keep.uniffi.truncateStr
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.security.SecureRandom
import java.util.Arrays
import java.util.UUID
import javax.crypto.Cipher

private val EMPTY_RELAY_CONFIG = RelayConfigInfo(emptyList(), emptyList(), emptyList())

internal const val MAX_ACCOUNT_NAME_LENGTH = 64

/** Old bunker settings that will not read block a delete or discard; the message points to Bunker. */
internal fun failureMessage(e: Exception, fallback: Int, bunkerLegacy: Int): Int =
    if (e is KeepMobileException.BunkerLegacyRecordUnreadable) bunkerLegacy else fallback

internal sealed interface LostShareDiscard {
    data class Finished(val outcome: QuarantineDiscard) : LostShareDiscard
    /** Bunker settings saved by an earlier version will not read, and may be a passing fault. */
    data object BlockedByOldBunkerSettings : LostShareDiscard
    /** Reported here already. */
    data object Failed : LostShareDiscard
}

internal data class RelayConfigRead(val config: RelayConfigInfo, val unreadable: Boolean)

/**
 * The active account's relay config, shown as empty when it cannot be read. Only a failed
 * read for an account counts as unreadable: with no active key there is no record of an
 * account to reset.
 */
internal fun readRelayConfig(activeKey: String?, read: (String?) -> RelayConfigInfo): RelayConfigRead =
    runCatching { read(activeKey) }.fold(
        onSuccess = { RelayConfigRead(it, unreadable = false) },
        onFailure = { RelayConfigRead(EMPTY_RELAY_CONFIG, unreadable = activeKey != null) }
    )

/**
 * Resets the relay config of [expectedKey], the account the owner confirmed, only while it
 * is still the active one and two more reads both fail, so a Keystore fault that has
 * cleared keeps the record. Returns whether the reset ran.
 */
internal fun resetIfStillUnreadable(
    expectedKey: String,
    activeKey: String?,
    read: (String) -> Unit,
    reset: (String) -> Unit,
): Boolean {
    check(activeKey == expectedKey) { "the active account changed" }
    repeat(2) { if (runCatching { read(expectedKey) }.isSuccess) return false }
    reset(expectedKey)
    return true
}

// Per-round timeout for the DKG. The ceremony has three blocking network rounds
// (Round1, Round2, Confirming), so the whole run can approach 3x this before the
// share is persisted.
private const val DKG_ROUND_TIMEOUT_SECS = 180L
// The biometric cipher is consumed only at the final persist step, so it must
// outlive the whole ceremony. Cover all three rounds plus relay/biometric slack;
// the run is deterministically cleared in the finally below regardless.
private const val DKG_CIPHER_TIMEOUT_MS = DKG_ROUND_TIMEOUT_SECS * 4 * 1000L

sealed class CreateGroupState {
    object Idle : CreateGroupState()
    data class Running(val update: DkgProgressUpdate) : CreateGroupState()
    data class Success(val name: String, val groupPubkey: String) : CreateGroupState()
    /** [canRetry] while this device's key is unused, so the codes already scanned still work. */
    data class Error(
        val message: String,
        val canRetry: Boolean = false,
        /** Other devices may hold the group although this one does not, so the owner has to be told. */
        val othersMayHaveGroup: Boolean = false
    ) : CreateGroupState()
}

/**
 * Whether storing a share replaced the account that was active before it. There is no
 * previous account to clean up after when nothing was stored before; otherwise any change
 * of the active pointer is one, and a pointer that cannot be read afterwards counts as a
 * change rather than as proof that nothing moved.
 */
internal fun storeSwitchedAccount(hadShare: Boolean, activeBefore: String?, activeAfter: String?): Boolean =
    hadShare && (activeAfter == null || activeAfter != activeBefore)

internal fun importFailureMessage(e: Exception): Int = when (e) {
    is KeepMobileException.KeyAlreadyStored -> R.string.account_import_already_stored
    is KeepMobileException.ShareAlreadyStored -> R.string.account_import_share_stored
    is KeepMobileException.GroupShareAlreadyStored -> R.string.account_import_other_share_stored
    else -> R.string.account_import_failed
}

/**
 * What to say when [e] is a share or backup that does not fit the wallet stored for its group,
 * or null for any other failure. The core cannot tell which side is wrong, and the stored
 * wallet can be the only record of where funds are, so [text] never offers to delete it.
 */
internal fun walletMismatchMessage(context: Context, @StringRes text: Int, e: Exception): String? =
    (e as? KeepMobileException.WalletChainMismatch)?.let { context.getString(text, truncateStr(it.groupPubkey, 8u, 6u)) }

/**
 * Why a pending DKG share was not recovered, when the core refused it over a stored share.
 * The pending share is kept, so a retry would only be refused again.
 */
internal fun dkgRecoveryRefusal(e: Exception): Int? = when (e) {
    is KeepMobileException.ShareAlreadyStored -> R.string.main_pending_dkg_recover_share_stored
    is KeepMobileException.GroupShareAlreadyStored -> R.string.account_import_other_share_stored
    is KeepMobileException.KeyAlreadyStored -> R.string.account_import_already_stored
    else -> null
}

internal val groupCreationRunning = AtomicBoolean(false)

/** A key was asked for while an earlier run could still remove it, since the core keeps keys by group name. */
internal class GroupCreationRunningException : IllegalStateException()

internal class AccountActions(
    private val keepMobile: KeepMobile,
    private val storage: AndroidKeystoreStorage,
    private val coroutineScope: CoroutineScope,
    private val appContext: Context,
    private val onBiometricRequest: (String, String, Cipher, (Cipher?) -> Unit) -> Unit,
    private val onAccountSwitched: suspend () -> Unit,
    private val onShareActivated: suspend () -> Unit,
    private val onAccountDeleted: suspend () -> Unit,
    private val onLiveNodeDropped: () -> Unit,
    private val onStateChanged: (AccountState) -> Unit
) {
    data class AccountState(
        val hasShare: Boolean,
        val shareInfo: ShareInfo?,
        val activeAccountKey: String?,
        val allAccounts: List<AccountInfo>,
        val relays: List<String>,
        val profileRelays: List<String>,
        val relayConfigUnreadable: Boolean,
        val activeDidBackup: Boolean?
    )

    private val accountMutex = Mutex()

    // Single-flight guard for the DKG. Reject a second ceremony queued behind
    // accountMutex (e.g. a double-tap on Start before the button hides) so only
    // ever one run is in flight, and so the run id cancel targets is unambiguous.
    // Process-wide, since a run outlives a recreated activity's AccountActions.
    private val dkgInProgress = groupCreationRunning

    // frostCancelDkg now targets a run by id, delivered via
    // DkgProgressUpdate.Started at run start. Hold the live run's id so cancelDkg
    // can address it; null before Started arrives or between runs.
    private val dkgRunId = AtomicReference<ULong?>(null)

    // A cancel pressed during the synthesised Connecting window (before Started
    // delivers an id) has nothing to target yet. Remember it and apply it the
    // moment the id arrives, so an early cancel is honoured rather than dropped.
    private val dkgCancelPending = AtomicBoolean(false)

    @Volatile
    // Null until the relays have been read, so a switch does not save an empty placeholder.
    private var currentRelays: List<String>? = null

    fun setCurrentRelays(relays: List<String>?) {
        currentRelays = relays
    }

    private suspend fun activateShare(authedCipher: Cipher, groupPubkeyHex: String) {
        val switchId = UUID.randomUUID().toString()
        storage.setPendingCipher(switchId, authedCipher)
        try {
            withContext(Dispatchers.IO) {
                storage.setRequestIdContext(switchId)
                try {
                    keepMobile.setActiveShare(groupPubkeyHex)
                } finally {
                    storage.clearRequestIdContext()
                }
                onLiveNodeDropped()
            }
        } finally {
            storage.clearPendingCipher(switchId)
            // onAccountSwitched ran before the key changed, so an approval given in between
            // still belongs to the previous account.
            withContext(NonCancellable) { onShareActivated() }
        }
    }

    /**
     * Runs [store], a core call that stores a share and makes it the active one, on the IO
     * dispatcher, and treats it as an account switch when it replaced another account.
     * Without the switch cleanup the previous account's grants would carry over to the new
     * key, and its bunker would keep serving. Compared rather than
     * assumed, so a call that switched and then failed is still cleaned up, while a
     * failed attempt that changed nothing, or a first account, wipes nothing. A pointer or
     * share list that cannot be read counts as a change. A store that succeeded also
     * reports the core's node drop.
     */
    private suspend fun <T> storingNewActiveShare(store: suspend () -> T): T {
        val before = withContext(Dispatchers.IO) {
            val hadShare = runCatching { keepMobile.hasShare() }.getOrDefault(true)
            hadShare to runCatching { storage.getActiveShareKey() }.getOrNull()
        }
        var stored = false
        try {
            return withContext(Dispatchers.IO) { store().also { stored = true } }
        } finally {
            withContext(NonCancellable) {
                val (hadShare, activeBefore) = before
                val activeAfter = withContext(Dispatchers.IO) {
                    runCatching { storage.getActiveShareKey() }.getOrNull()
                }
                // Here rather than at the caller: a cancellation that lands once the store
                // has returned would skip the caller's code. The core drops the node when it
                // moves the active pointer, and a store that found its share already there
                // moves nothing. A pointer that cannot be read counts as moved.
                if (stored && (activeAfter == null || activeAfter != activeBefore)) onLiveNodeDropped()
                if (storeSwitchedAccount(hadShare, activeBefore, activeAfter)) onAccountSwitched()
            }
        }
    }

    suspend fun refreshAccountState() {
        val result = withContext(Dispatchers.IO) {
            val hasShare = keepMobile.hasShare()
            val shareInfo = keepMobile.getShareInfo()
            val activeKey = storage.getActiveShareKey()
            val accounts = storage.listAllShares().map { it.toAccountInfo() }
            val relayConfig = readRelayConfig(activeKey, keepMobile::getRelayConfig)
            val activeDidBackup = runCatching { keepMobile.getActiveShareMetadata()?.didBackup }
                .onFailure { Log.w("AccountActions", "getActiveShareMetadata failed: ${it::class.simpleName}") }
                .getOrNull()
            AccountState(
                hasShare, shareInfo, activeKey, accounts,
                relayConfig.config.frostRelays, relayConfig.config.profileRelays, relayConfig.unreadable,
                activeDidBackup
            )
        }
        onStateChanged(result)
    }

    private fun withBiometricAuth(
        accountKey: String,
        title: String,
        subtitle: String,
        onDismiss: () -> Unit,
        action: suspend (Cipher) -> Unit
    ) {
        coroutineScope.launch {
            val cipher = withContext(Dispatchers.IO) {
                runCatching { storage.getCipherForShareDecryption(accountKey) }.getOrNull()
            }
            if (cipher == null) {
                onDismiss()
                return@launch
            }
            onBiometricRequest(title, subtitle, cipher) { authedCipher ->
                if (authedCipher != null) {
                    coroutineScope.launch { action(authedCipher) }
                } else {
                    onDismiss()
                }
            }
        }
    }

    private fun logAndToast(tag: String, message: String, e: Exception) {
        if (BuildConfig.DEBUG) Log.e("AccountActions", "$tag: ${e::class.simpleName}")
        coroutineScope.launch(Dispatchers.Main) {
            Toast.makeText(appContext, message, Toast.LENGTH_SHORT).show()
        }
    }

    fun switchAccount(account: AccountInfo, onDismiss: () -> Unit) {
        withBiometricAuth(
            account.groupPubkeyHex,
            appContext.getString(R.string.account_switch_title),
            appContext.getString(R.string.account_switch_subtitle),
            onDismiss
        ) { authedCipher ->
            accountMutex.withLock {
                try {
                    withContext(Dispatchers.IO) {
                        val currentKey = storage.getActiveShareKey()
                        val relaysToKeep = currentRelays
                        if (currentKey != null && relaysToKeep != null) {
                            val existing = runCatching { keepMobile.getRelayConfig(currentKey) }.getOrNull()
                                ?: EMPTY_RELAY_CONFIG
                            keepMobile.saveRelayConfig(currentKey, RelayConfigInfo(relaysToKeep, existing.profileRelays, existing.bunkerRelays))
                        }
                    }
                    // Clear the previous account's permissions/state BEFORE
                    // activating the new signing key. The NIP-55 ContentProvider
                    // signing path does not take accountMutex, so if activation
                    // happened first a request racing this switch could resolve an
                    // old grant against the newly-active key. Revoking first makes
                    // the transition window fail-safe (no grants + old key -> the
                    // request re-prompts). onAccountSwitched clears state account-
                    // agnostically and does not depend on the new active share.
                    onAccountSwitched()
                    activateShare(authedCipher, account.groupPubkeyHex)
                    refreshAccountState()
                } catch (e: Exception) {
                    logAndToast("Switch failed", appContext.getString(R.string.account_switch_failed), e)
                } finally {
                    onDismiss()
                }
            }
        }
    }

    fun deleteAccount(account: AccountInfo, onDismiss: () -> Unit) {
        withBiometricAuth(
            account.groupPubkeyHex,
            appContext.getString(R.string.account_delete_title),
            appContext.getString(R.string.account_delete_subtitle),
            onDismiss
        ) {
            accountMutex.withLock {
                val activeAccountKey = withContext(Dispatchers.IO) { storage.getActiveShareKey() }
                // No pointer is treated as this account: the core builds its node from a
                // share it resolves when none is set, so it may be this one.
                val wasActive = activeAccountKey == null || account.groupPubkeyHex == activeAccountKey
                if (wasActive) {
                    // Before the delete, not after the follow-up switch prompt: this account's
                    // grants would otherwise stand, and its bunker serve, until that prompt is
                    // answered, which it may never be if the activity goes away first.
                    onAccountSwitched()
                }
                try {
                    withContext(Dispatchers.IO) {
                        // The core drops its node whatever the delete returns.
                        try {
                            keepMobile.deleteShareByKey(account.groupPubkeyHex)
                        } finally {
                            onLiveNodeDropped()
                        }
                        runCatching { keepMobile.deleteRelayConfig(account.groupPubkeyHex) }
                            .onFailure { if (BuildConfig.DEBUG) Log.e("AccountActions", "Relay config cleanup failed: ${it::class.simpleName}") }
                        // Audit the deletion in the current chain. Deleting the active
                        // account then switches to another (whose fresh chain records the
                        // switch), so this entry persists for non-active deletes.
                        onAccountDeleted()
                    }
                } catch (e: Exception) {
                    val message = failureMessage(e, R.string.account_delete_failed, R.string.account_delete_failed_bunker_legacy)
                    logAndToast("Delete failed", appContext.getString(message), e)
                    // A failed delete may still have removed the share's data, and for the
                    // active account it cleared the active pointer first, so the screen has
                    // to be re-read rather than left showing the account as it was.
                    runCatching { refreshAccountState() }
                        .onFailure { if (BuildConfig.DEBUG) Log.e("AccountActions", "Refresh after failed delete failed: ${it::class.simpleName}") }
                    onDismiss()
                    return@withLock
                }
                try {
                    postDeleteCleanup(wasActive, onDismiss)
                } catch (e: Exception) {
                    logAndToast("Post-delete refresh failed", appContext.getString(R.string.account_delete_refresh_failed), e)
                    onDismiss()
                }
            }
        }
    }

    /**
     * Sets aside the share of [groupPubkeyHex], which the core lists as unreadable. The
     * core keeps it unless the platform confirms its secret is lost, so the outcome is
     * the core's to report. [cipher], when given, is the owner-authenticated decrypt
     * cipher the core's probe needs for a key that requires authentication. Null on a
     * failure, which is reported here.
     */
    fun removeUnreadableShare(groupPubkeyHex: String, cipher: Cipher?, onResult: (UnreadableShareRemoval?) -> Unit) {
        coroutineScope.launch {
            val outcome = accountMutex.withLock {
                val activeAccountKey = withContext(Dispatchers.IO) { storage.getActiveShareKey() }
                val wasActive = activeAccountKey == null || groupPubkeyHex.equals(activeAccountKey, ignoreCase = true)
                val result = try {
                    withContext(Dispatchers.IO) {
                        withProbeCipher(cipher) { keepMobile.removeUnreadableShare(groupPubkeyHex) }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // The core tears the node down once it starts setting a share aside,
                    // even when that then fails. A failure after the share was set aside,
                    // clearing the active pointer, still took the account out.
                    onLiveNodeDropped()
                    logAndToast("Set aside failed", appContext.getString(R.string.share_unreadable_remove_failed), e)
                    val setAside = withContext(Dispatchers.IO) {
                        runCatching { keepMobile.listQuarantinedShares() }.getOrNull()
                    }?.any { it.equals(groupPubkeyHex, ignoreCase = true) } == true
                    if (setAside) afterShareTakenOut(wasActive)
                    null
                }
                if (result is UnreadableShareRemoval.Removed) {
                    onLiveNodeDropped()
                    afterShareTakenOut(wasActive)
                }
                result
            }
            onResult(outcome)
        }
    }

    /** Lists a set-aside share again. Reports whether it was restored. */
    fun restoreQuarantinedShare(groupPubkeyHex: String, onResult: (Boolean) -> Unit) {
        coroutineScope.launch {
            val restored = accountMutex.withLock {
                try {
                    withContext(Dispatchers.IO) { keepMobile.restoreQuarantinedShare(groupPubkeyHex) }
                    runCatching { refreshAccountState() }
                        .onFailure { if (it is CancellationException) throw it }
                    true
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    logAndToast("Restore failed", appContext.getString(R.string.share_set_aside_restore_failed), e)
                    false
                }
            }
            onResult(restored)
        }
    }

    /**
     * Destroys a set-aside share, which the core does only once the platform confirms
     * it is lost. The caller has the owner confirm it first. [cipher] is as for
     * [removeUnreadableShare].
     */
    fun discardLostShare(groupPubkeyHex: String, cipher: Cipher?, onResult: (LostShareDiscard) -> Unit) {
        coroutineScope.launch {
            val outcome = accountMutex.withLock {
                try {
                    val discarded = withContext(Dispatchers.IO) {
                        val result = withProbeCipher(cipher) { keepMobile.discardLostShare(groupPubkeyHex) }
                        when (result) {
                            is QuarantineDiscard.Discarded -> {
                                onLiveNodeDropped()
                                runCatching { keepMobile.deleteRelayConfig(groupPubkeyHex) }
                                    .onFailure { if (BuildConfig.DEBUG) Log.e("AccountActions", "Relay config cleanup failed: ${it::class.simpleName}") }
                                onAccountDeleted()
                            }
                            QuarantineDiscard.Readable, QuarantineDiscard.Unverified, QuarantineDiscard.NotSetAside -> Unit
                        }
                        result
                    }
                    // A pointer still naming the share, left by a set-aside that failed
                    // after the quarantine, goes as a delete of the active account does.
                    if (discarded is QuarantineDiscard.Discarded && discarded.clearedActivePointer) {
                        afterShareTakenOut(true)
                    }
                    LostShareDiscard.Finished(discarded)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // An error can follow a partial delete, which tears the node down,
                    // may clear the active pointer, and which a retry finishes.
                    onLiveNodeDropped()
                    val blocked = e is KeepMobileException.BunkerLegacyRecordUnreadable
                    if (blocked) {
                        if (BuildConfig.DEBUG) Log.w("AccountActions", "Discard blocked by old bunker settings")
                    } else {
                        logAndToast("Discard failed", appContext.getString(R.string.share_set_aside_discard_failed), e)
                    }
                    runCatching { refreshAccountState() }
                        .onFailure { if (it is CancellationException) throw it }
                    if (blocked) LostShareDiscard.BlockedByOldBunkerSettings else LostShareDiscard.Failed
                }
            }
            onResult(outcome)
        }
    }

    /**
     * Discards the bunker settings saved before accounts, for [account], or for no account
     * when it is null. The core refuses with its reason when another account may own them.
     * With no account it probes the one set-aside share, so [cipher] is as for
     * [removeUnreadableShare], unlocked for [expectedSetAside]. The core refuses before the
     * probe when the one share set aside is another.
     */
    suspend fun discardOldBunkerSettings(account: String?, cipher: Cipher?, expectedSetAside: String?) {
        accountMutex.withLock {
            withContext(NonCancellable + Dispatchers.IO) {
                withProbeCipher(cipher) {
                    BunkerHandler(keepMobile).use { it.discardUnreadableBunkerRecord(account, expectedSetAside) }
                }
            }
        }
    }

    /** The set-aside share the core's discard of the old bunker settings would probe now. */
    suspend fun oldSettingsProbeTarget(): String? = withContext(Dispatchers.IO) {
        BunkerHandler(keepMobile).use { it.oldSettingsDiscardProbeTarget() }
    }

    /**
     * Asks the core which set-aside share the discard would probe, asks the owner through
     * [authorize] with that share, and then discards the old bunker settings, passing that
     * share back, null included, so the core refuses if the
     * shares set aside changed meanwhile. Null when the owner declined, else the outcome.
     */
    suspend fun authorizeAndDiscardOldBunkerSettings(
        authorize: suspend (expectedSetAside: String?) -> Pair<Boolean, Cipher?>,
    ): Result<Unit>? {
        val expectedSetAside = runCatching { oldSettingsProbeTarget() }
            .onFailure { if (it is CancellationException) throw it }
            .getOrElse { return Result.failure(it) }
        val (authorized, cipher) = authorize(expectedSetAside)
        if (!authorized) return null
        // No account is named, so the discard resolves the account under the share locks the
        // same way the query did.
        return runCatching { discardOldBunkerSettings(null, cipher, expectedSetAside) }
            .onFailure { if (it is CancellationException) throw it }
    }

    private fun <T> withProbeCipher(cipher: Cipher?, block: () -> T): T {
        if (cipher == null) return block()
        val requestId = "share-probe-${System.nanoTime()}"
        storage.setPendingCipher(requestId, cipher, AndroidKeystoreStorage.CipherRole.DECRYPT)
        storage.setRequestIdContext(requestId)
        try {
            return block()
        } finally {
            storage.clearRequestIdContext()
            storage.clearPendingCipher(requestId)
        }
    }

    /**
     * After the core took a share out of use. Its bunker clients go with it when it was
     * the active account, and the next account is picked as after a delete.
     */
    private suspend fun afterShareTakenOut(wasActive: Boolean) {
        try {
            if (wasActive) onAccountSwitched()
            postDeleteCleanup(wasActive) {}
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logAndToast("Post-removal refresh failed", appContext.getString(R.string.account_delete_refresh_failed), e)
        }
    }

    private suspend fun postDeleteCleanup(wasActive: Boolean, onDismiss: () -> Unit) {
        val remainingAccounts = withContext(Dispatchers.IO) {
            storage.listAllShares().map { it.toAccountInfo() }
        }

        if (wasActive && remainingAccounts.isNotEmpty()) {
            switchToNextAccountAfterDelete(remainingAccounts.first(), onDismiss)
        } else if (wasActive) {
            try {
                onAccountSwitched()
            } finally {
                refreshAccountState()
                onDismiss()
            }
        } else {
            refreshAccountState()
            onDismiss()
        }
    }

    private suspend fun switchToNextAccountAfterDelete(nextAccount: AccountInfo, onDismiss: () -> Unit) {
        val switchCipher = withContext(Dispatchers.IO) {
            runCatching { storage.getCipherForShareDecryption(nextAccount.groupPubkeyHex) }.getOrNull()
        }
        if (switchCipher != null) {
            onBiometricRequest(
                appContext.getString(R.string.account_switch_title),
                appContext.getString(R.string.account_switch_remaining_subtitle),
                switchCipher
            ) { switchAuthed ->
                coroutineScope.launch {
                    accountMutex.withLock {
                        try {
                            // Clear the deleted account's permissions/state before
                            // activating the next account's key, so a signing request
                            // racing this switch cannot resolve an old grant against
                            // the new key (revoke-before-activate; see switchAccount).
                            onAccountSwitched()
                            if (switchAuthed != null) {
                                try {
                                    activateShare(switchAuthed, nextAccount.groupPubkeyHex)
                                } catch (e: Exception) {
                                    if (BuildConfig.DEBUG) Log.e("AccountActions", "Post-delete switch failed: ${e::class.simpleName}")
                                }
                            }
                            refreshAccountState()
                        } finally {
                            onDismiss()
                        }
                    }
                }
            }
        } else {
            try {
                onAccountSwitched()
                refreshAccountState()
            } finally {
                onDismiss()
            }
        }
    }

    fun renameAccount(account: AccountInfo, newName: String) {
        val trimmedName = newName.trim()
        if (trimmedName.isBlank() || trimmedName.length > MAX_ACCOUNT_NAME_LENGTH) {
            logAndToast("Rename failed", appContext.getString(R.string.account_rename_failed), IllegalArgumentException("invalid name"))
            return
        }
        coroutineScope.launch {
            val decryptCipher = withContext(Dispatchers.IO) {
                runCatching { storage.getCipherForShareDecryption(account.groupPubkeyHex) }.getOrNull()
            }
            if (decryptCipher == null) {
                logAndToast("Rename failed", appContext.getString(R.string.account_rename_failed), IllegalStateException("no cipher"))
                return@launch
            }
            onBiometricRequest(
                appContext.getString(R.string.account_rename_title),
                appContext.getString(R.string.account_rename_subtitle),
                decryptCipher
            ) { authedDecrypt ->
                if (authedDecrypt == null) return@onBiometricRequest
                requestEncryptCipherAndFinishRename(account, trimmedName, authedDecrypt)
            }
        }
    }

    private fun requestEncryptCipherAndFinishRename(
        account: AccountInfo,
        newName: String,
        authedDecrypt: Cipher
    ) {
        coroutineScope.launch {
            val encryptCipher = accountMutex.withLock {
                withContext(Dispatchers.IO) {
                    if (!shareExists(account.groupPubkeyHex)) null
                    else runCatching { storage.getCipherForShareEncryption(account.groupPubkeyHex) }.getOrNull()
                }
            }
            if (encryptCipher == null) {
                logAndToast("Rename failed", appContext.getString(R.string.account_rename_failed), IllegalStateException("no cipher"))
                return@launch
            }
            onBiometricRequest(
                appContext.getString(R.string.account_rename_title),
                appContext.getString(R.string.account_rename_save_subtitle),
                encryptCipher
            ) { authedEncrypt ->
                if (authedEncrypt == null) return@onBiometricRequest
                finishRename(account, newName, authedDecrypt, authedEncrypt)
            }
        }
    }

    private fun finishRename(
        account: AccountInfo,
        newName: String,
        authedDecrypt: Cipher,
        authedEncrypt: Cipher
    ) {
        coroutineScope.launch {
            accountMutex.withLock {
                val stillExists = withContext(Dispatchers.IO) { shareExists(account.groupPubkeyHex) }
                if (!stillExists) {
                    logAndToast("Rename failed", appContext.getString(R.string.account_rename_failed), IllegalStateException("share removed"))
                    return@withLock
                }
                val requestId = UUID.randomUUID().toString()
                var pendingSet = false
                try {
                    storage.setPendingCipher(requestId, authedDecrypt, AndroidKeystoreStorage.CipherRole.DECRYPT)
                    pendingSet = true
                    storage.setPendingCipher(requestId, authedEncrypt, AndroidKeystoreStorage.CipherRole.ENCRYPT)
                    withContext(Dispatchers.IO) {
                        storage.setRequestIdContext(requestId)
                        try {
                            keepMobile.renameShare(account.groupPubkeyHex, newName)
                        } finally {
                            storage.clearRequestIdContext()
                        }
                    }
                    coroutineScope.launch(Dispatchers.Main) {
                        Toast.makeText(appContext, appContext.getString(R.string.account_rename_success), Toast.LENGTH_SHORT).show()
                    }
                } catch (e: Exception) {
                    logAndToast("Rename failed", appContext.getString(R.string.account_rename_failed), e)
                } finally {
                    if (pendingSet) storage.clearPendingCipher(requestId)
                    val _ = runCatching { refreshAccountState() }
                }
            }
        }
    }

    fun importShare(
        data: String,
        passphrase: String,
        name: String,
        cipher: Cipher,
        onImportStateChanged: (ImportState) -> Unit
    ) {
        onImportStateChanged(ImportState.Importing)
        if (!isValidKshareFormat(data)) {
            onImportStateChanged(ImportState.Error(appContext.getString(R.string.account_import_invalid_share)))
            return
        }
        executeImport(cipher, onImportStateChanged) { keepMobile.importShare(data, passphrase, name) }
    }

    fun importNsec(
        nsec: ByteArray,
        name: String,
        cipher: Cipher,
        onImportStateChanged: (ImportState) -> Unit
    ) {
        onImportStateChanged(ImportState.Importing)
        // The nsec crosses the FFI as a wipeable ByteArray; keep-mobile decodes the
        // bech32 and derives the key in-crate, so no plaintext key String lives on the
        // JVM heap. The bytes are copied into the Rust buffer synchronously by
        // importNsec, then zeroed unconditionally via executeImport's cleanup (which
        // runs even if the coroutine is cancelled before the call dispatches).
        executeImport(cipher, onImportStateChanged, cleanup = { nsec.fill(0.toByte()) }) {
            keepMobile.importNsec(nsec, name)
        }
    }

    fun createAccountFromMnemonic(
        mnemonic: ByteArray,
        passphrase: String,
        name: String,
        cipher: Cipher,
        onImportStateChanged: (ImportState) -> Unit
    ) {
        onImportStateChanged(ImportState.Importing)
        // The mnemonic crosses the FFI as a wipeable ByteArray; keep-mobile derives the
        // key in-crate. Zero the bytes unconditionally once the async call has run.
        executeImport(cipher, onImportStateChanged, cleanup = { mnemonic.fill(0.toByte()) }) {
            keepMobile.createAccountFromMnemonic(mnemonic, passphrase, name)
        }
    }

    /**
     * Mint (or re-mint) this device's per-group DKG signing subkey and return its
     * pubkey hex. The secret stays in Rust memory keyed by [groupName]; each
     * participant runs this, exchanges pubkeys out of band, and the coordinator
     * assembles them into the roster that [createGroup] consumes. Must be called
     * with the same [groupName] later passed as config.groupName.
     */
    fun dkgBegin(groupName: String): String {
        if (dkgInProgress.get()) throw GroupCreationRunningException()
        return keepMobile.frostDkgBegin(groupName)
    }

    /**
     * Signal a cancel to an in-flight [createGroup] DKG run.
     *
     * Set the pending flag first, then read the id: paired with [onProgress]'s
     * Started handling (which sets the id first, then reads the flag) this loses
     * no cancel across the window where the two race. If the id is already known
     * we clear the flag and cancel now; otherwise the flag stays set and Started
     * applies it when the id arrives.
     */
    fun cancelDkg() {
        dkgCancelPending.set(true)
        val runId = dkgRunId.get()
        if (runId != null && dkgCancelPending.compareAndSet(true, false)) {
            keepMobile.frostCancelDkg(runId)
        }
    }

    /** False, with no state posted, when a run is already in flight and this call was refused. */
    fun createGroup(
        config: DkgConfig,
        name: String,
        cipher: Cipher,
        onState: (CreateGroupState) -> Unit
    ): Boolean {
        val mainHandler = Handler(Looper.getMainLooper())
        // The DKG completes inside frost_run_dkg (share already persisted) before
        // this coroutine resumes to post Success. Progress updates arrive on the
        // main Handler while the coroutine resumes on the Compose dispatcher, and
        // the two are not FIFO-ordered: a late Running(Finalizing) could otherwise
        // overwrite the terminal state and freeze the UI on "Finalizing…". Route
        // every state change through this one Handler and drop progress once
        // terminal, so Success/Error always win.
        val finished = AtomicBoolean(false)
        fun postState(state: CreateGroupState) = mainHandler.post { onState(state) }
        // Reject a duplicate ceremony (e.g. a double-tap, or a retry while a run
        // left running in the background is still finishing) before posting any
        // Running state, so nothing queues behind the in-flight run and cancel
        // can only target the one on the wire. Cleared when the run finishes.
        if (!dkgInProgress.compareAndSet(false, true)) return false
        // Fresh run: no id yet, and no cancel carried over from a prior run.
        dkgRunId.set(null)
        dkgCancelPending.set(false)
        val started = AtomicBoolean(false)
        val callback = object : DkgProgressCallback {
            override fun onProgress(update: DkgProgressUpdate) {
                // The failure itself follows as an error, with the reason in the app's words.
                if (update is DkgProgressUpdate.Failed) return
                if (update is DkgProgressUpdate.Started) {
                    started.set(true)
                    // Record the id first, then honour any cancel queued during the
                    // Connecting window. Ordered against cancelDkg (flag-then-id) so
                    // a cancel racing Started is applied by exactly one side.
                    dkgRunId.set(update.runId)
                    if (dkgCancelPending.compareAndSet(true, false)) {
                        keepMobile.frostCancelDkg(update.runId)
                    }
                }
                mainHandler.post { if (!finished.get()) onState(CreateGroupState.Running(update)) }
            }
        }
        val passphraseChars = CharArray(64)
        val random = ByteArray(32)
        SecureRandom().nextBytes(random)
        val hex = "0123456789abcdef"
        for (i in random.indices) {
            val b = random[i].toInt() and 0xFF
            passphraseChars[i * 2] = hex[b ushr 4]
            passphraseChars[i * 2 + 1] = hex[b and 0x0F]
        }
        Arrays.fill(random, 0.toByte())
        // frostRunDkg takes a String, so this copies the passphrase into an
        // immutable JVM object that cannot be wiped and lives until GC. The value
        // is a freshly generated ephemeral key, not user-derived; the char array
        // and entropy bytes above are still zeroed to limit their lifetime.
        val passphrase = String(passphraseChars)
        // Wipe synchronously here rather than in a finally inside the launch:
        // the coroutine body (and its finally) never runs if the scope is
        // already cancelled, stranding the passphrase bytes in the array until
        // GC. The ceremony only needs the immutable `passphrase` copy above.
        Arrays.fill(passphraseChars, '\u0000')

        postState(CreateGroupState.Running(DkgProgressUpdate.Connecting))
        val job = coroutineScope.launch {
            accountMutex.withLock {
                // The core runs on after its activity is gone, and how it ended must still be reported.
                withContext(NonCancellable) {
                    val requestId = UUID.randomUUID().toString()
                    var pendingSet = false
                    try {
                        storage.setPendingCipher(requestId, cipher, timeoutMs = DKG_CIPHER_TIMEOUT_MS)
                        pendingSet = true
                        val result = storingNewActiveShare {
                            storage.setRequestIdContext(requestId)
                            try {
                                keepMobile.frostRunDkg(config, name, passphrase, DKG_ROUND_TIMEOUT_SECS.toULong(), callback)
                            } finally {
                                storage.clearRequestIdContext()
                            }
                        }
                        finished.set(true)
                        postState(CreateGroupState.Success(result.name, result.groupPubkey))
                        try {
                            refreshAccountState()
                        } catch (e: Exception) {
                            if (BuildConfig.DEBUG) Log.e("AccountActions", "Post-DKG refresh failed: ${e::class.simpleName}")
                        }
                    } catch (e: Exception) {
                        if (BuildConfig.DEBUG) Log.e("AccountActions", "DKG failed: ${e::class.simpleName}")
                        finished.set(true)
                        postState(dkgFailure(e, started.get(), config))
                    } finally {
                        if (pendingSet) storage.clearPendingCipher(requestId)
                    }
                }
            }
        }
        // Release the single-flight guard via completion rather than a finally in
        // the body: a coroutine launched into an already-cancelled scope never runs
        // its body, but invokeOnCompletion still fires (synchronously here), so the
        // guard cannot be stranded true and permanently block later ceremonies.
        job.invokeOnCompletion {
            dkgRunId.set(null)
            dkgCancelPending.set(false)
            dkgInProgress.set(false)
        }
        return true
    }

    private suspend fun dkgFailure(e: Exception, started: Boolean, config: DkgConfig): CreateGroupState.Error {
        val shareWaits = withContext(Dispatchers.IO) { runCatching { keepMobile.pendingDkgShare() != null }.getOrNull() }
        if (!started && shareWaits == true) {
            return CreateGroupState.Error(appContext.getString(R.string.main_pending_dkg_blocks_create_group))
        }
        val stage = dkgFailureStage(e, started, shareWaits)
        return CreateGroupState.Error(
            dkgFailureMessage(appContext, e, stage, config),
            canRetry = dkgCanRetry(e, stage),
            othersMayHaveGroup = stage == DkgFailureStage.STARTED && dkgOthersMayHaveGroup(e)
        )
    }

    /**
     * Replaces [expectedKey]'s relay config when it still cannot be read, then refreshes the
     * account state whether or not that succeeded, so a record that has become readable
     * again drops the offer. Refused when another account has become active, so the reset
     * cannot land on an account the owner did not confirm. The caller confirms the owner first.
     */
    suspend fun resetUnreadableRelayConfig(expectedKey: String) {
        accountMutex.withLock {
            try {
                withContext(Dispatchers.IO) {
                    resetIfStillUnreadable(
                        expectedKey,
                        storage.getActiveShareKey(),
                        read = { keepMobile.getRelayConfig(it) },
                        reset = { keepMobile.resetUnreadableRelayConfig(it) },
                    )
                }
            } finally {
                withContext(NonCancellable) { runCatching { refreshAccountState() } }
            }
        }
    }

    /**
     * The DKG share (if any) that completed its ceremony but whose import into
     * share storage was never confirmed, e.g. after a storage failure or a crash
     * mid-import. Reads only the non-auth marker, so it needs no biometric.
     * `null` when nothing is pending.
     */
    /**
     * `Ok(null)` means nothing is pending; a failure means the stash could not be
     * read and must not be rendered as absence. The Rust draws the same
     * distinction deliberately (`pending_dkg_share`), because a marker that reads
     * as absent while `frost_run_dkg` still fail-closes on it strands the user
     * with no way to reach the discard escape hatch.
     */
    suspend fun pendingDkgShare(): Result<PendingShareInfo?> = withContext(Dispatchers.IO) {
        runCatching { keepMobile.pendingDkgShare() }
    }

    /**
     * Permanently abandon a pending DKG share, re-enabling group creation when a
     * stash can't be recovered (its record is corrupt, or the vault won't unlock).
     * Destructive: the caller must gate this behind an explicit confirmation.
     */
    suspend fun discardPendingDkgShare() = withContext(Dispatchers.IO) {
        keepMobile.discardPendingDkgShare()
        val _ = runCatching { refreshAccountState() }
        Unit
    }

    /**
     * Finish importing a vault-protected pending DKG share. Two authorized ciphers
     * are needed and gathered in one biometric chain (like [renameShare]): an RSA
     * decrypt cipher to unwrap the auth-gated secret, then the share's AES cipher: a
     * decrypt cipher when its group is already stored, since the core then reads that
     * share to compare it, or else an encrypt cipher to store it. The ephemeral ceremony passphrase rides inside the
     * secret, so no passphrase is asked of the user. [onResult] receives the stored
     * share, or null on any failure/cancel.
     */
    fun recoverPendingDkgShare(
        title: String,
        subtitle: String,
        onResult: (ShareInfo?) -> Unit,
        // Null reason means the user cancelled and needs no message. Any other stop
        // must carry one: the dialog stays up after a failed Recover, so a silent
        // no-op reads as a dead button.
        onDismiss: (String?) -> Unit
    ) {
        coroutineScope.launch {
            val pendingResult = pendingDkgShare()
            val pending = pendingResult.getOrNull()
            if (pending == null) {
                // Genuinely absent -> no exception -> nothing to say. A read failure
                // here carries a message and must not look like a dead button.
                onDismiss(pendingResult.exceptionOrNull()?.message)
                return@launch
            }
            if (!pending.vaultProtected) {
                onDismiss(appContext.getString(R.string.main_pending_dkg_recover_passphrase_required))
                return@launch
            }
            // A re-enrolled fingerprint invalidates the alias, and the exception
            // carries the only actionable text ("please re-import your share").
            val decryptAttempt = withContext(Dispatchers.IO) {
                runCatching { storage.getDkgSecretDecryptCipher() }
            }
            val decryptCipher = decryptAttempt.getOrNull()
            if (decryptCipher == null) {
                onDismiss(
                    decryptAttempt.exceptionOrNull()?.message
                        ?: appContext.getString(R.string.main_pending_dkg_recover_unavailable)
                )
                return@launch
            }
            onBiometricRequest(title, subtitle, decryptCipher) { authedDecrypt ->
                if (authedDecrypt == null) {
                    onDismiss(null)
                    return@onBiometricRequest
                }
                requestShareCipherAndRecover(pending.groupPubkey, title, subtitle, authedDecrypt, onResult, onDismiss)
            }
        }
    }

    private fun requestShareCipherAndRecover(
        groupPubkeyHex: String,
        title: String,
        subtitle: String,
        authedDecrypt: Cipher,
        onResult: (ShareInfo?) -> Unit,
        onDismiss: (String?) -> Unit
    ) {
        coroutineScope.launch {
            // A share already listed under the group is not written again: the core reads it
            // to check it holds the same key, so that read's cipher is what it needs.
            val shareAttempt = withContext(Dispatchers.IO) {
                runCatching {
                    if (shareExists(groupPubkeyHex)) {
                        storage.getCipherForShareDecryption(groupPubkeyHex)?.let { it to AndroidKeystoreStorage.CipherRole.DECRYPT }
                    } else {
                        storage.getCipherForShareEncryption(groupPubkeyHex) to AndroidKeystoreStorage.CipherRole.ENCRYPT
                    }
                }
            }
            val (shareCipher, shareRole) = shareAttempt.getOrNull() ?: run {
                onDismiss(
                    shareAttempt.exceptionOrNull()?.message
                        ?: appContext.getString(R.string.main_pending_dkg_recover_unavailable)
                )
                return@launch
            }
            onBiometricRequest(title, subtitle, shareCipher) { authedShare ->
                if (authedShare == null) {
                    onDismiss(null)
                    return@onBiometricRequest
                }
                finishRecoverDkgShare(authedDecrypt, authedShare, shareRole, onResult, onDismiss)
            }
        }
    }

    private fun finishRecoverDkgShare(
        authedDecrypt: Cipher,
        authedShare: Cipher,
        shareRole: AndroidKeystoreStorage.CipherRole,
        onResult: (ShareInfo?) -> Unit,
        onDismiss: (String?) -> Unit
    ) {
        coroutineScope.launch {
            accountMutex.withLock {
                val requestId = UUID.randomUUID().toString()
                var pendingSet = false
                try {
                    // The stash's cipher first: the core reads the stash before the share.
                    storage.setPendingCipher(requestId, authedDecrypt, AndroidKeystoreStorage.CipherRole.DECRYPT)
                    pendingSet = true
                    storage.setPendingCipher(requestId, authedShare, shareRole)
                    val info = storingNewActiveShare {
                        storage.setRequestIdContext(requestId)
                        try {
                            // Vault-protected: the passphrase is stashed in the secret.
                            keepMobile.recoverDkgShare(null)
                        } finally {
                            storage.clearRequestIdContext()
                        }
                    }
                    val _ = runCatching { refreshAccountState() }
                    onResult(info)
                } catch (e: Exception) {
                    if (BuildConfig.DEBUG) Log.e("AccountActions", "DKG recovery failed: ${e::class.simpleName}")
                    val refusal = walletMismatchMessage(appContext, R.string.main_pending_dkg_recover_wallet_mismatch, e)
                        ?: dkgRecoveryRefusal(e)?.let { appContext.getString(it) }
                    if (refusal != null) onDismiss(refusal) else onResult(null)
                } finally {
                    if (pendingSet) storage.clearPendingCipher(requestId)
                }
            }
        }
    }

    // The Rust FFI returns the seed as a wipeable ByteArray; it is delivered to onResult
    // (which decodes it into a wipeable buffer) and then zeroed unconditionally in the
    // finally below, so no seed String lives on the JVM heap.
    fun viewSeedWords(
        account: AccountInfo,
        onResult: (ByteArray?) -> Unit,
        onDismiss: (Boolean) -> Unit
    ) {
        withBiometricAuth(
            account.groupPubkeyHex,
            appContext.getString(R.string.account_view_seed_title),
            appContext.getString(R.string.account_view_seed_subtitle),
            { onDismiss(false) }
        ) { authedCipher ->
            accountMutex.withLock {
                val requestId = UUID.randomUUID().toString()
                var pendingSet = false
                var success = false
                var delivered = false
                var seedWords: ByteArray? = null
                try {
                    val activeNow = withContext(Dispatchers.IO) { storage.getActiveShareKey() }
                    if (activeNow != account.groupPubkeyHex) {
                        delivered = true
                        onResult(null)
                        return@withLock
                    }
                    storage.setPendingCipher(requestId, authedCipher)
                    pendingSet = true
                    seedWords = withContext(Dispatchers.IO) {
                        storage.setRequestIdContext(requestId)
                        try {
                            keepMobile.getSeedWords(account.groupPubkeyHex)
                        } finally {
                            storage.clearRequestIdContext()
                        }
                    }
                    if (seedWords == null) {
                        coroutineScope.launch(Dispatchers.Main) {
                            Toast.makeText(appContext, appContext.getString(R.string.account_view_seed_none), Toast.LENGTH_SHORT).show()
                        }
                    }
                    delivered = true
                    onResult(seedWords)
                    success = seedWords != null
                } catch (e: Exception) {
                    logAndToast("View seed words failed", appContext.getString(R.string.account_view_seed_failed), e)
                    if (!delivered) onResult(null)
                } finally {
                    seedWords?.fill(0.toByte())
                    if (pendingSet) storage.clearPendingCipher(requestId)
                    onDismiss(success)
                }
            }
        }
    }

    fun markBackedUp(
        account: AccountInfo,
        onComplete: (Boolean) -> Unit
    ) {
        coroutineScope.launch {
            val decryptCipher = withContext(Dispatchers.IO) {
                runCatching { storage.getCipherForShareDecryption(account.groupPubkeyHex) }.getOrNull()
            }
            if (decryptCipher == null) {
                onComplete(false)
                return@launch
            }
            onBiometricRequest(
                appContext.getString(R.string.account_confirm_backup_title),
                appContext.getString(R.string.account_confirm_backup_subtitle),
                decryptCipher
            ) { authedDecrypt ->
                if (authedDecrypt == null) {
                    onComplete(false)
                    return@onBiometricRequest
                }
                requestEncryptCipherAndFinishBackup(account, authedDecrypt, onComplete)
            }
        }
    }

    private fun requestEncryptCipherAndFinishBackup(
        account: AccountInfo,
        authedDecrypt: Cipher,
        onComplete: (Boolean) -> Unit
    ) {
        coroutineScope.launch {
            val encryptCipher = accountMutex.withLock {
                withContext(Dispatchers.IO) {
                    if (!shareExists(account.groupPubkeyHex)) null
                    else runCatching { storage.getCipherForShareEncryption(account.groupPubkeyHex) }.getOrNull()
                }
            }
            if (encryptCipher == null) {
                onComplete(false)
                return@launch
            }
            onBiometricRequest(
                appContext.getString(R.string.account_confirm_backup_title),
                appContext.getString(R.string.account_confirm_backup_save_subtitle),
                encryptCipher
            ) { authedEncrypt ->
                if (authedEncrypt == null) {
                    onComplete(false)
                    return@onBiometricRequest
                }
                finishMarkBackedUp(account, authedDecrypt, authedEncrypt, onComplete)
            }
        }
    }

    private fun finishMarkBackedUp(
        account: AccountInfo,
        authedDecrypt: Cipher,
        authedEncrypt: Cipher,
        onComplete: (Boolean) -> Unit
    ) {
        coroutineScope.launch {
            accountMutex.withLock {
                val stillExists = withContext(Dispatchers.IO) { shareExists(account.groupPubkeyHex) }
                if (!stillExists) {
                    onComplete(false)
                    return@withLock
                }
                val requestId = UUID.randomUUID().toString()
                var pendingSet = false
                try {
                    storage.setPendingCipher(requestId, authedDecrypt, AndroidKeystoreStorage.CipherRole.DECRYPT)
                    pendingSet = true
                    storage.setPendingCipher(requestId, authedEncrypt, AndroidKeystoreStorage.CipherRole.ENCRYPT)
                    withContext(Dispatchers.IO) {
                        storage.setRequestIdContext(requestId)
                        try {
                            keepMobile.markShareBackedUp(account.groupPubkeyHex)
                        } finally {
                            storage.clearRequestIdContext()
                        }
                    }
                    try {
                        refreshAccountState()
                    } catch (e: Exception) {
                        if (BuildConfig.DEBUG) Log.e("AccountActions", "Post-mark refresh failed: ${e::class.simpleName}")
                    }
                    onComplete(true)
                } catch (e: Exception) {
                    if (BuildConfig.DEBUG) Log.e("AccountActions", "Mark backed up failed", e)
                    onComplete(false)
                } finally {
                    if (pendingSet) storage.clearPendingCipher(requestId)
                }
            }
        }
    }

    private fun shareExists(groupPubkeyHex: String): Boolean =
        storage.listAllShares().any { it.toAccountInfo().groupPubkeyHex == groupPubkeyHex }

    private fun executeImport(
        cipher: Cipher,
        onImportStateChanged: (ImportState) -> Unit,
        cleanup: (() -> Unit)? = null,
        apiCall: suspend () -> ShareInfo
    ) {
        coroutineScope.launch {
            try {
                accountMutex.withLock {
                    val importId = UUID.randomUUID().toString()
                    var pendingSet = false
                    try {
                        storage.setPendingCipher(importId, cipher)
                        pendingSet = true
                        val result = storingNewActiveShare {
                            storage.setRequestIdContext(importId)
                            try {
                                apiCall()
                            } finally {
                                storage.clearRequestIdContext()
                            }
                        }
                        onImportStateChanged(ImportState.Success(result.name, result.groupPubkey))
                        try {
                            refreshAccountState()
                        } catch (e: Exception) {
                            if (BuildConfig.DEBUG) Log.e("AccountActions", "Post-import refresh failed: ${e::class.simpleName}")
                        }
                    } catch (e: Exception) {
                        if (BuildConfig.DEBUG) Log.e("AccountActions", "Import failed: ${e::class.simpleName}")
                        onImportStateChanged(ImportState.Error(
                            walletMismatchMessage(appContext, R.string.account_import_wallet_mismatch, e)
                                ?: appContext.getString(importFailureMessage(e))
                        ))
                    } finally {
                        if (pendingSet) storage.clearPendingCipher(importId)
                    }
                }
            } finally {
                // Runs on success, failure, AND coroutine cancellation (including a
                // cancel while suspended on the lock, before apiCall ran), so a secret
                // captured by apiCall is wiped unconditionally.
                cleanup?.invoke()
            }
        }
    }
}
