package io.privkey.keep

import android.content.Context
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import io.privkey.keep.uniffi.DkgConfig
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.truncateStr
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update

/** Warnings that other devices may hold a group, from runs nobody was watching. Process-wide, since a run outlives its activity. */
internal val leftGroupWarning = MutableStateFlow<String?>(null)

/** The group run a screen shows. Once it is left, only a warning that others may hold the group is kept. */
internal class WatchedGroupRun {
    var state by mutableStateOf<CreateGroupState>(CreateGroupState.Idle)
        private set
    private var current = 0

    /** [begin] gets the callback for the new run and says whether the run was accepted. */
    fun start(begin: ((CreateGroupState) -> Unit) -> Boolean): Boolean {
        val run = current + 1
        val accepted = begin { next -> if (run == current) state = next else keepWarning(next) }
        if (accepted) current = run
        return accepted
    }

    /** The owner closed the screen, having seen what it shows. */
    fun dismiss() {
        current += 1
        state = CreateGroupState.Idle
    }

    /** The screen is going away by itself, so a warning on it may not have been read. */
    fun abandon() {
        keepWarning(state)
        dismiss()
    }

    private fun keepWarning(state: CreateGroupState) {
        if (state !is CreateGroupState.Error || !state.othersMayHaveGroup) return
        leftGroupWarning.update { listOfNotNull(it, state.message).joinToString("\n\n") }
    }
}

/** What a failed group creation left behind, which decides what the owner should do next. */
internal enum class DkgFailureStage {
    /** The run never began, so this device's key and the scanned codes still work. */
    NOT_STARTED,
    STARTED,

    /** The group is complete and this device's share of it waits to be recovered. */
    SHARE_KEPT,

    /** The group may be complete, and whether a share of it waits could not be read. */
    SHARE_UNKNOWN
}

/** [shareWaits] is null when it could not be read. */
internal fun dkgFailureStage(e: Exception, started: Boolean, shareWaits: Boolean?): DkgFailureStage = when {
    !started -> DkgFailureStage.NOT_STARTED
    shareWaits == true -> DkgFailureStage.SHARE_KEPT
    shareWaits == false || endsWithoutShare(e) -> DkgFailureStage.STARTED
    else -> DkgFailureStage.SHARE_UNKNOWN
}

/** Errors the core raises only when it has kept no share. */
private fun endsWithoutShare(e: Exception) = e is KeepMobileException.DkgVersionMismatch ||
    e is KeepMobileException.DkgLegacyChaincode ||
    e is KeepMobileException.DkgTimedOut ||
    e is KeepMobileException.DkgCanceled ||
    e is KeepMobileException.DkgAbortedAfterConfirming ||
    e is KeepMobileException.DkgTranscriptMismatch ||
    e is KeepMobileException.DkgRelayConnectionFailed

/** Whether the same codes can work on another try. Any other error before the start would only repeat. */
internal fun dkgCanRetry(e: Exception, stage: DkgFailureStage) = stage == DkgFailureStage.NOT_STARTED &&
    (e is KeepMobileException.DkgNoRelayReachable ||
        e is KeepMobileException.NetworkException ||
        e is KeepMobileException.CertificatePinMismatch)

/** Whether other devices may hold a group this device has no share of. */
internal fun dkgOthersMayHaveGroup(e: Exception) = when (e) {
    is KeepMobileException.DkgTimedOut -> e.othersMayHaveFinished
    is KeepMobileException.DkgCanceled -> e.othersMayHaveFinished
    is KeepMobileException.DkgAbortedAfterConfirming -> true
    is KeepMobileException.DkgTranscriptMismatch -> true
    else -> false
}

/** Why creating the group of [config] failed and what to do next, naming devices by their place in its roster. */
internal fun dkgFailureMessage(context: Context, e: Exception, stage: DkgFailureStage, config: DkgConfig): String {
    fun names(indices: List<UShort>) = indices.joinToString { index ->
        val key = config.roster.firstOrNull { it.index == index }?.pubkey
        if (key == null) index.toString() else "$index (${truncateStr(key, 8u, 6u)})"
    }

    fun text(@StringRes id: Int, vararg args: Any) = context.getString(id, *args)
    fun outcome() = if (dkgOthersMayHaveGroup(e)) {
        text(R.string.create_group_failed_others_may_have_it, config.groupName)
    } else {
        text(R.string.create_group_failed_nothing_created)
    }

    if (stage == DkgFailureStage.SHARE_KEPT) return text(R.string.create_group_failed_share_kept)
    if (stage == DkgFailureStage.SHARE_UNKNOWN) return text(R.string.create_group_failed_share_unknown)
    val parts = when (e) {
        is KeepMobileException.DkgNoRelayReachable -> listOf(text(R.string.create_group_failed_no_relay))
        is KeepMobileException.DkgVersionMismatch ->
            listOf(text(R.string.create_group_failed_version, names(listOf(e.participant))), outcome())
        is KeepMobileException.DkgLegacyChaincode ->
            listOf(text(R.string.create_group_failed_legacy, names(listOf(e.participant))), outcome())
        is KeepMobileException.DkgTimedOut -> {
            val silent = e.missing - e.refused.toSet()
            // Once confirming, a relay replaying an old confirmation gets an honest device refused.
            val refused = if (e.othersMayHaveFinished) {
                R.string.create_group_failed_confirmation_refused
            } else {
                R.string.create_group_failed_refused
            }
            listOfNotNull(
                text(R.string.create_group_failed_missing, names(silent)).takeIf { silent.isNotEmpty() },
                text(refused, names(e.refused)).takeIf { e.refused.isNotEmpty() },
                text(R.string.create_group_failed_not_sent).takeIf { e.sendIncomplete || e.missing.isEmpty() },
                outcome()
            )
        }
        is KeepMobileException.DkgCanceled ->
            listOf(text(R.string.create_group_failed_canceled), outcome())
        is KeepMobileException.DkgAbortedAfterConfirming -> listOf(text(R.string.create_group_failed_not_saved, config.groupName))
        is KeepMobileException.DkgTranscriptMismatch -> listOf(text(R.string.create_group_failed_mismatch), outcome())
        is KeepMobileException.DkgRelayConnectionFailed ->
            listOf(text(R.string.create_group_failed_connection), outcome())
        is KeepMobileException.NetworkException -> listOf(text(R.string.create_group_failed_relay_refused))
        is KeepMobileException.CertificatePinMismatch -> listOf(text(R.string.create_group_failed_pin, e.hostname))
        is KeepMobileException.StorageException if stage == DkgFailureStage.NOT_STARTED ->
            listOf(text(R.string.create_group_failed_storage))
        is KeepMobileException.InvalidInput if stage == DkgFailureStage.NOT_STARTED ->
            listOf(text(R.string.create_group_failed_proxy))
        else -> listOf(text(R.string.create_group_failed))
    }
    return (parts + text(if (dkgCanRetry(e, stage)) R.string.create_group_failed_same_codes else R.string.create_group_failed_new_codes))
        .joinToString("\n\n")
}
