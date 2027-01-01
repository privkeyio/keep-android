package io.privkey.keep

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.privkey.keep.nip55.ManualPolicyChoiceCard
import io.privkey.keep.nip55.UnconfirmedPoliciesCard
import io.privkey.keep.ui.components.KeepCard
import io.privkey.keep.ui.components.KeepOutlinedButton
import io.privkey.keep.ui.components.KeepSection
import io.privkey.keep.ui.components.KeepTabPage
import io.privkey.keep.ui.theme.Dimens
import io.privkey.keep.uniffi.PeerInfo
import io.privkey.keep.uniffi.ShareInfo
import io.privkey.keep.uniffi.SignRequest

@Composable
internal fun HomeTab(
    unreadableShares: List<String>,
    shareStoreUnavailable: Boolean,
    retryFailedShares: Set<String>,
    shareStoreRetrying: Boolean,
    onRetryShareStore: () -> Unit,
    onRemoveUnreadableShare: (String) -> Unit,
    setAsideShares: List<String>?,
    shareChangeInFlight: Boolean,
    onRestoreSetAside: (String) -> Unit,
    onDiscardSetAside: (String) -> Unit,
    hasShare: Boolean,
    shareInfo: ShareInfo?,
    accountCount: Int,
    peers: List<PeerInfo>,
    pendingRequests: List<SignRequest>,
    onApproveRequest: (String) -> Unit,
    onRejectRequest: (String) -> Unit,
    isConnected: Boolean,
    isConnecting: Boolean,
    connectionError: String?,
    // Null until the relays have been read.
    relays: List<String>?,
    relayConfigUnreadable: Boolean,
    securityLevel: String,
    killSwitchEnabled: Boolean,
    unconfirmedPolicies: List<String>,
    onOpenApp: (String) -> Unit,
    onManualChoice: (() -> Unit)?,
    onShareDetailsClick: () -> Unit,
    onAccountSwitcherClick: () -> Unit,
    onImport: () -> Unit,
    onImportNsec: () -> Unit,
    onCreateAccount: () -> Unit,
    onRecoverMnemonic: () -> Unit,
    onCreateGroup: () -> Unit,
    onConnect: () -> Unit,
    biometricAvailable: Boolean,
    pinEnabled: Boolean,
    onKillSwitchToggle: (Boolean) -> Unit
) {
    KeepTabPage(
        title = stringResource(R.string.main_home_title),
        leading = {
            Image(
                painter = painterResource(R.drawable.keep_crest),
                contentDescription = null,
                modifier = Modifier.size(40.dp)
            )
        }
    ) {
        // What needs the owner comes first, so it is seen before the account and the settings.
        pendingRequests.forEach { request ->
            CosignRequestCard(request, onApproveRequest, onRejectRequest)
            AttentionGap()
        }

        if (shareStoreUnavailable) {
            ShareStoreUnavailableCard(retrying = shareStoreRetrying, onRetry = onRetryShareStore)
            AttentionGap()
        }

        if (unreadableShares.isNotEmpty()) {
            UnreadableSharesCard(
                groups = unreadableShares,
                retryFailed = retryFailedShares,
                retrying = shareStoreRetrying,
                onRetry = onRetryShareStore,
                onRemove = onRemoveUnreadableShare,
            )
            AttentionGap()
        }

        if (setAsideShares == null) {
            Text(
                stringResource(R.string.share_set_aside_unreadable),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
            AttentionGap()
        } else if (setAsideShares.isNotEmpty()) {
            SetAsideSharesCard(
                groups = setAsideShares,
                busy = shareChangeInFlight,
                onRestore = onRestoreSetAside,
                onDiscard = onDiscardSetAside,
            )
            AttentionGap()
        }

        if (onManualChoice != null) {
            ManualPolicyChoiceCard(onOpen = onManualChoice)
            AttentionGap()
        }

        if (unconfirmedPolicies.isNotEmpty()) {
            UnconfirmedPoliciesCard(unconfirmedPolicies, onOpenApp)
            AttentionGap()
        }

        if (hasShare && shareInfo != null) {
            AccountCard(
                info = shareInfo,
                accountCount = accountCount,
                onShowQr = onShareDetailsClick,
                onSwitch = onAccountSwitcherClick
            )
            // Hardware protection is the normal case and is shown under Security.
            if (isWeakSecurityLevel(securityLevel)) {
                KeepSection(title = null) { SecurityLevelRow(securityLevel) }
            }
        } else {
            if (accountCount > 0) {
                KeepSection(title = null) { AccountSwitchRow(accountCount, onAccountSwitcherClick) }
            }
            // Accounts that cannot be read right now are still accounts.
            val first = accountCount == 0 && !shareStoreUnavailable && unreadableShares.isEmpty() && setAsideShares?.isEmpty() == true
            KeepSection(title = stringResource(if (first) R.string.share_cards_no_key_stored else R.string.keys_section_add)) {
                AddAccountRows(
                    onCreateAccount = onCreateAccount,
                    onRecoverMnemonic = onRecoverMnemonic,
                    onImportNsec = onImportNsec,
                    onImport = onImport,
                    onCreateGroup = onCreateGroup
                )
            }
        }

        KillSwitchCard(
            enabled = killSwitchEnabled,
            onToggle = onKillSwitchToggle,
            toggleEnabled = biometricAvailable || pinEnabled
        )
        Spacer(Modifier.height(Dimens.space24))

        if (hasShare && shareInfo != null) {
            ConnectCard(
                isConnected = isConnected,
                isConnecting = isConnecting,
                error = connectionError,
                relaysConfigured = relays?.isNotEmpty(),
                relayConfigUnreadable = relayConfigUnreadable,
                onConnect = onConnect
            )

            // A single key has no other devices to wait for.
            if (!isNsecKey(shareInfo.shareIndex, shareInfo.threshold, shareInfo.totalShares)) {
                PeersCard(peers)
            }
        }
    }
}

@Composable
private fun AttentionGap() = Spacer(Modifier.height(Dimens.space16))

@Composable
private fun CosignRequestCard(request: SignRequest, onApprove: (String) -> Unit, onReject: (String) -> Unit) {
    KeepCard {
        Text(stringResource(R.string.cosign_request_label), style = MaterialTheme.typography.titleMedium)
        if (request.unverifiable()) {
            Text(
                stringResource(R.string.cosign_unverifiable_warning),
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.error,
            )
        }
        Text(request.describe(), style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(Dimens.space12))
        Row(horizontalArrangement = Arrangement.spacedBy(Dimens.space8)) {
            Button(onClick = { onApprove(request.id) }) {
                Text(stringResource(R.string.cosign_approve))
            }
            KeepOutlinedButton(onClick = { onReject(request.id) }) {
                Text(stringResource(R.string.cosign_reject))
            }
        }
    }
}
