package io.privkey.keep

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import io.privkey.keep.ui.components.KeepNavRow
import io.privkey.keep.ui.components.KeepRowDivider
import io.privkey.keep.ui.components.KeepSection
import io.privkey.keep.ui.components.KeepTabPage
import io.privkey.keep.ui.theme.Dimens
import io.privkey.keep.uniffi.ShareInfo

@Composable
internal fun KeysTab(
    hasShare: Boolean,
    shareInfo: ShareInfo?,
    accountCount: Int,
    activeDidBackup: Boolean?,
    onAccountSwitcherClick: () -> Unit,
    onShareDetailsClick: () -> Unit,
    onExportClick: () -> Unit,
    onExportNcryptsecClick: () -> Unit,
    onViewSeedWords: () -> Unit,
    onImport: () -> Unit,
    onImportNsec: () -> Unit,
    onCreateAccount: () -> Unit,
    onRecoverMnemonic: () -> Unit,
    onRecoverNsec: () -> Unit,
    onCreateGroup: () -> Unit
) {
    KeepTabPage(title = stringResource(R.string.main_keys_title)) {
        val active = shareInfo?.takeIf { hasShare }
        // Only a single key can have seed words. A group's share never does.
        val singleKey = active != null && isNsecKey(active.shareIndex, active.threshold, active.totalShares)

        if (singleKey && activeDidBackup == false) {
            BackupPromptCard(onClick = onViewSeedWords)
            Spacer(Modifier.height(Dimens.space16))
        }

        if (active != null) {
            AccountCard(
                info = active,
                accountCount = accountCount,
                onShowQr = onShareDetailsClick,
                onSwitch = onAccountSwitcherClick
            )

            KeepSection(title = stringResource(R.string.keys_section_backup)) {
                if (singleKey) {
                    KeepNavRow(
                        title = stringResource(R.string.main_view_seed_words),
                        subtitle = stringResource(R.string.keys_seed_words_hint),
                        onClick = onViewSeedWords
                    )
                    KeepRowDivider()
                }
                KeepNavRow(
                    title = stringResource(R.string.main_export_share_button),
                    subtitle = stringResource(R.string.keys_export_share_hint),
                    onClick = onExportClick
                )
                if (singleKey) {
                    KeepRowDivider()
                    KeepNavRow(
                        title = stringResource(R.string.main_export_ncryptsec),
                        subtitle = stringResource(R.string.keys_export_ncryptsec_hint),
                        onClick = onExportNcryptsecClick
                    )
                }
                if (active.threshold >= 2.toUShort()) {
                    KeepRowDivider()
                    KeepNavRow(
                        title = stringResource(R.string.main_recover_nsec_from_shares),
                        titleColor = MaterialTheme.colorScheme.error,
                        subtitle = stringResource(R.string.keys_recover_nsec_hint),
                        onClick = onRecoverNsec
                    )
                }
            }
        } else if (accountCount > 0) {
            KeepSection(title = null) { AccountSwitchRow(accountCount, onAccountSwitcherClick) }
        }

        KeepSection(title = stringResource(R.string.keys_section_add)) {
            AddAccountRows(
                onCreateAccount = onCreateAccount,
                onRecoverMnemonic = onRecoverMnemonic,
                onImportNsec = onImportNsec,
                onImport = onImport,
                onCreateGroup = onCreateGroup
            )
        }
        if (accountCount > 0) {
            Text(
                stringResource(R.string.account_switch_clears),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun BackupPromptCard(onClick: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        onClick = onClick,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer,
            contentColor = MaterialTheme.colorScheme.onErrorContainer
        )
    ) {
        Column(modifier = Modifier.padding(Dimens.cardPadding)) {
            Text(stringResource(R.string.main_backup_prompt_title), style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(Dimens.space4))
            Text(stringResource(R.string.main_backup_prompt_text), style = MaterialTheme.typography.bodyMedium)
        }
    }
}
