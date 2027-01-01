package io.privkey.keep

import android.widget.Toast
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.privkey.keep.ui.components.KeepNavRow
import io.privkey.keep.ui.components.KeepRowDivider
import io.privkey.keep.ui.components.KeepSection
import io.privkey.keep.ui.theme.Dimens
import io.privkey.keep.ui.theme.KeepMono
import io.privkey.keep.uniffi.ShareInfo
import io.privkey.keep.uniffi.hexToNpub
import io.privkey.keep.uniffi.truncateStr

/** What kind of account this is, in words that do not assume the reader knows about shares. */
@Composable
internal fun accountKind(shareIndex: UShort, threshold: UShort, totalShares: UShort): String =
    if (isNsecKey(shareIndex, threshold, totalShares)) {
        stringResource(R.string.account_card_single_key)
    } else {
        stringResource(R.string.account_card_group_share, shareIndex.toInt(), totalShares.toInt(), threshold.toInt())
    }

/** The active account: which one it is, its npub, and the ways to share it or change it. */
@Composable
internal fun AccountCard(info: ShareInfo, accountCount: Int, onShowQr: () -> Unit, onSwitch: () -> Unit) {
    val context = LocalContext.current
    val copied = stringResource(R.string.account_npub_copied)
    val npub = remember(info.groupPubkey) { hexToNpub(info.groupPubkey) }

    KeepSection(title = null) {
        Column(Modifier.padding(start = Dimens.space16, top = Dimens.space16, end = Dimens.space4, bottom = Dimens.space8)) {
            Text(info.name, style = MaterialTheme.typography.titleLarge, modifier = Modifier.padding(end = Dimens.space12))
            Text(
                accountKind(info.shareIndex, info.threshold, info.totalShares),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = Dimens.space2, end = Dimens.space12)
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    npub?.let { truncateStr(it, 12u, 8u) } ?: stringResource(R.string.share_details_invalid_group_pubkey),
                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = KeepMono),
                    color = if (npub == null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f).padding(vertical = Dimens.space12)
                )
                if (npub != null) {
                    IconButton(onClick = {
                        copyPublicText(context, npub)
                        Toast.makeText(context, copied, Toast.LENGTH_SHORT).show()
                    }) {
                        Icon(
                            Icons.Default.ContentCopy,
                            contentDescription = stringResource(R.string.account_copy_npub_cd),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }
            }
        }
        KeepRowDivider()
        KeepNavRow(title = stringResource(R.string.account_card_show_qr), onClick = onShowQr)
        KeepRowDivider()
        AccountSwitchRow(accountCount, onSwitch)
    }
}

@Composable
internal fun AccountSwitchRow(accountCount: Int, onSwitch: () -> Unit) {
    KeepNavRow(
        title = stringResource(R.string.account_card_switch),
        value = pluralStringResource(R.plurals.share_cards_accounts, accountCount, accountCount),
        onClick = onSwitch
    )
}

/** Every way to put an account on this device. */
@Composable
internal fun ColumnScope.AddAccountRows(
    onCreateAccount: () -> Unit,
    onRecoverMnemonic: () -> Unit,
    onImportNsec: () -> Unit,
    onImport: () -> Unit,
    onCreateGroup: () -> Unit
) {
    KeepNavRow(
        title = stringResource(R.string.share_cards_create_account),
        subtitle = stringResource(R.string.share_cards_create_account_hint),
        onClick = onCreateAccount
    )
    KeepRowDivider()
    KeepNavRow(
        title = stringResource(R.string.share_cards_import_seed),
        subtitle = stringResource(R.string.share_cards_import_seed_hint),
        onClick = onRecoverMnemonic
    )
    KeepRowDivider()
    KeepNavRow(
        title = stringResource(R.string.share_cards_import_nsec),
        subtitle = stringResource(R.string.share_cards_import_nsec_hint),
        onClick = onImportNsec
    )
    KeepRowDivider()
    KeepNavRow(
        title = stringResource(R.string.share_cards_create_group),
        subtitle = stringResource(R.string.share_cards_create_group_hint),
        onClick = onCreateGroup
    )
    KeepRowDivider()
    KeepNavRow(
        title = stringResource(R.string.share_cards_import_frost),
        subtitle = stringResource(R.string.share_cards_import_frost_hint),
        onClick = onImport
    )
}

@Composable
fun ErrorScreen(message: String) {
    Box(modifier = Modifier.fillMaxSize().statusBarsPadding(), contentAlignment = Alignment.Center) {
        Text(message, color = MaterialTheme.colorScheme.error)
    }
}
