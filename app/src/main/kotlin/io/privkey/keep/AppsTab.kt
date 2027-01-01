package io.privkey.keep

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.privkey.keep.ui.components.KeepCard
import io.privkey.keep.ui.components.KeepNavRow
import io.privkey.keep.ui.components.KeepRowDivider
import io.privkey.keep.ui.components.KeepSection
import io.privkey.keep.ui.components.KeepTabPage
import io.privkey.keep.uniffi.BunkerStatus

@Composable
internal fun AppsTab(
    hasShare: Boolean,
    bunkerStatus: BunkerStatus,
    descriptorCount: Int,
    onConnectedAppsClick: () -> Unit,
    onSignPolicyClick: () -> Unit,
    onRelayAuthWhitelistClick: () -> Unit,
    onPermissionsClick: () -> Unit,
    onHistoryClick: () -> Unit,
    onBunkerClick: () -> Unit,
    onWalletDescriptorClick: () -> Unit
) {
    KeepTabPage(title = stringResource(R.string.main_apps_title)) {
        if (!hasShare) {
            KeepCard {
                Text(
                    stringResource(R.string.main_apps_no_share),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            return@KeepTabPage
        }

        KeepSection(title = stringResource(R.string.apps_section_apps)) {
            KeepNavRow(
                title = stringResource(R.string.connections_connected_apps_title),
                subtitle = stringResource(R.string.apps_connected_hint),
                onClick = onConnectedAppsClick
            )
            KeepRowDivider()
            BunkerRow(bunkerStatus, onBunkerClick)
        }

        KeepSection(title = stringResource(R.string.apps_section_rules)) {
            KeepNavRow(
                title = stringResource(R.string.connections_nip55_sign_policy),
                subtitle = stringResource(R.string.apps_sign_policy_hint),
                onClick = onSignPolicyClick
            )
            KeepRowDivider()
            KeepNavRow(
                title = stringResource(R.string.connections_nip55_permissions),
                subtitle = stringResource(R.string.apps_permissions_hint),
                onClick = onPermissionsClick
            )
            KeepRowDivider()
            KeepNavRow(
                title = stringResource(R.string.connections_nip55_relay_auth_whitelist),
                subtitle = stringResource(R.string.apps_relay_auth_hint),
                onClick = onRelayAuthWhitelistClick
            )
            KeepRowDivider()
            KeepNavRow(
                title = stringResource(R.string.connections_nip55_history),
                subtitle = stringResource(R.string.main_signing_history_subtitle),
                onClick = onHistoryClick
            )
        }

        KeepSection(title = stringResource(R.string.apps_section_bitcoin)) {
            KeepNavRow(
                title = stringResource(R.string.connections_wallet_title),
                subtitle = stringResource(R.string.connections_wallet_subtitle),
                value = descriptorCount.takeIf { it > 0 }?.let { stringResource(R.string.connections_wallet_count, it) },
                onClick = onWalletDescriptorClick
            )
        }
    }
}

@Composable
private fun BunkerRow(status: BunkerStatus, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val (text, color) = when (status) {
        BunkerStatus.RUNNING -> R.string.connections_bunker_status_running to colors.primary
        BunkerStatus.STARTING -> R.string.connections_bunker_status_starting to colors.onSurfaceVariant
        BunkerStatus.ERROR -> R.string.connections_bunker_status_error to colors.error
        BunkerStatus.STOPPED -> R.string.apps_bunker_off to colors.onSurfaceVariant
    }
    KeepNavRow(
        title = stringResource(R.string.connections_bunker_title),
        subtitle = stringResource(R.string.connections_bunker_subtitle),
        value = stringResource(text),
        valueColor = color,
        onClick = onClick
    )
}
