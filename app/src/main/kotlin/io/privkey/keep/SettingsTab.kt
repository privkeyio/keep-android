package io.privkey.keep

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import io.privkey.keep.ui.components.KeepInfoRow
import io.privkey.keep.ui.components.KeepNavRow
import io.privkey.keep.ui.components.KeepRowDivider
import io.privkey.keep.ui.components.KeepScreenScaffold
import io.privkey.keep.ui.components.KeepSection
import io.privkey.keep.ui.components.KeepSwitchRow
import io.privkey.keep.ui.components.KeepTabPage
import io.privkey.keep.ui.theme.Dimens
import io.privkey.keep.uniffi.RelayHealth
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun SettingsTab(
    hasShare: Boolean,
    // Null until the active account has been read.
    accountKey: String?,
    // Null until the relays have been read.
    relays: List<String>?,
    profileRelays: List<String>,
    relayConfigUnreadable: Boolean,
    relayHealth: List<RelayHealth>?,
    certificatePins: List<CertificatePin>,
    heldRelays: List<String>?,
    proxyEnabled: Boolean,
    proxyPort: Int,
    autoStartEnabled: Boolean,
    foregroundServiceEnabled: Boolean,
    onAddRelay: (String) -> Unit,
    onRemoveRelay: (String) -> Unit,
    onAddProfileRelay: (String) -> Unit,
    onRemoveProfileRelay: (String) -> Unit,
    onResetRelayConfig: () -> Unit,
    onStagePin: (String, String) -> Unit,
    onRetirePin: (String, String) -> Unit,
    onTrustNextKey: (String) -> Unit,
    onClearAllPins: () -> Unit,
    onProxyActivate: (Int) -> Unit,
    onProxyDeactivate: () -> Unit,
    onAutoStartToggle: (Boolean) -> Unit,
    onForegroundServiceToggle: (Boolean) -> Unit,
    onSecurityClick: () -> Unit,
    onBackupClick: () -> Unit,
    onApproverClick: () -> Unit,
    onSigningHistoryClick: () -> Unit,
    onClearLogsAndActivity: suspend () -> Unit
) {
    var networkFor by rememberSaveable { mutableStateOf<String?>(null) }
    // Here and not in the page, which is gone while the network settings are open.
    val scroll = rememberScrollState()
    // Empty while there is a share but no readable account, whose network can still be set.
    val networkKey = accountKey.orEmpty()

    // The network settings belong to an account, so they close with it and stay closed for the next.
    // Saved by account, as a switch can happen while another tab is open.
    LaunchedEffect(hasShare, accountKey) {
        if (!hasShare || (accountKey != null && networkFor != accountKey)) networkFor = null
    }
    if (hasShare && networkFor == networkKey) {
        BackHandler { networkFor = null }
        KeepScreenScaffold(
            title = stringResource(R.string.settings_network_title),
            onBack = { networkFor = null }
        ) { padding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .verticalScroll(rememberScrollState())
                    .padding(Dimens.space16),
                verticalArrangement = Arrangement.spacedBy(Dimens.space16)
            ) {
                RelaysCard(
                    relays = relays,
                    onAddRelay = onAddRelay,
                    onRemoveRelay = onRemoveRelay,
                    profileRelays = profileRelays,
                    onAddProfileRelay = onAddProfileRelay,
                    onRemoveProfileRelay = onRemoveProfileRelay,
                    relayConfigUnreadable = relayConfigUnreadable,
                    onResetRelayConfig = onResetRelayConfig,
                    relayHealth = relayHealth,
                )
                CertificatePinsCard(
                    pins = certificatePins,
                    held = heldRelays,
                    onStagePin = onStagePin,
                    onRetirePin = onRetirePin,
                    onTrustNextKey = onTrustNextKey,
                    onClearAllPins = onClearAllPins
                )
                TorOrbotCard(
                    enabled = proxyEnabled,
                    port = proxyPort,
                    onActivate = onProxyActivate,
                    onDeactivate = onProxyDeactivate
                )
            }
        }
        return
    }

    KeepTabPage(title = stringResource(R.string.main_settings_title), scroll = scroll) {
        KeepSection(title = stringResource(R.string.settings_section_protection)) {
            KeepNavRow(
                title = stringResource(R.string.main_security_title),
                subtitle = stringResource(R.string.main_security_subtitle),
                onClick = onSecurityClick
            )
            KeepRowDivider()
            KeepNavRow(
                title = stringResource(R.string.settings_backup_title),
                subtitle = stringResource(R.string.settings_backup_subtitle),
                onClick = onBackupClick
            )
            if (hasShare) {
                KeepRowDivider()
                KeepNavRow(
                    title = stringResource(R.string.main_signing_history_title),
                    subtitle = stringResource(R.string.main_signing_history_subtitle),
                    onClick = onSigningHistoryClick
                )
            }
        }

        KeepSection(title = stringResource(R.string.settings_section_connection)) {
            if (hasShare) {
                val needsAttention = relayConfigUnreadable || heldRelays == null || heldRelays.isNotEmpty()
                KeepNavRow(
                    title = stringResource(R.string.settings_network_title),
                    subtitle = stringResource(
                        when {
                            needsAttention -> R.string.settings_network_attention
                            proxyEnabled -> R.string.settings_network_hint_tor
                            else -> R.string.settings_network_hint
                        }
                    ),
                    subtitleColor = MaterialTheme.colorScheme.run { if (needsAttention) error else onSurfaceVariant },
                    value = relays?.takeUnless { relayConfigUnreadable }
                        ?.let { pluralStringResource(R.plurals.settings_network_relays, it.size, it.size) },
                    onClick = { networkFor = networkKey }
                )
                KeepRowDivider()
            }
            KeepSwitchRow(
                title = stringResource(R.string.settings_auto_start_title),
                subtitle = stringResource(R.string.settings_auto_start_subtitle),
                checked = autoStartEnabled,
                onToggle = onAutoStartToggle
            )
            KeepRowDivider()
            KeepSwitchRow(
                title = stringResource(R.string.settings_foreground_service_title),
                subtitle = stringResource(R.string.settings_foreground_service_subtitle),
                checked = foregroundServiceEnabled,
                onToggle = onForegroundServiceToggle
            )
        }

        KeepSection(title = stringResource(R.string.settings_section_devices)) {
            KeepNavRow(
                title = stringResource(R.string.approver_title),
                subtitle = stringResource(R.string.approver_settings_subtitle),
                onClick = onApproverClick
            )
        }

        AboutSection(onClearLogsAndActivity)
    }
}

@Composable
private fun AboutSection(onCleanup: suspend () -> Unit) {
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    val scope = rememberCoroutineScope()
    var databaseSizeMb by remember { mutableStateOf("") }

    suspend fun refreshDatabaseSize() {
        databaseSizeMb = withContext(Dispatchers.IO) {
            "%.2f".format(context.getDatabasePath("nip55_permissions.db").length() / (1024.0 * 1024.0))
        }
    }
    LaunchedEffect(Unit) { refreshDatabaseSize() }

    // A device without a browser has nothing to open the page with.
    fun open(url: String) {
        val _ = runCatching { uriHandler.openUri(url) }
    }

    KeepSection(title = stringResource(R.string.settings_section_about)) {
        KeepInfoRow(
            title = stringResource(R.string.main_cleanup_expired_data),
            subtitle = stringResource(R.string.main_database_size_label, databaseSizeMb),
            trailing = {
                TextButton(onClick = {
                    scope.launch {
                        onCleanup()
                        refreshDatabaseSize()
                    }
                }) { Text(stringResource(R.string.main_cleanup_action)) }
            }
        )
        KeepRowDivider()
        KeepNavRow(
            title = stringResource(R.string.main_source_code),
            onClick = { open("https://github.com/privkeyio/keep-android") }
        )
        KeepRowDivider()
        KeepNavRow(
            title = stringResource(R.string.main_support_development),
            onClick = { open("https://privkey.io") }
        )
        KeepRowDivider()
        KeepInfoRow(
            title = stringResource(R.string.main_version_title),
            trailing = {
                Text(
                    stringResource(R.string.main_version_label, BuildConfig.VERSION_NAME),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        )
    }
}
