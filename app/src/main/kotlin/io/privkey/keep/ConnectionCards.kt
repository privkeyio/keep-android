package io.privkey.keep

import io.privkey.keep.ui.components.KeepCard
import io.privkey.keep.ui.components.KeepListRow
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.privkey.keep.ui.components.KeepOutlinedButton
import io.privkey.keep.ui.theme.Dimens
import io.privkey.keep.ui.theme.KeepError
import io.privkey.keep.ui.theme.KeepGreen
import io.privkey.keep.ui.theme.KeepMuted
import io.privkey.keep.uniffi.BunkerStatus
import io.privkey.keep.uniffi.PeerInfo
import io.privkey.keep.uniffi.PeerStatus
import io.privkey.keep.uniffi.RelayHealth
import io.privkey.keep.uniffi.RelayHealthStatus
import io.privkey.keep.uniffi.formatTimestampDetailed

@Composable
fun RelaysCard(
    // Null while the relays are still being read.
    relays: List<String>?,
    onAddRelay: (String) -> Unit,
    onRemoveRelay: (String) -> Unit,
    profileRelays: List<String>,
    onAddProfileRelay: (String) -> Unit,
    onRemoveProfileRelay: (String) -> Unit,
    relayConfigUnreadable: Boolean,
    onResetRelayConfig: () -> Unit,
    /** The core's pool health, or null when the node is not running. */
    relayHealth: List<RelayHealth>?,
) {
    var showEditDialog by remember { mutableStateOf(false) }
    var showEditProfileDialog by remember { mutableStateOf(false) }
    var confirmReset by remember(relayConfigUnreadable) { mutableStateOf(false) }

    KeepCard(contentPadding = PaddingValues(0.dp)) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(stringResource(R.string.connections_relays_title), style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(12.dp))

            if (relayConfigUnreadable) {
                Text(
                    stringResource(R.string.connections_relays_unreadable),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
                Spacer(modifier = Modifier.height(8.dp))
                Button(
                    onClick = { confirmReset = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.connections_relays_reset_button))
                }
                Spacer(modifier = Modifier.height(16.dp))
            }

            Text(stringResource(R.string.connections_relays_active_title), style = MaterialTheme.typography.titleSmall)
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                stringResource(R.string.connections_relays_active_description),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))
            if (relays?.isEmpty() == true) {
                Text(
                    stringResource(R.string.connections_relays_none),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall
                )
            } else {
                val links = relayHealth.orEmpty().map { it.toLink() }
                relays.orEmpty().forEach { relay ->
                    val link = relayLinkFor(relay, links)
                    RelayHealthRow(relay, link, relayRowStatus(link, poolUp = links.isNotEmpty()))
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            KeepOutlinedButton(
                onClick = { showEditDialog = true },
                enabled = relays != null,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.connections_relays_edit_button))
            }

            Spacer(modifier = Modifier.height(16.dp))
            HorizontalDivider()
            Spacer(modifier = Modifier.height(16.dp))

            Text(stringResource(R.string.connections_relays_profile_title), style = MaterialTheme.typography.titleSmall)
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                stringResource(R.string.connections_relays_profile_description),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))
            if (profileRelays.isEmpty()) {
                Text(
                    stringResource(R.string.connections_relays_profile_none),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall
                )
            } else {
                profileRelays.forEach { relay ->
                    RelayRow(relay)
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            KeepOutlinedButton(
                onClick = { showEditProfileDialog = true },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.connections_relays_profile_edit_button))
            }
        }
    }

    // Gated on the fault too, so the dialog closes if a refresh finds the record readable.
    if (confirmReset && relayConfigUnreadable) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text(stringResource(R.string.connections_relays_reset_title)) },
            text = { Text(stringResource(R.string.connections_relays_reset_message)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmReset = false
                    onResetRelayConfig()
                }) { Text(stringResource(R.string.connections_relays_reset_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmReset = false }) { Text(stringResource(R.string.common_cancel)) }
            }
        )
    }

    if (showEditDialog && relays != null) {
        EditRelaysDialog(
            title = stringResource(R.string.connections_relays_dialog_edit_title),
            relays = relays,
            onAddRelay = onAddRelay,
            onRemoveRelay = onRemoveRelay,
            onDismiss = { showEditDialog = false }
        )
    }

    if (showEditProfileDialog) {
        EditRelaysDialog(
            title = stringResource(R.string.connections_relays_dialog_edit_profile_title),
            relays = profileRelays,
            onAddRelay = onAddProfileRelay,
            onRemoveRelay = onRemoveProfileRelay,
            onDismiss = { showEditProfileDialog = false }
        )
    }
}

@Composable
private fun RelayHealthRow(relay: String, link: RelayLinkHealth?, status: RelayLinkStatus?) {
    val statusLabel = when (status) {
        RelayLinkStatus.CONNECTED -> stringResource(R.string.connections_relay_status_connected)
        RelayLinkStatus.CONNECTING -> stringResource(R.string.connections_relay_status_connecting)
        RelayLinkStatus.OFFLINE -> stringResource(R.string.connections_relay_status_offline)
        null -> stringResource(R.string.connections_relay_status_not_connected)
    }
    val subtitle = when {
        link != null && status == RelayLinkStatus.CONNECTED && link.rttMs != null ->
            stringResource(
                R.string.connections_relay_status_with_latency,
                statusLabel,
                link.rttMs,
            )
        link != null && status == RelayLinkStatus.OFFLINE && link.lastConnectedMs > 0L ->
            stringResource(
                R.string.connections_relay_status_last_connected,
                statusLabel,
                formatTimestampDetailed(link.lastConnectedMs / 1000),
            )
        else -> statusLabel
    }
    KeepListRow(
        title = relay.removePrefix("wss://"),
        subtitle = subtitle,
        modifier = Modifier.padding(vertical = Dimens.space4),
        leading = {
            val dot = Modifier.size(Dimens.space8).clip(CircleShape)
            Box(
                when (status) {
                    RelayLinkStatus.CONNECTED -> dot.background(KeepGreen)
                    RelayLinkStatus.CONNECTING -> dot.background(KeepMuted)
                    RelayLinkStatus.OFFLINE -> dot.background(KeepError)
                    // Hollow, so "not running" never reads as a relay's own state.
                    null -> dot.border(1.dp, KeepMuted, CircleShape)
                }
            )
        },
    )
}

private fun RelayHealth.toLink(): RelayLinkHealth = RelayLinkHealth(
    url = url,
    status = when (status) {
        RelayHealthStatus.CONNECTING -> RelayLinkStatus.CONNECTING
        RelayHealthStatus.CONNECTED -> RelayLinkStatus.CONNECTED
        RelayHealthStatus.OFFLINE -> RelayLinkStatus.OFFLINE
    },
    lastConnectedMs = lastConnectedMs.toLong(),
    rttMs = rttMsOrNull(rttMs),
)

@Composable
private fun RelayRow(relay: String) {
    Text(
        relay.removePrefix("wss://"),
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        style = MaterialTheme.typography.bodyMedium
    )
}

@Composable
private fun EditRelaysDialog(
    title: String,
    relays: List<String>,
    onAddRelay: (String) -> Unit,
    onRemoveRelay: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var newRelayUrl by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val errWssOnly = stringResource(R.string.connections_relays_error_wss_only)
    val errTooLong = stringResource(R.string.connections_relays_error_too_long)
    val errInvalid = stringResource(R.string.connections_relays_error_invalid)
    val errPort = stringResource(R.string.connections_relays_error_port)
    val errDuplicate = stringResource(R.string.connections_bunker_relay_error_duplicate)

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                relays.forEach { relay ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            relay.removePrefix("wss://"),
                            modifier = Modifier.weight(1f),
                            style = MaterialTheme.typography.bodyMedium
                        )
                        IconButton(
                            onClick = { onRemoveRelay(relay) },
                            modifier = Modifier.size(24.dp)
                        ) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = stringResource(R.string.connections_relays_remove_cd),
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = newRelayUrl,
                        onValueChange = {
                            newRelayUrl = it
                            error = null
                        },
                        label = { Text(stringResource(R.string.connections_relays_url_label)) },
                        placeholder = { Text(stringResource(R.string.connections_relays_url_placeholder)) },
                        singleLine = true,
                        isError = error != null,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = {
                        val raw = newRelayUrl.trim()
                        if (raw.contains("://") && !raw.startsWith("wss://")) {
                            error = errWssOnly
                            return@IconButton
                        }
                        val url = if (raw.startsWith("wss://")) raw else "wss://$raw"
                        when {
                            url.length > 256 -> error = errTooLong
                            !url.matches(RELAY_URL_REGEX) || isNonCanonicalIpv4Host(url) -> error = errInvalid
                            else -> {
                                if (!isValidRelayPort(url)) {
                                    error = errPort
                                    return@IconButton
                                }
                                if (isDuplicateRelay(url, relays)) {
                                    error = errDuplicate
                                    return@IconButton
                                }
                                onAddRelay(url)
                                newRelayUrl = ""
                                error = null
                            }
                        }
                    }) {
                        Icon(Icons.Default.Add, contentDescription = stringResource(R.string.connections_relays_add_cd))
                    }
                }
                error?.let {
                    Text(
                        it,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.connections_relays_done))
            }
        }
    )
}

@Composable
fun ConnectCard(
    isConnected: Boolean,
    isConnecting: Boolean,
    error: String?,
    // Null while the relays are still being read.
    relaysConfigured: Boolean?,
    relayConfigUnreadable: Boolean,
    onConnect: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    val connecting = stringResource(R.string.connections_connect_connecting)
    val connectedToRelays = stringResource(R.string.connections_connect_connected_to_relays)
    val addRelaysFirst = stringResource(R.string.connections_connect_add_relays_first)
    val relaysUnreadable = stringResource(R.string.connections_connect_relays_unreadable)
    val notConnected = stringResource(R.string.connections_connect_not_connected)
    val (statusText, statusColor) = when {
        isConnecting -> connecting to colors.onSurfaceVariant
        isConnected -> connectedToRelays to colors.primary
        error != null -> error to colors.error
        relayConfigUnreadable -> relaysUnreadable to colors.error
        relaysConfigured == false -> addRelaysFirst to colors.onSurfaceVariant
        else -> notConnected to colors.onSurfaceVariant
    }

    KeepCard(contentPadding = PaddingValues(0.dp)) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.connections_connect_title), style = MaterialTheme.typography.titleMedium)
                    Text(statusText, style = MaterialTheme.typography.bodySmall, color = statusColor)
                }
                Button(
                    onClick = onConnect,
                    enabled = !isConnecting && !isConnected && relaysConfigured == true
                ) {
                    if (isConnecting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp
                        )
                    } else {
                        Text(if (isConnected) stringResource(R.string.connections_connect_button_connected) else stringResource(R.string.connections_connect_button_connect))
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectedAppsCard(onClick: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth(), onClick = onClick) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(stringResource(R.string.connections_connected_apps_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.connections_connected_apps_manage), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
        }
    }
}

@Composable
fun PeersCard(peers: List<PeerInfo>) {
    KeepCard(contentPadding = PaddingValues(0.dp)) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(stringResource(R.string.connections_peers_title, peers.size), style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(8.dp))
            if (peers.isEmpty()) {
                Text(stringResource(R.string.connections_peers_none), color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                peers.forEach { peer ->
                    PeerRow(peer)
                }
            }
        }
    }
}

@Composable
private fun PeerRow(peer: PeerInfo) {
    val colors = MaterialTheme.colorScheme
    val online = stringResource(R.string.connections_peer_status_online)
    val offline = stringResource(R.string.connections_peer_status_offline)
    val unknown = stringResource(R.string.connections_peer_status_unknown)
    val (statusText, statusColor) = when (peer.status) {
        PeerStatus.ONLINE -> online to colors.primary
        PeerStatus.OFFLINE -> offline to colors.onSurfaceVariant
        PeerStatus.UNKNOWN -> unknown to colors.onSurfaceVariant
    }
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(stringResource(R.string.connections_peer_share, peer.shareIndex.toString()))
        Text(statusText, color = statusColor)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BunkerCard(status: BunkerStatus, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val running = stringResource(R.string.connections_bunker_status_running)
    val starting = stringResource(R.string.connections_bunker_status_starting)
    val errorText = stringResource(R.string.connections_bunker_status_error)
    val configure = stringResource(R.string.connections_bunker_status_configure)
    val (statusText, statusColor) = when (status) {
        BunkerStatus.RUNNING -> running to colors.primary
        BunkerStatus.STARTING -> starting to colors.secondary
        BunkerStatus.ERROR -> errorText to colors.error
        BunkerStatus.STOPPED -> configure to colors.onSurfaceVariant
    }
    Card(modifier = Modifier.fillMaxWidth(), onClick = onClick) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(stringResource(R.string.connections_bunker_title), style = MaterialTheme.typography.titleMedium)
                Text(
                    stringResource(R.string.connections_bunker_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Text(statusText, style = MaterialTheme.typography.labelMedium, color = statusColor)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WalletDescriptorCard(descriptorCount: Int, onClick: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth(), onClick = onClick) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(stringResource(R.string.connections_wallet_title), style = MaterialTheme.typography.titleMedium)
                Text(
                    stringResource(R.string.connections_wallet_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Text(
                if (descriptorCount > 0) stringResource(R.string.connections_wallet_count, descriptorCount) else stringResource(R.string.connections_wallet_manage),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.primary
            )
        }
    }
}

@Composable
fun Nip55SettingsCard(
    onSignPolicyClick: () -> Unit,
    onPermissionsClick: () -> Unit,
    onHistoryClick: () -> Unit,
    onRelayAuthWhitelistClick: () -> Unit
) {
    KeepCard(contentPadding = PaddingValues(0.dp)) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(stringResource(R.string.connections_nip55_settings_title), style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(12.dp))
            KeepOutlinedButton(
                onClick = onSignPolicyClick,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.connections_nip55_sign_policy))
            }
            Spacer(modifier = Modifier.height(8.dp))
            KeepOutlinedButton(
                onClick = onRelayAuthWhitelistClick,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.connections_nip55_relay_auth_whitelist))
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                KeepOutlinedButton(
                    onClick = onPermissionsClick,
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Text(stringResource(R.string.connections_nip55_permissions), maxLines = 1)
                }
                KeepOutlinedButton(
                    onClick = onHistoryClick,
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
                ) {
                    Text(stringResource(R.string.connections_nip55_history), maxLines = 1)
                }
            }
        }
    }
}
