package io.privkey.keep.nip55

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.*
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.privkey.keep.R
import io.privkey.keep.formatDateTime
import io.privkey.keep.uniffi.SigningAuditEntry
import io.privkey.keep.uniffi.SigningAuditLog
import io.privkey.keep.uniffi.SigningDecision
import io.privkey.keep.uniffi.SigningRequestType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val PAGE_SIZE = 50

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SigningHistoryScreen(
    signingAuditLog: SigningAuditLog?,
    permissionStore: PermissionStore,
    onDismiss: () -> Unit
) {
    BackHandler(onBack = onDismiss)

    var logs by remember { mutableStateOf<List<SigningAuditEntry>>(emptyList()) }
    var isLoading by remember { mutableStateOf(true) }
    var isLoadingMore by remember { mutableStateOf(false) }
    var hasMore by remember { mutableStateOf(true) }
    var selectedApp by remember { mutableStateOf<String?>(null) }
    var availableApps by remember { mutableStateOf<List<String>>(emptyList()) }
    var appFilterExpanded by remember { mutableStateOf(false) }
    var chainStatus by remember { mutableStateOf<ChainVerificationResult?>(null) }
    var logCount by remember { mutableIntStateOf(0) }
    val coroutineScope = rememberCoroutineScope()
    val listState = rememberLazyListState()

    var loadError by remember { mutableStateOf<String?>(null) }
    val errLoadHistory = stringResource(R.string.connections_history_load_error)
    val errLoadApps = stringResource(R.string.connections_history_load_apps_error)

    fun loadLogs(reset: Boolean = false) {
        coroutineScope.launch {
            if (reset) isLoading = true else isLoadingMore = true

            runCatching {
                val offset = if (reset) 0 else logs.size
                withContext(Dispatchers.IO) {
                    if (signingAuditLog != null) {
                        signingAuditLog.getEntries(
                            offset.toUInt(),
                            PAGE_SIZE.toUInt(),
                            selectedApp
                        )
                    } else {
                        permissionStore.getAuditLogPage(
                            limit = PAGE_SIZE,
                            offset = offset,
                            callerPackage = selectedApp
                        ).map { it.toSigningAuditEntry() }
                    }
                }
            }.onSuccess { newLogs ->
                logs = if (reset) newLogs else logs + newLogs
                hasMore = newLogs.size == PAGE_SIZE
                loadError = null
            }.onFailure {
                loadError = errLoadHistory
            }

            isLoading = false
            isLoadingMore = false
        }
    }

    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            try {
                if (signingAuditLog != null) {
                    // The app-filter dropdown lists external callers; the SELF_CALLER
                    // sentinel (self-initiated key exports) is not an app to filter by.
                    availableApps = signingAuditLog.getDistinctCallers().filter { it != SELF_CALLER }
                    logCount = signingAuditLog.getEntryCount().toInt().coerceAtLeast(0)
                    // Verify via the keyed-HMAC chain that actually wrote these rows,
                    // not the unkeyed Rust SigningAuditLog.verifyChain (#306).
                    chainStatus = permissionStore.verifyAuditChain()
                } else {
                    availableApps = permissionStore.getDistinctAuditCallers().filter { it != SELF_CALLER }
                    logCount = permissionStore.getAuditLogCount()
                    chainStatus = permissionStore.verifyAuditChain()
                }
            } catch (e: Exception) {
                loadError = errLoadApps
                // Don't leave the indicator on a reassuring "verifying…" check if
                // verification threw; surface it as a failed chain instead.
                if (chainStatus == null) chainStatus = ChainVerificationResult.Broken(-1L)
            }
        }
    }

    LaunchedEffect(selectedApp) {
        loadLogs(reset = true)
    }

    val shouldLoadMore by remember {
        derivedStateOf {
            val lastVisibleItem = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: 0
            lastVisibleItem >= logs.size - 5 && hasMore && !isLoadingMore && !isLoading
        }
    }

    LaunchedEffect(shouldLoadMore) {
        if (shouldLoadMore) {
            loadLogs(reset = false)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.connections_history_title)) },
                navigationIcon = {
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                }
            )
        }
    ) { padding ->
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(padding)
            .padding(24.dp)
    ) {
        Text(
            text = stringResource(R.string.connections_history_subtitle),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        Spacer(modifier = Modifier.height(12.dp))

        ChainStatusIndicator(status = chainStatus, entryCount = logCount)

        Spacer(modifier = Modifier.height(12.dp))

        loadError?.let { error ->
            Text(
                text = error,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium
            )
            Spacer(modifier = Modifier.height(12.dp))
        }

        if (availableApps.isNotEmpty()) {
            AppFilterDropdown(
                availableApps = availableApps,
                selectedApp = selectedApp,
                expanded = appFilterExpanded,
                onExpandedChange = { appFilterExpanded = it },
                onAppSelected = { app ->
                    selectedApp = app
                    appFilterExpanded = false
                }
            )

            Spacer(modifier = Modifier.height(16.dp))
        }

        SigningHistoryLogsList(
            logs = logs,
            isLoading = isLoading,
            isLoadingMore = isLoadingMore,
            listState = listState,
            modifier = Modifier.weight(1f)
        )
    }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppFilterDropdown(
    availableApps: List<String>,
    selectedApp: String?,
    expanded: Boolean,
    onExpandedChange: (Boolean) -> Unit,
    onAppSelected: (String?) -> Unit
) {
    ExposedDropdownMenuBox(
        expanded = expanded,
        onExpandedChange = onExpandedChange
    ) {
        OutlinedTextField(
            value = selectedApp ?: stringResource(R.string.connections_history_all_apps),
            onValueChange = {},
            readOnly = true,
            label = { Text(stringResource(R.string.connections_history_filter_label)) },
            trailingIcon = {
                Icon(
                    Icons.Default.KeyboardArrowDown,
                    contentDescription = null
                )
            },
            modifier = Modifier
                .fillMaxWidth()
                .menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable)
        )
        ExposedDropdownMenu(
            expanded = expanded,
            onDismissRequest = { onExpandedChange(false) }
        ) {
            DropdownMenuItem(
                text = { Text(stringResource(R.string.connections_history_all_apps)) },
                onClick = { onAppSelected(null) }
            )
            availableApps.forEach { app ->
                DropdownMenuItem(
                    text = { Text(app, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    onClick = { onAppSelected(app) }
                )
            }
        }
    }
}

@Composable
private fun SigningHistoryLogsList(
    logs: List<SigningAuditEntry>,
    isLoading: Boolean,
    isLoadingMore: Boolean,
    listState: LazyListState,
    modifier: Modifier = Modifier
) {
    if (isLoading) {
        Box(modifier = modifier, contentAlignment = Alignment.Center) {
            CircularProgressIndicator()
        }
    } else if (logs.isEmpty()) {
        Box(modifier = modifier, contentAlignment = Alignment.Center) {
            Text(
                text = stringResource(R.string.connections_history_none),
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    } else {
        LazyColumn(
            modifier = modifier,
            state = listState,
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            itemsIndexed(
                items = logs,
                key = { index, log -> "${index}_${log.timestamp}_${log.caller}_${log.requestType}" }
            ) { _, log ->
                AuditLogCard(log)
            }

            if (isLoadingMore) {
                item {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp))
                    }
                }
            }
        }
    }
}

@Composable
private fun AuditLogCard(log: SigningAuditEntry) {
    val context = LocalContext.current
    val isAllowed = log.decision == SigningDecision.APPROVED

    val containerColor = if (isAllowed) {
        MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.3f)
    } else {
        MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.5f)
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = containerColor)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = formatSigningRequestType(log.requestType),
                    style = MaterialTheme.typography.titleSmall
                )
                DecisionBadge(
                    decision = log.decision,
                    wasAutomatic = log.wasAutomatic
                )
            }

            Spacer(modifier = Modifier.height(4.dp))

            // A line each, so a long name cannot push the package out of sight.
            listOfNotNull(appName(log.callerName) ?: rememberAppName(log.caller), log.caller).forEach {
                Text(
                    text = it,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            log.eventKind?.let { kind ->
                Text(
                    text = EventKind.displayName(context, kind.toInt()),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = formatDateTime(context, log.timestamp),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun DecisionBadge(
    decision: SigningDecision,
    wasAutomatic: Boolean
) {
    val isAllowed = decision == SigningDecision.APPROVED

    Row(verticalAlignment = Alignment.CenterVertically) {
        if (wasAutomatic) {
            Surface(
                color = MaterialTheme.colorScheme.surfaceVariant,
                shape = MaterialTheme.shapes.small
            ) {
                Text(
                    text = stringResource(R.string.connections_history_auto),
                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Spacer(modifier = Modifier.width(4.dp))
        }
        Surface(
            color = if (isAllowed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
            shape = MaterialTheme.shapes.small
        ) {
            Text(
                text = if (isAllowed) stringResource(R.string.connections_history_allowed) else stringResource(R.string.connections_history_denied),
                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                style = MaterialTheme.typography.labelSmall,
                color = if (isAllowed) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onError
            )
        }
    }
}

@Composable
private fun ChainStatusIndicator(status: ChainVerificationResult?, entryCount: Int) {
    val isError = status is ChainVerificationResult.Broken || status is ChainVerificationResult.Tampered
    val icon = if (isError) Icons.Default.Warning else Icons.Default.CheckCircle
    val (statusText, statusColor) = when (status) {
        is ChainVerificationResult.Valid ->
            stringResource(R.string.connections_history_chain_verified, entryCount) to MaterialTheme.colorScheme.primary
        is ChainVerificationResult.PartiallyVerified ->
            stringResource(R.string.connections_history_chain_partial, status.legacyEntriesSkipped) to MaterialTheme.colorScheme.tertiary
        is ChainVerificationResult.Truncated ->
            stringResource(R.string.connections_history_chain_truncated) to MaterialTheme.colorScheme.tertiary
        is ChainVerificationResult.Broken ->
            stringResource(R.string.connections_history_chain_broken) to MaterialTheme.colorScheme.error
        is ChainVerificationResult.Tampered ->
            stringResource(R.string.connections_history_chain_tampered) to MaterialTheme.colorScheme.error
        null ->
            stringResource(R.string.connections_history_chain_verifying) to MaterialTheme.colorScheme.onSurfaceVariant
    }

    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth()
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = statusColor,
            modifier = Modifier.size(16.dp)
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = statusText,
            style = MaterialTheme.typography.labelMedium,
            color = statusColor
        )
    }
}

@Composable
private fun formatSigningRequestType(type: SigningRequestType): String =
    when (type) {
        SigningRequestType.CONNECT -> stringResource(R.string.connections_history_type_connect)
        SigningRequestType.GET_PUBLIC_KEY -> stringResource(R.string.connections_history_type_get_public_key)
        SigningRequestType.SIGN_EVENT -> stringResource(R.string.connections_history_type_sign_event)
        SigningRequestType.NIP04_ENCRYPT -> stringResource(R.string.connections_history_type_nip04_encrypt)
        SigningRequestType.NIP04_DECRYPT -> stringResource(R.string.connections_history_type_nip04_decrypt)
        SigningRequestType.NIP44_ENCRYPT -> stringResource(R.string.connections_history_type_nip44_encrypt)
        SigningRequestType.NIP44_DECRYPT -> stringResource(R.string.connections_history_type_nip44_decrypt)
        SigningRequestType.NIP44_V3_ENCRYPT -> stringResource(R.string.connections_history_type_nip44_v3_encrypt)
        SigningRequestType.NIP44_V3_DECRYPT -> stringResource(R.string.connections_history_type_nip44_v3_decrypt)
        SigningRequestType.DISCONNECT -> stringResource(R.string.connections_history_type_disconnect)
        SigningRequestType.KILL_SWITCH -> stringResource(R.string.connections_history_type_kill_switch)
        SigningRequestType.EXPORT_NCRYPTSEC -> stringResource(R.string.connections_history_type_export_ncryptsec)
        SigningRequestType.EXPORT_SHARE -> stringResource(R.string.connections_history_type_export_share)
    }

private fun Nip55AuditLog.toSigningAuditEntry(): SigningAuditEntry {
    val type = runCatching { SigningRequestType.valueOf(requestType) }
        .getOrDefault(SigningRequestType.SIGN_EVENT)
    val rustDecision = if (decision == "allow") SigningDecision.APPROVED else SigningDecision.DENIED
    return SigningAuditEntry(
        timestamp = timestamp / 1000,
        requestType = type,
        decision = rustDecision,
        wasAutomatic = wasAutomatic,
        caller = callerPackage,
        callerName = null,
        eventKind = eventKind?.takeIf { it != -1 }?.toUInt(),
        reason = null,
        prevHash = byteArrayOf(),
        hash = byteArrayOf()
    )
}
