package io.privkey.keep.nip46

import io.privkey.keep.ui.components.KeepCard
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import io.privkey.keep.MAX_BUNKER_RELAYS
import io.privkey.keep.QrCodeDisplay
import io.privkey.keep.QrScannerScreen
import io.privkey.keep.R
import io.privkey.keep.RELAY_URL_REGEX
import io.privkey.keep.copySensitiveText
import io.privkey.keep.isInternalHost
import io.privkey.keep.setSecureScreen
import io.privkey.keep.ui.components.KeepOutlinedButton
import io.privkey.keep.uniffi.BunkerDiscardRefusal
import io.privkey.keep.uniffi.BunkerStatus
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.RelayConfigInfo
import io.privkey.keep.uniffi.truncateStr

private enum class RelayValidationError {
    TOO_LONG, INVALID, MAX_REACHED, DUPLICATE
}

/** What to tell the user after a failed discard of the old bunker settings. */
fun bunkerDiscardFailureMessage(error: Throwable): Int =
    when ((error as? KeepMobileException.BunkerDiscardRefused)?.reason) {
        BunkerDiscardRefusal.OTHER_ACCOUNT_HELD -> R.string.connections_bunker_legacy_discard_other_account
        BunkerDiscardRefusal.ACTIVE_SHARE_SET_ASIDE -> R.string.connections_bunker_legacy_discard_active_set_aside
        BunkerDiscardRefusal.OTHER_SHARE_SET_ASIDE -> R.string.connections_bunker_legacy_discard_other_set_aside
        BunkerDiscardRefusal.RESTORE_SET_ASIDE_FIRST -> R.string.connections_bunker_legacy_discard_restore_first
        BunkerDiscardRefusal.SET_ASIDE_SHARE_UNCHECKED -> R.string.connections_bunker_legacy_discard_unchecked
        BunkerDiscardRefusal.SET_ASIDE_SHARE_CHANGED -> R.string.connections_bunker_legacy_discard_changed
        null -> R.string.connections_bunker_legacy_discard_failed
    }

private fun validateRelayUrl(url: String, existingRelays: List<String>): RelayValidationError? = when {
    url.length > 256 -> RelayValidationError.TOO_LONG
    !url.matches(RELAY_URL_REGEX) -> RelayValidationError.INVALID
    existingRelays.size >= MAX_BUNKER_RELAYS -> RelayValidationError.MAX_REACHED
    existingRelays.contains(url) -> RelayValidationError.DUPLICATE
    else -> null
}

private fun parseBunkerUrlRelays(input: String): List<String>? {
    if (!input.startsWith("bunker://")) return null
    val uri = runCatching { java.net.URI(input) }.getOrNull() ?: return null
    val query = uri.rawQuery ?: return null
    return query.split("&")
        .filter { it.startsWith("relay=") }
        .mapNotNull { param ->
            runCatching {
                java.net.URLDecoder.decode(param.removePrefix("relay="), Charsets.UTF_8)
            }.getOrNull()
        }
        .filter { it.startsWith("wss://") }
        .distinct()
        .ifEmpty { null }
}

private fun normalizeRelayUrl(input: String): String {
    val stripped = input
        .removePrefix("https://")
        .removePrefix("http://")
        .removePrefix("ws://")
    return if (stripped.startsWith("wss://")) stripped else "wss://$stripped"
}

private sealed class BunkerAddError(val exception: Exception) {
    object MaxReached : BunkerAddError(Exception("max"))
    object AlreadyAdded : BunkerAddError(Exception("added"))
    object PrivateOnly : BunkerAddError(Exception("private"))
    object NoValid : BunkerAddError(Exception("none"))
}

private suspend fun addBunkerRelays(
    bunkerRelays: List<String>,
    existingRelays: List<String>,
): Result<List<String>> {
    val validRelays = bunkerRelays.filter { validateRelayUrl(it, existingRelays) == null }
    val safeRelays = withContext(Dispatchers.IO) {
        validRelays.filter { !isInternalHost(it) }
    }
    val remaining = MAX_BUNKER_RELAYS - existingRelays.size

    if (remaining <= 0) return Result.failure(BunkerAddError.MaxReached.exception)

    val toAdd = safeRelays.take(remaining)
    if (toAdd.isEmpty()) {
        val err: BunkerAddError = when {
            bunkerRelays.all { existingRelays.contains(it) } -> BunkerAddError.AlreadyAdded
            validRelays.isNotEmpty() && safeRelays.isEmpty() -> BunkerAddError.PrivateOnly
            else -> BunkerAddError.NoValid
        }
        return Result.failure(err.exception)
    }

    return Result.success(toAdd)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BunkerScreen(
    keepMobile: KeepMobile,
    bunkerUrl: String?,
    bunkerStatus: BunkerStatus,
    onToggleBunker: (account: String?, enabled: Boolean) -> Unit,
    onDismiss: () -> Unit,
    discardOldSettings: suspend () -> Result<Unit>? = { null },
) {
    BackHandler(onBack = onDismiss)

    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var relays by remember { mutableStateOf<List<String>>(emptyList()) }
    var authorizedClients by remember { mutableStateOf<Set<String>>(emptySet()) }
    // Pubkey to display name.
    var clientsToPairAgain by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    // The account the shown config belongs to: every change below is refused once another is active.
    var bunkerAccount by remember { mutableStateOf<String?>(null) }
    // The bunker settings from before per-account state will not load, which holds the bunker back.
    var legacyUnreadable by remember { mutableStateOf(false) }
    var confirmDiscard by remember { mutableStateOf(false) }
    val unreadableRecord by BunkerService.unreadableRecord.collectAsState()
    val pairingRefused by BunkerService.pairingRefused.collectAsState()
    var confirmReset by remember { mutableStateOf(false) }
    var showAddDialog by remember { mutableStateOf(false) }
    var showRevokeAllDialog by remember { mutableStateOf(false) }
    var pendingRevoke by remember { mutableStateOf<String?>(null) }
    var showRotateUrlDialog by remember { mutableStateOf(false) }
    var showScanner by remember { mutableStateOf(false) }
    val isEnabled = bunkerStatus == BunkerStatus.RUNNING || bunkerStatus == BunkerStatus.STARTING

    val toastBunkerUrlCopied = stringResource(R.string.connections_bunker_url_copied)
    val toastAddRelayFirst = stringResource(R.string.connections_bunker_toast_add_relay_first)
    val toastSaveBunkerFailed = stringResource(R.string.connections_bunker_toast_save_bunker_failed)
    val toastSaveRelayFailed = stringResource(R.string.connections_bunker_toast_save_relay_failed)
    val toastClientRevoked = stringResource(R.string.connections_bunker_toast_client_revoked)
    val toastRevokeFailed = stringResource(R.string.connections_bunker_toast_revoke_failed)
    val toastAllClientsRevoked = stringResource(R.string.connections_bunker_toast_all_clients_revoked)
    val toastRevokeAllFailed = stringResource(R.string.connections_bunker_toast_revoke_all_failed)
    val toastUrlRotated = stringResource(R.string.connections_bunker_toast_url_rotated)
    val toastRotateUrlFailed = stringResource(R.string.connections_bunker_toast_rotate_url_failed)
    val toastResetFailed = stringResource(R.string.connections_bunker_legacy_marks_reset_failed)

    // On every resume, not once: a client connected from a scanned code or a link is listed
    // when the approval screen closes.
    suspend fun loadBunkerConfig() {
        withContext(Dispatchers.IO) { runCatching { keepMobile.getBunkerConfig() } }
            .onSuccess { config ->
                authorizedClients = config.authorizedClients.toSet()
                bunkerAccount = config.account
                legacyUnreadable = false
                confirmDiscard = false
            }
            .onFailure { e ->
                if (e is CancellationException) throw e
                if (e is KeepMobileException.BunkerLegacyRecordUnreadable) legacyUnreadable = true
            }
        clientsToPairAgain = withContext(Dispatchers.IO) {
            runCatching {
                BunkerService.listedClients(keepMobile).second
                    .filter { mayNeedToPairAgain(BunkerService.status.value, it.state) }
                    .associate { it.pubkey to nostrconnectClientName(it.name, it.pubkey) }
            }
        }.getOrDefault(emptyMap())
    }

    LifecycleResumeEffect(keepMobile) {
        val load = scope.launch {
            loadBunkerConfig()
            withContext(Dispatchers.IO) {
                runCatching { keepMobile.getRelayConfig(null) }.onSuccess { config ->
                    withContext(Dispatchers.Main) { relays = config.bunkerRelays }
                }
            }
        }
        onPauseOrDispose { load.cancel() }
    }
    // And whenever a pairing or a revoke ends, or the bunker starts or stops, while this
    // screen is shown.
    LaunchedEffect(keepMobile) {
        combine(BunkerService.clientListVersion, BunkerService.status) { version, status -> version to status }
            .drop(1).collectLatest { loadBunkerConfig() }
    }

    DisposableEffect(Unit) {
        setSecureScreen(context, true)
        onDispose {
            setSecureScreen(context, false)
        }
    }

    fun saveBunkerRelays(updated: List<String>) {
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val config = keepMobile.getRelayConfig(null)
                    keepMobile.saveRelayConfig(null, RelayConfigInfo(config.frostRelays, config.profileRelays, updated))
                }
            }.onFailure {
                Toast.makeText(context, toastSaveRelayFailed, Toast.LENGTH_SHORT).show()
            }
        }
    }

    if (showScanner) {
        BackHandler { showScanner = false }
        QrScannerScreen(
            onCodeScanned = {
                context.startActivity(NostrConnectActivity.intent(context, it))
                showScanner = false
            },
            onDismiss = { showScanner = false },
            validator = { it.startsWith("nostrconnect://") },
            title = stringResource(R.string.connections_bunker_scan_connect_title)
        )
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.connections_bunker_screen_title)) },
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
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        StatusBadge(bunkerStatus)

        Spacer(modifier = Modifier.height(16.dp))

        if (legacyUnreadable) {
            LegacyRecordUnreadableCard(
                onRetry = { scope.launch { loadBunkerConfig() } },
                onDiscard = { confirmDiscard = true },
            )
            Spacer(modifier = Modifier.height(16.dp))
        }

        unreadableRecord?.let { record ->
            UnreadableRecordCard(
                record = record,
                onRetry = {
                    scope.launch { withContext(Dispatchers.IO) { BunkerService.retryUnreadableRecord(context, keepMobile) } }
                },
                onReset = { confirmReset = true },
            )
            Spacer(modifier = Modifier.height(16.dp))
        }

        if (bunkerUrl != null && bunkerStatus == BunkerStatus.RUNNING) {
            if (pairingRefused) {
                PairingRefusedCard(onRestart = BunkerService::restartForPairing)
                Spacer(modifier = Modifier.height(16.dp))
            } else if (clientsToPairAgain.isNotEmpty()) {
                PairAgainCard(clientsToPairAgain)
                Spacer(modifier = Modifier.height(16.dp))
            }

            QrCodeDisplay(
                data = bunkerUrl,
                label = stringResource(R.string.connections_bunker_qr_label),
                onTapToCopy = {
                    copySensitiveText(context, bunkerUrl, autoClear = false)
                    Toast.makeText(context, toastBunkerUrlCopied, Toast.LENGTH_SHORT).show()
                }
            )

            Spacer(modifier = Modifier.height(8.dp))

            KeepOutlinedButton(
                onClick = {
                    copySensitiveText(context, bunkerUrl, autoClear = false)
                    Toast.makeText(context, toastBunkerUrlCopied, Toast.LENGTH_SHORT).show()
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.connections_bunker_copy_button))
            }

            Text(
                stringResource(R.string.connections_bunker_url_single_use),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Spacer(modifier = Modifier.height(8.dp))

            KeepOutlinedButton(
                onClick = { showScanner = true },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.connections_bunker_scan_connect_button))
            }

            Spacer(modifier = Modifier.height(8.dp))
        }

        // Offered while stopped too: a URL handed out earlier stays valid until rotated.
        KeepOutlinedButton(
            onClick = { showRotateUrlDialog = true },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(stringResource(R.string.connections_bunker_rotate_url_button))
        }

        Spacer(modifier = Modifier.height(16.dp))

        BunkerToggleCard(
            enabled = isEnabled,
            canEnable = relays.isNotEmpty(),
            onToggle = { enabled ->
                if (enabled && relays.isEmpty()) {
                    Toast.makeText(context, toastAddRelayFirst, Toast.LENGTH_SHORT).show()
                    return@BunkerToggleCard
                }
                val account = bunkerAccount
                scope.launch {
                    runCatching {
                        withContext(Dispatchers.IO) {
                            BunkerConfigStore.update(keepMobile, account) { it.copy(enabled = enabled) }
                        }
                    }.onSuccess {
                        onToggleBunker(account, enabled)
                    }.onFailure {
                        Toast.makeText(context, toastSaveBunkerFailed, Toast.LENGTH_SHORT).show()
                    }
                }
            }
        )

        Spacer(modifier = Modifier.height(16.dp))

        BunkerRelaysCard(
            relays = relays,
            isEnabled = isEnabled,
            onAddClick = { showAddDialog = true },
            onRemove = { relay ->
                val updated = relays - relay
                relays = updated
                saveBunkerRelays(updated)
            }
        )

        Spacer(modifier = Modifier.height(16.dp))

        AuthorizedClientsCard(
            clients = authorizedClients,
            toPairAgain = clientsToPairAgain.keys,
            onRevoke = { pubkey -> pendingRevoke = pubkey },
            onRevokeAll = { showRevokeAllDialog = true }
        )
    }
    }

    if (showAddDialog) {
        AddBunkerRelayDialog(
            relays = relays,
            onRelaysUpdated = { updated ->
                relays = updated
                saveBunkerRelays(updated)
            },
            onDismiss = { showAddDialog = false }
        )
    }

    pendingRevoke?.let { pubkey ->
        RevokeClientDialog(
            onConfirm = {
                pendingRevoke = null
                val account = bunkerAccount
                scope.launch {
                    runCatching {
                        withContext(NonCancellable + Dispatchers.IO) {
                            BunkerService.revokeClients(context, keepMobile, account, listOf(pubkey))
                        }
                    }.onSuccess { saved ->
                        authorizedClients = saved.authorizedClients.toSet()
                        Toast.makeText(context, toastClientRevoked, Toast.LENGTH_SHORT).show()
                    }.onFailure {
                        if (it is CancellationException) throw it
                        // A revoke can fail after it has changed the config, so show what is saved now.
                        runCatching { withContext(Dispatchers.IO) { keepMobile.getBunkerConfig() } }
                            .onSuccess { saved -> authorizedClients = saved.authorizedClients.toSet() }
                        Toast.makeText(context, toastRevokeFailed, Toast.LENGTH_SHORT).show()
                    }
                }
            },
            onDismiss = { pendingRevoke = null }
        )
    }

    if (showRevokeAllDialog) {
        RevokeAllClientsDialog(
            onConfirm = {
                val account = bunkerAccount
                scope.launch {
                    runCatching {
                        withContext(NonCancellable + Dispatchers.IO) {
                            BunkerService.revokeClients(context, keepMobile, account, null)
                        }
                    }.onSuccess { saved ->
                        authorizedClients = saved.authorizedClients.toSet()
                        Toast.makeText(context, toastAllClientsRevoked, Toast.LENGTH_SHORT).show()
                    }.onFailure {
                        if (it is CancellationException) throw it
                        // A revoke can fail after it has changed the config, so show what is saved now.
                        runCatching { withContext(Dispatchers.IO) { keepMobile.getBunkerConfig() } }
                            .onSuccess { saved -> authorizedClients = saved.authorizedClients.toSet() }
                        Toast.makeText(context, toastRevokeAllFailed, Toast.LENGTH_SHORT).show()
                    }
                }
            },
            onDismiss = { showRevokeAllDialog = false }
        )
    }

    // Gated on the fault too, so the dialog closes if a retry finds the settings readable.
    if (confirmDiscard && legacyUnreadable) {
        AlertDialog(
            onDismissRequest = { confirmDiscard = false },
            title = { Text(stringResource(R.string.connections_bunker_legacy_discard_title)) },
            text = { Text(stringResource(R.string.connections_bunker_legacy_discard_message)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDiscard = false
                    scope.launch {
                        val discarded = discardOldSettings() ?: return@launch
                        loadBunkerConfig()
                        val failure = discarded.exceptionOrNull()
                        if (failure != null && legacyUnreadable) {
                            Toast.makeText(context, bunkerDiscardFailureMessage(failure), Toast.LENGTH_LONG).show()
                        }
                    }
                }) { Text(stringResource(R.string.connections_bunker_legacy_discard_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDiscard = false }) { Text(stringResource(R.string.common_cancel)) }
            }
        )
    }

    val resetRecord = unreadableRecord
    if (confirmReset && resetRecord != null) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text(stringResource(R.string.connections_bunker_legacy_marks_reset_title)) },
            text = { Text(stringResource(R.string.connections_bunker_legacy_marks_reset_message)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmReset = false
                    scope.launch {
                        runCatching {
                            withContext(NonCancellable + Dispatchers.IO) { BunkerService.resetUnreadableRecord(context, keepMobile, resetRecord) }
                        }.onFailure {
                            if (it is CancellationException) throw it
                            Toast.makeText(context, toastResetFailed, Toast.LENGTH_LONG).show()
                        }
                        loadBunkerConfig()
                    }
                }) { Text(stringResource(R.string.connections_bunker_legacy_marks_reset_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmReset = false }) { Text(stringResource(R.string.common_cancel)) }
            }
        )
    }

    if (showRotateUrlDialog) {
        RotateBunkerUrlDialog(
            onConfirm = {
                showRotateUrlDialog = false
                val account = bunkerAccount
                scope.launch {
                    runCatching {
                        withContext(NonCancellable + Dispatchers.IO) {
                            BunkerService.rotateBunkerCredentials(keepMobile, account)
                        }
                    }.onSuccess {
                        Toast.makeText(context, toastUrlRotated, Toast.LENGTH_SHORT).show()
                    }.onFailure {
                        if (it is CancellationException) throw it
                        Toast.makeText(context, toastRotateUrlFailed, Toast.LENGTH_SHORT).show()
                    }
                }
            },
            onDismiss = { showRotateUrlDialog = false }
        )
    }
}

@Composable
private fun AddBunkerRelayDialog(
    relays: List<String>,
    onRelaysUpdated: (List<String>) -> Unit,
    onDismiss: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var newRelayUrl by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var isAdding by remember { mutableStateOf(false) }

    val errTooLong = stringResource(R.string.connections_bunker_relay_error_too_long)
    val errInvalid = stringResource(R.string.connections_bunker_relay_error_invalid)
    val errMax = stringResource(R.string.connections_bunker_relay_error_max)
    val errDuplicate = stringResource(R.string.connections_bunker_relay_error_duplicate)
    val errAllDuplicates = stringResource(R.string.connections_bunker_relay_error_all_duplicates)
    val errPrivate = stringResource(R.string.connections_bunker_relay_error_private)
    val errNoValid = stringResource(R.string.connections_bunker_relay_error_no_valid)
    val errNoRelaysInUrl = stringResource(R.string.connections_bunker_add_dialog_no_relays_in_url)
    val errInternalHost = stringResource(R.string.connections_bunker_add_dialog_internal_host)

    fun validationErrorMessage(e: RelayValidationError): String = when (e) {
        RelayValidationError.TOO_LONG -> errTooLong
        RelayValidationError.INVALID -> errInvalid
        RelayValidationError.MAX_REACHED -> errMax
        RelayValidationError.DUPLICATE -> errDuplicate
    }

    fun addErrorMessage(throwable: Throwable): String = when (throwable.message) {
        "max" -> errMax
        "added" -> errAllDuplicates
        "private" -> errPrivate
        else -> errNoValid
    }

    fun dismissDialog() {
        newRelayUrl = ""
        error = null
        onDismiss()
    }

    AlertDialog(
        onDismissRequest = ::dismissDialog,
        title = { Text(stringResource(R.string.connections_bunker_add_dialog_title)) },
        text = {
            Column {
                OutlinedTextField(
                    value = newRelayUrl,
                    onValueChange = {
                        newRelayUrl = it
                        error = null
                    },
                    label = { Text(stringResource(R.string.connections_bunker_add_dialog_label)) },
                    placeholder = { Text(stringResource(R.string.connections_bunker_add_dialog_placeholder)) },
                    singleLine = true,
                    isError = error != null
                )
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
            TextButton(
                onClick = {
                    if (isAdding) return@TextButton
                    val trimmed = newRelayUrl.trim()
                    val bunkerRelays = parseBunkerUrlRelays(trimmed)

                    when {
                        bunkerRelays != null -> {
                            isAdding = true
                            scope.launch {
                                addBunkerRelays(bunkerRelays, relays).fold(
                                    onSuccess = { toAdd ->
                                        onRelaysUpdated(relays + toAdd)
                                        dismissDialog()
                                    },
                                    onFailure = { error = addErrorMessage(it) }
                                )
                                isAdding = false
                            }
                        }
                        trimmed.startsWith("bunker://") ->
                            error = errNoRelaysInUrl
                        else -> {
                            val url = normalizeRelayUrl(trimmed)
                            val validationError = validateRelayUrl(url, relays)
                            if (validationError != null) {
                                error = validationErrorMessage(validationError)
                            } else {
                                isAdding = true
                                scope.launch {
                                    val isInternal = withContext(Dispatchers.IO) {
                                        isInternalHost(url)
                                    }
                                    if (isInternal) {
                                        error = errInternalHost
                                    } else {
                                        onRelaysUpdated(relays + url)
                                        dismissDialog()
                                    }
                                    isAdding = false
                                }
                            }
                        }
                    }
                },
                enabled = !isAdding
            ) {
                if (isAdding) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                } else {
                    Text(stringResource(R.string.connections_bunker_add_dialog_add))
                }
            }
        },
        dismissButton = {
            TextButton(onClick = ::dismissDialog) {
                Text(stringResource(R.string.connections_bunker_add_dialog_cancel))
            }
        }
    )
}

@Composable
private fun RevokeClientDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.connections_bunker_revoke_client_title)) },
        text = {
            Text(stringResource(R.string.connections_bunker_revoke_client_text))
        },
        confirmButton = {
            TextButton(
                onClick = onConfirm,
                colors = ButtonDefaults.textButtonColors(
                    contentColor = MaterialTheme.colorScheme.error
                )
            ) {
                Text(stringResource(R.string.connections_bunker_revoke_client_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.connections_bunker_revoke_all_cancel))
            }
        }
    )
}

@Composable
private fun RevokeAllClientsDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.connections_bunker_revoke_all_title)) },
        text = {
            Text(stringResource(R.string.connections_bunker_revoke_all_text))
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onConfirm()
                    onDismiss()
                },
                colors = ButtonDefaults.textButtonColors(
                    contentColor = MaterialTheme.colorScheme.error
                )
            ) {
                Text(stringResource(R.string.connections_bunker_revoke_all_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.connections_bunker_revoke_all_cancel))
            }
        }
    )
}

@Composable
private fun RotateBunkerUrlDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.connections_bunker_rotate_url_title)) },
        text = {
            Text(stringResource(R.string.connections_bunker_rotate_url_text))
        },
        confirmButton = {
            TextButton(
                onClick = onConfirm,
                colors = ButtonDefaults.textButtonColors(
                    contentColor = MaterialTheme.colorScheme.error
                )
            ) {
                Text(stringResource(R.string.connections_bunker_rotate_url_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.connections_bunker_rotate_url_cancel))
            }
        }
    )
}

@Composable
private fun StatusBadge(status: BunkerStatus) {
    val running = stringResource(R.string.connections_bunker_status_running)
    val starting = stringResource(R.string.connections_bunker_status_starting)
    val errText = stringResource(R.string.connections_bunker_status_error)
    val stopped = stringResource(R.string.connections_bunker_status_stopped)
    val (statusText, statusColor) = when (status) {
        BunkerStatus.RUNNING -> running to MaterialTheme.colorScheme.primary
        BunkerStatus.STARTING -> starting to MaterialTheme.colorScheme.secondary
        BunkerStatus.ERROR -> errText to MaterialTheme.colorScheme.error
        BunkerStatus.STOPPED -> stopped to MaterialTheme.colorScheme.onSurfaceVariant
    }
    Text(
        text = statusText,
        style = MaterialTheme.typography.labelLarge,
        color = statusColor
    )
}

@Composable
private fun BunkerToggleCard(
    enabled: Boolean,
    canEnable: Boolean,
    onToggle: (Boolean) -> Unit
) {
    KeepCard(contentPadding = PaddingValues(0.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(stringResource(R.string.connections_bunker_toggle_title), style = MaterialTheme.typography.titleMedium)
                Text(
                    stringResource(R.string.connections_bunker_toggle_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Switch(
                checked = enabled,
                onCheckedChange = onToggle,
                enabled = canEnable || enabled
            )
        }
    }
}

@Composable
private fun BunkerRelaysCard(
    relays: List<String>,
    isEnabled: Boolean,
    onAddClick: () -> Unit,
    onRemove: (String) -> Unit
) {
    KeepCard(contentPadding = PaddingValues(0.dp)) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(stringResource(R.string.connections_bunker_relays_title), style = MaterialTheme.typography.titleMedium)
                IconButton(onClick = onAddClick, enabled = !isEnabled) {
                    Icon(Icons.Default.Add, contentDescription = stringResource(R.string.connections_bunker_relays_add_cd))
                }
            }
            if (relays.isEmpty()) {
                Text(
                    stringResource(R.string.connections_bunker_relays_none),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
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
                            onClick = { onRemove(relay) },
                            modifier = Modifier.size(24.dp),
                            enabled = !isEnabled
                        ) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = stringResource(R.string.connections_bunker_relays_remove_cd),
                                modifier = Modifier.size(16.dp)
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AuthorizedClientsCard(
    clients: Set<String>,
    toPairAgain: Set<String>,
    onRevoke: (String) -> Unit,
    onRevokeAll: () -> Unit
) {
    KeepCard(contentPadding = PaddingValues(0.dp)) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(stringResource(R.string.connections_bunker_clients_title), style = MaterialTheme.typography.titleMedium)
                if (clients.isNotEmpty()) {
                    TextButton(
                        onClick = onRevokeAll,
                        colors = ButtonDefaults.textButtonColors(
                            contentColor = MaterialTheme.colorScheme.error
                        )
                    ) {
                        Text(stringResource(R.string.connections_bunker_clients_revoke_all), style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                stringResource(R.string.connections_bunker_clients_description),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))
            if (clients.isEmpty()) {
                Text(
                    stringResource(R.string.connections_bunker_clients_none),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                clients.forEach { pubkey ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(truncateStr(pubkey, 8u, 6u), style = MaterialTheme.typography.bodySmall)
                            if (pubkey.lowercase() in toPairAgain) {
                                Text(
                                    stringResource(R.string.connections_bunker_client_pair_again),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error
                                )
                            }
                        }
                        IconButton(
                            onClick = { onRevoke(pubkey) },
                            modifier = Modifier.size(24.dp)
                        ) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = stringResource(R.string.connections_bunker_client_revoke_cd),
                                modifier = Modifier.size(16.dp),
                                tint = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PairingRefusedCard(onRestart: () -> Unit) {
    KeepCard {
        Column {
            Text(
                stringResource(R.string.connections_bunker_pairing_refused),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
            Spacer(modifier = Modifier.height(8.dp))
            Button(onClick = onRestart, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.connections_bunker_pairing_refused_restart))
            }
        }
    }
}

private const val MAX_PAIR_AGAIN_SHOWN = 5

/** Shown right above the URL and QR code each of [clients] is to be paired with. */
@Composable
private fun PairAgainCard(clients: Map<String, String>) {
    KeepCard {
        Column {
            Text(stringResource(R.string.connections_bunker_pair_again_title), style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                stringResource(R.string.connections_bunker_pair_again_why),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(8.dp))
            clients.entries.take(MAX_PAIR_AGAIN_SHOWN).forEach { (pubkey, name) ->
                Text(
                    stringResource(R.string.connections_bunker_pair_again_app, name, truncateStr(pubkey, 8u, 6u)),
                    style = MaterialTheme.typography.bodyMedium
                )
            }
            val more = clients.size - MAX_PAIR_AGAIN_SHOWN
            if (more > 0) {
                Text(
                    pluralStringResource(R.plurals.connections_bunker_pair_again_more, more, more),
                    style = MaterialTheme.typography.bodyMedium
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            Text(stringResource(R.string.connections_bunker_pair_again_how), style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun LegacyRecordUnreadableCard(onRetry: () -> Unit, onDiscard: () -> Unit) {
    KeepCard {
        Column {
            Text(
                stringResource(R.string.connections_bunker_legacy_unreadable),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
            Spacer(modifier = Modifier.height(8.dp))
            KeepOutlinedButton(onClick = onRetry, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.connections_bunker_legacy_retry))
            }
            Spacer(modifier = Modifier.height(8.dp))
            Button(onClick = onDiscard, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.connections_bunker_legacy_discard_button))
            }
        }
    }
}

@Composable
private fun UnreadableRecordCard(record: UnreadableBunkerRecord, onRetry: () -> Unit, onReset: () -> Unit) {
    KeepCard {
        Column {
            Text(
                stringResource(
                    when (record) {
                        UnreadableBunkerRecord.LEGACY_MARKS -> R.string.connections_bunker_legacy_marks_stuck
                        UnreadableBunkerRecord.OWED_REVOKES -> R.string.connections_bunker_owed_revokes_stuck
                    }
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
            Spacer(modifier = Modifier.height(8.dp))
            KeepOutlinedButton(onClick = onRetry, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.connections_bunker_legacy_retry))
            }
            Spacer(modifier = Modifier.height(8.dp))
            Button(onClick = onReset, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.connections_bunker_legacy_marks_reset_button))
            }
        }
    }
}
