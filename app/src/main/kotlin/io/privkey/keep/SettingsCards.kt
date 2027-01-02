package io.privkey.keep

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import io.privkey.keep.storage.BiometricTimeoutStore
import io.privkey.keep.storage.PinStore
import io.privkey.keep.ui.components.KeepCard
import io.privkey.keep.ui.components.KeepInfoRow
import io.privkey.keep.ui.components.KeepOutlinedButton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun PinSettingsRow(
    enabled: Boolean,
    onSetupPin: () -> Unit,
    onDisablePin: suspend (String) -> Boolean
) {
    var showDisableDialog by remember { mutableStateOf(false) }

    KeepInfoRow(
        title = stringResource(R.string.settings_pin_title),
        subtitle = if (enabled) stringResource(R.string.settings_pin_enabled, (PinStore.DEFAULT_SESSION_TIMEOUT_MS / 60_000).toInt()) else stringResource(R.string.settings_pin_disabled_subtitle),
        trailing = {
            if (enabled) {
                TextButton(onClick = { showDisableDialog = true }) {
                    Text(stringResource(R.string.settings_pin_disable), color = MaterialTheme.colorScheme.error)
                }
            } else {
                TextButton(onClick = onSetupPin) {
                    Text(stringResource(R.string.settings_pin_set_up))
                }
            }
        }
    )

    if (showDisableDialog) {
        PinPromptDialog(
            title = stringResource(R.string.settings_pin_disable_dialog_title),
            message = stringResource(R.string.settings_pin_disable_dialog_text),
            confirmLabel = stringResource(R.string.settings_pin_disable),
            onVerify = { pin -> withContext(Dispatchers.IO) { onDisablePin(pin) } },
            onDismiss = { showDisableDialog = false },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BiometricTimeoutRow(
    currentTimeout: Long,
    onTimeoutChanged: (Long) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }

    KeepInfoRow(
        title = stringResource(R.string.settings_biometric_reauth_title),
        subtitle = stringResource(R.string.settings_biometric_reauth_subtitle),
        trailing = {
            ExposedDropdownMenuBox(
                expanded = expanded,
                onExpandedChange = { expanded = it }
            ) {
                OutlinedTextField(
                    value = BiometricTimeoutStore.formatTimeout(currentTimeout),
                    onValueChange = {},
                    readOnly = true,
                    trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
                    modifier = Modifier
                        .menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable)
                        .width(140.dp),
                    textStyle = MaterialTheme.typography.bodySmall,
                    singleLine = true
                )
                ExposedDropdownMenu(
                    expanded = expanded,
                    onDismissRequest = { expanded = false }
                ) {
                    BiometricTimeoutStore.TIMEOUT_OPTIONS.forEach { timeout ->
                        DropdownMenuItem(
                            text = { Text(BiometricTimeoutStore.formatTimeout(timeout)) },
                            onClick = {
                                onTimeoutChanged(timeout)
                                expanded = false
                            }
                        )
                    }
                }
            }
        }
    )
}

@Composable
fun TorOrbotCard(
    enabled: Boolean,
    port: Int,
    onActivate: (Int) -> Unit,
    onDeactivate: () -> Unit
) {
    var portInput by remember(port) { mutableStateOf(port.toString()) }
    var error by remember { mutableStateOf<String?>(null) }
    val portRangeError = stringResource(R.string.settings_tor_port_range_error)

    KeepCard {
        Column {
            Text(stringResource(R.string.settings_tor_title), style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                stringResource(R.string.settings_tor_subtitle),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(12.dp))

            val steps = listOf(
                stringResource(R.string.settings_tor_step_install),
                stringResource(R.string.settings_tor_step_start),
                stringResource(R.string.settings_tor_step_check_port),
                stringResource(R.string.settings_tor_step_change_port),
                stringResource(R.string.settings_tor_step_configure),
                stringResource(R.string.settings_tor_step_activate)
            )
            steps.forEachIndexed { index, step ->
                Text(
                    stringResource(R.string.settings_tor_step_format, index + 1, step),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Spacer(modifier = Modifier.height(12.dp))
            OutlinedTextField(
                value = portInput,
                onValueChange = { value ->
                    if (value.isEmpty() || value.all { it.isDigit() }) {
                        portInput = value
                        error = null
                    }
                },
                label = { Text(stringResource(R.string.settings_tor_socks_port_label)) },
                placeholder = { Text(stringResource(R.string.settings_tor_socks_port_placeholder)) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Number
                ),
                isError = error != null,
                modifier = Modifier.fillMaxWidth()
            )
            error?.let {
                Spacer(modifier = Modifier.height(4.dp))
                Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }

            Spacer(modifier = Modifier.height(12.dp))
            if (enabled) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        stringResource(R.string.settings_tor_proxy_active, port),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                    KeepOutlinedButton(onClick = onDeactivate) {
                        Text(stringResource(R.string.settings_tor_deactivate))
                    }
                }
            } else {
                Button(
                    onClick = {
                        val p = portInput.toIntOrNull()
                        if (p == null || p !in 1..65535) {
                            error = portRangeError
                        } else {
                            onActivate(p)
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(stringResource(R.string.settings_tor_activate))
                }
            }
        }
    }
}

/**
 * A PIN-entry dialog that verifies a PIN before performing a gated action. [onVerify]
 * receives the entered PIN, performs its own work (verification + the action) off the
 * main thread as needed, and returns whether it succeeded; on success the dialog
 * dismisses, otherwise it shows an incorrect-PIN error. Reused by any settings action
 * that must be PIN-gated (e.g. disabling the kill switch when biometrics are unavailable).
 */
@Composable
fun PinPromptDialog(
    title: String,
    message: String,
    confirmLabel: String,
    onVerify: suspend (String) -> Boolean,
    onDismiss: () -> Unit,
) {
    val incorrectPinMsg = stringResource(R.string.settings_pin_incorrect)
    var pinInput by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var verifying by remember { mutableStateOf(false) }
    val coroutineScope = rememberCoroutineScope()
    // Dismissing mid-check would cancel the gated action partway, after the PIN was
    // accepted, so the prompt stays until the check and its action finish.
    AlertDialog(
        onDismissRequest = {
            if (verifying) return@AlertDialog
            pinInput = ""
            error = null
            onDismiss()
        },
        title = { Text(title) },
        text = {
            Column {
                Text(message)
                Spacer(modifier = Modifier.height(16.dp))
                OutlinedTextField(
                    value = pinInput,
                    onValueChange = { newValue ->
                        if (newValue.length <= PinStore.MAX_PIN_LENGTH && newValue.all { it.isDigit() }) {
                            pinInput = newValue
                            error = null
                        }
                    },
                    label = { Text(stringResource(R.string.settings_pin_current_label)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    isError = error != null,
                    modifier = Modifier.fillMaxWidth()
                )
                error?.let {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = it,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    // One verify at a time: a second tap would count a second attempt and
                    // run the gated action twice.
                    if (verifying) return@TextButton
                    verifying = true
                    coroutineScope.launch {
                        try {
                            val ok = onVerify(pinInput)
                            if (ok) {
                                pinInput = ""
                                error = null
                                onDismiss()
                            } else {
                                error = incorrectPinMsg
                                pinInput = ""
                            }
                        } finally {
                            verifying = false
                        }
                    }
                },
                enabled = !verifying && pinInput.length >= PinStore.MIN_PIN_LENGTH
            ) {
                Text(confirmLabel)
            }
        },
        dismissButton = {
            TextButton(
                onClick = {
                    pinInput = ""
                    error = null
                    onDismiss()
                },
                enabled = !verifying
            ) {
                Text(stringResource(R.string.settings_cancel))
            }
        }
    )
}
