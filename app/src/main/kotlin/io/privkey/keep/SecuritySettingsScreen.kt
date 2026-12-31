package io.privkey.keep

import androidx.activity.compose.BackHandler
import io.privkey.keep.ui.components.KeepNavRow
import io.privkey.keep.ui.components.KeepRowDivider
import io.privkey.keep.ui.components.KeepSection
import io.privkey.keep.ui.components.KeepSwitchRow
import io.privkey.keep.ui.theme.Dimens
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecuritySettingsScreen(
    securityLevel: String,
    pinEnabled: Boolean,
    onSetupPin: () -> Unit,
    onDisablePin: suspend (String) -> Boolean,
    biometricTimeout: Long,
    onTimeoutChanged: (Long) -> Unit,
    biometricLockOnLaunch: Boolean,
    onBiometricLockOnLaunchChanged: (Boolean) -> Unit,
    biometricAvailable: Boolean,
    killSwitchEnabled: Boolean,
    onKillSwitchToggle: (Boolean) -> Unit,
    onExportLogs: () -> Unit,
    onViewActivityLog: () -> Unit,
    onDismiss: () -> Unit
) {
    BackHandler(onBack = onDismiss)

    val context = LocalContext.current

    DisposableEffect(context) {
        setSecureScreen(context, true)
        onDispose { setSecureScreen(context, false) }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.settings_security_screen_title)) },
                navigationIcon = {
                    IconButton(onClick = onDismiss) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.settings_back_cd))
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(Dimens.space16)
        ) {
            KillSwitchCard(
                enabled = killSwitchEnabled,
                onToggle = onKillSwitchToggle,
                toggleEnabled = biometricAvailable || pinEnabled
            )
            Spacer(modifier = Modifier.height(Dimens.space24))

            KeepSection(title = stringResource(R.string.security_section_lock)) {
                PinSettingsRow(
                    enabled = pinEnabled,
                    onSetupPin = onSetupPin,
                    onDisablePin = onDisablePin
                )
                KeepRowDivider()
                KeepSwitchRow(
                    title = stringResource(R.string.settings_biometric_on_launch_title),
                    subtitle = stringResource(
                        if (biometricAvailable) R.string.settings_biometric_on_launch_subtitle else R.string.settings_biometric_unavailable
                    ),
                    subtitleColor = MaterialTheme.colorScheme.run { if (biometricAvailable) onSurfaceVariant else error },
                    checked = biometricLockOnLaunch,
                    onToggle = onBiometricLockOnLaunchChanged,
                    enabled = biometricAvailable
                )
                KeepRowDivider()
                BiometricTimeoutRow(
                    currentTimeout = biometricTimeout,
                    onTimeoutChanged = onTimeoutChanged
                )
            }

            KeepSection(title = stringResource(R.string.security_section_keys)) {
                SecurityLevelRow(securityLevel)
            }

            KeepSection(title = stringResource(R.string.security_section_records)) {
                KeepNavRow(
                    title = stringResource(R.string.settings_activity_log_title),
                    subtitle = stringResource(R.string.settings_activity_log_subtitle),
                    onClick = onViewActivityLog
                )
                KeepRowDivider()
                KeepNavRow(
                    title = stringResource(R.string.settings_export_logs_title),
                    subtitle = stringResource(R.string.settings_export_logs_subtitle),
                    onClick = onExportLogs
                )
            }
        }
    }
}
