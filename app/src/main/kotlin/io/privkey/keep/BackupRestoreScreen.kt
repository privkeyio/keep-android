package io.privkey.keep

import androidx.activity.compose.BackHandler
import io.privkey.keep.ui.components.KeepCard
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import io.privkey.keep.storage.AndroidKeystoreStorage
import io.privkey.keep.ui.components.KeepOutlinedButton
import io.privkey.keep.uniffi.BackupInfo
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.ShareRegistryRead
import io.privkey.keep.uniffi.backupMinPassphraseLength
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher

private const val MAX_BACKUP_FILE_SIZE = 10L * 1024 * 1024 // 10 MB

private sealed class BackupState {
    data object Idle : BackupState()
    data object Creating : BackupState()
    class Created(val data: ByteArray) : BackupState()
    data class Error(val message: String) : BackupState()
}

private sealed class RestoreState {
    data object Idle : RestoreState()
    class FileSelected(val data: ByteArray, val fileName: String) : RestoreState()
    data object Verifying : RestoreState()
    class Verified(val data: ByteArray, val info: BackupInfo, val fileName: String) : RestoreState()
    data object Restoring : RestoreState()
    data class Restored(val info: BackupInfo) : RestoreState()
    data class Error(val message: String) : RestoreState()
}

private fun clearByteArray(bytes: ByteArray) = bytes.fill(0)

// Long enough for the core to reach the first share after any it reads before it.
private const val FIRST_CIPHER_TIMEOUT_MS = 10L * 60 * 1000

private fun hexOf(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

// Null when the registry cannot be read, so a fault is never taken for a change.
private fun heldGroups(storage: AndroidKeystoreStorage): Set<String>? =
    when (val read = storage.readShareRegistry()) {
        is ShareRegistryRead.Readable -> (read.shares.map { hexOf(it.groupPubkey) } + read.unreadable).toSet()
        ShareRegistryRead.Unavailable -> null
    }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BackupRestoreScreen(
    keepMobile: KeepMobile,
    storage: AndroidKeystoreStorage,
    onGetBackupCipher: (shareKey: String) -> Cipher?,
    onGetRestoreCipher: () -> Cipher?,
    onBiometricAuth: (cipher: Cipher, step: Int, total: Int, (Cipher?) -> Unit) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val minPassphraseLength = remember { backupMinPassphraseLength().toInt() }

    var backupPassphrase by remember { mutableStateOf("") }
    var backupPassphraseConfirm by remember { mutableStateOf("") }
    var backupState by remember { mutableStateOf<BackupState>(BackupState.Idle) }

    var restorePassphrase by remember { mutableStateOf("") }
    var restoreState by remember { mutableStateOf<RestoreState>(RestoreState.Idle) }
    // Leaving mid-restore cuts it short and loses the message saying what was not applied.
    BackHandler { if (restoreState !is RestoreState.Restoring) onDismiss() }
    var confirmingRestore by remember { mutableStateOf<RestoreState.Verified?>(null) }
    val activeRequestIds = remember { mutableStateListOf<String>() }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val openPrompts = remember { ConcurrentHashMap.newKeySet<CompletableFuture<Cipher?>>() }
    val disposed = remember { AtomicBoolean(false) }

    DisposableEffect(context) {
        setSecureScreen(context, true)
        onDispose {
            setSecureScreen(context, false)
            backupPassphrase = ""
            backupPassphraseConfirm = ""
            restorePassphrase = ""
            (backupState as? BackupState.Created)?.let { clearByteArray(it.data) }
            when (val rs = restoreState) {
                is RestoreState.FileSelected -> clearByteArray(rs.data)
                is RestoreState.Verified -> clearByteArray(rs.data)
                else -> {}
            }
            disposed.set(true)
            openPrompts.forEach { it.complete(null) }
            for (id in activeRequestIds) {
                storage.clearPendingCipher(id)
                storage.clearCipherProvider(id)
            }
            activeRequestIds.clear()
        }
    }

    val biometricUnavailableMsg = stringResource(R.string.backup_restore_biometric_unavailable)
    val authUnavailableMsg = stringResource(R.string.backup_restore_auth_unavailable)
    val saveFailedMsg = stringResource(R.string.backup_restore_save_failed)
    val savedMsg = stringResource(R.string.backup_restore_saved)
    val fileTooLargeMsg = stringResource(R.string.backup_restore_file_too_large, (MAX_BACKUP_FILE_SIZE / 1024 / 1024).toInt())
    val readFailedMsg = stringResource(R.string.backup_restore_read_failed)
    val backupFailedMsg = stringResource(R.string.backup_restore_backup_failed)
    val verifyFailedMsg = stringResource(R.string.backup_restore_verify_failed)
    val restoredToastMsg = stringResource(R.string.backup_restore_restored_toast)
    val restoreFailedMsg = stringResource(R.string.backup_restore_failed)
    val restorePartialMsg = stringResource(R.string.backup_restore_partial)
    val passphraseMinLengthMsg = stringResource(R.string.backup_restore_passphrase_min_length, minPassphraseLength)
    val passphraseMismatchMsg = stringResource(R.string.backup_restore_passphrase_mismatch)

    fun authenticate(getCipher: () -> Cipher?, step: Int, total: Int, onResult: (Cipher?) -> Unit) {
        val cipher = try {
            getCipher()
        } catch (e: BiometricHelper.BiometricNotReadyException) {
            Toast.makeText(context, e.message ?: biometricUnavailableMsg, Toast.LENGTH_LONG).show()
            onResult(null)
            return
        } catch (e: KeepMobileException) {
            if (BuildConfig.DEBUG) Log.e("BackupRestore", "Cipher init failed: ${e::class.simpleName}")
            val reason = (e as? KeepMobileException.StorageException)?.msg ?: authUnavailableMsg
            Toast.makeText(context, reason, Toast.LENGTH_LONG).show()
            onResult(null)
            return
        }
        if (cipher == null) {
            Toast.makeText(context, authUnavailableMsg, Toast.LENGTH_SHORT).show()
            onResult(null)
            return
        }
        onBiometricAuth(cipher, step, total, onResult)
    }

    // Called by the storage from inside the core's call, off the main thread, when it
    // reaches a share no staged cipher covers. Each prompt is shown only then, so one
    // Keystore operation is open at a time however many shares the request touches.
    fun awaitAuthentication(getCipher: () -> Cipher?, step: Int, total: Int): Cipher? {
        val result = CompletableFuture<Cipher?>()
        openPrompts.add(result)
        // Checked after the add: either the dispose sweep sees this request or it sees the flag.
        if (disposed.get()) result.complete(null)
        return try {
            mainHandler.post {
                if (!result.isDone && !disposed.get()) {
                    authenticate(getCipher, step, total) { result.complete(it) }
                } else {
                    result.complete(null)
                }
            }
            // No timeout: every prompt ends in a result, and closing the screen ends the wait.
            result.get()
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            null
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) Log.w("BackupRestore", "Prompt not answered: ${e::class.simpleName}")
            null
        } finally {
            result.complete(null)
            openPrompts.remove(result)
        }
    }

    val saveFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) {
            val created = backupState as? BackupState.Created ?: return@rememberLauncherForActivityResult
            try {
                val outputStream = context.contentResolver.openOutputStream(uri)
                if (outputStream == null) {
                    backupState = BackupState.Error(saveFailedMsg)
                    return@rememberLauncherForActivityResult
                }
                outputStream.use { it.write(created.data) }
                clearByteArray(created.data)
                Toast.makeText(context, savedMsg, Toast.LENGTH_SHORT).show()
                backupState = BackupState.Idle
                backupPassphrase = ""
                backupPassphraseConfirm = ""
            } catch (e: Exception) {
                if (BuildConfig.DEBUG) Log.e("BackupRestore", "Failed to save backup", e)
                backupState = BackupState.Error(saveFailedMsg)
            }
        } else {
            (backupState as? BackupState.Created)?.let { clearByteArray(it.data) }
            backupState = BackupState.Idle
        }
    }

    val openFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            try {
                val size = context.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: -1
                if (size > MAX_BACKUP_FILE_SIZE) {
                    restoreState = RestoreState.Error(fileTooLargeMsg)
                    return@rememberLauncherForActivityResult
                }
                val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                if (bytes == null) {
                    restoreState = RestoreState.Error(readFailedMsg)
                    return@rememberLauncherForActivityResult
                }
                if (bytes.size > MAX_BACKUP_FILE_SIZE) {
                    clearByteArray(bytes)
                    restoreState = RestoreState.Error(fileTooLargeMsg)
                    return@rememberLauncherForActivityResult
                }
                restoreState = RestoreState.FileSelected(bytes, uri.lastPathSegment ?: "backup")
                restorePassphrase = ""
            } catch (e: Exception) {
                if (BuildConfig.DEBUG) Log.e("BackupRestore", "Failed to read file", e)
                restoreState = RestoreState.Error(readFailedMsg)
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.backup_restore_top_title)) },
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
                .padding(horizontal = 16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Text(stringResource(R.string.backup_restore_create_title), style = MaterialTheme.typography.titleLarge)

            KeepCard(contentPadding = PaddingValues(0.dp)) {
                Column(modifier = Modifier.padding(16.dp)) {
                    OutlinedTextField(
                        value = backupPassphrase,
                        onValueChange = { backupPassphrase = it },
                        label = { Text(stringResource(R.string.backup_restore_passphrase_label)) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = backupPassphraseConfirm,
                        onValueChange = { backupPassphraseConfirm = it },
                        label = { Text(stringResource(R.string.backup_restore_confirm_passphrase_label)) },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    val passphraseError = when {
                        backupPassphrase.isNotEmpty() && backupPassphrase.length < minPassphraseLength ->
                            passphraseMinLengthMsg
                        backupPassphraseConfirm.isNotEmpty() && backupPassphrase != backupPassphraseConfirm ->
                            passphraseMismatchMsg
                        else -> null
                    }
                    passphraseError?.let {
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }

                    Spacer(modifier = Modifier.height(12.dp))

                    val canCreate = backupPassphrase.length >= minPassphraseLength &&
                        backupPassphrase == backupPassphraseConfirm &&
                        backupState !is BackupState.Creating

                    Button(
                        onClick = { scope.launch {
                            // In the order the core reads them, from the same registry read it makes.
                            val shareKeys = withContext(Dispatchers.IO) {
                                (storage.readShareRegistry() as? ShareRegistryRead.Readable)
                                    ?.shares?.map { hexOf(it.groupPubkey) }
                                    .orEmpty()
                            }
                            if (shareKeys.isEmpty()) {
                                backupState = BackupState.Error(backupFailedMsg)
                                return@launch
                            }
                            val total = shareKeys.size
                            authenticate({ onGetBackupCipher(shareKeys.first()) }, 1, total) { firstCipher ->
                                if (firstCipher == null) return@authenticate
                                val requestId = UUID.randomUUID().toString()
                                backupState = BackupState.Creating
                                val passphrase = backupPassphrase
                                var step = 1
                                scope.launch {
                                    try {
                                        activeRequestIds.add(requestId)
                                        storage.setPendingCipher(
                                            requestId,
                                            firstCipher,
                                            AndroidKeystoreStorage.CipherRole.DECRYPT,
                                            // Kept until the core reaches its share, after any
                                            // prompts for shares it reads first.
                                            timeoutMs = FIRST_CIPHER_TIMEOUT_MS,
                                            shareKey = shareKeys.first()
                                        )
                                        storage.setCipherProvider(requestId) { key, role ->
                                            if (role != AndroidKeystoreStorage.CipherRole.DECRYPT) {
                                                null
                                            } else {
                                                step = minOf(step + 1, total)
                                                awaitAuthentication({ onGetBackupCipher(key) }, step, total)
                                            }
                                        }
                                        val data = withContext(Dispatchers.IO) {
                                            try {
                                                storage.setRequestIdContext(requestId)
                                                keepMobile.createBackup(passphrase)
                                            } finally {
                                                storage.clearRequestIdContext()
                                            }
                                        }
                                        backupState = BackupState.Created(data)
                                        val date = LocalDate.now().format(DateTimeFormatter.BASIC_ISO_DATE)
                                        saveFileLauncher.launch("keep-backup-$date.kbak")
                                    } catch (e: Exception) {
                                        if (BuildConfig.DEBUG) Log.e("BackupRestore", "Backup failed", e)
                                        backupState = BackupState.Error(backupFailedMsg)
                                    } finally {
                                        storage.clearPendingCipher(requestId)
                                        storage.clearCipherProvider(requestId)
                                        activeRequestIds.remove(requestId)
                                    }
                                }
                            }
                        } },
                        enabled = canCreate,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        if (backupState is BackupState.Creating) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                        }
                        Text(stringResource(R.string.backup_restore_create_button))
                    }

                    val backupError = backupState as? BackupState.Error
                    if (backupError != null) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            backupError.message,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }

            HorizontalDivider()

            Text(stringResource(R.string.backup_restore_restore_title), style = MaterialTheme.typography.titleLarge)

            KeepCard(contentPadding = PaddingValues(0.dp)) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Button(
                        onClick = { openFileLauncher.launch(arrayOf("application/octet-stream", "*/*")) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.backup_restore_select_file))
                    }

                    when (val currentRestoreState = restoreState) {
                        is RestoreState.FileSelected -> {
                            RestoreFileInfo(currentRestoreState.fileName, restorePassphrase) {
                                restorePassphrase = it
                            }
                            Spacer(modifier = Modifier.height(12.dp))
                            KeepOutlinedButton(
                                onClick = {
                                    restoreState = RestoreState.Verifying
                                    val passphrase = restorePassphrase
                                    scope.launch {
                                        try {
                                            val info = withContext(Dispatchers.IO) {
                                                keepMobile.verifyBackup(currentRestoreState.data, passphrase)
                                            }
                                            restoreState = RestoreState.Verified(currentRestoreState.data, info, currentRestoreState.fileName)
                                        } catch (e: Exception) {
                                            if (BuildConfig.DEBUG) Log.e("BackupRestore", "Verification failed", e)
                                            clearByteArray(currentRestoreState.data)
                                            restoreState = RestoreState.Error(verifyFailedMsg)
                                        }
                                    }
                                },
                                enabled = restorePassphrase.length >= minPassphraseLength,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(stringResource(R.string.backup_restore_verify))
                            }
                        }

                        is RestoreState.Verified -> {
                            RestoreFileInfo(currentRestoreState.fileName, restorePassphrase) {
                                restorePassphrase = it
                            }
                            Spacer(modifier = Modifier.height(12.dp))
                            BackupSummaryCard(currentRestoreState.info)
                            Spacer(modifier = Modifier.height(12.dp))
                            Button(
                                onClick = { confirmingRestore = currentRestoreState },
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.error
                                )
                            ) {
                                Text(stringResource(R.string.backup_restore_restore_button))
                            }
                        }

                        is RestoreState.Verifying -> {
                            RestoreProgressRow(stringResource(R.string.backup_restore_verifying))
                        }

                        is RestoreState.Restoring -> {
                            RestoreProgressRow(stringResource(R.string.backup_restore_restoring))
                        }

                        is RestoreState.Restored -> {
                            Spacer(modifier = Modifier.height(12.dp))
                            BackupSummaryCard(currentRestoreState.info)
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                stringResource(R.string.backup_restore_restore_complete),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }

                        is RestoreState.Error -> {
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                currentRestoreState.message,
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }

                        is RestoreState.Idle -> {}
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }

    val verifiedState = confirmingRestore
    if (verifiedState != null) {
        AlertDialog(
            onDismissRequest = { confirmingRestore = null },
            title = { Text(stringResource(R.string.backup_restore_confirm_title)) },
            text = {
                Text(stringResource(R.string.backup_restore_confirm_message))
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmingRestore = null
                        // A restore writes shares, so it needs a cipher that encrypts,
                        // as an import does. The backup's decrypting cipher could not
                        // write them, and a device with no share has none to offer.
                        val total = maxOf((verifiedState.info.shareCount + verifiedState.info.keyCount).toInt(), 1)
                        authenticate(onGetRestoreCipher, 1, total) { firstCipher ->
                            if (firstCipher == null) return@authenticate
                            val requestId = UUID.randomUUID().toString()
                            restoreState = RestoreState.Restoring
                            val passphrase = restorePassphrase
                            var step = 1
                            scope.launch {
                                var heldBefore: Set<String>? = null
                                var restored = false
                                try {
                                    activeRequestIds.add(requestId)
                                    heldBefore = withContext(Dispatchers.IO) { heldGroups(storage) }
                                    storage.setPendingCipher(requestId, firstCipher, AndroidKeystoreStorage.CipherRole.ENCRYPT)
                                    storage.setCipherProvider(requestId) { _, role ->
                                        if (role != AndroidKeystoreStorage.CipherRole.ENCRYPT) {
                                            null
                                        } else {
                                            step = minOf(step + 1, total)
                                            awaitAuthentication(onGetRestoreCipher, step, total)
                                        }
                                    }
                                    val info = withContext(Dispatchers.IO) {
                                        try {
                                            storage.setRequestIdContext(requestId)
                                            keepMobile.restoreBackup(
                                                verifiedState.data,
                                                passphrase
                                            )
                                        } finally {
                                            storage.clearRequestIdContext()
                                        }
                                    }
                                    restored = true
                                    clearByteArray(verifiedState.data)
                                    restoreState = RestoreState.Restored(info)
                                    restorePassphrase = ""
                                    Toast.makeText(context, restoredToastMsg, Toast.LENGTH_SHORT).show()
                                } catch (e: Exception) {
                                    if (BuildConfig.DEBUG) Log.e("BackupRestore", "Restore failed", e)
                                    clearByteArray(verifiedState.data)
                                    // Only the restore itself failing is a failed restore.
                                    if (restored) return@launch
                                    val before = heldBefore
                                    val after = withContext(Dispatchers.IO) { heldGroups(storage) }
                                    val restoredSome = before != null && after != null && (after - before).isNotEmpty()
                                    restoreState = RestoreState.Error(
                                        walletMismatchMessage(context, R.string.backup_restore_wallet_mismatch, e)
                                            ?: if (restoredSome) restorePartialMsg else restoreFailedMsg
                                    )
                                } finally {
                                    storage.clearPendingCipher(requestId)
                                    storage.clearCipherProvider(requestId)
                                    activeRequestIds.remove(requestId)
                                }
                            }
                        }
                    }
                ) {
                    Text(stringResource(R.string.backup_restore_restore_button), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmingRestore = null }) {
                    Text(stringResource(R.string.backup_restore_cancel))
                }
            }
        )
    }
}

@Composable
private fun RestoreFileInfo(
    fileName: String,
    passphrase: String,
    onPassphraseChange: (String) -> Unit
) {
    Spacer(modifier = Modifier.height(8.dp))
    Text(
        stringResource(R.string.backup_restore_file_prefix, fileName),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(modifier = Modifier.height(8.dp))
    OutlinedTextField(
        value = passphrase,
        onValueChange = onPassphraseChange,
        label = { Text(stringResource(R.string.backup_restore_backup_passphrase_label)) },
        visualTransformation = PasswordVisualTransformation(),
        singleLine = true,
        modifier = Modifier.fillMaxWidth()
    )
}

@Composable
private fun RestoreProgressRow(label: String) {
    Spacer(modifier = Modifier.height(12.dp))
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.Center
    ) {
        CircularProgressIndicator(modifier = Modifier.size(24.dp))
        Spacer(modifier = Modifier.width(8.dp))
        Text(label)
    }
}

@Composable
private fun BackupSummaryCard(info: BackupInfo) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant
        )
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(stringResource(R.string.backup_restore_summary_title), style = MaterialTheme.typography.titleSmall)
            Spacer(modifier = Modifier.height(4.dp))
            Text(stringResource(R.string.backup_restore_keys_count, info.keyCount.toInt()), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.backup_restore_shares_count, info.shareCount.toInt()), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.backup_restore_descriptors_count, info.descriptorCount.toInt()), style = MaterialTheme.typography.bodySmall)
            Text(stringResource(R.string.backup_restore_created_at, info.createdAt), style = MaterialTheme.typography.bodySmall)
        }
    }
}
