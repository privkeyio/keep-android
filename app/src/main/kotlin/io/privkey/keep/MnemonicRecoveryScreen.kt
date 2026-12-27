package io.privkey.keep

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.Log
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.PopupProperties
import io.privkey.keep.uniffi.KeepMobile
import java.util.Locale
import io.privkey.keep.uniffi.hexToNpub
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.crypto.Cipher

private const val MAX_MNEMONIC_LENGTH = 1024

@Suppress("DEPRECATION")
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MnemonicRecoveryScreen(
    keepMobile: KeepMobile,
    onCreateAccount: (mnemonic: ByteArray, passphrase: String, name: String, cipher: Cipher) -> Unit,
    onGetCipher: () -> Cipher,
    onBiometricAuth: (Cipher, (Cipher?) -> Unit) -> Unit,
    onDismiss: () -> Unit,
    importState: ImportState
) {
    BackHandler { if (importState !is ImportState.Importing) onDismiss() }

    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current
    val focusManager = LocalFocusManager.current
    var wordCount by remember { mutableIntStateOf(12) }
    val words = remember { mutableStateListOf(*Array(12) { "" }) }
    val defaultKeyName = stringResource(R.string.create_account_default_key_name)
    var keyName by remember { mutableStateOf(defaultKeyName) }
    var validationError by remember { mutableStateOf<String?>(null) }
    var pasteError by remember { mutableStateOf<String?>(null) }
    val mnemonicData = remember { SecureShareData(MAX_MNEMONIC_LENGTH) }
    var isValidating by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    val isInputEnabled = (importState is ImportState.Idle || importState is ImportState.Error) && !isValidating
    val focusRequesters = remember(wordCount) { List(wordCount) { FocusRequester() } }
    val pasteTooManyMsg = stringResource(R.string.mnemonic_recovery_paste_too_many)
    val invalidSeedMsg = stringResource(R.string.mnemonic_recovery_invalid_seed)
    val biometricInvalidatedMsg = stringResource(R.string.mnemonic_recovery_biometric_invalidated)
    val biometricUnavailableMsg = stringResource(R.string.mnemonic_recovery_biometric_unavailable)
    val cipherFailedMsg = stringResource(R.string.mnemonic_recovery_cipher_failed)

    fun updateWordCount(newCount: Int) {
        wordCount = newCount
        while (words.size < newCount) words.add("")
        while (words.size > newCount) words.removeAt(words.lastIndex)
    }

    DisposableEffect(context) {
        setSecureScreen(context, true)
        onDispose { setSecureScreen(context, false) }
    }

    LaunchedEffect(importState) {
        if (importState is ImportState.Success) {
            mnemonicData.clear()
            words.indices.forEach { words[it] = "" }
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            mnemonicData.clear()
            words.indices.forEach { words[it] = "" }
        }
    }

    val filledCount = words.count { it.isNotBlank() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .padding(24.dp)
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(
            text = stringResource(R.string.mnemonic_recovery_title),
            style = MaterialTheme.typography.headlineMedium
        )

        Spacer(modifier = Modifier.height(16.dp))

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = wordCount == 12,
                onClick = { updateWordCount(12) },
                label = { Text(stringResource(R.string.mnemonic_recovery_12_words)) },
                enabled = isInputEnabled
            )
            FilterChip(
                selected = wordCount == 24,
                onClick = { updateWordCount(24) },
                label = { Text(stringResource(R.string.mnemonic_recovery_24_words)) },
                enabled = isInputEnabled
            )
        }

        Spacer(modifier = Modifier.height(8.dp))

        Text(
            text = stringResource(R.string.mnemonic_recovery_entered_count, filledCount, wordCount),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        Spacer(modifier = Modifier.height(16.dp))

        OutlinedTextField(
            value = keyName,
            onValueChange = { if (it.length <= 64) keyName = it },
            label = { Text(stringResource(R.string.mnemonic_recovery_key_name_label)) },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            enabled = isInputEnabled
        )

        Spacer(modifier = Modifier.height(16.dp))

        val halfSize = wordCount / 2

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            WordInputColumn(
                range = 0 until halfSize,
                words = words,
                wordCount = wordCount,
                focusRequesters = focusRequesters,
                enabled = isInputEnabled,
                clipboardManager = clipboardManager,
                onUpdateWordCount = ::updateWordCount,
                onClearValidation = { validationError = null; pasteError = null },
                onPasteRejected = { pasteError = pasteTooManyMsg },
                modifier = Modifier.weight(1f)
            )
            WordInputColumn(
                range = halfSize until wordCount,
                words = words,
                wordCount = wordCount,
                focusRequesters = focusRequesters,
                enabled = isInputEnabled,
                clipboardManager = clipboardManager,
                onUpdateWordCount = ::updateWordCount,
                onClearValidation = { validationError = null; pasteError = null },
                onPasteRejected = { pasteError = pasteTooManyMsg },
                modifier = Modifier.weight(1f)
            )
        }

        Spacer(modifier = Modifier.height(24.dp))

        pasteError?.let { error ->
            StatusCard(
                text = error,
                containerColor = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer
            )
            Spacer(modifier = Modifier.height(16.dp))
        }

        validationError?.let { error ->
            StatusCard(
                text = error,
                containerColor = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer
            )
            Spacer(modifier = Modifier.height(16.dp))
        }

        if (importState is ImportState.Error) {
            StatusCard(
                text = importState.message,
                containerColor = MaterialTheme.colorScheme.errorContainer,
                contentColor = MaterialTheme.colorScheme.onErrorContainer
            )
            Spacer(modifier = Modifier.height(16.dp))
        }

        if (importState is ImportState.Success) {
            StatusCard(
                text = stringResource(R.string.mnemonic_recovery_account_created, importState.name),
                containerColor = MaterialTheme.colorScheme.primaryContainer,
                contentColor = MaterialTheme.colorScheme.onPrimaryContainer
            )
            Spacer(modifier = Modifier.height(16.dp))

            val npub = remember(importState.groupPubkey) {
                hexToNpub(importState.groupPubkey) ?: ""
            }
            if (npub.isNotBlank()) {
                NpubDisplay(npub = npub)
                Spacer(modifier = Modifier.height(16.dp))
            }
        }

        if (importState is ImportState.Importing) {
            CircularProgressIndicator()
        } else {
            ImportButtons(
                importState = importState,
                canImport = filledCount == wordCount && keyName.trim().isNotBlank() && isInputEnabled,
                onDismiss = onDismiss,
                onImportClick = { onError ->
                    // Unfocused, the last word field also marks a part word.
                    focusManager.clearFocus()
                    if (isValidating) return@ImportButtons
                    val name = keyName.trim()
                    if (name.isBlank()) return@ImportButtons
                    val mnemonic = words.joinToString(" ")
                    isValidating = true
                    scope.launch {
                        val isValid = try {
                            withContext(Dispatchers.IO) {
                                val mnemonicBytes = mnemonic.toByteArray(Charsets.UTF_8)
                                try {
                                    keepMobile.validateMnemonic(mnemonicBytes)
                                } finally {
                                    mnemonicBytes.fill(0)
                                }
                            }
                            true
                        } catch (e: Exception) {
                            if (BuildConfig.DEBUG) Log.e("MnemonicRecovery", "Mnemonic validation failed: ${e::class.simpleName}")
                            validationError = invalidSeedMsg
                            false
                        } finally {
                            isValidating = false
                        }
                        if (!isValid) return@launch

                        mnemonicData.update(mnemonic)
                        try {
                            val cipher = onGetCipher()
                            onBiometricAuth(cipher) { authedCipher ->
                                if (authedCipher != null) {
                                    onCreateAccount(mnemonicData.toUtf8Bytes(), "", name, authedCipher)
                                }
                            }
                        } catch (e: KeyPermanentlyInvalidatedException) {
                            if (BuildConfig.DEBUG) Log.e("MnemonicRecovery", "Biometric key invalidated: ${e::class.simpleName}")
                            onError(biometricInvalidatedMsg)
                        } catch (e: BiometricHelper.BiometricNotReadyException) {
                            if (BuildConfig.DEBUG) Log.e("MnemonicRecovery", "Biometric not ready: ${e::class.simpleName}")
                            onError(biometricUnavailableMsg)
                        } catch (e: Exception) {
                            if (BuildConfig.DEBUG) Log.e("MnemonicRecovery", "Failed to initialize cipher: ${e::class.simpleName}")
                            onError(cipherFailedMsg)
                        }
                    }
                }
            )
        }
    }
}

@Suppress("DEPRECATION")
@Composable
private fun WordInputColumn(
    range: IntRange,
    words: MutableList<String>,
    wordCount: Int,
    focusRequesters: List<FocusRequester>,
    enabled: Boolean,
    clipboardManager: androidx.compose.ui.platform.ClipboardManager,
    onUpdateWordCount: (Int) -> Unit,
    onClearValidation: () -> Unit,
    onPasteRejected: () -> Unit,
    modifier: Modifier
) {
    Column(modifier = modifier) {
        for (i in range) {
            WordInputField(
                index = i,
                value = words[i],
                onValueChange = { newValue ->
                    val trimmed = newValue.trim()
                    if (trimmed.contains(" ")) {
                        if (handlePaste(trimmed, i, words, wordCount, onUpdateWordCount, onPasteRejected)) {
                            onClearValidation()
                        }
                    } else {
                        words[i] = newValue.lowercase(Locale.ROOT).filter { it.isLetter() }
                        onClearValidation()
                    }
                },
                focusRequester = focusRequesters[i],
                onNext = {
                    if (i + 1 < focusRequesters.size) {
                        focusRequesters[i + 1].requestFocus()
                    }
                },
                enabled = enabled,
                onPaste = {
                    val clip = clipboardManager.getText()?.text ?: return@WordInputField
                    val pasteWords = clip.trim().split("\\s+".toRegex())
                    if (pasteWords.size > 1) {
                        if (handlePaste(clip, i, words, wordCount, onUpdateWordCount, onPasteRejected)) {
                            onClearValidation()
                        }
                    }
                }
            )
            if (i < range.last) {
                Spacer(modifier = Modifier.height(4.dp))
            }
        }
    }
}

/** False once [value] cannot begin any BIP39 word, so no more typing can make it valid. */
internal fun canBecomeSeedWord(value: String): Boolean =
    value.isEmpty() || BIP39_WORD_LIST.any { it.startsWith(value) }

/**
 * Whether a word field shows "Not a seed word": while it is being typed in, only once no
 * typing can complete it, and otherwise whenever it is not a whole word.
 */
internal fun isNotASeedWord(value: String, focused: Boolean): Boolean = when {
    value.isEmpty() -> false
    focused -> !canBecomeSeedWord(value)
    else -> value !in BIP39_WORD_LIST
}

@Composable
private fun WordInputField(
    index: Int,
    value: String,
    onValueChange: (String) -> Unit,
    focusRequester: FocusRequester,
    onNext: () -> Unit,
    enabled: Boolean,
    onPaste: () -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    var focused by remember { mutableStateOf(false) }
    val notAWord = remember(value, focused) { isNotASeedWord(value, focused) }
    val suggestions = remember(value) {
        if (value.length >= 2) {
            BIP39_WORD_LIST.filter { it.startsWith(value) }.take(5)
        } else {
            emptyList()
        }
    }

    LaunchedEffect(value) {
        expanded = suggestions.isNotEmpty() && value.length >= 2 && value !in BIP39_WORD_LIST
    }

    Box {
        OutlinedTextField(
            value = value,
            onValueChange = { newValue ->
                onValueChange(newValue)
                if (newValue.contains(" ")) onNext()
            },
            prefix = { Text(stringResource(R.string.mnemonic_word_number, index + 1)) },
            modifier = Modifier
                .fillMaxWidth()
                .focusRequester(focusRequester)
                .onFocusChanged { focused = it.isFocused },
            singleLine = true,
            enabled = enabled,
            isError = notAWord,
            supportingText = if (notAWord) {
                { Text(stringResource(R.string.mnemonic_recovery_not_a_word)) }
            } else {
                null
            }
        )

        DropdownMenu(
            expanded = expanded,
            onDismissRequest = { expanded = false },
            properties = PopupProperties(focusable = false)
        ) {
            suggestions.forEach { suggestion ->
                DropdownMenuItem(
                    text = { Text(suggestion) },
                    onClick = {
                        onValueChange(suggestion)
                        expanded = false
                        onNext()
                    }
                )
            }
        }
    }
}

internal fun handlePaste(
    text: String,
    startIndex: Int,
    words: MutableList<String>,
    wordCount: Int,
    onWordCountChange: (Int) -> Unit,
    onPasteRejected: (() -> Unit)? = null
): Boolean {
    val pasteWords = text.trim().lowercase(Locale.ROOT).split("\\s+".toRegex())
        .map { it.filter { c -> c.isLetter() } }
        .filter { it.isNotEmpty() }
    if (pasteWords.size > 24) {
        onPasteRejected?.invoke()
        return false
    }
    val isFullMnemonic = pasteWords.size in setOf(12, 24)
    val effectiveStart = if (isFullMnemonic && startIndex > 0) 0 else startIndex
    if (effectiveStart + pasteWords.size > 24) {
        onPasteRejected?.invoke()
        return false
    }
    val newCount = when {
        isFullMnemonic && effectiveStart == 0 -> pasteWords.size
        effectiveStart + pasteWords.size > wordCount -> 24
        else -> wordCount
    }
    if (newCount != wordCount) {
        onWordCountChange(newCount)
    }
    pasteWords.forEachIndexed { i, word ->
        val targetIndex = effectiveStart + i
        if (targetIndex < newCount) {
            words[targetIndex] = word
        }
    }
    return true
}
