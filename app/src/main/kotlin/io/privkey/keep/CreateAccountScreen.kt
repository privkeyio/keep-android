package io.privkey.keep

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.Log
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.animateScrollBy
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import io.privkey.keep.ui.components.KeepStepPage
import io.privkey.keep.ui.theme.Dimens
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.hexToNpub
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.crypto.Cipher

private enum class CreateAccountStep { SETUP, SEED_WORDS, CHECK }

private const val MAX_MNEMONIC_LENGTH = 1024

@Composable
fun CreateAccountScreen(
    keepMobile: KeepMobile,
    onCreateAccount: (mnemonic: ByteArray, passphrase: String, name: String, cipher: Cipher) -> Unit,
    onGetCipher: () -> Cipher,
    onBiometricAuth: (Cipher, (Cipher?) -> Unit) -> Unit,
    onDismiss: () -> Unit,
    importState: ImportState
) {
    var step by remember { mutableStateOf(CreateAccountStep.SETUP) }
    val mnemonicData = remember { SecureShareData(MAX_MNEMONIC_LENGTH) }
    val defaultKeyName = stringResource(R.string.create_account_default_key_name)
    var keyName by remember { mutableStateOf(defaultKeyName) }
    var isGenerating by remember { mutableStateOf(true) }

    val isInputEnabled = importState is ImportState.Idle || importState is ImportState.Error

    var generateError by remember { mutableStateOf(false) }
    var generateTrigger by remember { mutableIntStateOf(0) }
    var wordsOpened by remember { mutableStateOf(false) }
    var authenticating by remember { mutableStateOf(false) }

    LaunchedEffect(generateTrigger) {
        isGenerating = true
        generateError = false
        try {
            val mnemonicBytes = withContext(Dispatchers.IO) { keepMobile.generateMnemonic(12u) }
            try {
                mnemonicData.updateFromBytes(mnemonicBytes)
            } finally {
                mnemonicBytes.fill(0.toByte())
            }
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) Log.e("CreateAccount", "Failed to generate mnemonic: ${e::class.simpleName}")
            generateError = true
        } finally {
            isGenerating = false
        }
    }

    LaunchedEffect(importState) {
        if (importState is ImportState.Success) {
            mnemonicData.clear()
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            mnemonicData.clear()
        }
    }

    BackHandler {
        when {
            importState is ImportState.Importing -> Unit
            importState is ImportState.Success || step == CreateAccountStep.SETUP -> onDismiss()
            step == CreateAccountStep.CHECK -> step = CreateAccountStep.SEED_WORDS
            else -> step = CreateAccountStep.SETUP
        }
    }

    if (importState is ImportState.Success) {
        AccountReady(importState, onDismiss)
        return
    }

    when (step) {
        CreateAccountStep.SETUP -> SetupStep(
            isGenerating = isGenerating,
            generateError = generateError,
            keyName = keyName,
            onKeyNameChange = { if (it.length <= 64) keyName = it },
            isInputEnabled = isInputEnabled,
            onNext = { step = CreateAccountStep.SEED_WORDS },
            onRetry = { generateTrigger++ },
            onDismiss = onDismiss
        )
        CreateAccountStep.SEED_WORDS -> SeedWordsStep(
            mnemonicData = mnemonicData,
            sameAsBefore = wordsOpened,
            onNext = {
                wordsOpened = true
                step = CreateAccountStep.CHECK
            },
            onBack = { step = CreateAccountStep.SETUP }
        )
        CreateAccountStep.CHECK -> CheckStep(
            mnemonicData = mnemonicData,
            importState = importState,
            authenticating = authenticating,
            onCreate = create@{ onError ->
                // A second tap can come before the buttons are drawn disabled.
                if (authenticating) return@create
                authenticating = true
                try {
                    val cipher = onGetCipher()
                    onBiometricAuth(cipher) { authedCipher ->
                        authenticating = false
                        if (authedCipher != null) {
                            onCreateAccount(mnemonicData.toUtf8Bytes(), "", keyName.trim(), authedCipher)
                        }
                    }
                } catch (e: Exception) {
                    authenticating = false
                    if (BuildConfig.DEBUG) Log.e("CreateAccount", "Cannot authenticate: ${e::class.simpleName}")
                    onError(
                        when (e) {
                            is KeyPermanentlyInvalidatedException -> R.string.create_account_biometric_invalidated
                            is BiometricHelper.BiometricNotReadyException -> R.string.create_account_biometric_unavailable
                            else -> R.string.create_account_cipher_failed
                        }
                    )
                }
            },
            onShowWords = { step = CreateAccountStep.SEED_WORDS }
        )
    }
}

@Composable
private fun SetupStep(
    isGenerating: Boolean,
    generateError: Boolean,
    keyName: String,
    onKeyNameChange: (String) -> Unit,
    isInputEnabled: Boolean,
    onNext: () -> Unit,
    onRetry: () -> Unit,
    onDismiss: () -> Unit
) {
    KeepStepPage(
        title = stringResource(R.string.create_account_title),
        onBack = onDismiss,
        actions = {
            if (generateError) {
                Button(onClick = onRetry, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.common_retry))
                }
            } else {
                Button(
                    onClick = onNext,
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !isGenerating && keyName.isNotBlank()
                ) {
                    Text(stringResource(R.string.common_next))
                }
            }
        }
    ) {
        if (generateError) {
            ErrorCard(stringResource(R.string.create_account_generate_error))
        } else if (isGenerating) {
            CircularProgressIndicator(Modifier.align(Alignment.CenterHorizontally))
            Text(stringResource(R.string.create_account_generating), Modifier.align(Alignment.CenterHorizontally))
        } else {
            Explanation(R.string.create_account_generated_hint)
            OutlinedTextField(
                value = keyName,
                onValueChange = onKeyNameChange,
                label = { Text(stringResource(R.string.create_account_key_name_label)) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                enabled = isInputEnabled,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                keyboardActions = KeyboardActions(onNext = { if (keyName.isNotBlank()) onNext() })
            )
        }
    }
}

@Composable
private fun SeedWordsStep(
    mnemonicData: SecureShareData,
    sameAsBefore: Boolean,
    onNext: () -> Unit,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val words = remember { mnemonicData.words() }
    var showCopyWarning by remember { mutableStateOf(false) }
    val scroll = rememberScrollState()
    val scope = rememberCoroutineScope()
    var seenAll by remember { mutableStateOf(sameAsBefore) }
    LaunchedEffect(scroll) {
        snapshotFlow { scroll.canScrollForward }.first { !it }
        seenAll = true
    }

    BlockScreenshots()

    KeepStepPage(
        title = stringResource(R.string.create_account_seed_words_title),
        onBack = onBack,
        scroll = scroll,
        actions = {
            if (seenAll) {
                Button(onClick = onNext, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.create_account_saved_button))
                }
            } else {
                // Half a page at a time, so that no row is passed over.
                Button(onClick = { scope.launch { scroll.animateScrollBy(scroll.viewportSize / 2f) } }, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.create_account_more_words))
                }
            }
            TextButton(onClick = { showCopyWarning = true }) {
                Text(stringResource(R.string.create_account_copy_clipboard))
            }
        }
    ) {
        Text(stringResource(R.string.create_account_seed_warning), style = MaterialTheme.typography.bodyLarge)

        val half = (words.size + 1) / 2
        Row(horizontalArrangement = Arrangement.spacedBy(Dimens.space8)) {
            SeedWordColumn(words, 0 until half, Modifier.weight(1f))
            SeedWordColumn(words, half until words.size, Modifier.weight(1f))
        }

        if (!sameAsBefore) Explanation(R.string.create_account_new_words)
    }

    if (showCopyWarning) {
        AlertDialog(
            onDismissRequest = { showCopyWarning = false },
            title = { Text(stringResource(R.string.create_account_copy_dialog_title)) },
            text = { Text(stringResource(R.string.create_account_copy_dialog_text)) },
            confirmButton = {
                TextButton(onClick = {
                    showCopyWarning = false
                    copySensitiveText(context, mnemonicData.valueUnsafe())
                }) { Text(stringResource(R.string.common_copy)) }
            },
            dismissButton = {
                TextButton(onClick = { showCopyWarning = false }) { Text(stringResource(R.string.common_cancel)) }
            }
        )
    }
}

@Composable
private fun SeedWordColumn(words: List<String>, range: IntRange, modifier: Modifier) {
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(Dimens.space4)) {
        for (i in range) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.shapes.small)
                    .padding(horizontal = Dimens.space12, vertical = Dimens.space12)
                    .semantics(mergeDescendants = true) {}
            ) {
                Text(
                    stringResource(R.string.mnemonic_word_number, i + 1),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.widthIn(min = 28.dp).alignByBaseline()
                )
                Text(words[i], style = MaterialTheme.typography.bodyLarge, modifier = Modifier.alignByBaseline())
            }
        }
    }
}

@Composable
private fun CheckStep(
    mnemonicData: SecureShareData,
    importState: ImportState,
    authenticating: Boolean,
    onCreate: (onError: (Int) -> Unit) -> Unit,
    onShowWords: () -> Unit
) {
    val questions = remember { seedWordQuestions(mnemonicData.words()) }
    val chosen = remember { mutableStateMapOf<Int, String>() }
    var wrong by remember { mutableStateOf(emptyList<Int>()) }
    var skipped by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<Int?>(null) }
    var askToSkip by remember { mutableStateOf(false) }
    val busy = importState is ImportState.Importing
    val create = {
        failure = null
        onCreate { failure = it }
    }

    BlockScreenshots()

    KeepStepPage(
        title = stringResource(R.string.create_account_check_title),
        onBack = onShowWords.takeUnless { busy },
        actions = {
            // Down here, where the button is, so it is seen however far the page is scrolled.
            val problem = when {
                busy || authenticating -> null
                wrong.isNotEmpty() && !skipped -> stringResource(R.string.create_account_check_wrong, wrong.joinToString())
                else -> failure?.let { stringResource(it) } ?: (importState as? ImportState.Error)?.message
            }
            if (problem != null) {
                Box(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) { ErrorCard(problem) }
            }
            if (busy) {
                CircularProgressIndicator()
            } else {
                if (wrong.isEmpty()) {
                    Button(
                        onClick = {
                            wrong = questions.filterNot { it.accepts(chosen[it.position]) }.map { it.position + 1 }
                            if (wrong.isEmpty()) create()
                        },
                        enabled = questions.isNotEmpty() && chosen.size == questions.size && !authenticating,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(stringResource(R.string.create_account_title))
                    }
                } else {
                    // These answers stay closed, and coming back draws new questions.
                    Button(onClick = onShowWords, modifier = Modifier.fillMaxWidth()) {
                        Text(stringResource(R.string.create_account_check_again))
                    }
                }
                TextButton(onClick = { askToSkip = true }, enabled = !authenticating) {
                    Text(stringResource(R.string.create_account_check_skip))
                }
            }
        }
    ) {
        Explanation(R.string.create_account_check_intro)
        questions.forEach { question ->
            SeedWordQuestionRow(
                question = question,
                chosen = chosen[question.position],
                enabled = !busy && wrong.isEmpty(),
                onChoose = { chosen[question.position] = it }
            )
        }
    }

    if (askToSkip) {
        AlertDialog(
            onDismissRequest = { askToSkip = false },
            title = { Text(stringResource(R.string.create_account_skip_title)) },
            text = { Text(stringResource(R.string.create_account_skip_text)) },
            confirmButton = {
                TextButton(onClick = {
                    askToSkip = false
                    skipped = true
                    create()
                }) { Text(stringResource(R.string.create_account_skip_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { askToSkip = false }) { Text(stringResource(R.string.common_cancel)) }
            }
        )
    }
}

@Composable
private fun AccountReady(created: ImportState.Success, onDone: () -> Unit) {
    KeepStepPage(
        title = stringResource(R.string.create_account_ready_title),
        onBack = null,
        actions = {
            Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.import_share_done))
            }
        }
    ) {
        Text(stringResource(R.string.create_account_success, created.name), style = MaterialTheme.typography.bodyLarge)
        val npub = remember(created.groupPubkey) { hexToNpub(created.groupPubkey) ?: "" }
        if (npub.isNotBlank()) NpubDisplay(npub = npub)
        Explanation(R.string.create_account_next_step)
    }
}

@Composable
private fun Explanation(text: Int) = Text(
    stringResource(text),
    style = MaterialTheme.typography.bodyMedium,
    color = MaterialTheme.colorScheme.onSurfaceVariant
)

@Composable
private fun ErrorCard(text: String) = StatusCard(
    text = text,
    containerColor = MaterialTheme.colorScheme.errorContainer,
    contentColor = MaterialTheme.colorScheme.onErrorContainer
)
