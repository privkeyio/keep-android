package io.privkey.keep.nip55

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.*
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.privkey.keep.R
import io.privkey.keep.storage.SignPolicy
import io.privkey.keep.storage.toSelection
import io.privkey.keep.storage.toSignPolicy
import io.privkey.keep.ui.components.SignPolicyOptionRow
import io.privkey.keep.uniffi.SignPolicyStore
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SignPolicyScreen(
    signPolicyStore: SignPolicyStore,
    permissionStore: PermissionStore,
    manualChoice: ManualPolicyChoice?,
    onManualChoice: () -> Unit,
    unconfirmedApps: List<String>,
    onOpenApp: (String) -> Unit,
    onDismiss: () -> Unit
) {
    BackHandler(onBack = onDismiss)
    val context = LocalContext.current
    val choiceState = manualChoice?.state?.collectAsState()?.value
    val choiceIsOpen = choiceState == ManualPolicyChoice.State.PENDING
    var confirming by remember { mutableStateOf<Pair<SignPolicy, SavedAllows>?>(null) }

    // Null until it is read.
    var selectedPolicy by remember { mutableStateOf<SignPolicy?>(null) }
    val coroutineScope = rememberCoroutineScope()
    // One read or write at a time, so what is shown is what the last of them left.
    val access = remember { Mutex() }
    var savedCheck by remember { mutableStateOf<Job?>(null) }
    var saves by remember { mutableIntStateOf(0) }
    var notSaved by remember { mutableStateOf(false) }

    // What an earlier read or write found says nothing about a policy picked since.
    fun showPolicy(policy: SignPolicy, asOf: Int) {
        if (asOf == saves) selectedPolicy = policy
    }

    // Again when the choice is answered, which can happen over this screen.
    LaunchedEffect(choiceState) {
        val asOf = saves
        access.withLock {
            showPolicy(withContext(Dispatchers.IO) { signPolicyStore.globalPolicy().toSignPolicy() }, asOf)
        }
    }

    fun save(policy: SignPolicy) {
        val previous = selectedPolicy ?: SignPolicy.MANUAL
        selectedPolicy = policy
        saves += 1
        val save = saves
        notSaved = false
        // A pick still waiting for an earlier save must land even if the screen is left.
        val _ = coroutineScope.launch(start = CoroutineStart.UNDISPATCHED) {
            // The store now reports whether the write persisted, which
            // a read-back cannot establish: the preferences layer
            // updates its in-memory map before the disk write, so it
            // would hand back the new value even when the write failed.
            //
            // An unpersisted write is indeterminate rather than a
            // no-op, so re-assert the stricter of the two selections.
            // Overshooting toward the stricter tier costs the user a
            // prompt; leaving the looser one in place would silently
            // widen auto-approval.
            withContext(NonCancellable) {
                access.withLock {
                    val (left, saved) = withContext(Dispatchers.IO) {
                        val target = policy.toSelection()
                        if (manualChoice?.choose(signPolicyStore, target) ?: signPolicyStore.setGlobalPolicy(target)) {
                            policy to true
                        } else {
                            minOf(policy, previous, compareBy { it.ordinal })
                                .also { signPolicyStore.setGlobalPolicy(it.toSelection()) } to false
                        }
                    }
                    showPolicy(left, save)
                    if (save == saves) notSaved = !saved
                }
            }
        }
    }

    confirming?.let { (policy, saved) ->
        AlertDialog(
            onDismissRequest = { confirming = null },
            title = { Text(stringResource(R.string.sign_policy_resume_title)) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(stringResource(R.string.sign_policy_resume_text, stringResource(policy.displayNameRes)))
                    SavedAllowsList(saved)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    confirming = null
                    save(policy)
                }) { Text(stringResource(R.string.sign_policy_resume_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { confirming = null }) { Text(stringResource(R.string.common_cancel)) }
            }
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.sign_policy)) },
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
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (choiceIsOpen) ManualPolicyChoiceCard(onOpen = onManualChoice)
            if (notSaved) {
                Text(
                    // Saved permissions go on being used while the choice is open, whatever is selected here.
                    stringResource(if (choiceIsOpen) R.string.manual_choice_failed else R.string.sign_policy_not_saved),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error
                )
            }
            if (unconfirmedApps.isNotEmpty()) UnconfirmedPoliciesCard(unconfirmedApps, onOpenApp)
            Text(
                text = stringResource(R.string.sign_policy_global_setting),
                style = MaterialTheme.typography.titleMedium
            )

            SignPolicy.entries.forEach { policy ->
                SignPolicyOptionRow(
                    policy = policy,
                    isSelected = selectedPolicy == policy,
                    enabled = selectedPolicy != null,
                    onSelected = {
                        // The latest tap wins over one still being checked.
                        savedCheck?.cancel()
                        // Saved permissions are unused under Manual, except while the choice is open.
                        if (manualChoice == null || choiceIsOpen || selectedPolicy != SignPolicy.MANUAL || policy == SignPolicy.MANUAL) {
                            save(policy)
                        } else {
                            savedCheck = coroutineScope.launch {
                                val saved = loadSavedAllows(context, manualChoice, signPolicyStore, permissionStore)
                                if (saved.apps?.isEmpty() == true) save(policy) else confirming = policy to saved
                            }
                        }
                    }
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppSignPolicySelector(
    currentOverride: Int?,
    globalPolicy: SignPolicy,
    onOverrideChange: (Int?) -> Unit,
    modifier: Modifier = Modifier
) {
    var expanded by remember { mutableStateOf(false) }
    val globalPolicyName = stringResource(globalPolicy.displayNameRes)
    val displayText = if (currentOverride == null) {
        stringResource(R.string.sign_policy_use_global) + " ($globalPolicyName)"
    } else {
        stringResource(SignPolicy.fromOrdinal(currentOverride).displayNameRes)
    }

    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = stringResource(R.string.sign_policy_app_override),
            style = MaterialTheme.typography.titleSmall
        )
        Spacer(modifier = Modifier.height(8.dp))

        ExposedDropdownMenuBox(
            expanded = expanded,
            onExpandedChange = { expanded = it }
        ) {
            OutlinedTextField(
                value = displayText,
                onValueChange = {},
                readOnly = true,
                trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
                modifier = Modifier
                    .fillMaxWidth()
                    .menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable)
            )

            ExposedDropdownMenu(
                expanded = expanded,
                onDismissRequest = { expanded = false }
            ) {
                DropdownMenuItem(
                    text = {
                        Text(stringResource(R.string.sign_policy_use_global) + " ($globalPolicyName)")
                    },
                    onClick = {
                        onOverrideChange(null)
                        expanded = false
                    }
                )
                SignPolicy.entries.forEach { policy ->
                    DropdownMenuItem(
                        text = { Text(stringResource(policy.displayNameRes)) },
                        onClick = {
                            onOverrideChange(policy.ordinal)
                            expanded = false
                        }
                    )
                }
            }
        }

        currentOverride?.let { ordinal ->
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = stringResource(SignPolicy.fromOrdinal(ordinal).descriptionRes),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
