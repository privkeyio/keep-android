package io.privkey.keep.nip55

import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import io.privkey.keep.R
import io.privkey.keep.nip46.nostrconnectDisplayName
import io.privkey.keep.ui.components.KeepCard
import io.privkey.keep.ui.components.KeepScreenScaffold
import io.privkey.keep.ui.theme.Dimens
import io.privkey.keep.uniffi.SignPolicySelection
import io.privkey.keep.uniffi.SignPolicyStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** The apps that follow the global policy with their saved allows, or null when they could not be read. */
internal class SavedAllows(val apps: List<Pair<String, List<String>>>?)

internal suspend fun loadSavedAllows(
    context: Context,
    choice: ManualPolicyChoice,
    signPolicyStore: SignPolicyStore,
    permissionStore: PermissionStore,
): SavedAllows = withContext(Dispatchers.IO) {
    try {
        val live = choice.affectedPermissions(signPolicyStore, permissionStore)
        SavedAllows(live.map { (pkg, rows) -> appLabel(context, pkg) to rows.map { describe(context, it) } })
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        SavedAllows(null)
    }
}

@Composable
internal fun SavedAllowsList(saved: SavedAllows) {
    saved.apps?.forEach { (label, permissions) ->
        Text(label, style = MaterialTheme.typography.titleSmall)
        permissions.forEach { Text(it, style = MaterialTheme.typography.bodyMedium) }
    } ?: Text(
        stringResource(R.string.manual_choice_saved_unreadable),
        style = MaterialTheme.typography.bodyMedium
    )
}

/** Asks once whether to go on using saved permissions, with nothing selected for the user. */
@Composable
internal fun ManualPolicyChoiceScreen(
    choice: ManualPolicyChoice,
    signPolicyStore: SignPolicyStore,
    permissionStore: PermissionStore,
    onClose: () -> Unit,
) {
    BackHandler(onBack = onClose)
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var affected by remember { mutableStateOf<SavedAllows?>(null) }
    var selected by rememberSaveable { mutableStateOf<SignPolicySelection?>(null) }
    var saving by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        val found = loadSavedAllows(context, choice, signPolicyStore, permissionStore)
        if (found.apps?.isEmpty() == true) {
            // Expired or removed since, so there is nothing left to choose about.
            withContext(Dispatchers.IO) { choice.nothingLeft() }
            onClose()
        } else {
            affected = found
        }
    }

    KeepScreenScaffold(title = stringResource(R.string.manual_choice_title), onBack = onClose) { padding ->
        val shown = affected ?: return@KeepScreenScaffold
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(Dimens.space16)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(Dimens.space16)
        ) {
            Text(stringResource(R.string.manual_choice_intro), style = MaterialTheme.typography.bodyMedium)

            KeepCard {
                Column(verticalArrangement = Arrangement.spacedBy(Dimens.space8)) {
                    Text(
                        stringResource(R.string.manual_choice_saved_heading),
                        style = MaterialTheme.typography.titleMedium
                    )
                    SavedAllowsList(shown)
                }
            }

            Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(Dimens.space16)) {
                ChoiceOption(
                    stringResource(R.string.manual_choice_ask),
                    stringResource(R.string.manual_choice_ask_description),
                    selected == SignPolicySelection.MANUAL
                ) { selected = SignPolicySelection.MANUAL }
                ChoiceOption(
                    stringResource(R.string.manual_choice_keep),
                    stringResource(R.string.manual_choice_keep_description),
                    selected == SignPolicySelection.BASIC
                ) { selected = SignPolicySelection.BASIC }
            }

            if (failed) {
                Text(
                    stringResource(R.string.manual_choice_failed),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error
                )
            }
            Button(
                onClick = {
                    val policy = selected ?: return@Button
                    saving = true
                    // It takes its turn at the tap, and lands even if the screen is left while it waits.
                    val _ = scope.launch(start = CoroutineStart.UNDISPATCHED) {
                        val saved = withContext(NonCancellable) {
                            globalPolicyAccess.withLock {
                                withContext(Dispatchers.IO) { choice.choose(signPolicyStore, policy) }
                            }
                        }
                        saving = false
                        failed = !saved
                        if (saved) onClose()
                    }
                },
                enabled = selected != null && !saving,
                modifier = Modifier.fillMaxWidth()
            ) { Text(stringResource(R.string.manual_choice_save)) }
            TextButton(onClick = onClose, enabled = !saving, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.manual_choice_later))
            }
            Text(
                stringResource(R.string.manual_choice_until_then),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun ChoiceOption(title: String, description: String, selected: Boolean, onSelected: () -> Unit) {
    val border = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline
    KeepCard(
        modifier = Modifier.selectable(selected = selected, onClick = onSelected, role = Role.RadioButton),
        border = BorderStroke(Dimens.cardBorderWidth, border)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(Dimens.space16)
        ) {
            RadioButton(selected = selected, onClick = null)
            Column(verticalArrangement = Arrangement.spacedBy(Dimens.space4)) {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(
                    description,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

/** Stays on the main screen until the choice is made. */
@Composable
internal fun ManualPolicyChoiceCard(onOpen: () -> Unit) {
    KeepCard {
        Column(verticalArrangement = Arrangement.spacedBy(Dimens.space8)) {
            Text(stringResource(R.string.manual_choice_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.manual_choice_card), style = MaterialTheme.typography.bodyMedium)
            Button(onClick = onOpen) { Text(stringResource(R.string.manual_choice_open)) }
        }
    }
}

/** Apps whose own policy was only partly saved, which are asked about until it is chosen again. */
@Composable
internal fun UnconfirmedPoliciesCard(apps: List<String>, onOpenApp: (String) -> Unit) {
    val context = LocalContext.current
    KeepCard {
        Column(verticalArrangement = Arrangement.spacedBy(Dimens.space8)) {
            Text(stringResource(R.string.sign_policy_unconfirmed_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(R.string.sign_policy_unconfirmed_text), style = MaterialTheme.typography.bodyMedium)
            apps.forEach { app ->
                TextButton(onClick = { onOpenApp(app) }) { Text(remember(app) { appLabel(context, app) }) }
            }
        }
    }
}

private fun appLabel(context: Context, pkg: String): String = labelWithPackage(appName(context, pkg), pkg)

internal fun appName(context: Context, pkg: String): String? {
    val pm = context.packageManager
    return appName(runCatching { pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString() }.getOrNull())
}

/** [appName], once read. */
@Composable
internal fun rememberAppName(pkg: String): String? {
    val context = LocalContext.current
    val name by produceState<String?>(null, pkg) { value = withContext(Dispatchers.IO) { appName(context, pkg) } }
    return name
}

/** The package on a line of its own, since an app picks its label and could make it look like another app's. */
internal fun labelWithPackage(label: String?, pkg: String): String =
    nostrconnectDisplayName(label)?.let { "$it\n$pkg" } ?: pkg

private fun describe(context: Context, permission: Nip55Permission): String {
    val type = findRequestType(permission.requestType)?.displayName(context) ?: formatRequestType(permission.requestType)
    val kind = permission.eventKindOrNull?.let { EventKind.displayName(context, it) }
    val relay = permission.relay.takeIf { permission.eventKindOrNull == KIND_NIP42_AUTH && it != RELAY_NONE }
        ?.let { if (it == RELAY_WILDCARD) context.getString(R.string.connections_nip55_relay_scope_all) else it }
    return listOfNotNull(type, kind, relay).joinToString(" · ")
}
