package io.privkey.keep.ui.components

import android.graphics.drawable.Drawable
import android.widget.Toast
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.R
import io.privkey.keep.copyPublicText
import io.privkey.keep.nip55.PermissionDuration
import io.privkey.keep.toAccountInfo
import io.privkey.keep.ui.theme.Dimens
import io.privkey.keep.ui.theme.KeepMono
import io.privkey.keep.uniffi.hexToNpub
import io.privkey.keep.uniffi.truncateStr
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Who is asking. An app picks its own [name], so [id], which it cannot pick, is always
 * with it: the package of an app on this phone, or the key of a remote one.
 */
internal class ApprovalCaller(
    val avatarKey: String,
    val name: String?,
    val id: String?,
    val trusted: Boolean = true,
    val icon: Drawable? = null,
    val mono: Boolean = false,
    val copyValue: String? = null
)

private val ROOMY_HEIGHT = 480.dp

/**
 * Every request to approve. Who is asking, the [account] that answers and the buttons stay on
 * screen, and all between them scrolls. With little height for the text size the icons go and
 * the title shrinks, so [details] keep some of it.
 */
@Composable
internal fun ApprovalLayout(
    title: String,
    caller: ApprovalCaller,
    account: String?,
    footer: @Composable () -> Unit,
    details: @Composable ColumnScope.() -> Unit
) {
    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        val roomy = maxHeight >= ROOMY_HEIGHT * LocalDensity.current.fontScale
        val gap = if (roomy) Dimens.space16 else Dimens.space8
        val callerHeight = maxHeight / 4
        Column(Modifier.fillMaxSize().padding(horizontal = Dimens.space16, vertical = gap)) {
            Text(
                text = title,
                style = if (roomy) MaterialTheme.typography.headlineMedium else MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() }
            )
            if (roomy) {
                Spacer(Modifier.height(Dimens.space16))
                KeepCard(contentPadding = PaddingValues(0.dp)) {
                    // Whole, but a long name scrolls instead of taking the room of the details.
                    Box(Modifier.heightIn(max = callerHeight).verticalScroll(rememberScrollState())) { CallerRow(caller, roomy = true) }
                    if (account != null) {
                        KeepRowDivider()
                        AccountRow(account)
                    }
                }
            } else {
                Box(Modifier.heightIn(max = callerHeight).verticalScroll(rememberScrollState())) { CallerRow(caller, roomy = false) }
                if (account != null) CompactAccountRow(account)
            }
            Spacer(Modifier.height(gap))

            val scrollState = rememberScrollState()
            Column(
                modifier = Modifier.fillMaxWidth().weight(1f).verticalScroll(scrollState),
                verticalArrangement = Arrangement.spacedBy(gap),
                content = details
            )
            // Shows that there is more below.
            HorizontalDivider(color = if (scrollState.canScrollForward) MaterialTheme.colorScheme.outline else Color.Transparent)
            Spacer(Modifier.height(gap))
            footer()
        }
    }
}

@Composable
private fun CallerRow(caller: ApprovalCaller, roomy: Boolean) {
    val context = LocalContext.current
    val copied = stringResource(R.string.copied_to_clipboard)
    Row(Modifier.fillMaxWidth().padding(if (roomy) Dimens.space16 else 0.dp), verticalAlignment = Alignment.CenterVertically) {
        if (roomy) {
            AppAvatar(key = caller.avatarKey, name = caller.name, drawable = caller.icon)
            Spacer(Modifier.width(Dimens.space12))
        }
        CallerText(caller, roomy, Modifier.weight(1f))
        if (caller.copyValue != null) {
            IconButton(onClick = {
                copyPublicText(context, caller.copyValue)
                Toast.makeText(context, copied, Toast.LENGTH_SHORT).show()
            }) {
                Icon(
                    Icons.Default.ContentCopy,
                    contentDescription = stringResource(R.string.copy),
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(20.dp)
                )
            }
        }
    }
}

@Composable
private fun CallerText(caller: ApprovalCaller, roomy: Boolean, modifier: Modifier) {
    val idColor = if (caller.trusted) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error
    val nameStyle = if (roomy) MaterialTheme.typography.titleMedium else MaterialTheme.typography.bodyMedium
    val name = @Composable {
        // Clipped, as stacked marks could otherwise be drawn over the line below.
        if (caller.name != null) {
            Text(caller.name, style = nameStyle, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.clipToBounds())
        }
    }
    Column(modifier) {
        if (roomy) name()
        if (caller.name == null) {
            Text(caller.id ?: stringResource(R.string.connections_nostrconnect_unknown_app), style = nameStyle, color = idColor)
            // Where the name goes, so nothing moves under a finger when it arrives.
            if (roomy && caller.id != null) Text("", style = MaterialTheme.typography.bodyMedium)
        } else if (caller.id != null) {
            val style = MaterialTheme.typography.bodyMedium
            Text(caller.id, style = if (caller.mono) style.copy(fontFamily = KeepMono) else style, color = idColor)
        }
        // With little room the name goes last, so it is what has to be scrolled to.
        if (!roomy) name()
    }
}

/** The name the user gave [account], once read. */
@Composable
private fun accountName(account: String): String {
    val context = LocalContext.current
    val name by produceState("", account) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                (context.applicationContext as? KeepMobileApp)?.getStorage()?.listAllShares()
                    ?.map { it.toAccountInfo() }?.firstOrNull { it.groupPubkeyHex.equals(account, ignoreCase = true) }?.name
            }.getOrNull().orEmpty()
        }
    }
    return name
}

private fun shortNpub(account: String, start: UInt, end: UInt): String = truncateStr(hexToNpub(account) ?: account, start, end)

@Composable
private fun AccountRow(account: String) {
    Row(
        Modifier.fillMaxWidth().padding(horizontal = Dimens.space16, vertical = Dimens.space12),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.width(Dimens.avatarSize), contentAlignment = Alignment.Center) { AccountIcon(description = null) }
        Spacer(Modifier.width(Dimens.space12))
        Column(Modifier.weight(1f)) {
            Text(accountName(account), style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                remember(account) { shortNpub(account, 12u, 8u) },
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = KeepMono),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Spacer(Modifier.width(Dimens.space8))
        Text(
            stringResource(R.string.approval_account),
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun CompactAccountRow(account: String) {
    val style = MaterialTheme.typography.bodySmall
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        AccountIcon(description = stringResource(R.string.approval_account))
        Spacer(Modifier.width(Dimens.space4))
        Text(accountName(account), style = style, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
        Spacer(Modifier.width(Dimens.space4))
        Text(
            remember(account) { shortNpub(account, 8u, 4u) },
            style = style.copy(fontFamily = KeepMono),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1
        )
    }
}

@Composable
private fun AccountIcon(description: String?) = Icon(
    Icons.Default.AccountCircle,
    contentDescription = description,
    tint = MaterialTheme.colorScheme.onSurfaceVariant,
    modifier = Modifier.size(24.dp)
)

private const val ARM_DELAY_MS = 500L

/**
 * Taps on approve are ignored for a moment after every resume and each new request, as on the
 * system permission dialogs, so one meant for whatever was on screen before cannot approve.
 */
@Composable
internal fun ApprovalButtons(
    rejectLabel: String,
    approveLabel: String,
    isLoading: Boolean,
    canApprove: Boolean = true,
    onReject: () -> Unit,
    onApprove: () -> Unit
) {
    var armed by remember { mutableStateOf(false) }
    val armScope = rememberCoroutineScope()
    LifecycleResumeEffect(Unit) {
        val arming = armScope.launch {
            delay(ARM_DELAY_MS)
            armed = true
        }
        onPauseOrDispose {
            arming.cancel()
            armed = false
        }
    }
    if (isLoading) {
        Box(Modifier.fillMaxWidth().heightIn(min = 52.dp), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
        return
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(Dimens.space12)) {
        KeepOutlinedButton(onClick = onReject, modifier = Modifier.weight(1f).heightIn(min = 52.dp)) { Text(rejectLabel) }
        Button(onClick = onApprove, enabled = armed && canApprove, modifier = Modifier.weight(1f).heightIn(min = 52.dp)) { Text(approveLabel) }
    }
}

/** Something Keep says about a request, set apart from what the app wrote. */
@Composable
internal fun ApprovalNotice(
    text: String,
    containerColor: Color = MaterialTheme.colorScheme.tertiaryContainer,
    contentColor: Color = MaterialTheme.colorScheme.onTertiaryContainer
) {
    Surface(modifier = Modifier.fillMaxWidth(), shape = MaterialTheme.shapes.medium, color = containerColor) {
        Text(text, modifier = Modifier.padding(Dimens.space12), style = MaterialTheme.typography.bodySmall, color = contentColor)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun ApprovalDurationPicker(
    @StringRes label: Int,
    selected: PermissionDuration,
    options: List<PermissionDuration>,
    onSelected: (PermissionDuration) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth()) {
        Text(
            stringResource(label),
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(Dimens.space4))
        ExposedDropdownMenuBox(expanded = expanded, onExpandedChange = { expanded = it }) {
            OutlinedTextField(
                value = stringResource(selected.displayNameRes),
                onValueChange = {},
                readOnly = true,
                trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded) },
                modifier = Modifier.fillMaxWidth().menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable)
            )
            ExposedDropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                options.forEach { duration ->
                    DropdownMenuItem(
                        text = { Text(stringResource(duration.displayNameRes)) },
                        onClick = {
                            onSelected(duration)
                            expanded = false
                        }
                    )
                }
            }
        }
    }
}
