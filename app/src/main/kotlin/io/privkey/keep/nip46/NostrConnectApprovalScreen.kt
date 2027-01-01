package io.privkey.keep.nip46

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import io.privkey.keep.R
import io.privkey.keep.nip55.DetailRow
import io.privkey.keep.ui.components.ApprovalButtons
import io.privkey.keep.ui.components.ApprovalCaller
import io.privkey.keep.ui.components.ApprovalLayout
import io.privkey.keep.ui.components.ApprovalNotice
import io.privkey.keep.ui.components.KeepCard
import io.privkey.keep.uniffi.NostrConnectInfo
import io.privkey.keep.uniffi.formatPubkeyDisplay

/**
 * The methods the user can withhold from what the core grants an accept as asked: all of
 * [granted] but get_public_key, which comes with any of them.
 */
internal fun offeredNostrconnectMethods(granted: List<String>): List<String> =
    granted.filter { it != "get_public_key" }

/**
 * The approval to hand the core: get_public_key plus what was kept, in offered order. Never
 * null, which the core reads as the request as asked, and never empty, which it reads as its
 * default grant. The core intersects it with what the request asked for, or with its connect
 * grant when it named nothing, so get_public_key alone withholds everything else.
 */
internal fun approvedNostrconnectPerms(offered: List<String>, kept: Set<String>): String =
    (listOf("get_public_key") + offered.filter { it in kept }).joinToString(",")

/**
 * A client's name fit to show, or null when it has no letter or digit to show (blank, only
 * marks, format characters or Hangul fillers), so the caller shows its own placeholder.
 * Invisible format characters (tag characters, the soft hyphen, U+180E and the rest of Cf) are
 * dropped for display only, so "Damus" followed by tag characters shows as "Damus".
 */
internal fun nostrconnectDisplayName(name: String?): String? {
    val visible = name?.withoutFormatCharacters() ?: return null
    if (!visible.hasVisibleCharacter()) return null
    // Checked again after cleaning, which can cut the name short of its first visible character.
    return stripInvisibleAndCap(visible).trim().takeIf { it.hasVisibleCharacter() }
}

private fun String.withoutFormatCharacters(): String = buildString {
    this@withoutFormatCharacters.codePoints().forEach { cp ->
        val hidden = cp in 0xE0000..0xE007F || cp == 0x00AD || cp == 0x180E ||
            Character.getType(cp) == Character.FORMAT.toInt()
        if (!hidden) appendCodePoint(cp)
    }
}

private fun String.hasVisibleCharacter(): Boolean =
    codePoints().anyMatch { cp -> Character.isLetterOrDigit(cp) && cp !in HANGUL_FILLERS }

private val HANGUL_FILLERS = setOf(0x115F, 0x1160, 0x3164, 0xFFA0)

@Composable
fun NostrConnectApprovalScreen(
    info: NostrConnectInfo,
    account: String?,
    onApprove: (approvedPerms: String, onComplete: (Boolean) -> Unit) -> Unit,
    onReject: () -> Unit
) {
    // What the core grants an accept as asked, offered checked. A request naming no permission
    // gets the connect grant, so its sign_event is offered too.
    val offered = remember(info) { offeredNostrconnectMethods(info.grantedMethods) }
    // Only explains the grant shown, so a rare whitespace the core trims and Kotlin does not
    // costs the note, never a permission.
    val namesNothing = info.requestedPermissions.orEmpty().split(',').none { it.isNotBlank() }
    var kept by remember(info) { mutableStateOf(offered.toSet()) }
    var isLoading by remember { mutableStateOf(false) }
    val name = nostrconnectDisplayName(info.name) ?: stringResource(R.string.connections_nostrconnect_unknown_app)

    ApprovalLayout(
        title = stringResource(R.string.connections_nostrconnect_title),
        // The key is what the app is; its name and website below are only what it claims.
        caller = ApprovalCaller(
            avatarKey = info.clientPubkey,
            name = name,
            id = formatPubkeyDisplay(info.clientPubkey),
            mono = true,
            copyValue = info.clientPubkey
        ),
        account = account,
        footer = {
            ApprovalButtons(
                rejectLabel = stringResource(R.string.connections_nostrconnect_reject),
                approveLabel = stringResource(R.string.connections_nostrconnect_connect),
                isLoading = isLoading,
                onReject = onReject,
                onApprove = {
                    if (!isLoading) {
                        isLoading = true
                        onApprove(approvedNostrconnectPerms(offered, kept)) { success ->
                            if (!success) isLoading = false
                        }
                    }
                }
            )
        }
    ) {
        Text(
            text = stringResource(R.string.connections_nostrconnect_unverified),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        ApprovalNotice(stringResource(R.string.connections_nostrconnect_description))
        KeepCard {
            info.url?.let {
                DetailRow(stringResource(R.string.connections_nostrconnect_website_claimed), it)
                Spacer(modifier = Modifier.height(12.dp))
            }
            DetailRow(
                stringResource(R.string.connections_nostrconnect_relays),
                info.relays.joinToString("\n") { it.removePrefix("wss://") },
                MaterialTheme.typography.bodyMedium
            )
        }
        KeepCard {
            Text(
                text = stringResource(R.string.connections_nostrconnect_requested_permissions),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            val permissionsNote = when {
                namesNothing -> R.string.connections_nostrconnect_default_permissions
                offered.isEmpty() -> R.string.connections_nostrconnect_no_permissions
                else -> null
            }
            permissionsNote?.let { Text(text = stringResource(it), style = MaterialTheme.typography.bodyMedium) }
            offered.forEach { method ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .toggleable(
                            value = method in kept,
                            enabled = !isLoading,
                            role = Role.Checkbox,
                            onValueChange = { checked -> kept = if (checked) kept + method else kept - method }
                        )
                        .heightIn(min = 48.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(checked = method in kept, enabled = !isLoading, onCheckedChange = null)
                    Spacer(modifier = Modifier.width(12.dp))
                    Text(text = formatNip46Method(method), style = MaterialTheme.typography.bodyMedium)
                }
            }
            if ("sign_event" in kept) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = stringResource(R.string.connections_nostrconnect_grant_scope),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
