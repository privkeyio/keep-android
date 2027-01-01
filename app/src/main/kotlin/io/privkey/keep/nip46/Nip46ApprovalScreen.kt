package io.privkey.keep.nip46

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import io.privkey.keep.R
import io.privkey.keep.nip55.COLLAPSED_LINES
import io.privkey.keep.nip55.DetailRow
import io.privkey.keep.nip55.EventKind
import io.privkey.keep.nip55.ExpandableText
import io.privkey.keep.nip55.KIND_HTTP_AUTH
import io.privkey.keep.nip55.PermissionDuration
import io.privkey.keep.nip55.isSensitiveKind
import io.privkey.keep.nip55.question
import io.privkey.keep.nip55.sensitiveKindWarning
import io.privkey.keep.nip55.shownContent
import io.privkey.keep.nip55.shownHttp
import io.privkey.keep.nip55.shownLength
import io.privkey.keep.ui.components.ApprovalButtons
import io.privkey.keep.ui.components.ApprovalCaller
import io.privkey.keep.ui.components.ApprovalDurationPicker
import io.privkey.keep.ui.components.ApprovalLayout
import io.privkey.keep.ui.components.ApprovalNotice
import io.privkey.keep.ui.components.KeepCard
import io.privkey.keep.uniffi.formatPubkeyDisplay

/**
 * The HTTP-auth (NIP-98, kind 27235) detail rows for the approval prompt as
 * (label resource id, display value) pairs, or empty when the request carries no
 * HTTP-auth. Gated on presence ([hasHttpAuth]), not field content: the signer core
 * returns a present-but-empty httpAuth for a malformed 27235 (no `u` tag), and both
 * rows must still render with [unspecified] so the missing target is flagged, never
 * silently hidden.
 */
internal fun httpAuthRows(
    hasHttpAuth: Boolean,
    url: String?,
    method: String?,
    unspecified: String
): List<Pair<Int, String>> {
    if (!hasHttpAuth) return emptyList()
    return listOf(
        R.string.connections_nip46_http_url to (url?.takeIf { it.isNotBlank() } ?: unspecified),
        R.string.connections_nip46_http_method to (method?.takeIf { it.isNotBlank() } ?: unspecified)
    )
}

/**
 * The durations to offer for a remote request, or none when the core keeps no answer. It keeps
 * only those about signing, and an HTTP login for ten minutes at most. Keep itself never offers
 * to allow a sensitive kind forever.
 */
internal fun rememberableDurations(method: String, eventKind: Int?): List<PermissionDuration> = when {
    method != "sign_event" -> emptyList()
    eventKind == KIND_HTTP_AUTH -> listOf(
        PermissionDuration.JUST_THIS_TIME,
        PermissionDuration.ONE_MINUTE,
        PermissionDuration.FIVE_MINUTES,
        PermissionDuration.TEN_MINUTES
    )
    eventKind == null || isSensitiveKind(eventKind) -> PermissionDuration.entries - PermissionDuration.FOREVER
    else -> PermissionDuration.entries
}

@Composable
fun Nip46ApprovalScreen(
    appPubkey: String,
    appName: String,
    method: String,
    eventKind: Int?,
    eventContent: String?,
    isConnectRequest: Boolean = false,
    account: String?,
    requestedPermissions: String? = null,
    hasHttpAuth: Boolean = false,
    httpAuthUrl: String? = null,
    httpAuthMethod: String? = null,
    onApprove: (duration: PermissionDuration, onComplete: (success: Boolean) -> Unit) -> Unit,
    onReject: (duration: PermissionDuration) -> Unit
) {
    var isLoading by remember { mutableStateOf(false) }
    var selectedDuration by remember { mutableStateOf(PermissionDuration.JUST_THIS_TIME) }
    val durations = remember(method, eventKind) { rememberableDurations(method, eventKind) }
    val question = when {
        isConnectRequest -> R.string.connections_nostrconnect_title
        else -> mapMethodToNip55RequestType(method)?.question() ?: R.string.approval_question_other
    }

    ApprovalLayout(
        title = stringResource(question),
        caller = ApprovalCaller(
            avatarKey = appPubkey,
            name = remember(appName) { nostrconnectDisplayName(appName) } ?: stringResource(R.string.connections_nostrconnect_unknown_app),
            id = remember(appPubkey) { formatPubkeyDisplay(appPubkey) },
            mono = true,
            copyValue = appPubkey
        ),
        account = account,
        footer = {
            ApprovalButtons(
                rejectLabel = stringResource(R.string.connections_nip46_reject),
                approveLabel = stringResource(if (isConnectRequest) R.string.connections_nip46_authorize else R.string.connections_nip46_approve),
                isLoading = isLoading,
                // A refusal is a decision too, so it lasts as long as was picked. The core keeps none forever.
                onReject = {
                    if (!isLoading) {
                        isLoading = true
                        onReject(if (selectedDuration == PermissionDuration.FOREVER) PermissionDuration.ONE_DAY else selectedDuration)
                    }
                },
                onApprove = {
                    if (!isLoading) {
                        isLoading = true
                        // A connection lasts until it is revoked, as its notice says.
                        onApprove(if (isConnectRequest) PermissionDuration.FOREVER else selectedDuration) { success ->
                            if (!success) isLoading = false
                        }
                    }
                }
            )
        }
    ) {
        if (isConnectRequest) ApprovalNotice(stringResource(R.string.connections_nip46_connect_description))
        RemoteRequestCard(method, eventKind, eventContent, isConnectRequest, requestedPermissions, hasHttpAuth, httpAuthUrl, httpAuthMethod)
        if (durations.isNotEmpty()) {
            ApprovalDurationPicker(R.string.connections_nip46_remember_decision, selectedDuration, durations) { selectedDuration = it }
            if (selectedDuration == PermissionDuration.FOREVER) {
                Text(
                    stringResource(R.string.connections_nip46_rejection_limit),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

/** What the core passes on about a remote request, and in words what it leaves out. */
@Composable
private fun RemoteRequestCard(
    method: String,
    eventKind: Int?,
    eventContent: String?,
    isConnectRequest: Boolean,
    requestedPermissions: String?,
    hasHttpAuth: Boolean,
    httpAuthUrl: String?,
    httpAuthMethod: String?
) {
    val context = LocalContext.current
    KeepCard {
        DetailRow(stringResource(R.string.connections_nip46_method), formatNip46Method(method))

        if (isConnectRequest) {
            val request = remember(requestedPermissions) { connectRequest(requestedPermissions) }
            // All that is granted, in full, so nothing else the app names can push it out of sight.
            val granted = (request?.granted ?: STANDARD_GRANT).map { formatNip46Method(it) }.joinToString("\n")
            Spacer(Modifier.height(12.dp))
            DetailRow(stringResource(R.string.connections_nip46_asks_for), granted, MaterialTheme.typography.bodyMedium)
            if (request == null) {
                Text(
                    stringResource(R.string.connections_nostrconnect_default_permissions),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            request?.words?.let { words ->
                val leftOut = words.length - shownLength(words)
                Spacer(Modifier.height(12.dp))
                ExpandableText(
                    stringResource(R.string.connections_nip46_asked_in_its_words),
                    remember(words) { shownHttp(words) },
                    COLLAPSED_LINES,
                    if (leftOut > 0) pluralStringResource(R.plurals.connections_nip55_content_left_out, leftOut, leftOut) else null
                )
            }
        }

        if (eventKind != null) {
            Spacer(Modifier.height(12.dp))
            DetailRow(stringResource(R.string.connections_nip46_event_kind), EventKind.displayName(context, eventKind))
            sensitiveKindWarning(eventKind)?.let {
                Spacer(Modifier.height(8.dp))
                ApprovalNotice(it, MaterialTheme.colorScheme.errorContainer, MaterialTheme.colorScheme.onErrorContainer)
            }
        }

        // Gate on PRESENCE, not field content: the signer core returns a
        // present-but-empty httpAuth for a malformed kind-27235 so the prompt
        // must flag the missing target ("Unspecified"), never hide it.
        httpAuthRows(hasHttpAuth, httpAuthUrl?.let(::shownHttp), httpAuthMethod?.let(::shownHttp), stringResource(R.string.connections_nip46_http_unspecified))
            .forEach { (labelRes, value) ->
                Spacer(Modifier.height(12.dp))
                ExpandableText(stringResource(labelRes), value, COLLAPSED_LINES)
            }

        val leftOut = when {
            method == "sign_event" -> if (hasHttpAuth) R.string.connections_nip46_preview_http else R.string.connections_nip46_preview
            isConnectRequest -> null
            method.endsWith("_encrypt") || method.endsWith("_decrypt") -> R.string.connections_nip46_not_shown
            else -> null
        }
        if (method == "sign_event" || !eventContent.isNullOrEmpty()) {
            Spacer(Modifier.height(12.dp))
            if (eventContent.isNullOrEmpty()) {
                DetailRow(stringResource(R.string.connections_nip46_content), stringResource(R.string.connections_nip46_content_empty), MaterialTheme.typography.bodyMedium)
            } else {
                ExpandableText(
                    stringResource(R.string.connections_nip46_content),
                    remember(eventContent) { shownContent(eventContent) },
                    COLLAPSED_LINES,
                    leftToRight = false
                )
            }
        }
        if (leftOut != null) {
            Spacer(Modifier.height(8.dp))
            Text(
                stringResource(leftOut),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
