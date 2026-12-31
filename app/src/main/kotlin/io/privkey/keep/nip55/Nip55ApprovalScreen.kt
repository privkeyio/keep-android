package io.privkey.keep.nip55

import androidx.annotation.StringRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import android.graphics.drawable.Drawable
import android.icu.lang.UCharacter
import android.icu.lang.UProperty
import io.privkey.keep.R
import io.privkey.keep.ui.components.AppAvatar
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import io.privkey.keep.ui.components.KeepOutlinedButton
import io.privkey.keep.uniffi.formatEventIdDisplay
import io.privkey.keep.uniffi.formatPubkeyDisplay
import io.privkey.keep.uniffi.isHex64
import io.privkey.keep.uniffi.Nip55DeclaredPermission
import io.privkey.keep.uniffi.Nip55Request
import io.privkey.keep.uniffi.Nip55RequestType
import io.privkey.keep.uniffi.nip55ExtractRelayHost
import io.privkey.keep.uniffi.nip55ParsePermissions
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

internal fun Nip55RequestType.displayName(context: android.content.Context): String = context.getString(
    when (this) {
        Nip55RequestType.GET_PUBLIC_KEY -> R.string.connections_nip55_type_get_public_key
        Nip55RequestType.SIGN_EVENT -> R.string.connections_nip55_type_sign_event
        Nip55RequestType.NIP44_ENCRYPT -> R.string.connections_nip55_type_nip44_encrypt
        Nip55RequestType.NIP44_DECRYPT -> R.string.connections_nip55_type_nip44_decrypt
        Nip55RequestType.NIP44_V3_ENCRYPT -> R.string.connections_nip55_type_nip44_v3_encrypt
        Nip55RequestType.NIP44_V3_DECRYPT -> R.string.connections_nip55_type_nip44_v3_decrypt
        Nip55RequestType.NIP04_ENCRYPT -> R.string.connections_nip55_type_nip04_encrypt
        Nip55RequestType.NIP04_DECRYPT -> R.string.connections_nip55_type_nip04_decrypt
        Nip55RequestType.DECRYPT_ZAP_EVENT -> R.string.connections_nip55_type_decrypt_zap
    }
)

internal fun Nip55RequestType.headerTitle(context: android.content.Context): String = context.getString(
    when (this) {
        Nip55RequestType.GET_PUBLIC_KEY -> R.string.connections_nip55_header_public_key
        Nip55RequestType.SIGN_EVENT -> R.string.connections_nip55_header_signing
        Nip55RequestType.NIP44_ENCRYPT, Nip55RequestType.NIP04_ENCRYPT, Nip55RequestType.NIP44_V3_ENCRYPT -> R.string.connections_nip55_header_encryption
        Nip55RequestType.NIP44_DECRYPT, Nip55RequestType.NIP04_DECRYPT, Nip55RequestType.NIP44_V3_DECRYPT -> R.string.connections_nip55_header_decryption
        Nip55RequestType.DECRYPT_ZAP_EVENT -> R.string.connections_nip55_header_zap_decryption
    }
)

internal fun parseEventKind(content: String): Int? = runCatching {
    val json = JSONObject(content)
    val value = json.opt("kind") ?: return@runCatching null
    when (value) {
        is Int -> value.takeIf { it in 0..65535 }
        is Long -> value.toInt().takeIf { value in 0L..65535L }
        is Number -> {
            val l = value.toLong()
            if (l.toDouble() != value.toDouble()) return@runCatching null
            l.toInt().takeIf { l in 0L..65535L }
        }
        else -> null
    }
}.getOrNull()

internal fun Nip55RequestType.isNip44V3(): Boolean =
    this == Nip55RequestType.NIP44_V3_ENCRYPT || this == Nip55RequestType.NIP44_V3_DECRYPT

internal fun Nip55Request.eventKind(): Int? =
    when (requestType) {
        Nip55RequestType.SIGN_EVENT -> parseEventKind(content)
        Nip55RequestType.NIP44_V3_ENCRYPT, Nip55RequestType.NIP44_V3_DECRYPT -> kind?.toInt()
        else -> null
    }

internal data class EventPreview(
    val kind: Int,
    val content: String,
    val pTags: List<String>,
    val eTags: List<Pair<String, String?>>,
    val tTags: List<String>,
    val recipientPubkey: String?,
    /** How many tags the event has, of which [shownTags] are written out. */
    val tagCount: Int,
    /** Tags as signed, numbered and in JSON, so nothing in one can pass for another. */
    val shownTags: List<String>,
    /** What an HTTP login is for. A verifier may read any one of a repeated tag, so all are kept. */
    val httpUrls: List<String>,
    val httpMethods: List<String>
)

private const val KIND_HTTP_AUTH = 27235
private const val MAX_TAG_VALUE_LENGTH = 1024

// The core signs no event with more tags, or of more than 128 KB. Written out that is at most 6/5
// as long, from isolating one-letter Hebrew values, and the numbering. So every tag of an event
// that can be signed is shown.
private const val MAX_TAGS = 1000
private const val MAX_SHOWN_TAGS = 170_000
private const val MAX_SHOWN_CONTENT = 10_000
private const val COLLAPSED_LINES = 5
private const val COLLAPSED_LENGTH = 2_000

// Longer than any host name with a port.
private const val MAX_RELAY_HOST = 260
private const val BATCH_LINES = 2

// Never half of a character that takes two.
private fun shownLength(content: String, limit: Int = MAX_SHOWN_CONTENT): Int = when {
    content.length <= limit -> content.length
    content[limit - 1].isHighSurrogate() -> limit - 1
    else -> limit
}

private fun sanitizeTTag(value: String): String =
    value.filterNot { it.isISOControl() || it.category == CharCategory.FORMAT || it in '\u2000'..'\u200F' || it in '\u2028'..'\u202F' || it in '\uFFF0'..'\uFFFF' }

// Emoji and several scripts need these, so one is marked only when it follows another.
private const val ZERO_WIDTH_NON_JOINER = 0x200C
private const val ZERO_WIDTH_JOINER = 0x200D
private const val EMOJI_STYLE = 0xFE0F
private val JOINERS = setOf(ZERO_WIDTH_NON_JOINER, ZERO_WIDTH_JOINER, 0xFE0E, EMOJI_STYLE)

/**
 * The start of [content] with every character that is invisible or reorders the text replaced
 * by a visible mark, so nothing being signed is left out unseen.
 */
internal fun shownContent(content: String, limit: Int = MAX_SHOWN_CONTENT): String = buildString {
    var previous = 0
    content.take(shownLength(content, limit)).codePoints().forEach { cp ->
        val hidden = when (cp) {
            '\n'.code, '\t'.code -> false
            in JOINERS -> previous in JOINERS && !(previous == EMOJI_STYLE && cp == ZERO_WIDTH_JOINER)
            else -> Character.isISOControl(cp) ||
                Character.getType(cp).toByte() in setOf(Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR) ||
                UCharacter.hasBinaryProperty(cp, UProperty.DEFAULT_IGNORABLE_CODE_POINT)
        }
        if (hidden) append('\uFFFD') else appendCodePoint(cp)
        previous = cp
    }
}

// A NIP-44 v3 kind can be larger than an Int, which turns it negative.
private fun kindName(context: android.content.Context, kind: Int): String =
    if (kind < 0) context.getString(R.string.event_kind_unknown, kind.toUInt().toLong()) else EventKind.displayName(context, kind)

/** [value] in JSON, which escapes line breaks and quotes, with whatever is still hidden marked. */
private fun shownJson(value: Any?): String {
    // It also escapes every slash, needlessly.
    val json = JSONArray().put(value).toString().removeSurrounding("[", "]").replace("\\/", "/")
    val shown = shownContent(json, MAX_SHOWN_TAGS)
    // Kept apart from its neighbors, which it would otherwise be drawn in reverse order with.
    val rightToLeft = shown.codePoints().anyMatch { Character.getDirectionality(it) in RIGHT_TO_LEFT }
    return if (rightToLeft) "\u2068$shown\u2069" else shown
}

private val RIGHT_TO_LEFT = setOf(
    Character.DIRECTIONALITY_RIGHT_TO_LEFT,
    Character.DIRECTIONALITY_RIGHT_TO_LEFT_ARABIC,
    Character.DIRECTIONALITY_ARABIC_NUMBER
)

/** Tag [number], or null when it is longer than [room]. */
private fun shownTag(number: Int, tag: Any?, room: Int): String? {
    if (tag !is JSONArray) return "$number. ${shownJson(tag)}".takeIf { it.length <= room }
    val line = StringBuilder("$number. [")
    for (i in 0 until tag.length()) {
        if (i > 0) line.append(',')
        line.append(shownJson(tag.opt(i)))
        if (line.length > room) return null
    }
    return line.append(']').toString()
}

/** An address or method as it is. A valid one is plain ASCII, so anything else is written as a code. */
private fun shownHttp(value: String): String = buildString {
    value.take(shownLength(value)).forEach { if (it in ' '..'~' && it != '\\') append(it) else append("\\u%04x".format(Locale.ROOT, it.code)) }
}

private fun relayHost(request: Nip55Request, kind: Int?): String? =
    if (isRelayAuth(request.requestType, kind)) nip55ExtractRelayHost(request.content)?.takeIf { it.length <= MAX_RELAY_HOST } else null

/** The other side of an encryption, or null for a request that does not use one. */
@Composable
private fun Nip55Request.otherParty(): Pair<String, String>? {
    val label = when (requestType) {
        Nip55RequestType.NIP04_ENCRYPT, Nip55RequestType.NIP44_ENCRYPT, Nip55RequestType.NIP44_V3_ENCRYPT ->
            R.string.connections_nip55_recipient_label
        Nip55RequestType.NIP04_DECRYPT, Nip55RequestType.NIP44_DECRYPT, Nip55RequestType.NIP44_V3_DECRYPT ->
            R.string.connections_nip55_conversation_label
        Nip55RequestType.GET_PUBLIC_KEY, Nip55RequestType.SIGN_EVENT, Nip55RequestType.DECRYPT_ZAP_EVENT -> return null
    }
    val key = pubkey.orEmpty()
    // The core also takes a compressed key, which has its parity in front.
    val xOnly = if (key.length == 66 && (key.startsWith("02") || key.startsWith("03"))) key.drop(2) else key
    val value = if (isHex64(xOnly)) formatPubkeyDisplay(xOnly) else stringResource(R.string.connections_nip55_invalid_key)
    return stringResource(label) to value
}

/** The core throws on text that is not valid, which would lose the whole preview. */
private fun isKey(value: String): Boolean = value.length == 64 && value.isValidUnicode() && isHex64(value)

internal fun parseEventPreview(eventJson: String): EventPreview? = runCatching {
    val json = JSONObject(eventJson)
    val kind = json.optInt("kind", -1).takeIf { it in 0..65535 } ?: return@runCatching null
    val tagsArray = json.optJSONArray("tags") ?: JSONArray()

    val pTags = mutableListOf<String>()
    val eTags = mutableListOf<Pair<String, String?>>()
    val tTags = mutableListOf<String>()

    val shownTags = mutableListOf<String>()
    var room = MAX_SHOWN_TAGS
    val httpUrls = mutableListOf<String>()
    val httpMethods = mutableListOf<String>()

    for (i in 0 until minOf(tagsArray.length(), MAX_TAGS)) {
        val line = shownTag(i + 1, tagsArray.opt(i), room) ?: break
        shownTags.add(line)
        room -= line.length
        val tag = tagsArray.optJSONArray(i) ?: continue
        if (kind == KIND_HTTP_AUTH) when (tag.optString(0).lowercase(Locale.ROOT)) {
            "u" -> httpUrls.add(tag.optString(1))
            "method" -> httpMethods.add(tag.optString(1))
        }
        if (tag.length() < 2) continue
        val tagValue = tag.optString(1)
        when (tag.optString(0)) {
            "p" -> if (isKey(tagValue)) pTags.add(tagValue)
            "e" -> if (isKey(tagValue)) {
                val relay = tag.optString(2).take(MAX_TAG_VALUE_LENGTH).takeIf { it.isNotEmpty() && it.isValidUnicode() }
                eTags.add(tagValue to relay)
            }
            "t" -> sanitizeTTag(tagValue.take(MAX_TAG_VALUE_LENGTH)).takeIf { it.isNotEmpty() }?.let { tTags.add(it) }
        }
    }

    EventPreview(
        kind = kind,
        content = json.optString("content", ""),
        pTags = pTags,
        eTags = eTags,
        tTags = tTags,
        recipientPubkey = pTags.firstOrNull(),
        tagCount = tagsArray.length(),
        shownTags = shownTags,
        httpUrls = httpUrls,
        httpMethods = httpMethods
    )
}.getOrNull()

@Composable
fun ApprovalScreen(
    request: Nip55Request,
    callerPackage: String?,
    callerVerified: Boolean,
    showFirstUseWarning: Boolean = false,
    callerSignatureFingerprint: String? = null,
    riskAssessment: RiskAssessment? = null,
    alwaysAsks: Boolean = false,
    onApprove: (PermissionDuration, List<Nip55DeclaredPermission>, RelayAuthScope?) -> Unit,
    onReject: (PermissionDuration, RelayAuthScope?) -> Unit
) {
    val context = LocalContext.current
    // A request can replace another while the screen is open. It starts afresh, so a duration
    // picked for the last one, or its scroll position, does not carry over out of sight.
    key(request, callerPackage) {
        var isLoading by remember { mutableStateOf(false) }
        var selectedDuration by remember { mutableStateOf(PermissionDuration.JUST_THIS_TIME) }
        val eventPreview = remember(request) {
            if (request.requestType == Nip55RequestType.SIGN_EVENT) parseEventPreview(request.content) else null
        }
        val eventKind = remember(request) { request.eventKind() }
        val shownKind = eventPreview?.kind ?: eventKind
        // Kind-22242 (NIP-42) relay auth: let the user scope the grant to this relay or all.
        val relayAuthHost = remember(request) {
            relayHost(request, eventKind)
        }
        // A relay auth whose relay cannot be read has nothing to scope a remembered
        // choice to, so it is only ever answered once.
        val unreadableRelayAuth = isRelayAuth(request.requestType, eventKind) && relayAuthHost == null
        val canRememberChoice = (callerVerified || showFirstUseWarning) && callerPackage != null && !unreadableRelayAuth && !isUnreadableEvent(request.requestType, eventKind)
        var relayScope by remember { mutableStateOf(RelayAuthScope.SPECIFIC) }
        // A client MAY pre-declare a permission bundle alongside get_public_key; the
        // user picks which to grant. Parsing/validation happens in Rust.
        val declaredPermissions = remember(request) {
            if (request.requestType == Nip55RequestType.GET_PUBLIC_KEY) {
                nip55ParsePermissions(request.permissions)
            } else {
                emptyList()
            }
        }
        val permissionChecked = remember(declaredPermissions) {
            mutableStateListOf<Boolean>().apply { repeat(declaredPermissions.size) { add(true) } }
        }
        val bundleHasSensitiveKind = remember(declaredPermissions) {
            declaredPermissions.any { it.kind?.let { k -> isSensitiveKind(k) } == true }
        }
        // Manual still honors a saved allow for the public key, and only for that.
        val approvesOnce = alwaysAsks && request.requestType != Nip55RequestType.GET_PUBLIC_KEY
        ApprovalLayout(
            title = request.requestType.headerTitle(context),
            callerPackage = callerPackage,
            callerVerified = callerVerified,
            showFirstUseWarning = showFirstUseWarning,
            callerSignatureFingerprint = callerSignatureFingerprint,
            riskAssessment = riskAssessment,
            footer = {
                val effectiveDuration = if (canRememberChoice) selectedDuration else PermissionDuration.JUST_THIS_TIME

                ApprovalFooter(
                    approveLabel = stringResource(R.string.connections_nip55_approve),
                    isLoading = isLoading,
                    onReject = {
                        // Idempotency guard: a same-frame second tap (or an approve-then-reject)
                        // landing before the footer recomposes to a spinner must not commit a
                        // second decision. Protects the consent-integrity boundary independent of
                        // recomposition timing.
                        if (!isLoading) {
                            isLoading = true
                            onReject(effectiveDuration, if (relayAuthHost != null) relayScope else null)
                        }
                    },
                    onApprove = {
                        if (!isLoading) {
                            isLoading = true
                            val granted = declaredPermissions.filterIndexed { i, _ -> !alwaysAsks && permissionChecked.getOrElse(i) { false } }
                            onApprove(if (approvesOnce) PermissionDuration.JUST_THIS_TIME else effectiveDuration, granted, if (relayAuthHost != null) relayScope else null)
                        }
                    }
                )
            }
        ) {
            RequestDetailsCard(request, eventPreview, shownKind)

            if (relayAuthHost != null && canRememberChoice) {
                Spacer(modifier = Modifier.height(16.dp))
                RelayAuthScopeCard(relayAuthHost, relayScope) { relayScope = it }
            }

            if (declaredPermissions.isNotEmpty()) {
                Spacer(modifier = Modifier.height(16.dp))
                if (alwaysAsks) {
                    PolicyNote(R.string.connections_nip55_manual_declared)
                } else {
                    PermissionsBundleCard(declaredPermissions, permissionChecked)
                }
            }

            if (canRememberChoice) {
                Spacer(modifier = Modifier.height(16.dp))
                DurationSelector(
                    selectedDuration = selectedDuration,
                    onDurationSelected = { selectedDuration = it },
                    isSensitiveKind = shownKind?.let { isSensitiveKind(it) } == true || (bundleHasSensitiveKind && !alwaysAsks),
                    approvesOnce = approvesOnce
                )
            }
        }
    }
}

/** Text the app wrote, in a box so it cannot pass for what Keep says around it. */
@Composable
private fun AppContentBox(text: String, style: TextStyle, maxLines: Int, onTextLayout: (TextLayoutResult) -> Unit = {}) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.small,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline)
    ) {
        Text(
            text = text,
            modifier = Modifier.clipToBounds().padding(8.dp),
            style = style,
            maxLines = maxLines,
            overflow = TextOverflow.Ellipsis,
            onTextLayout = onTextLayout
        )
    }
}

private val ROOMY_HEIGHT = 480.dp

/**
 * The app asking and the buttons stay on screen, and all between them scrolls. With little
 * height for the text size the icon goes and the title shrinks, so [details] keep some of it.
 */
@Composable
private fun ApprovalLayout(
    title: String,
    callerPackage: String?,
    callerVerified: Boolean,
    showFirstUseWarning: Boolean,
    callerSignatureFingerprint: String?,
    riskAssessment: RiskAssessment?,
    footer: @Composable () -> Unit,
    details: @Composable ColumnScope.() -> Unit
) {
    val callerInfo = rememberCallerInfo(callerPackage)
    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        val roomy = maxHeight >= ROOMY_HEIGHT * LocalDensity.current.fontScale
        val gap = if (roomy) 24.dp else 8.dp
        val maxHeight = maxHeight
        Column(
            modifier = Modifier.fillMaxSize().padding(horizontal = 24.dp, vertical = gap),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            if (roomy) {
                AppAvatar(
                    key = callerPackage ?: "unknown",
                    name = callerInfo.label,
                    drawable = callerInfo.icon,
                    size = 56.dp
                )
                Spacer(modifier = Modifier.height(12.dp))
            }

            Text(
                text = title,
                style = if (roomy) MaterialTheme.typography.headlineMedium else MaterialTheme.typography.titleMedium
            )

            Spacer(modifier = Modifier.height(if (roomy) 8.dp else 0.dp))

            // Whole, but a long name scrolls instead of taking the room of the details.
            Box(Modifier.heightIn(max = maxHeight / 4).verticalScroll(rememberScrollState())) {
                CallerLabel(callerPackage, callerVerified)
            }

            Spacer(modifier = Modifier.height(8.dp))

            val scrollState = rememberScrollState()
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f, fill = false)
                    .verticalScroll(scrollState)
            ) {
                if (showFirstUseWarning) {
                    FirstUseWarning(signatureFingerprint = callerSignatureFingerprint)
                    Spacer(modifier = Modifier.height(8.dp))
                } else if (!callerVerified) {
                    UnverifiedCallerWarning()
                    Spacer(modifier = Modifier.height(8.dp))
                }

                if (riskAssessment != null && riskAssessment.factors.isNotEmpty()) {
                    RiskIndicator(riskAssessment)
                    Spacer(modifier = Modifier.height(8.dp))
                }

                Spacer(modifier = Modifier.height(8.dp))
                details()
            }

            // Shows that there is more below.
            if (scrollState.canScrollForward) HorizontalDivider()
            Spacer(modifier = Modifier.height(gap))
            footer()
        }
    }
}

@Composable
private fun RelayAuthScopeCard(
    relayHost: String,
    selected: RelayAuthScope,
    onSelected: (RelayAuthScope) -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            DetailRow(stringResource(R.string.connections_nip55_relay_auth_label), relayHost)
            Spacer(modifier = Modifier.height(8.dp))
            RelayScopeOption(
                label = stringResource(R.string.connections_nip55_relay_scope_this, relayHost),
                selected = selected == RelayAuthScope.SPECIFIC,
                onClick = { onSelected(RelayAuthScope.SPECIFIC) }
            )
            RelayScopeOption(
                label = stringResource(R.string.connections_nip55_relay_scope_all),
                selected = selected == RelayAuthScope.ALL,
                onClick = { onSelected(RelayAuthScope.ALL) }
            )
        }
    }
}

@Composable
private fun RelayScopeOption(label: String, selected: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(selected = selected, onClick = null)
        Spacer(modifier = Modifier.width(8.dp))
        Text(text = label, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun PermissionsBundleCard(
    declared: List<Nip55DeclaredPermission>,
    checked: MutableList<Boolean>
) {
    val context = LocalContext.current
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = stringResource(R.string.connections_nip55_requested_permissions),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            declared.forEachIndexed { index, perm ->
                val label = perm.requestType.displayName(context) +
                    (perm.kind?.let { " · ${EventKind.displayName(context, it)}" } ?: "")
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .toggleable(
                            value = checked.getOrElse(index) { false },
                            role = Role.Checkbox,
                            onValueChange = { if (index < checked.size) checked[index] = it }
                        ),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(
                        checked = checked.getOrElse(index) { false },
                        onCheckedChange = null
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(text = label, style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
}

@Composable
fun BatchApprovalScreen(
    requests: List<Nip55Request>,
    callerPackage: String?,
    callerVerified: Boolean,
    showFirstUseWarning: Boolean = false,
    callerSignatureFingerprint: String? = null,
    riskAssessment: RiskAssessment? = null,
    alwaysAsks: Boolean = false,
    onApprove: (PermissionDuration) -> Unit,
    onReject: (PermissionDuration) -> Unit
) {
    // Afresh for each batch, as for a single request.
    key(requests, callerPackage) {
        var isLoading by remember { mutableStateOf(false) }
        // A batch offers no relay scope to pick, so no choice about a relay auth is
        // remembered from here.
        val anyAnsweredOnce = remember(requests) {
            requests.any { isRelayAuth(it.requestType, it.eventKind()) || isUnreadableEvent(it.requestType, it.eventKind()) }
        }
        val canRememberChoice = (callerVerified || showFirstUseWarning) && callerPackage != null && !anyAnsweredOnce
        var selectedDuration by remember { mutableStateOf(PermissionDuration.JUST_THIS_TIME) }
        val anySensitive = remember(requests) {
            requests.any { req -> req.eventKind()?.let { isSensitiveKind(it) } == true }
        }
        ApprovalLayout(
            title = stringResource(R.string.connections_nip55_batch_header, requests.size),
            callerPackage = callerPackage,
            callerVerified = callerVerified,
            showFirstUseWarning = showFirstUseWarning,
            callerSignatureFingerprint = callerSignatureFingerprint,
            riskAssessment = riskAssessment,
            footer = {
                val effectiveDuration = if (canRememberChoice) selectedDuration else PermissionDuration.JUST_THIS_TIME

                ApprovalFooter(
                    approveLabel = stringResource(R.string.connections_nip55_batch_approve_all, requests.size),
                    isLoading = isLoading,
                    onReject = {
                        isLoading = true
                        onReject(effectiveDuration)
                    },
                    onApprove = {
                        isLoading = true
                        onApprove(if (alwaysAsks) PermissionDuration.JUST_THIS_TIME else effectiveDuration)
                    }
                )
            }
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    requests.forEachIndexed { index, req ->
                        BatchRequestRow(index + 1, req)
                        if (index < requests.size - 1) HorizontalDivider()
                    }
                }
            }

            if (canRememberChoice) {
                Spacer(modifier = Modifier.height(16.dp))
                DurationSelector(
                    selectedDuration = selectedDuration,
                    onDurationSelected = { selectedDuration = it },
                    isSensitiveKind = anySensitive,
                    approvesOnce = alwaysAsks
                )
            }
        }
    }
}

@Composable
private fun BatchRequestRow(index: Int, request: Nip55Request) {
    val context = LocalContext.current
    val eventPreview = remember(request) {
        if (request.requestType == Nip55RequestType.SIGN_EVENT) parseEventPreview(request.content) else null
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = stringResource(R.string.connections_nip55_batch_event_index, index),
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(text = request.requestType.displayName(context), style = MaterialTheme.typography.bodyLarge)

        (eventPreview?.kind ?: request.eventKind())?.let { kind ->
            Spacer(modifier = Modifier.height(4.dp))
            DetailRow(stringResource(R.string.connections_nip55_event_kind_label), kindName(context, kind))
            sensitiveKindWarning(kind)?.let { warning ->
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = warning,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }

        request.otherParty()?.let { (label, value) ->
            Spacer(modifier = Modifier.height(4.dp))
            DetailRow(label, value, MaterialTheme.typography.bodySmall)
        }

        DecidingDetails(request, eventPreview, BATCH_LINES)
    }
}

private data class CallerInfo(val label: String?, val icon: Drawable?)

@Composable
private fun rememberCallerInfo(callerPackage: String?): CallerInfo {
    val context = LocalContext.current
    var label by remember(callerPackage) { mutableStateOf<String?>(null) }
    var icon by remember(callerPackage) { mutableStateOf<Drawable?>(null) }
    LaunchedEffect(callerPackage) {
        if (callerPackage != null) {
            val resolved = withContext(Dispatchers.IO) {
                runCatching {
                    val pm = context.packageManager
                    val info = pm.getApplicationInfo(callerPackage, 0)
                    pm.getApplicationLabel(info).toString() to pm.getApplicationIcon(info)
                }.getOrNull()
            }
            label = resolved?.first
            icon = resolved?.second
        }
    }
    return CallerInfo(label, icon)
}

@Composable
private fun ApprovalFooter(
    approveLabel: String,
    isLoading: Boolean,
    onReject: () -> Unit,
    onApprove: () -> Unit
) {
    if (isLoading) {
        CircularProgressIndicator()
    } else {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            KeepOutlinedButton(
                onClick = onReject,
                modifier = Modifier.weight(1f)
            ) {
                Text(stringResource(R.string.connections_nip55_reject))
            }
            Button(
                onClick = onApprove,
                modifier = Modifier.weight(1f)
            ) {
                Text(approveLabel)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DurationSelector(
    selectedDuration: PermissionDuration,
    onDurationSelected: (PermissionDuration) -> Unit,
    isSensitiveKind: Boolean = false,
    approvesOnce: Boolean = false
) {
    var expanded by remember { mutableStateOf(false) }
    val availableDurations = if (isSensitiveKind) {
        PermissionDuration.entries.filter { it != PermissionDuration.FOREVER }
    } else {
        PermissionDuration.entries
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = stringResource(
                if (approvesOnce) R.string.connections_nip55_remember_denial else R.string.connections_nip55_remember_choice
            ),
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(4.dp))
        ExposedDropdownMenuBox(
            expanded = expanded,
            onExpandedChange = { expanded = it }
        ) {
            OutlinedTextField(
                value = stringResource(selectedDuration.displayNameRes),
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
                availableDurations.forEach { duration ->
                    DropdownMenuItem(
                        text = { Text(stringResource(duration.displayNameRes)) },
                        onClick = {
                            onDurationSelected(duration)
                            expanded = false
                        }
                    )
                }
            }
        }
        if (approvesOnce) {
            Spacer(modifier = Modifier.height(4.dp))
            PolicyNote(R.string.connections_nip55_manual_once)
        }
    }
}

@Composable
private fun PolicyNote(@StringRes text: Int) {
    Text(
        text = stringResource(text),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}

@Composable
private fun CallerLabel(callerPackage: String?, callerVerified: Boolean) {
    val displayText = if (callerPackage != null) stringResource(R.string.connections_nip55_from_app, callerPackage) else stringResource(R.string.connections_nip55_from_unknown)
    val isTrusted = callerPackage != null && callerVerified
    val textColor = if (isTrusted) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error

    Text(
        text = displayText,
        style = MaterialTheme.typography.bodySmall,
        color = textColor
    )
}

@Composable
private fun UnverifiedCallerWarning() {
    WarningCard(
        text = stringResource(R.string.nip55_unverified_caller_warning),
        containerColor = MaterialTheme.colorScheme.errorContainer,
        contentColor = MaterialTheme.colorScheme.onErrorContainer
    )
}

@Composable
private fun FirstUseWarning(signatureFingerprint: String? = null) {
    val baseText = stringResource(R.string.nip55_first_use_warning)
    val displayText = if (signatureFingerprint != null) {
        val formattedFingerprint = formatFingerprint(signatureFingerprint)
        "$baseText\n\n${stringResource(R.string.nip55_signature_fingerprint, formattedFingerprint)}"
    } else {
        baseText
    }
    WarningCard(
        text = displayText,
        containerColor = MaterialTheme.colorScheme.tertiaryContainer,
        contentColor = MaterialTheme.colorScheme.onTertiaryContainer
    )
}

private fun formatFingerprint(hash: String): String {
    return hash.take(32).chunked(4).joinToString(" ").uppercase()
}

@Composable
private fun WarningCard(
    text: String,
    containerColor: androidx.compose.ui.graphics.Color,
    contentColor: androidx.compose.ui.graphics.Color
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = containerColor)
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(12.dp),
            style = MaterialTheme.typography.bodySmall,
            color = contentColor
        )
    }
}

@Composable
private fun RequestDetailsCard(request: Nip55Request, eventPreview: EventPreview?, kind: Int?) {
    val context = LocalContext.current

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp)) {
            DetailRow(stringResource(R.string.connections_nip55_type_label), request.requestType.displayName(context))

            kind?.let { KindSection(it) }

            request.otherParty()?.let { (label, value) ->
                Spacer(modifier = Modifier.height(12.dp))
                DetailRow(label, value, MaterialTheme.typography.bodyMedium)
            }

            eventPreview?.let { EventTagsSection(it) }

            DecidingDetails(request, eventPreview, COLLAPSED_LINES)
        }
    }
}

@Composable
private fun KindSection(kind: Int) {
    val context = LocalContext.current
    Spacer(modifier = Modifier.height(12.dp))
    DetailRow(stringResource(R.string.connections_nip55_event_kind_label), kindName(context, kind))

    sensitiveKindWarning(kind)?.let { warning ->
        Spacer(modifier = Modifier.height(8.dp))
        Card(
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.errorContainer
            )
        ) {
            Text(
                text = warning,
                modifier = Modifier.padding(8.dp),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer
            )
        }
    }

}

@Composable
private fun EventTagsSection(preview: EventPreview) {
    if (preview.recipientPubkey != null) {
        Spacer(modifier = Modifier.height(12.dp))
        DetailRow(stringResource(R.string.connections_nip55_recipient_label), formatPubkeyDisplay(preview.recipientPubkey), MaterialTheme.typography.bodyMedium)
    }

    val otherPubkeys = preview.pTags.drop(1)
    if (preview.eTags.isNotEmpty() || otherPubkeys.isNotEmpty() || preview.tTags.isNotEmpty()) {
        Spacer(modifier = Modifier.height(12.dp))
        TagsSummarySection(
            eTags = preview.eTags,
            otherPubkeys = otherPubkeys,
            tTags = preview.tTags
        )
    }
}

/**
 * What else the answer covers. Last and in boxes of their own, so what the app wrote cannot
 * pass for the rows above.
 */
@Composable
private fun DecidingDetails(request: Nip55Request, eventPreview: EventPreview?, collapsedLines: Int) {
    val gap = if (collapsedLines == BATCH_LINES) 4.dp else 12.dp

    val eventKind = remember(request) { request.eventKind() }
    if (isRelayAuth(request.requestType, eventKind)) {
        val host = remember(request) { relayHost(request, eventKind) }
        Spacer(modifier = Modifier.height(gap))
        DetailRow(
            stringResource(R.string.connections_nip55_relay_label),
            host ?: stringResource(R.string.connections_nip55_relay_unreadable),
            MaterialTheme.typography.bodyMedium
        )
    }
    if (eventPreview?.kind == KIND_HTTP_AUTH) {
        Spacer(modifier = Modifier.height(gap))
        HttpTarget(stringResource(R.string.connections_nip46_http_url), eventPreview.httpUrls, collapsedLines)
        Spacer(modifier = Modifier.height(gap))
        HttpTarget(stringResource(R.string.connections_nip46_http_method), eventPreview.httpMethods, collapsedLines)
    }
    if (request.requestType.isNip44V3()) {
        val scope = request.scope.orEmpty()
        Spacer(modifier = Modifier.height(gap))
        // Quoted, as a scope of only spaces is not the same as none.
        if (scope.isEmpty()) {
            DetailRow(stringResource(R.string.connections_nip55_scope_label), stringResource(R.string.connections_nip55_scope_none), MaterialTheme.typography.bodyMedium)
        } else {
            ExpandableText(stringResource(R.string.connections_nip55_scope_label), remember(scope) { shownJson(scope) }, collapsedLines)
        }
    }
    if (eventPreview != null && eventPreview.tagCount > 0) {
        val leftOut = eventPreview.tagCount - eventPreview.shownTags.size
        Spacer(modifier = Modifier.height(gap))
        ExpandableText(
            stringResource(R.string.connections_nip55_tags_label, eventPreview.tagCount),
            remember(eventPreview) { eventPreview.shownTags.joinToString("\n") },
            collapsedLines,
            if (leftOut > 0) pluralStringResource(R.plurals.connections_nip55_tags_left_out, leftOut, leftOut) else null
        )
    }
    val content = eventPreview?.content ?: request.content
    if (content.isNotEmpty()) {
        val leftOut = content.length - shownLength(content)
        Spacer(modifier = Modifier.height(gap))
        ExpandableText(
            stringResource(R.string.connections_nip55_content_label),
            remember(content) { shownContent(content) },
            collapsedLines,
            if (leftOut > 0) pluralStringResource(R.plurals.connections_nip55_content_left_out, leftOut, leftOut) else null,
            leftToRight = false
        )
    }
}

/** One box however many there are, so an app cannot fill the screen with them. */
@Composable
private fun HttpTarget(label: String, values: List<String>, collapsedLines: Int) {
    val shown = remember(values) {
        if (values.size == 1) shownHttp(values[0]) else values.withIndex().joinToString("\n") { (i, value) -> "${i + 1}. ${shownHttp(value)}" }
    }
    if (values.all { it.isBlank() }) {
        DetailRow(label, stringResource(R.string.connections_nip46_http_unspecified), MaterialTheme.typography.bodyMedium)
    } else {
        val leftOut = values.sumOf { it.length - shownLength(it) }
        ExpandableText(
            label,
            shown,
            collapsedLines,
            listOfNotNull(
                if (values.size > 1) stringResource(R.string.connections_nip55_http_repeated, values.size) else null,
                if (leftOut > 0) pluralStringResource(R.plurals.connections_nip55_content_left_out, leftOut, leftOut) else null
            ).joinToString("\n").ifEmpty { null }
        )
    }
}

/** What the app wrote, cut to [collapsedLines] until opened. [warning] shows either way. */
@Composable
private fun ExpandableText(label: String, shown: String, collapsedLines: Int, warning: String? = null, leftToRight: Boolean = true) {
    var expanded by remember(shown) { mutableStateOf(false) }
    var overflows by remember(shown) { mutableStateOf(false) }
    // A long text is only laid out in full when asked for.
    val start = remember(shown) { shown.take(shownLength(shown, COLLAPSED_LENGTH)) }
    val style = MaterialTheme.typography.bodyMedium

    Text(
        text = label,
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(modifier = Modifier.height(4.dp))
    AppContentBox(
        if (expanded) shown else start,
        if (leftToRight) style.copy(textDirection = TextDirection.Ltr) else style,
        if (expanded) Int.MAX_VALUE else collapsedLines
    ) {
        // Measured, as line breaks can hide the end of a text of any length.
        if (!expanded) overflows = it.hasVisualOverflow
    }
    if (warning != null) {
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = warning,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.error
        )
    }
    if (overflows || start.length < shown.length) {
        TextButton(
            onClick = { expanded = !expanded },
            contentPadding = PaddingValues(0.dp),
            modifier = Modifier.heightIn(min = 32.dp)
        ) {
            Text(
                text = if (expanded) stringResource(R.string.connections_nip55_show_less) else stringResource(R.string.connections_nip55_show_more),
                style = MaterialTheme.typography.labelMedium
            )
        }
    }
}

@Composable
private fun TagsSummarySection(
    eTags: List<Pair<String, String?>>,
    otherPubkeys: List<String>,
    tTags: List<String>
) {
    Text(
        text = stringResource(R.string.connections_nip55_references),
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(modifier = Modifier.height(4.dp))

    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (eTags.isNotEmpty()) {
            val eventsPreview = eTags.take(2).joinToString(", ") { (id, relay) -> formatEventIdDisplay(id, relay) }
            val suffix = if (eTags.size > 2) stringResource(R.string.connections_nip55_more_suffix, eTags.size - 2) else ""
            TagSummaryRow(stringResource(R.string.connections_nip55_events_label), "$eventsPreview$suffix")
        }

        if (otherPubkeys.isNotEmpty()) {
            val mentionsPreview = otherPubkeys.take(2).joinToString(", ") { formatPubkeyDisplay(it) }
            val suffix = if (otherPubkeys.size > 2) stringResource(R.string.connections_nip55_more_suffix, otherPubkeys.size - 2) else ""
            TagSummaryRow(stringResource(R.string.connections_nip55_mentions_label), "$mentionsPreview$suffix")
        }

        if (tTags.isNotEmpty()) {
            val topicsPreview = tTags.take(3).joinToString(", ") { "#$it" }
            val suffix = if (tTags.size > 3) stringResource(R.string.connections_nip55_more_suffix, tTags.size - 3) else ""
            TagSummaryRow(stringResource(R.string.connections_nip55_topics_label), "$topicsPreview$suffix")
        }
    }
}

@Composable
private fun TagSummaryRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
private fun DetailRow(
    label: String,
    value: String,
    valueStyle: TextStyle = MaterialTheme.typography.bodyLarge
) {
    Text(
        text = label,
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Text(text = value, style = valueStyle)
}

@Composable
private fun RiskIndicator(risk: RiskAssessment) {
    if (risk.requiredAuth == AuthLevel.NONE) return

    val containerColor = when (risk.requiredAuth) {
        AuthLevel.EXPLICIT -> MaterialTheme.colorScheme.errorContainer
        AuthLevel.BIOMETRIC -> MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.7f)
        AuthLevel.PIN -> MaterialTheme.colorScheme.tertiaryContainer
        AuthLevel.NONE -> MaterialTheme.colorScheme.surfaceVariant
    }
    val contentColor = when (risk.requiredAuth) {
        AuthLevel.EXPLICIT, AuthLevel.BIOMETRIC -> MaterialTheme.colorScheme.onErrorContainer
        AuthLevel.PIN, AuthLevel.NONE -> MaterialTheme.colorScheme.onTertiaryContainer
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = containerColor)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = stringResource(R.string.connections_nip55_elevated_auth),
                style = MaterialTheme.typography.labelMedium,
                color = contentColor
            )
            Spacer(modifier = Modifier.height(4.dp))
            risk.factors.forEach { factor ->
                Text(
                    text = "• ${factor.description}",
                    style = MaterialTheme.typography.bodySmall,
                    color = contentColor
                )
            }
        }
    }
}
