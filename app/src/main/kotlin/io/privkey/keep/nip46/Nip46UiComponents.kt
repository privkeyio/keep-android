package io.privkey.keep.nip46

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.privkey.keep.R
import io.privkey.keep.uniffi.Nip55RequestType

@Composable
internal fun formatNip46Method(method: String): String = when (method) {
    "connect" -> stringResource(R.string.connections_nip46_method_connect)
    "get_public_key" -> stringResource(R.string.connections_nip46_method_get_public_key)
    "sign_event" -> stringResource(R.string.connections_nip46_method_sign_event)
    "nip44_encrypt" -> stringResource(R.string.connections_nip46_method_nip44_encrypt)
    "nip44_decrypt" -> stringResource(R.string.connections_nip46_method_nip44_decrypt)
    "nip44v3_encrypt" -> stringResource(R.string.connections_nip46_method_nip44_v3_encrypt)
    "nip44v3_decrypt" -> stringResource(R.string.connections_nip46_method_nip44_v3_decrypt)
    "nip04_encrypt" -> stringResource(R.string.connections_nip46_method_nip04_encrypt)
    "nip04_decrypt" -> stringResource(R.string.connections_nip46_method_nip04_decrypt)
    "ping" -> stringResource(R.string.connections_nip46_method_ping)
    else -> method
}

private val GRANTABLE_METHODS = listOf(
    "get_public_key", "sign_event", "nip04_encrypt", "nip04_decrypt",
    "nip44_encrypt", "nip44_decrypt", "nip44v3_encrypt", "nip44v3_decrypt"
)

/** The core's BUNKER_CONNECT_GRANT (keep-mobile nip46.rs), for a request naming nothing. */
internal val STANDARD_GRANT = listOf("get_public_key", "sign_event")

/** What approving a connect request gives, and the app's own [words] when they say anything else. */
internal class ConnectRequest(val granted: List<String>, val words: String?)

/**
 * The core's parse_permission_string (keep-nip46 handler.rs), or null for a request naming
 * nothing. A stopgap until the core passes the grant on, as it does for a pairing link.
 */
internal fun connectRequest(permissions: String?): ConnectRequest? {
    // U+0085 is white space to the core but not to Kotlin.
    val names = permissions.orEmpty().split(',').map { name -> name.trim { it.isWhitespace() || it == '\u0085' } }.filter { it.isNotEmpty() }
    if (names.isEmpty()) return null
    val methods = names.map { if (it.startsWith("sign_event:")) "sign_event" else it }.toSet() + "get_public_key"
    return ConnectRequest(
        granted = GRANTABLE_METHODS.filter { it in methods },
        words = if (GRANTABLE_METHODS.containsAll(names)) null else names.joinToString(", ")
    )
}

internal fun sanitizeDisplayName(name: String): String =
    stripInvisibleAndCap(name).ifBlank { "Unknown App" }

// The core's strip_invisible (keep-nip46 bunker.rs): every control character (Cc, C1 and line
// breaks included), the zero-width and bidi marks, U+2028..U+202E, U+2060..U+206F, the Arabic
// letter mark and the BOM.
private val INVISIBLE = Regex("[\\p{Cc}\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u206F\\u061C\\uFEFF]")

/** [name] as the core cleans and caps a client name, with no fallback when nothing is left. */
internal fun stripInvisibleAndCap(name: String): String =
    name.replace(INVISIBLE, "").takeCodePoints(MAX_DISPLAY_NAME_CODE_POINTS)

// The core's cap on a client name, in code points, so a surrogate pair is never split.
private const val MAX_DISPLAY_NAME_CODE_POINTS = 50

private fun String.takeCodePoints(n: Int): String =
    if (codePointCount(0, length) <= n) this else substring(0, offsetByCodePoints(0, n))

internal fun mapMethodToNip55RequestType(method: String): Nip55RequestType? = when (method) {
    "sign_event" -> Nip55RequestType.SIGN_EVENT
    "nip44_encrypt" -> Nip55RequestType.NIP44_ENCRYPT
    "nip44_decrypt" -> Nip55RequestType.NIP44_DECRYPT
    "nip44v3_encrypt" -> Nip55RequestType.NIP44_V3_ENCRYPT
    "nip44v3_decrypt" -> Nip55RequestType.NIP44_V3_DECRYPT
    "nip04_encrypt" -> Nip55RequestType.NIP04_ENCRYPT
    "nip04_decrypt" -> Nip55RequestType.NIP04_DECRYPT
    "get_public_key" -> Nip55RequestType.GET_PUBLIC_KEY
    else -> null
}
