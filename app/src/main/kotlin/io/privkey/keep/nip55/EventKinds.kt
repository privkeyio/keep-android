package io.privkey.keep.nip55

import io.privkey.keep.uniffi.isSensitiveKind as rustIsSensitiveKind
import io.privkey.keep.uniffi.sensitiveKindWarning as rustSensitiveKindWarning

fun isSensitiveKind(kind: Int): Boolean =
    if (kind < 0) true else rustIsSensitiveKind(kind.toUInt())

// A NIP-44 v3 kind can be larger than an Int, which turns it negative.
fun sensitiveKindWarning(kind: Int): String? = rustSensitiveKindWarning(kind.toUInt())

/** Every core call throws on text that is not, such as half of a character that takes two. */
internal fun String.isValidUnicode(): Boolean = Charsets.UTF_8.newEncoder().canEncode(this)
