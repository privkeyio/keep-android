package io.privkey.keep.ui.theme

import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.graphics.Color

// The palette of privkey.io: near-black green, one bright green, mint for highlights.
val KeepGreen = Color(0xFF5BEE79)
val KeepMint = Color(0xFFE7F8DD)
val KeepBg = Color(0xFF010806)
val KeepSurface = Color(0xFF06120C)
val KeepSurfaceHigh = Color(0xFF0F2018)
// Menus, dialogs and sheets, which have no border to set them off from the page.
val KeepRaised = Color(0xFF152A1F)
val KeepText = Color(0xFFF1F7F2)
val KeepMuted = Color(0xFF9DB0A5)
val KeepWarn = Color(0xFFF2C14E)
val KeepError = Color(0xFFFF9D94)

// Rule separates rows and frames cards. Field outlines anything pressed or typed in.
val KeepRule = Color(0xFF16261D)
val KeepField = Color(0xFF64786C)

private val GreenContainer = Color(0xFF0D3A22)

val KeepDarkColors = darkColorScheme(
    primary = KeepGreen,
    onPrimary = KeepBg,
    primaryContainer = GreenContainer,
    onPrimaryContainer = KeepMint,
    secondary = KeepMint,
    onSecondary = KeepBg,
    secondaryContainer = GreenContainer,
    onSecondaryContainer = KeepMint,
    tertiary = KeepWarn,
    onTertiary = Color(0xFF1A1402),
    tertiaryContainer = Color(0xFF2B2208),
    onTertiaryContainer = Color(0xFFF7DC9A),
    background = KeepBg,
    onBackground = KeepText,
    surface = KeepSurface,
    onSurface = KeepText,
    // Not the same as the container of a filled card, or Material takes that card's text for a hint.
    surfaceVariant = Color(0xFF13261D),
    onSurfaceVariant = KeepMuted,
    surfaceTint = KeepGreen,
    // Unset, these fall back to Material's own grays.
    surfaceDim = KeepBg,
    surfaceBright = KeepSurfaceHigh,
    surfaceContainerLowest = KeepBg,
    surfaceContainerLow = KeepRaised,
    surfaceContainer = KeepRaised,
    surfaceContainerHigh = KeepRaised,
    surfaceContainerHighest = KeepSurfaceHigh,
    inverseSurface = KeepMint,
    inverseOnSurface = KeepBg,
    inversePrimary = GreenContainer,
    outline = KeepField,
    outlineVariant = KeepRule,
    error = KeepError,
    onError = Color(0xFF2A0907),
    errorContainer = Color(0xFF35120F),
    onErrorContainer = Color(0xFFFFC9C3),
)
