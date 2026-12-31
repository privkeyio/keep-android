package io.privkey.keep.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import io.privkey.keep.R

// Monospace family for keys, hashes, and other fixed-width identifiers.
val KeepMono = FontFamily.Monospace

@OptIn(ExperimentalTextApi::class)
private fun instrumentSans(weight: FontWeight) =
    Font(R.font.instrument_sans, weight, variationSettings = FontVariation.Settings(FontVariation.weight(weight.weight)))

// Characters it lacks, such as Japanese, come from the system font.
val KeepSans = FontFamily(
    listOf(FontWeight.Normal, FontWeight.Medium, FontWeight.SemiBold, FontWeight.Bold).map(::instrumentSans)
)

private fun style(weight: FontWeight, size: Int, line: Int, tracking: Double = 0.0) =
    TextStyle(fontFamily = KeepSans, fontWeight = weight, fontSize = size.sp, lineHeight = line.sp, letterSpacing = tracking.em)

// Large text is medium weight and set tight, as on privkey.io.
val KeepTypography = Typography(
    displayLarge = style(FontWeight.Medium, 56, 60, -0.045),
    displayMedium = style(FontWeight.Medium, 44, 48, -0.04),
    displaySmall = style(FontWeight.Medium, 36, 42, -0.035),
    headlineLarge = style(FontWeight.Medium, 32, 38, -0.03),
    headlineMedium = style(FontWeight.Medium, 28, 34, -0.025),
    headlineSmall = style(FontWeight.Medium, 24, 30, -0.025),
    titleLarge = style(FontWeight.Medium, 22, 28, -0.02),
    titleMedium = style(FontWeight.SemiBold, 17, 24, -0.01),
    titleSmall = style(FontWeight.SemiBold, 15, 20),
    bodyLarge = style(FontWeight.Normal, 17, 26),
    bodyMedium = style(FontWeight.Normal, 15, 22),
    bodySmall = style(FontWeight.Normal, 13, 19),
    labelLarge = style(FontWeight.SemiBold, 15, 20),
    labelMedium = style(FontWeight.SemiBold, 13, 18),
    labelSmall = style(FontWeight.SemiBold, 12, 16),
)
