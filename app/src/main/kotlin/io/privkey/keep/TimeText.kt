package io.privkey.keep

import android.content.Context
import android.icu.text.DisplayContext
import android.icu.text.RelativeDateTimeFormatter
import android.icu.util.ULocale
import android.text.format.DateUtils
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource

private const val LAST_FOUR_DIGIT_YEAR_SECONDS = 253_402_300_799L

/** A date and time in the phone's own time zone, language and 12 or 24 hour clock. */
internal fun formatDateTime(context: Context, epochSeconds: Long): String = DateUtils.formatDateTime(
    context,
    // A date from another device is not checked, and a huge one would overflow here.
    epochSeconds.coerceIn(0, LAST_FOUR_DIGIT_YEAR_SECONDS) * 1000,
    DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_TIME or DateUtils.FORMAT_SHOW_YEAR or DateUtils.FORMAT_ABBREV_MONTH
)

internal fun formatRelativeTime(context: Context, timestampMs: Long, nowMs: Long = System.currentTimeMillis()): String =
    relative(context, (nowMs - timestampMs).coerceAtLeast(0), timestampMs, RelativeDateTimeFormatter.Direction.LAST)

internal fun formatExpiry(context: Context, timestampMs: Long, nowMs: Long = System.currentTimeMillis()): String =
    relative(context, (timestampMs - nowMs).coerceAtLeast(0), timestampMs, RelativeDateTimeFormatter.Direction.NEXT)

/** [text] with the time left in it, or that there is none. */
@Composable
internal fun expiresText(@StringRes text: Int, timestampMs: Long): String =
    if (timestampMs <= System.currentTimeMillis()) stringResource(R.string.connections_permissions_expired)
    else stringResource(text, formatExpiry(LocalContext.current, timestampMs))

private fun relative(
    context: Context,
    spanMs: Long,
    timestampMs: Long,
    direction: RelativeDateTimeFormatter.Direction
): String {
    val formatter = RelativeDateTimeFormatter.getInstance(
        ULocale.forLocale(context.resources.configuration.locales[0]),
        null,
        RelativeDateTimeFormatter.Style.SHORT,
        DisplayContext.CAPITALIZATION_NONE
    )
    val (unitMs, unit) = when {
        spanMs < DateUtils.SECOND_IN_MILLIS ->
            return formatter.format(RelativeDateTimeFormatter.Direction.PLAIN, RelativeDateTimeFormatter.AbsoluteUnit.NOW)
        spanMs < DateUtils.MINUTE_IN_MILLIS -> DateUtils.SECOND_IN_MILLIS to RelativeDateTimeFormatter.RelativeUnit.SECONDS
        spanMs < DateUtils.HOUR_IN_MILLIS -> DateUtils.MINUTE_IN_MILLIS to RelativeDateTimeFormatter.RelativeUnit.MINUTES
        spanMs < DateUtils.DAY_IN_MILLIS -> DateUtils.HOUR_IN_MILLIS to RelativeDateTimeFormatter.RelativeUnit.HOURS
        spanMs < DateUtils.WEEK_IN_MILLIS -> DateUtils.DAY_IN_MILLIS to RelativeDateTimeFormatter.RelativeUnit.DAYS
        else -> return DateUtils.formatDateTime(context, timestampMs, DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_ABBREV_MONTH)
    }
    return formatter.format((spanMs / unitMs).toDouble(), direction, unit)
}
