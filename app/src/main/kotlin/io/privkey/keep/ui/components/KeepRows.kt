package io.privkey.keep.ui.components

import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchColors
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.privkey.keep.ui.theme.Dimens

private val rowPadding = PaddingValues(horizontal = Dimens.space16, vertical = Dimens.space12)
private val rowMinHeight = 56.dp

/** A main tab: its title on the left, then its content, scrolling together. */
@Composable
fun KeepTabPage(
    title: String,
    leading: @Composable (() -> Unit)? = null,
    scroll: ScrollState = rememberScrollState(),
    content: @Composable ColumnScope.() -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .verticalScroll(scroll)
            .padding(Dimens.space16)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(bottom = Dimens.space16)
        ) {
            if (leading != null) {
                leading()
                Spacer(Modifier.width(Dimens.space12))
            }
            Text(title, style = MaterialTheme.typography.headlineLarge, modifier = Modifier.semantics { heading() })
        }
        content()
    }
}

/** Rows about one topic in one card. Put a [KeepRowDivider] between them. */
@Composable
fun KeepSection(
    title: String?,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    Column(modifier.fillMaxWidth().padding(bottom = Dimens.space24)) {
        if (title != null) {
            Text(
                title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier
                    .padding(start = Dimens.space4, bottom = Dimens.space8)
                    .semantics { heading() }
            )
        }
        KeepCard(contentPadding = PaddingValues(0.dp), content = content)
    }
}

@Composable
fun KeepRowDivider() {
    HorizontalDivider(
        modifier = Modifier.padding(horizontal = Dimens.space16),
        color = MaterialTheme.colorScheme.outlineVariant
    )
}

/** A row that opens something, with an optional short [value] before the chevron. */
@Composable
fun KeepNavRow(
    title: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    subtitleColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    value: String? = null,
    valueColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    titleColor: Color = MaterialTheme.colorScheme.onSurface
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clickable(role = Role.Button, onClick = onClick)
            .heightIn(min = rowMinHeight)
            .padding(rowPadding),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RowText(title, titleColor, subtitle, subtitleColor, Modifier.weight(1f))
        if (value != null) {
            Spacer(Modifier.width(Dimens.space12))
            Text(
                value,
                style = MaterialTheme.typography.bodyMedium,
                color = valueColor,
                textAlign = TextAlign.End,
                modifier = Modifier.widthIn(max = 140.dp)
            )
        }
        Spacer(Modifier.width(Dimens.space8))
        Icon(
            Icons.AutoMirrored.Filled.KeyboardArrowRight,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(20.dp)
        )
    }
}

/** A setting that is on or off. The whole row toggles it, and a screen reader reads it as one switch. */
@Composable
fun KeepSwitchRow(
    title: String,
    checked: Boolean,
    onToggle: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    subtitleColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    enabled: Boolean = true,
    switchColors: SwitchColors = SwitchDefaults.colors()
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .toggleable(value = checked, enabled = enabled, role = Role.Switch, onValueChange = onToggle)
            .heightIn(min = rowMinHeight)
            .padding(rowPadding),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RowText(title, MaterialTheme.colorScheme.onSurface, subtitle, subtitleColor, Modifier.weight(1f))
        Spacer(Modifier.width(Dimens.space12))
        Switch(checked = checked, onCheckedChange = null, enabled = enabled, colors = switchColors)
    }
}

/** A row that shows something and may hold its own control. */
@Composable
fun KeepInfoRow(
    title: String,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    subtitleColor: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    trailing: @Composable (() -> Unit)? = null
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = rowMinHeight)
            .padding(rowPadding),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RowText(title, MaterialTheme.colorScheme.onSurface, subtitle, subtitleColor, Modifier.weight(1f))
        if (trailing != null) {
            Spacer(Modifier.width(Dimens.space12))
            trailing()
        }
    }
}

@Composable
private fun RowText(title: String, titleColor: Color, subtitle: String?, subtitleColor: Color, modifier: Modifier) {
    Column(modifier) {
        Text(title, style = MaterialTheme.typography.titleMedium, color = titleColor)
        if (subtitle != null) {
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = subtitleColor)
        }
    }
}
