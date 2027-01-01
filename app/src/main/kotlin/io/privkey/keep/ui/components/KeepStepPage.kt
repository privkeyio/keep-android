package io.privkey.keep.ui.components

import android.view.WindowManager
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import io.privkey.keep.ui.theme.Dimens

/** One step of a guided flow. The page scrolls and its [actions] stay in reach at the bottom. */
@Composable
fun KeepStepPage(
    title: String,
    onBack: (() -> Unit)?,
    scroll: ScrollState = rememberScrollState(),
    actions: @Composable ColumnScope.() -> Unit,
    content: @Composable ColumnScope.() -> Unit
) {
    ResizeForKeyboard()
    KeepScreenScaffold(title = title, onBack = onBack) { padding ->
        Column(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .verticalScroll(scroll)
                    .padding(Dimens.space16),
                verticalArrangement = Arrangement.spacedBy(Dimens.space16),
                content = content
            )
            Column(
                modifier = Modifier.fillMaxWidth().padding(Dimens.space16),
                verticalArrangement = Arrangement.spacedBy(Dimens.space8),
                horizontalAlignment = Alignment.CenterHorizontally,
                content = actions
            )
        }
    }
}

/** Without it the keyboard covers the actions. Only here, as other screens do not make room for it. */
@Suppress("DEPRECATION") // Its replacement draws behind the system bars, which the activity does not do.
@Composable
private fun ResizeForKeyboard() {
    val window = LocalActivity.current?.window ?: return
    DisposableEffect(window) {
        val before = window.attributes.softInputMode
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        // setSoftInputMode ignores the unspecified mode, so it could not be put back that way.
        onDispose { window.attributes = window.attributes.apply { softInputMode = before } }
    }
}
