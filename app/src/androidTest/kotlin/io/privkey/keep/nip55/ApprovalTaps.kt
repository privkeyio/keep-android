package io.privkey.keep.nip55

import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.compose.ui.test.performClick

/** Taps a button that takes no taps for a moment after it appears. */
internal fun ComposeTestRule.tapOnceArmed(label: String) {
    val button = hasText(label) and isEnabled()
    waitUntil(10_000) { onAllNodes(button).fetchSemanticsNodes().isNotEmpty() }
    onNode(button).performClick()
}
