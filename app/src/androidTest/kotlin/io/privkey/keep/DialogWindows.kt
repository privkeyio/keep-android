package io.privkey.keep

import android.view.View
import android.view.WindowManager
import android.view.inspector.WindowInspector
import androidx.activity.findViewTreeOnBackPressedDispatcherOwner
import androidx.test.platform.app.InstrumentationRegistry

// Espresso's root picker waits for a window with input focus, which the CI emulator does not
// always grant within its timeout, so dialog tests find the dialog's window directly instead.

private fun dialogWindow(): View =
    WindowInspector.getGlobalWindowViews().last {
        (it.layoutParams as? WindowManager.LayoutParams)?.type == WindowManager.LayoutParams.TYPE_APPLICATION
    }

internal fun dialogWindowFlags(): Int {
    var flags = 0
    InstrumentationRegistry.getInstrumentation().runOnMainSync {
        flags = (dialogWindow().layoutParams as WindowManager.LayoutParams).flags
    }
    return flags
}

/** Back as the dialog's window receives it: through its back dispatcher, as a Compose Dialog handles it. */
internal fun pressBackOnDialog() {
    InstrumentationRegistry.getInstrumentation().runOnMainSync {
        checkNotNull(dialogWindow().findViewTreeOnBackPressedDispatcherOwner()) { "dialog has no back dispatcher" }
            .onBackPressedDispatcher.onBackPressed()
    }
}
