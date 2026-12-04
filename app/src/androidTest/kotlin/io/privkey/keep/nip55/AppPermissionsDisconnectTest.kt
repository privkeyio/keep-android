package io.privkey.keep.nip55

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.ui.theme.KeepAndroidTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AppPermissionsDisconnectTest {

    // createComposeRule() is deprecated in favor of the v2 API; the classic rule
    // is intentional here, and the project builds with -Werror.
    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun aClientCannotBeDisconnectedBeforeItsAccountLoads() {
        var state by mutableStateOf(AppState(isNip46Client = true))
        compose.setContent {
            KeepAndroidTheme {
                AppPermissionsListContent(
                    padding = PaddingValues(),
                    packageName = "nip46:${"a".repeat(64)}",
                    appState = state,
                    appSettings = null,
                    expiryDropdownExpanded = false,
                    onExpiryDropdownExpandedChange = {},
                    signPolicyStore = null,
                    permissionStore = PermissionStore(Nip55Database.getInstance(context)),
                    coroutineScope = rememberCoroutineScope(),
                    onAppStateChange = {},
                    onAppSettingsChange = {},
                    onShowRevokeAllDialog = {},
                    onDismiss = {},
                )
            }
        }
        compose.onNodeWithText("Disconnect Client").performScrollTo().assertIsNotEnabled()
        compose.onNodeWithText("Auto-disconnect after").assertDoesNotExist()

        state = state.copy(isLoading = false, nip46Account = "b".repeat(64))
        compose.onNodeWithText("Disconnect Client").performScrollTo().assertIsEnabled()
        compose.onNodeWithText("Auto-disconnect after").assertExists()
    }
}
