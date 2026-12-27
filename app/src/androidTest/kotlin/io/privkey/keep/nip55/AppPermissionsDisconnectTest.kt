package io.privkey.keep.nip55

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.storage.SignPolicy
import io.privkey.keep.R
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.Nip55RequestType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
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

    @Test
    fun aPageLeftOpenByAnIncompleteDisconnectShowsWhatIsStillStored() {
        val database = Room.inMemoryDatabaseBuilder(context, Nip55Database::class.java).build()
        val store = PermissionStore(database)
        val pkg = "com.example.disconnect"
        var left = 0
        try {
            runBlocking {
                store.setAppSignPolicyOverride(pkg, SignPolicy.AUTO.ordinal)
                store.grantPermission(pkg, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.FOREVER)
            }
            compose.setContent {
                KeepAndroidTheme {
                    AppPermissionsScreen(
                        packageName = pkg,
                        permissionStore = store,
                        signPolicyStore = null,
                        coroutineScope = CoroutineScope(Dispatchers.Main),
                        onDismiss = { left++ },
                    )
                }
            }
            val noPermissions = context.getString(R.string.connections_app_no_active_permissions)
            compose.waitUntil(5_000) { compose.onAllNodesWithText("Permissions").fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithText("Disconnect App").performScrollTo().performClick()
            compose.onNodeWithText("Disconnect").performClick()

            compose.waitUntil(5_000) { compose.onAllNodesWithText(noPermissions).fetchSemanticsNodes().isNotEmpty() }
            assertEquals(0, left)
        } finally {
            database.close()
        }
    }

    @Test
    fun disconnectLeavesThePageOnlyOnceThePolicyIsCleared() {
        val database = Room.inMemoryDatabaseBuilder(context, Nip55Database::class.java).build()
        val store = PermissionStore(database)
        val pkg = "com.example.disconnect"
        val scope = CoroutineScope(Dispatchers.Main)
        var left = 0
        var kept = 0
        try {
            // With no core store a pinned policy cannot be confirmed cleared.
            runBlocking { store.setAppSignPolicyOverride(pkg, SignPolicy.AUTO.ordinal) }
            compose.setContent {
                KeepAndroidTheme {
                    RevokeAllPermissionsDialog(
                        packageName = pkg,
                        appLabel = null,
                        nip46Account = null,
                        permissionStore = store,
                        signPolicyStore = null,
                        coroutineScope = scope,
                        onDismissDialog = {},
                        onDismissScreen = { left++ },
                        onIncomplete = { kept++ },
                    )
                }
            }
            compose.onNodeWithText("Disconnect").performClick()
            compose.waitUntil(5_000) { kept + left == 1 }
            assertEquals(1, kept)

            runBlocking { store.clearAppSettings(pkg) }
            compose.onNodeWithText("Disconnect").performClick()
            compose.waitUntil(5_000) { kept + left == 2 }
            assertEquals(1, left)
        } finally {
            database.close()
        }
    }
}
