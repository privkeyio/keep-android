package io.privkey.keep

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.ui.theme.KeepAndroidTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ConnectCardRelaysTest {

    // createComposeRule() is deprecated in favor of the v2 API; the classic rule
    // is intentional here, and the project builds with -Werror.
    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val addRelaysFirst = context.getString(R.string.connections_connect_add_relays_first)
    private val notConnected = context.getString(R.string.connections_connect_not_connected)
    private val connect = context.getString(R.string.connections_connect_button_connect)

    private fun shown(text: String): Int {
        compose.waitForIdle()
        return compose.onAllNodesWithText(text).fetchSemanticsNodes().size
    }

    @Test
    fun relaysNotYetReadAreNotShownAsMissing() {
        var configured by mutableStateOf<Boolean?>(null)
        compose.setContent {
            KeepAndroidTheme {
                ConnectCard(isConnected = false, isConnecting = false, error = null, relaysConfigured = configured, relayConfigUnreadable = false, onConnect = {})
            }
        }

        assertEquals(0, shown(addRelaysFirst))
        assertEquals(1, shown(notConnected))
        compose.onNodeWithText(connect).assertIsNotEnabled()

        configured = false
        assertEquals(1, shown(addRelaysFirst))
        compose.onNodeWithText(connect).assertIsNotEnabled()

        configured = true
        assertEquals(0, shown(addRelaysFirst))
        assertEquals(1, shown(notConnected))
        compose.onNodeWithText(connect).assertIsEnabled()
    }

    @Test
    fun anUnreadableRecordSaysWhyConnectIsDisabled() {
        val unreadable = context.getString(R.string.connections_connect_relays_unreadable)
        compose.setContent {
            KeepAndroidTheme {
                ConnectCard(isConnected = false, isConnecting = false, error = null, relaysConfigured = null, relayConfigUnreadable = true, onConnect = {})
            }
        }

        assertEquals(1, shown(unreadable))
        assertEquals(0, shown(notConnected))
        compose.onNodeWithText(connect).assertIsNotEnabled()
    }

    @Test
    fun theRelayCardDoesNotSayNoneOrOfferEditsBeforeTheRead() {
        var relays by mutableStateOf<List<String>?>(null)
        val none = context.getString(R.string.connections_relays_none)
        val edit = context.getString(R.string.connections_relays_edit_button)
        compose.setContent {
            KeepAndroidTheme {
                RelaysCard(
                    relays = relays,
                    onAddRelay = {},
                    onRemoveRelay = {},
                    profileRelays = emptyList(),
                    onAddProfileRelay = {},
                    onRemoveProfileRelay = {},
                    relayConfigUnreadable = false,
                    onResetRelayConfig = {},
                    relayHealth = null,
                )
            }
        }

        assertEquals(0, shown(none))
        compose.onNodeWithText(edit).assertIsNotEnabled()

        relays = emptyList()
        assertEquals(1, shown(none))
        compose.onNodeWithText(edit).assertIsEnabled()
    }
}
