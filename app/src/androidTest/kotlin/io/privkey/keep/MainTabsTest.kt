package io.privkey.keep

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import androidx.test.espresso.Espresso
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.BunkerStatus
import io.privkey.keep.uniffi.ShareInfo
import io.privkey.keep.uniffi.SignRequest
import io.privkey.keep.uniffi.hexToNpub
import io.privkey.keep.uniffi.truncateStr
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MainTabsTest {

    @get:Rule
    val compose = createComposeRule()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private fun text(id: Int, vararg args: Any) = context.getString(id, *args)

    private fun shown(text: String): Int {
        compose.waitForIdle()
        return compose.onAllNodesWithText(text).fetchSemanticsNodes().size
    }

    private val pubkey = "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"
    private val single = ShareInfo("Main", 1.toUShort(), 1.toUShort(), 1.toUShort(), pubkey)
    private val group = ShareInfo("Family", 2.toUShort(), 2.toUShort(), 3.toUShort(), pubkey)

    private val tapped = mutableListOf<String>()

    private fun home(
        info: () -> ShareInfo?,
        accountCount: Int = 1,
        securityLevel: String = "tee",
        requests: List<SignRequest> = emptyList(),
    ) = compose.setContent {
        KeepAndroidTheme {
            HomeTab(
                unreadableShares = emptyList(),
                shareStoreUnavailable = false,
                retryFailedShares = emptySet(),
                shareStoreRetrying = false,
                onRetryShareStore = {},
                onRemoveUnreadableShare = {},
                setAsideShares = emptyList(),
                shareChangeInFlight = false,
                onRestoreSetAside = {},
                onDiscardSetAside = {},
                hasShare = info() != null,
                shareInfo = info(),
                accountCount = accountCount,
                peers = emptyList(),
                pendingRequests = requests,
                onApproveRequest = { tapped += "approve $it" },
                onRejectRequest = { tapped += "reject $it" },
                isConnected = false,
                isConnecting = false,
                connectionError = null,
                relays = listOf("wss://relay.example.com"),
                relayConfigUnreadable = false,
                securityLevel = securityLevel,
                killSwitchEnabled = false,
                unconfirmedPolicies = emptyList(),
                onOpenApp = {},
                onManualChoice = null,
                onShareDetailsClick = { tapped += "qr" },
                onAccountSwitcherClick = { tapped += "switch" },
                onImport = { tapped += "import" },
                onImportNsec = { tapped += "nsec" },
                onCreateAccount = { tapped += "create" },
                onRecoverMnemonic = { tapped += "words" },
                onCreateGroup = { tapped += "group" },
                onConnect = { tapped += "connect" },
                biometricAvailable = true,
                pinEnabled = false,
                onKillSwitchToggle = { tapped += "kill $it" },
            )
        }
    }

    @Test
    fun onlyAGroupTalksAboutSharesAndOtherDevices() {
        var info by mutableStateOf<ShareInfo?>(single)
        home(info = { info })

        assertEquals(1, shown(truncateStr(requireNotNull(hexToNpub(pubkey)), 12u, 8u)))
        assertEquals(1, shown(text(R.string.account_card_single_key)))
        assertEquals(0, shown(text(R.string.connections_peers_title)))
        // A single key still connects, since paired apps reach it over the relays.
        assertEquals(1, shown(text(R.string.connections_connect_button_connect)))

        info = group
        assertEquals(1, shown(text(R.string.account_card_group_share, 2, 3, 2)))
        assertEquals(0, shown(text(R.string.account_card_single_key)))
        assertEquals(1, shown(text(R.string.connections_peers_title)))
    }

    @Test
    fun theAccountCardLeadsWhereItSays() {
        home(info = { single }, accountCount = 2)

        compose.onNodeWithText(text(R.string.account_card_show_qr)).performScrollTo().performClick()
        compose.onNodeWithText(text(R.string.account_card_switch)).performScrollTo().performClick()
        compose.onNodeWithText(text(R.string.connections_connect_button_connect)).performScrollTo().performClick()
        compose.waitForIdle()
        assertEquals(listOf("qr", "switch", "connect"), tapped)
    }

    @Test
    fun withoutAnActiveAccountTheOthersCanStillBeReached() {
        home(info = { null }, accountCount = 1)
        assertEquals(0, shown(text(R.string.share_cards_no_key_stored)))
        assertEquals(1, shown(text(R.string.keys_section_add)))

        compose.onNodeWithText(text(R.string.account_card_switch)).performScrollTo().performClick()
        listOf(
            R.string.share_cards_create_account, R.string.share_cards_import_seed, R.string.share_cards_import_nsec,
            R.string.share_cards_create_group, R.string.share_cards_import_frost,
        ).forEach { compose.onNodeWithText(text(it)).performScrollTo().performClick() }
        compose.waitForIdle()
        assertEquals(listOf("switch", "create", "words", "nsec", "group", "import"), tapped)
        assertEquals(0, shown(text(R.string.connections_connect_button_connect)))
    }

    @Test
    fun aCosignRequestShowsItsWarningAndDecidesThatRequest() {
        val request = SignRequest(
            id = "r1",
            sessionId = ByteArray(0),
            messageType = "nostr-event",
            typeVerified = false,
            messagePreview = "abcd1234abcd1234",
            fromPeer = 2u,
            timestamp = 0uL,
            metadata = null,
            needsFreshAuth = true,
        )
        home(info = { group }, requests = listOf(request))

        assertEquals(1, shown(text(R.string.cosign_unverifiable_warning)))
        assertEquals(1, shown(request.describe()))
        compose.onNodeWithText(text(R.string.cosign_reject)).performClick()
        compose.onNodeWithText(text(R.string.cosign_approve)).performClick()
        compose.waitForIdle()
        assertEquals(listOf("reject r1", "approve r1"), tapped)
    }

    @Test
    fun weakKeyProtectionIsShownOnHome() {
        home(info = { single }, securityLevel = "software")
        assertEquals(1, shown(text(R.string.settings_security_level_title)))
    }

    @Test
    fun hardwareKeyProtectionIsNotShownOnHome() {
        home(info = { single }, securityLevel = "strongbox")
        assertEquals(0, shown(text(R.string.settings_security_level_title)))
    }

    @Test
    fun theProtectionLevelReadsAsASentence() {
        compose.setContent { KeepAndroidTheme { SecurityLevelRow("unknown") } }
        compose.onNodeWithText(text(R.string.settings_security_level_title)).performClick()
        assertEquals(1, shown(text(R.string.settings_security_description, text(R.string.settings_security_protection_unknown))))
        assertEquals(true, "protected by an unknown" in text(R.string.settings_security_description, text(R.string.settings_security_protection_unknown)))
    }

    @Test
    fun theKillSwitchIsOneSwitchThatSaysWhatItDoes() {
        var on by mutableStateOf(false)
        var allowed by mutableStateOf(true)
        compose.setContent {
            KeepAndroidTheme { KillSwitchCard(enabled = on, onToggle = { on = it }, toggleEnabled = allowed) }
        }

        assertEquals(1, shown(text(R.string.settings_kill_switch_subtitle)))
        compose.onNode(isToggleable()).assertIsOff().performClick()
        compose.onNode(isToggleable()).assertIsOn()
        assertEquals(1, shown(text(R.string.settings_kill_switch_active_subtitle)))

        allowed = false
        assertEquals(1, shown(text(R.string.settings_kill_switch_needs_lock)))
        compose.onNode(isToggleable()).assertIsNotEnabled()
    }

    private fun settings(
        hasShare: () -> Boolean,
        unreadable: Boolean = false,
        held: List<String>? = emptyList(),
        account: () -> String? = { "a" },
        modifier: Modifier = Modifier,
        open: () -> Boolean = { true }
    ) =
        compose.setContent {
            KeepAndroidTheme {
                // As the bottom bar does, which keeps a tab's state while another is open.
                val tabs = rememberSaveableStateHolder()
                if (open()) Box(modifier) {
                    tabs.SaveableStateProvider("settings") {
                        SettingsTab(
                            hasShare = hasShare(),
                            accountKey = account(),
                            relays = listOf("wss://relay.example.com"),
                            profileRelays = emptyList(),
                            relayConfigUnreadable = unreadable,
                            relayHealth = null,
                            certificatePins = emptyList(),
                            heldRelays = held,
                            proxyEnabled = false,
                            proxyPort = 9050,
                            autoStartEnabled = false,
                            foregroundServiceEnabled = false,
                            onAddRelay = {},
                            onRemoveRelay = {},
                            onAddProfileRelay = {},
                            onRemoveProfileRelay = {},
                            onResetRelayConfig = {},
                            onStagePin = { _, _ -> },
                            onRetirePin = { _, _ -> },
                            onTrustNextKey = {},
                            onClearAllPins = {},
                            onProxyActivate = {},
                            onProxyDeactivate = {},
                            onAutoStartToggle = {},
                            onForegroundServiceToggle = {},
                            onSecurityClick = {},
                            onBackupClick = {},
                            onApproverClick = {},
                            onSigningHistoryClick = {},
                            onClearLogsAndActivity = {},
                        )
                    }
                }
            }
        }

    @Test
    fun theNetworkPageOpensAndBackReturnsToSettings() {
        settings(hasShare = { true })

        compose.onNodeWithText(text(R.string.settings_network_hint)).performScrollTo().performClick()
        assertEquals(1, shown(text(R.string.connections_relays_title)))
        assertEquals(1, shown(text(R.string.settings_cert_pins_title)))
        assertEquals(1, shown(text(R.string.settings_tor_title)))

        Espresso.pressBack()
        assertEquals(0, shown(text(R.string.connections_relays_title)))
        assertEquals(1, shown(text(R.string.settings_network_hint)))
    }

    @Test
    fun leavingTheNetworkPageReturnsToTheSamePlaceInTheList() {
        settings(hasShare = { true }, modifier = Modifier.height(300.dp))
        fun top() = compose.onNodeWithText(text(R.string.settings_network_hint)).fetchSemanticsNode().positionInRoot.y

        val unscrolled = top()
        compose.onNodeWithText(text(R.string.settings_network_hint)).performScrollTo()
        val before = top()
        assertTrue("the list did not scroll", before < unscrolled)
        compose.onNodeWithText(text(R.string.settings_network_hint)).performClick()
        assertEquals(1, shown(text(R.string.connections_relays_title)))

        Espresso.pressBack()
        compose.waitForIdle()
        assertEquals(before, top(), 1f)
    }

    @Test
    fun theNetworkPageClosesWithItsAccount() {
        var hasShare by mutableStateOf(true)
        settings(hasShare = { hasShare })
        compose.onNodeWithText(text(R.string.settings_network_hint)).performScrollTo().performClick()
        assertEquals(1, shown(text(R.string.connections_relays_title)))

        hasShare = false
        assertEquals(0, shown(text(R.string.connections_relays_title)))
        assertEquals(1, shown(text(R.string.main_settings_title)))
        assertEquals(0, shown(text(R.string.settings_network_title)))

        // The next account starts at the list, not on a page opened for the last one.
        hasShare = true
        assertEquals(0, shown(text(R.string.connections_relays_title)))
        assertEquals(1, shown(text(R.string.settings_network_title)))
    }

    @Test
    fun theNetworkPageDoesNotReopenForAnotherAccount() {
        var account by mutableStateOf("a")
        var open by mutableStateOf(true)
        settings(hasShare = { true }, account = { account }, open = { open })
        compose.onNodeWithText(text(R.string.settings_network_hint)).performScrollTo().performClick()
        assertEquals(1, shown(text(R.string.connections_relays_title)))

        open = false
        assertEquals(0, shown(text(R.string.connections_relays_title)))
        open = true
        assertEquals("the same account comes back to its page", 1, shown(text(R.string.connections_relays_title)))

        open = false
        compose.waitForIdle()
        account = "b"
        open = true
        assertEquals(0, shown(text(R.string.connections_relays_title)))
        assertEquals(1, shown(text(R.string.settings_network_title)))
    }

    @Test
    fun theNetworkPageOpensWithoutAReadableAccountAndClosesForOne() {
        var account by mutableStateOf<String?>(null)
        settings(hasShare = { true }, account = { account })
        compose.onNodeWithText(text(R.string.settings_network_hint)).performScrollTo().performClick()
        assertEquals(1, shown(text(R.string.connections_relays_title)))

        account = "b"
        assertEquals(0, shown(text(R.string.connections_relays_title)))
    }

    @Test
    fun unreadableRelaysAskForAttentionInSettings() {
        settings(hasShare = { true }, unreadable = true)
        assertEquals(1, shown(text(R.string.settings_network_attention)))
    }

    @Test
    fun aHeldRelayAsksForAttentionInSettings() {
        settings(hasShare = { true }, held = listOf("relay.example.com"))
        assertEquals(1, shown(text(R.string.settings_network_attention)))
    }

    @Test
    fun unreadableHoldsAskForAttentionInSettings() {
        settings(hasShare = { true }, held = null)
        assertEquals(1, shown(text(R.string.settings_network_attention)))
    }

    private fun keys(info: ShareInfo, didBackup: Boolean = true) = compose.setContent {
        KeepAndroidTheme {
            KeysTab(
                hasShare = true,
                shareInfo = info,
                accountCount = 1,
                activeDidBackup = didBackup,
                onAccountSwitcherClick = {},
                onShareDetailsClick = {},
                onExportClick = { tapped += "export" },
                onExportNcryptsecClick = { tapped += "ncryptsec" },
                onViewSeedWords = { tapped += "seed" },
                onImport = {},
                onImportNsec = {},
                onCreateAccount = {},
                onRecoverMnemonic = {},
                onRecoverNsec = { tapped += "recover" },
                onCreateGroup = {},
            )
        }
    }

    @Test
    fun aSingleKeyOffersItsPasswordProtectedExport() {
        keys(single, didBackup = false)
        assertEquals(1, shown(text(R.string.main_backup_prompt_title)))
        assertEquals(1, shown(text(R.string.main_view_seed_words)))
        compose.onNodeWithText(text(R.string.main_export_ncryptsec)).performScrollTo().performClick()
        compose.waitForIdle()
        assertEquals(listOf("ncryptsec"), tapped)
        assertEquals(0, shown(text(R.string.main_recover_nsec_from_shares)))
    }

    @Test
    fun aGroupShareOffersRecoveryInstead() {
        keys(group, didBackup = false)
        // A share has no seed words to back up.
        assertEquals(0, shown(text(R.string.main_backup_prompt_title)))
        assertEquals(0, shown(text(R.string.main_view_seed_words)))
        compose.onNodeWithText(text(R.string.main_recover_nsec_from_shares)).performScrollTo().performClick()
        compose.waitForIdle()
        assertEquals(listOf("recover"), tapped)
        assertEquals(0, shown(text(R.string.main_export_ncryptsec)))
    }

    @Test
    fun everyAppsRowOpensItsOwnScreen() {
        compose.setContent {
            KeepAndroidTheme {
                AppsTab(
                    hasShare = true,
                    bunkerStatus = BunkerStatus.STOPPED,
                    descriptorCount = 0,
                    onConnectedAppsClick = { tapped += "apps" },
                    onSignPolicyClick = { tapped += "policy" },
                    onRelayAuthWhitelistClick = { tapped += "auth" },
                    onPermissionsClick = { tapped += "permissions" },
                    onHistoryClick = { tapped += "history" },
                    onBunkerClick = { tapped += "bunker" },
                    onWalletDescriptorClick = { tapped += "wallet" },
                )
            }
        }
        listOf(
            R.string.connections_connected_apps_title, R.string.connections_bunker_title, R.string.connections_nip55_sign_policy,
            R.string.connections_nip55_permissions, R.string.connections_nip55_relay_auth_whitelist,
            R.string.connections_nip55_history, R.string.connections_wallet_title,
        ).forEach { compose.onNodeWithText(text(it)).performScrollTo().performClick() }
        compose.waitForIdle()
        assertEquals(listOf("apps", "bunker", "policy", "permissions", "auth", "history", "wallet"), tapped)
    }
}
