package io.privkey.keep.descriptor

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import io.privkey.keep.uniffi.ConnectionStatus
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.privkey.keep.nip55.FrostSignTestSupport
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.ShareMetadataInfo
import io.privkey.keep.uniffi.WalletDescriptorVersionInfo
import io.privkey.keep.uniffi.WalletDescriptorVersions
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.AssumptionViolatedException
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WalletDescriptorVersionsTest {

    @get:Rule
    val compose = createComposeRule()

    private val storage = FrostSignTestSupport.noAuthStorage()
    private var mobile: KeepMobile? = null
    private var planted = false

    @Before
    fun setUp() {
        val m = KeepMobile(storage)
        mobile = m
        if (m.walletDescriptorVersions(GROUP).versions.isNotEmpty()) {
            throw AssumptionViolatedException("the device already holds a descriptor version for the test group")
        }
    }

    @After
    fun tearDown() {
        if (planted) storage.deleteShareByKey(DESCRIPTOR_KEY)
        mobile?.destroy()
    }

    private val core get() = checkNotNull(mobile)

    private fun plant(network: String) {
        val record = JSONObject()
            .put("group_pubkey", GROUP)
            .put("external_descriptor", "tr(versions-test/0/*)")
            .put("internal_descriptor", "tr(versions-test/1/*)")
            .put("network", network)
            .put("created_at", 1_700_000_000)
        planted = true
        storage.storeShareByKey(DESCRIPTOR_KEY, record.toString().toByteArray(), ShareMetadataInfo("descriptor", 0u, 0u, 0u, ByteArray(0), false))
    }

    @Test
    fun aGroupWithNoStoredVersionIsCosignedOnTheLegacyChainOnly() {
        val v = core.walletDescriptorVersions(GROUP)
        assertTrue(v.versions.isEmpty())
        assertNotNull(v.legacyChainIdHex)
        assertNull("no node runs in this test", v.shareChainIdHex)
        assertFalse(v.chainsUnavailable)
    }

    @Test
    fun aVersionThatIsNotABip86WalletIsListedAsNotCosigned() {
        plant("testnet")
        val v = core.walletDescriptorVersions(GROUP)
        assertEquals(1, v.versions.size)
        assertNull(v.versions[0].walletChainIdHex)
        assertTrue(v.versions[0].isLatest)
        assertEquals("testnet", v.versions[0].network)
        assertNotNull(v.legacyChainIdHex)
        assertFalse(v.chainsUnavailable)
    }

    @Test
    fun aVersionOnANetworkThatDoesNotParseLeavesTheChainsUnavailable() {
        plant("not-a-network")
        val v = core.walletDescriptorVersions(GROUP)
        assertTrue(v.chainsUnavailable)
        assertNull(v.legacyChainIdHex)
        assertNull(v.shareChainIdHex)
        assertTrue(v.versions.all { it.walletChainIdHex == null })
    }

    @Test
    fun aMalformedGroupIsRefused() {
        try {
            core.walletDescriptorVersions("zz")
            fail("expected InvalidShare")
        } catch (_: KeepMobileException.InvalidShare) {
        }
    }

    @Test
    fun theSectionListsEachVersionAndTheChainsItCosignsOn() {
        val v = WalletDescriptorVersions(
            versions = listOf(
                WalletDescriptorVersionInfo(1u, "testnet", 1_700_000_000u, false, "aaaaaaaaaaaaaaaa11"),
                WalletDescriptorVersionInfo(2u, "testnet", 1_700_000_100u, true, "bbbbbbbbbbbbbbbb22"),
                WalletDescriptorVersionInfo(3u, "testnet", 1_700_000_200u, false, null),
            ),
            legacyChainIdHex = null,
            shareChainIdHex = "aaaaaaaaaaaaaaaa11",
            chainsUnavailable = false,
        )
        compose.setContent { CosignedChains(Result.success(v), nodeRuns = false) }
        compose.onNodeWithText("Wallet chains this phone co-signs on").assertIsDisplayed()
        compose.onNodeWithText("Version 1", substring = true).assertIsDisplayed()
        compose.onNodeWithText("latest · chain bbbbbbbbbbbbbbbb", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Version 3", substring = true).assertIsDisplayed()
        compose.onNodeWithText("no wallet chain of its own", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Chain stored with this share aaaaaaaaaaaaaaaa").assertIsDisplayed()
    }

    @Test
    fun unavailableChainsShowTheRefusalInsteadOfAList() {
        val v = WalletDescriptorVersions(
            versions = listOf(WalletDescriptorVersionInfo(1u, "not-a-network", 1_700_000_000u, true, null)),
            legacyChainIdHex = null,
            shareChainIdHex = null,
            chainsUnavailable = true,
        )
        compose.setContent { CosignedChains(Result.success(v), nodeRuns = false) }
        compose.onNodeWithText("refuses every derived wallet signing request", substring = true).assertIsDisplayed()
        assertEquals(0, compose.onAllNodesWithText("Version", substring = true).fetchSemanticsNodes().size)
    }

    @Test
    fun aFailedReadSaysSo() {
        compose.setContent { CosignedChains(Result.failure(KeepMobileException.StorageException("x")), nodeRuns = false) }
        compose.onNodeWithText("The stored versions could not be read.", substring = true).assertIsDisplayed()
    }

    @Test
    fun aShareChainNotReadShowsAsUnknownRatherThanAbsent() {
        val v = WalletDescriptorVersions(emptyList(), "cccccccccccccccc33", null, false)
        compose.setContent { CosignedChains(Result.success(v), nodeRuns = false) }
        compose.onNodeWithText("Legacy wallet chain cccccccccccccccc").assertIsDisplayed()
        compose.onNodeWithText("shown here while its node runs", substring = true).assertIsDisplayed()
    }

    @Test
    fun aRunningNodeWithNoShareChainShowsNoPromiseOfOne() {
        val v = WalletDescriptorVersions(emptyList(), "cccccccccccccccc33", null, false)
        compose.setContent { CosignedChains(Result.success(v), nodeRuns = true) }
        compose.onNodeWithText("Legacy wallet chain cccccccccccccccc").assertIsDisplayed()
        assertEquals(0, compose.onAllNodesWithText("shown here while its node runs", substring = true).fetchSemanticsNodes().size)
    }

    @Test
    fun theScreenReadsTheVersionsAgainWhenTheListIsReadAgain() {
        plant("testnet")
        compose.setContent { WalletDescriptorScreen(core, activeGroupPubkey = GROUP, nodeStatus = null, onDismiss = {}) }
        compose.waitUntil(10_000) { compose.onAllNodesWithText("Version 1", substring = true).fetchSemanticsNodes().isNotEmpty() }

        storage.deleteShareByKey(DESCRIPTOR_KEY)
        planted = false
        // A finished session reads the list again, with the groups and the node unchanged.
        DescriptorSessionManager.createCallbacks().onComplete("versions-test", "", "")
        compose.waitUntil(10_000) { compose.onAllNodesWithText("Version 1", substring = true).fetchSemanticsNodes().isEmpty() }
    }

    // The planted record has no index entry, so the active account shows with no descriptor
    // listed, as after a delete that stopped partway.
    @Test
    fun theScreenReadsTheVersionsAgainWhenTheNodeChanges() {
        plant("testnet")
        var status by mutableStateOf<ConnectionStatus?>(null)
        compose.setContent { WalletDescriptorScreen(core, activeGroupPubkey = GROUP, nodeStatus = status, onDismiss = {}) }
        compose.waitUntil(10_000) { compose.onAllNodesWithText("Active account with no descriptor listed").fetchSemanticsNodes().isNotEmpty() }
        compose.waitUntil(10_000) { compose.onAllNodesWithText("Version 1", substring = true).fetchSemanticsNodes().isNotEmpty() }

        storage.deleteShareByKey(DESCRIPTOR_KEY)
        planted = false
        status = ConnectionStatus.Connected
        compose.waitUntil(10_000) { compose.onAllNodesWithText("Version 1", substring = true).fetchSemanticsNodes().isEmpty() }
        assertEquals(1, compose.onAllNodesWithText("Legacy wallet chain", substring = true).fetchSemanticsNodes().size)
    }

    private companion object {
        const val GROUP = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        const val DESCRIPTOR_KEY = "__keep_descriptor_$GROUP"
    }
}
