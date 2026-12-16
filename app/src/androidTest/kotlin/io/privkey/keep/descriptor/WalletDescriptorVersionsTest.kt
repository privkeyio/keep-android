package io.privkey.keep.descriptor

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.onAllNodesWithText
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
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WalletDescriptorVersionsTest {

    @get:Rule
    val compose = createComposeRule()

    private val storage = FrostSignTestSupport.noAuthStorage()
    private lateinit var mobile: KeepMobile

    @Before
    fun setUp() {
        mobile = KeepMobile(storage)
        check(mobile.walletDescriptorList().none { it.groupPubkey == GROUP }) { "the device already holds a descriptor for the test group" }
    }

    @After
    fun tearDown() {
        val _ = runCatching { storage.deleteShareByKey(DESCRIPTOR_KEY) }
        mobile.destroy()
    }

    private fun plant(network: String) {
        val record = JSONObject()
            .put("group_pubkey", GROUP)
            .put("external_descriptor", "tr(versions-test/0/*)")
            .put("internal_descriptor", "tr(versions-test/1/*)")
            .put("network", network)
            .put("created_at", 1_700_000_000)
        storage.storeShareByKey(DESCRIPTOR_KEY, record.toString().toByteArray(), ShareMetadataInfo("descriptor", 0u, 0u, 0u, ByteArray(0), false))
    }

    @Test
    fun aGroupWithNoStoredVersionIsCosignedOnTheLegacyChainOnly() {
        val v = mobile.walletDescriptorVersions(GROUP)
        assertTrue(v.versions.isEmpty())
        assertNotNull(v.legacyChainIdHex)
        assertNull("no node runs in this test", v.shareChainIdHex)
        assertFalse(v.chainsUnavailable)
        assertEquals(setOf(v.legacyChainIdHex), cosignedChainIds(v))
    }

    @Test
    fun aVersionThatIsNotABip86WalletIsListedAsNotCosigned() {
        plant("testnet")
        val v = mobile.walletDescriptorVersions(GROUP)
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
        val v = mobile.walletDescriptorVersions(GROUP)
        assertTrue(v.chainsUnavailable)
        assertNull(v.legacyChainIdHex)
        assertTrue(cosignedChainIds(v).isEmpty())
    }

    @Test
    fun aMalformedGroupIsRefused() {
        try {
            mobile.walletDescriptorVersions("zz")
            fail("expected InvalidShare")
        } catch (_: KeepMobileException.InvalidShare) {
        }
    }

    @Test
    fun theSectionListsEachVersionAndTheChainsItCosignsOn() {
        val v = WalletDescriptorVersions(
            versions = listOf(
                WalletDescriptorVersionInfo(1u, "testnet", 1_700_000_000u, false, "aaaaaaaa11"),
                WalletDescriptorVersionInfo(2u, "testnet", 1_700_000_100u, true, "bbbbbbbb22"),
                WalletDescriptorVersionInfo(3u, "testnet", 1_700_000_200u, false, null),
            ),
            legacyChainIdHex = null,
            shareChainIdHex = "aaaaaaaa11",
            chainsUnavailable = false,
        )
        compose.setContent { CosignedChains(Result.success(v)) }
        compose.onNodeWithText("This phone co-signs on 2 wallet chains").assertIsDisplayed()
        compose.onNodeWithText("Version 1", substring = true).assertIsDisplayed()
        compose.onNodeWithText("latest · chain bbbbbbbb", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Version 3", substring = true).assertIsDisplayed()
        compose.onNodeWithText("not co-signed", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Chain stored with this share aaaaaaaa").assertIsDisplayed()
    }

    @Test
    fun unavailableChainsShowTheRefusalInsteadOfAList() {
        val v = WalletDescriptorVersions(
            versions = listOf(WalletDescriptorVersionInfo(1u, "not-a-network", 1_700_000_000u, true, null)),
            legacyChainIdHex = null,
            shareChainIdHex = null,
            chainsUnavailable = true,
        )
        compose.setContent { CosignedChains(Result.success(v)) }
        compose.onNodeWithText("refuses every wallet signing request", substring = true).assertIsDisplayed()
        assertEquals(0, compose.onAllNodesWithText("Version", substring = true).fetchSemanticsNodes().size)
    }

    @Test
    fun aFailedReadSaysSo() {
        compose.setContent { CosignedChains(Result.failure(KeepMobileException.StorageException("x"))) }
        compose.onNodeWithText("The stored versions could not be read.").assertIsDisplayed()
    }

    private companion object {
        const val GROUP = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        const val DESCRIPTOR_KEY = "__keep_descriptor_$GROUP"
    }
}
