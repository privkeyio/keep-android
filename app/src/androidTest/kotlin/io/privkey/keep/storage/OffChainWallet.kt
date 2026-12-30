package io.privkey.keep.storage

import io.privkey.keep.uniffi.ShareMetadataInfo
import org.json.JSONObject
import java.math.BigInteger
import java.security.MessageDigest

private const val BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

internal fun walletKey(group: String) = "__keep_descriptor_$group"

/** Stores a wallet for [group] on a chain that none of its shares is on. */
internal fun AndroidKeystoreStorage.storeOffChainWallet(group: String) {
    val xpub = groupXpub(group, chaincode = ByteArray(32) { 0x42 })
    val record = JSONObject()
        .put("group_pubkey", group)
        .put("external_descriptor", "tr($xpub/0/*)")
        .put("internal_descriptor", "tr($xpub/1/*)")
        .put("network", "regtest")
        .put("created_at", 1_700_000_000)
    storeShareByKey(walletKey(group), record.toString().toByteArray(), ShareMetadataInfo("descriptor", 0u, 0u, 0u, ByteArray(0), false))
}

private fun groupXpub(group: String, chaincode: ByteArray): String {
    val key = group.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    // The tpub version, then depth, parent fingerprint and child number, all zero for a root key.
    val payload = byteArrayOf(0x04, 0x35, 0x87.toByte(), 0xCF.toByte()) + ByteArray(9) + chaincode + byteArrayOf(2) + key
    var n = BigInteger(1, payload + sha256(sha256(payload)).copyOf(4))
    val out = StringBuilder()
    while (n.signum() > 0) {
        val (q, r) = n.divideAndRemainder(BigInteger.valueOf(58))
        out.append(BASE58[r.toInt()])
        n = q
    }
    return out.reverse().toString()
}

private fun sha256(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data)
