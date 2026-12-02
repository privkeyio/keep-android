package io.privkey.keep.nip46

import io.privkey.keep.uniffi.BunkerConfigInfo
import io.privkey.keep.uniffi.KeepMobile
import io.privkey.keep.uniffi.KeepMobileException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

object BunkerConfigStore {
    private val mutex = Mutex()
    private const val ATTEMPTS = 3

    suspend fun update(mobile: KeepMobile, account: String?, transform: (BunkerConfigInfo) -> BunkerConfigInfo): BunkerConfigInfo =
        mutex.withLock { updateHeld(mobile, account, transform) }

    /**
     * [update] for a caller already inside [withLock]. Changes only the config of [account], the
     * account the caller read it for: once another account is active it throws
     * [KeepMobileException.BunkerConfigChanged] rather than apply the change there. A save the
     * core refuses because the client list changed since the read, as a nostrconnect accept
     * does outside this lock, runs the transform again on a fresh read.
     */
    fun updateHeld(mobile: KeepMobile, account: String?, transform: (BunkerConfigInfo) -> BunkerConfigInfo): BunkerConfigInfo {
        var attempt = 0
        while (true) {
            val current = mobile.getBunkerConfig()
            if (account == null || !current.account.equals(account, ignoreCase = true)) throw KeepMobileException.BunkerConfigChanged()
            val updated = transform(current)
            try {
                mobile.saveBunkerConfig(updated)
                return updated
            } catch (e: KeepMobileException.BunkerConfigChanged) {
                if (++attempt >= ATTEMPTS) throw e
            }
        }
    }

    suspend fun <T> withLock(block: suspend () -> T): T = mutex.withLock { block() }
}
