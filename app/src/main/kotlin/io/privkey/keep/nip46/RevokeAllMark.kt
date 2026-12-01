package io.privkey.keep.nip46

import android.content.SharedPreferences

/**
 * The accounts whose next bunker start revokes every remembered grant, set by a client revoke
 * whose core revoke failed. Held in memory as well as in [prefs], so a mark that could not be
 * saved still applies to every start in this process. A start clears its account's mark only
 * if no revoke set it again after the start read it.
 * *
 * A mark saved before the bunker was per account names none, and
 * [BunkerService.applyLegacyMarks] applies it.
 *
 * Ceiling: a power cut can roll back a save that reported success, and the next start then
 * skips its revoke. The core records its own pending revokes first, so this covers only a
 * revoke whose record the core could not save.
 */
internal class RevokeAllMark(private val prefs: SharedPreferences) {
    private val pending = mutableSetOf<String>()
    private val requests = mutableMapOf<String, Int>()

    @Synchronized
    fun set(account: String) {
        val key = account.lowercase()
        requests[key] = (requests[key] ?: 0) + 1
        pending += key
        check(prefs.edit().putStringSet(BunkerService.KEY_REVOKE_ALL_ACCOUNTS, saved() + key).commit()) {
            "could not mark the grants for revocation"
        }
    }

    /** [set] for each of [accounts], in one save. */
    @Synchronized
    fun setAll(accounts: Collection<String>) {
        val keys = accounts.map { it.lowercase() }
        keys.forEach { requests[it] = (requests[it] ?: 0) + 1 }
        pending += keys
        check(prefs.edit().putStringSet(BunkerService.KEY_REVOKE_ALL_ACCOUNTS, saved() + keys).commit()) {
            "could not mark the grants for revocation"
        }
    }

    @Synchronized
    fun isSet(account: String): Boolean {
        val key = account.lowercase()
        return key in pending || key in saved()
    }

    /**
     * A start's revoke: runs [revoke] when [account] is marked and clears its mark once
     * [revoke] returns, which the core does only after saving the emptied grants. A [revoke]
     * that throws keeps the mark. Not under the lock, since [revoke] blocks on the core.
     */
    fun revokeIfSet(account: String, revoke: () -> Unit) {
        val key = account.lowercase()
        val seen = synchronized(this) { requests[key] ?: 0 }
        if (!isSet(key)) return
        revoke()
        synchronized(this) {
            if ((requests[key] ?: 0) != seen) return
            check(
                prefs.edit()
                    .putStringSet(BunkerService.KEY_REVOKE_ALL_ACCOUNTS, saved() - key)
                    .commit()
            ) { "could not clear the revoke-all mark" }
            pending -= key
        }
    }

    private fun saved(): Set<String> = prefs.getStringSet(BunkerService.KEY_REVOKE_ALL_ACCOUNTS, null).orEmpty().toSet()
}
