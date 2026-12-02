@file:Suppress("DEPRECATION")

package io.privkey.keep.nip46

import android.content.Context
import android.content.SharedPreferences
import androidx.annotation.VisibleForTesting
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import org.json.JSONArray

object Nip46ClientStore {

    private const val PREFS_NAME = "keep_nip46_clients"
    private const val KEY_CLIENTS = "clients"
    private const val KEY_DENYLIST = "denylist"

    @Volatile
    private var cachedPrefs: SharedPreferences? = null

    private fun getPrefs(context: Context): SharedPreferences {
        return cachedPrefs ?: synchronized(this) {
            cachedPrefs ?: run {
                val masterKey = MasterKey.Builder(context.applicationContext)
                    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                    .build()
                EncryptedSharedPreferences.create(
                    context.applicationContext,
                    PREFS_NAME,
                    masterKey,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                ).also { cachedPrefs = it }
            }
        }
    }

    /**
     * Drops the client names versions before per-account bunker state kept here, device-wide.
     * The core lists each account's clients now.
     */
    fun dropLegacyClients(context: Context) {
        val prefs = getPrefs(context)
        if (prefs.contains(KEY_CLIENTS)) prefs.edit().remove(KEY_CLIENTS).commit()
    }

    /**
     * Clients revoked by versions that kept a denylist. Nothing writes it now: the core
     * replaces the connect secret on revoke. Read only by the one-time rotation for
     * revokes made before that ([BunkerService.rotateOnceForEarlierRevokes]).
     */
    fun getDenylist(context: Context): Set<String> {
        val stored = getPrefs(context).getString(KEY_DENYLIST, null) ?: return emptySet()
        return runCatching {
            val json = JSONArray(stored)
            (0 until json.length()).map { json.getString(it) }.toSet()
        }.getOrDefault(emptySet())
    }

    fun clearDenylist(context: Context) {
        getPrefs(context).edit().remove(KEY_DENYLIST).commit()
    }

    @VisibleForTesting
    internal fun setDenylistForTest(context: Context, pubkeys: Set<String>) {
        getPrefs(context).edit().putString(KEY_DENYLIST, JSONArray(pubkeys.toList()).toString()).commit()
    }
}
