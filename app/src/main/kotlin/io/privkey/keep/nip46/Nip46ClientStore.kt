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
     * Whether versions that kept a denylist revoked any client, which owes the one-time
     * rotation for revokes made before revokes rotated ([BunkerService.adoptLegacyMarks]).
     * A denylist that does not parse counts as one, so the rotation is not lost with it.
     */
    fun hasEarlierRevokes(context: Context): Boolean {
        val stored = getPrefs(context).getString(KEY_DENYLIST, null) ?: return false
        return runCatching { JSONArray(stored).length() > 0 }.getOrDefault(true)
    }

    /** Clients revoked by versions that kept a denylist. Nothing writes it now. */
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

    @VisibleForTesting
    internal fun setRawDenylistForTest(context: Context, raw: String) {
        getPrefs(context).edit().putString(KEY_DENYLIST, raw).commit()
    }
}
