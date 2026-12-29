package io.privkey.keep.storage

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock

class BiometricTimeoutStore(context: Context) {
    companion object {
        private const val PREFS_NAME = "keep_biometric_timeout"
        private const val KEY_TIMEOUT = "biometric_timeout"
        private const val KEY_LOCK_ON_LAUNCH = "biometric_lock_on_launch"

        const val TIMEOUT_EVERY_TIME = 0L
        const val TIMEOUT_1_MINUTE = 60_000L
        const val TIMEOUT_5_MINUTES = 300_000L
        const val TIMEOUT_10_MINUTES = 600_000L

        val TIMEOUT_OPTIONS = longArrayOf(
            TIMEOUT_EVERY_TIME,
            TIMEOUT_1_MINUTE,
            TIMEOUT_5_MINUTES,
            TIMEOUT_10_MINUTES
        )

        fun formatTimeout(timeoutMs: Long): String =
            when (timeoutMs) {
                TIMEOUT_EVERY_TIME -> "Every time"
                TIMEOUT_1_MINUTE -> "1 minute"
                TIMEOUT_5_MINUTES -> "5 minutes"
                TIMEOUT_10_MINUTES -> "10 minutes"
                else -> "Unknown"
            }
    }

    private val prefs: SharedPreferences = run {
        val reset = KeystoreEncryptedPrefs.startResetIfDamaged(context, PREFS_NAME)
        val newPrefs = KeystoreEncryptedPrefs.create(context, PREFS_NAME)
        LegacyPrefsMigration.migrateIfNeeded(context, PREFS_NAME, newPrefs).also {
            // Off by default, so a lock that may have been on is kept on. It applies only
            // where a biometric can open it.
            if (reset && it.edit().putBoolean(KEY_LOCK_ON_LAUNCH, true).commit()) {
                KeystoreEncryptedPrefs.finishReset(context, PREFS_NAME)
            }
        }
    }

    private var lastAuthRealtime: Long = 0L
    private var lastAuthWall: Long = 0L

    @Synchronized
    fun isLockOnLaunchEnabled(): Boolean = prefs.getBoolean(KEY_LOCK_ON_LAUNCH, false)

    @Synchronized
    fun setLockOnLaunch(enabled: Boolean): Boolean =
        prefs.edit().putBoolean(KEY_LOCK_ON_LAUNCH, enabled).commit()

    @Synchronized
    fun getTimeout(): Long = prefs.getLong(KEY_TIMEOUT, TIMEOUT_EVERY_TIME)

    @Synchronized
    fun setTimeout(timeoutMs: Long): Boolean {
        if (timeoutMs !in TIMEOUT_OPTIONS) return false
        return prefs.edit().putLong(KEY_TIMEOUT, timeoutMs).commit()
    }

    @Synchronized
    fun recordAuthentication() {
        lastAuthRealtime = SystemClock.elapsedRealtime()
        lastAuthWall = System.currentTimeMillis()
    }

    @Synchronized
    fun invalidateSession() {
        lastAuthRealtime = 0L
        lastAuthWall = 0L
    }

    @Synchronized
    fun requiresBiometric(): Boolean {
        val timeout = prefs.getLong(KEY_TIMEOUT, TIMEOUT_EVERY_TIME)
        if (timeout == TIMEOUT_EVERY_TIME) return true
        if (lastAuthRealtime == 0L || lastAuthWall == 0L) return true

        val elapsedRealtime = SystemClock.elapsedRealtime() - lastAuthRealtime
        val elapsedWall = System.currentTimeMillis() - lastAuthWall

        if (elapsedRealtime < 0 || elapsedWall < 0) {
            invalidateSession()
            return true
        }

        return elapsedRealtime > timeout || elapsedWall > timeout
    }
}
