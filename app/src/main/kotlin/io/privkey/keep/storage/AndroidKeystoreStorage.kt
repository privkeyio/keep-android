package io.privkey.keep.storage

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import android.util.Log
import androidx.annotation.VisibleForTesting
import io.privkey.keep.BuildConfig
import io.privkey.keep.uniffi.KeepMobileException
import io.privkey.keep.uniffi.SecureStorage
import io.privkey.keep.uniffi.ShareProbe
import io.privkey.keep.uniffi.ShareRegistryRead
import io.privkey.keep.uniffi.ShareMetadataInfo
import io.privkey.keep.uniffi.StorageRead
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.InvalidAlgorithmParameterException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.ProviderException
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

class AndroidKeystoreStorage(
    private val context: Context,
    private val requireUserAuth: Boolean = true,
    // Test seam: the StrongBox use-time probe for auth-gated keys. Injected via the
    // constructor so an instrumented test can force it to fail and assert the
    // downgrade-to-TEE path, which cannot otherwise be provoked on hardware whose
    // StrongBox works. Immutable after construction so no app-module code can switch
    // the downgrade off at runtime. Null selects the production probe
    // (canEncryptWithStrongBoxProbe); a member-function default can't be expressed
    // inline because it captures an as-yet-uninitialized instance.
    @get:VisibleForTesting
    internal val strongBoxUseTimeProbe: (() -> Boolean)? = null,
    // Test seam: the Keystore alias backing the legacy single-share AES key.
    // Production always uses KEYSTORE_ALIAS ("keep_frost_share"); an instrumented
    // test overrides it so its no-auth storage never contends with the app's
    // auth-gated storage over the one shared alias, whose auth requirement is
    // fixed by whichever caller creates it first (keep-android-dcq).
    // FrostSignTestSupport.noAuthStorage() keeps the production alias on purpose; see there.
    @get:VisibleForTesting
    internal val keystoreAlias: String = KEYSTORE_ALIAS,
    // Test seam: suffix appended to every SharedPreferences namespace (legacy
    // single-share prefs, per-share prefs, and the multi-share registry), and to the
    // approver state file and its wrapping key alias. Empty in production; an
    // instrumented test sets it so its storeShare/deleteShare write and clear an
    // isolated sandbox instead of the app's real share data.
    @get:VisibleForTesting
    internal val prefsSuffix: String = "",
    // Test seam: syncs the shared_prefs directory after every commit to this class's prefs,
    // so an instrumented test can observe the call and make it fail.
    @get:VisibleForTesting
    internal val syncPrefsDirectory: (File) -> Unit = ::fsyncDir
) : SecureStorage {

    companion object {
        private const val TAG = "AndroidKeystoreStorage"
        private const val KEYSTORE_ALIAS = "keep_frost_share"
        private const val KEYSTORE_PREFIX = "keep_frost_"
        private const val PREFS_NAME = "keep_secure_prefs"
        private const val PREFS_PREFIX = "keep_share_"
        private const val MULTI_PREFS_NAME = "keep_multi_share_prefs"
        private const val KEY_SHARE_DATA = "share_data"
        private const val KEY_SHARE_IV = "share_iv"
        private const val KEY_SHARE_NAME = "share_name"
        private const val KEY_SHARE_INDEX = "share_index"
        private const val KEY_SHARE_THRESHOLD = "share_threshold"
        private const val KEY_SHARE_TOTAL = "share_total"
        private const val KEY_SHARE_GROUP_PUBKEY = "share_group_pubkey"
        // Non-authoritative UI cache. The Rust-side metadata via keepMobile.getActiveShareMetadata()
        // is the source of truth; this pref exists for fast reads and must not gate sensitive UI.
        private const val KEY_SHARE_DID_BACKUP = "share_did_backup"
        private const val KEY_ACTIVE_SHARE = "active_share_key"
        private const val KEY_ALL_SHARE_KEYS = "all_share_keys"
        // Shares set aside by quarantineShareByKey: moved out of KEY_ALL_SHARE_KEYS in
        // the same commit, with their files and Keystore aliases left in place.
        private const val KEY_QUARANTINED_SHARE_KEYS = "quarantined_share_keys"
        private const val PENDING_CIPHER_TIMEOUT_MS = 60_000L
        private const val METADATA_KEY_ALIAS = "keep_metadata"
        private const val METADATA_KEY_PREFIX = "__keep_"
        const val APPROVER_STATE_KEY = "__keep_approver"
        private const val APPROVER_STATE_FILE = "approver_state"
        private const val APPROVER_WRAP_ALIAS = "keep_approver_wrap"

        // Pending-DKG secret: its own auth-gated (requireUserAuth) alias, distinct
        // from the non-auth metadata namespace above and from the per-share AES
        // path. It is an RSA keypair so the completed-ceremony stash can be written
        // headlessly (public-key encrypt needs no auth) yet read only behind a
        // biometric (private-key decrypt is auth-gated), keeping the ephemeral
        // ceremony passphrase inside it non-app-uid-readable at rest (keep-6ik).
        private const val DKG_SECRET_STORAGE_KEY = "__keep_dkg_secret_v1"
        private const val DKG_SECRET_ALIAS = "keep_dkg_secret"
        private const val DKG_SECRET_PREFS = "keep_dkg_secret_prefs"
        private const val KEY_DKG_WRAPPED = "dkg_wrapped_key"
        private const val KEY_DKG_IV = "dkg_iv"
        private const val KEY_DKG_DATA = "dkg_data"
        // The pending-DKG marker ("__keep_dkg_pending_v1") used to be named here
        // as the one record exempt from the wipe on a decrypt failure, because
        // losing it loses the only record that recovery is owed (INVARIANTS #1).
        // No read wipes anything now, so every record has that protection and the
        // exemption has nothing left to say.
        private const val RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"

        // Process-wide, not per instance: aliases such as METADATA_KEY_ALIAS and
        // KEYSTORE_ALIAS are shared by every instance in the process. Two that each found
        // one absent would each generate it, the second replacing the first and leaving
        // data sealed under the first undecryptable (#638). The StrongBox path widens the
        // window, as it generates, probes, and may delete and generate again.
        private val keyCreationLock = Any()
    }

    /** The operation a pending [Cipher] is for, so it is consumed by the matching callback. */
    enum class CipherRole { ENCRYPT, DECRYPT }

    private data class PendingCipherData(
        val cipher: Cipher,
        val role: CipherRole?,
        val shareKey: String?,
        val creatingThreadId: Long,
        val createdAtMs: Long,
        val timeoutMs: Long,
        val onConsumed: (() -> Unit)?
    )
    private val pendingCiphers = ConcurrentHashMap<String, ArrayDeque<PendingCipherData>>()

    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply {
        load(null)
    }

    private fun createEncryptedPrefs(name: String): ReadablePrefs =
        KeystoreEncryptedPrefs.create(context, name, syncPrefsDirectory)

    private val prefs: ReadablePrefs by lazy { createEncryptedPrefs("$PREFS_NAME$prefsSuffix") }

    private val multiSharePrefs: ReadablePrefs by lazy { createEncryptedPrefs("$MULTI_PREFS_NAME$prefsSuffix") }

    private fun isMetadataKey(key: String): Boolean = key.startsWith(METADATA_KEY_PREFIX)

    private val approverState: ApproverStateFile by lazy {
        val alias = "$APPROVER_WRAP_ALIAS$prefsSuffix"
        ApproverStateFile(
            File(context.noBackupFilesDir, "$APPROVER_STATE_FILE$prefsSuffix"),
            wrappingKey = { synchronized(keyCreationLock) { keyStore.getKey(alias, null) as? SecretKey } },
            createWrappingKey = { getOrCreateKeyWithAlias(alias, requireUserAuth = false) },
            // The state is already gone, and a store reuses a key left behind, so a
            // failed delete here must not fail the removal.
            deleteWrappingKey = {
                runCatching { if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias) }
                    .onFailure { Log.e(TAG, "Approver wrapping key not deleted: ${it::class.simpleName}") }
            },
        )
    }

    internal fun lastApproverLoad(): ApproverStateFile.LoadResult? = approverState.lastLoad

    @Synchronized
    private fun getOrCreateMetadataKey(): SecretKey =
        getOrCreateKeyWithAlias(METADATA_KEY_ALIAS, requireUserAuth = false)

    @Synchronized
    private fun storeMetadata(key: String, data: ByteArray, metadata: ShareMetadataInfo) {
        val cipher = initCipherForEncryption(getOrCreateMetadataKey())
        writeShareToPrefs(getSharePrefs(key), encryptWithCipher(cipher, data), cipher.iv, metadata)
    }

    @Synchronized
    private fun loadMetadata(key: String): ByteArray {
        val sharePrefs = getSharePrefs(key)
        // Read through [PrefRead] rather than getString, which resolves an
        // unreadable value to the caller default and so would report a blob that
        // is present but will not decrypt as a positive absence. The core maps
        // StorageNotFound to a permissive default for several of these records,
        // so that answer disengages the co-signing kill switch, empties the
        // descriptor index before a rewrite that drops what it could not see,
        // and resets the velocity counters, each of which is written to fail
        // closed on a fault.
        val data = sharePrefs.readString(KEY_SHARE_DATA)
        val iv = sharePrefs.readString(KEY_SHARE_IV)
        when (metadataRead(data, iv)) {
            MetadataRead.NotStored -> throw KeepMobileException.StorageNotFound()
            MetadataRead.Faulted -> throw KeepMobileException.StorageException(
                "metadata at $key is stored but unreadable"
            )
            MetadataRead.Stored -> Unit
        }
        check(data is PrefRead.Found && iv is PrefRead.Found) { "Stored means both entries read" }
        return try {
            val cipher = initCipherForDecryption(getOrCreateMetadataKey(), iv.value)
            decryptWithCipher(cipher, data.value)
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) Log.e(TAG, "Metadata key recovery: ${e::class.simpleName}", e)
            // Nothing is wiped here. A decrypt failure can be a transient
            // Keystore fault and this is the only copy, which is why the registry
            // read in KeystoreEncryptedPrefs preserves an unreadable copy too.
            // The wipe this replaces was justified by "other metadata is
            // reconstructible", which does not hold across the
            // METADATA_KEY_PREFIX space: for the kill switch, the sign policy,
            // the velocity counters, the certificate pins and the proxy config it
            // replaced a readable record with the absence the core reads as no
            // restriction, and the descriptor index and share records cannot be
            // rebuilt at all.
            //
            // The cost is real and is the trade: a record that is permanently
            // corrupt fails every read instead of clearing itself. Most records
            // still have a way back, which is why that is acceptable. The
            // pending-DKG stash, the one the removed exemption existed for, is
            // cleared from the UI through discard_pending_dkg_share, which
            // reaches deleteShareByKey's metadata branch. The settings records
            // heal on their next write, because persist_kill_switch and its
            // siblings write without reading first. What has no way back is the
            // descriptor index and the per-descriptor, health and relay records,
            // whose writers read before writing and so refuse once the read
            // faults. Surfacing a fault the operator can act on still beats
            // silently reverting a security control to its permissive default,
            // but for those records the recovery path is owed.
            throw KeepMobileException.StorageException("metadata at $key could not be decrypted")
        }
    }

    /**
     * Resolves a [SecureStorage] read that uniffi generates without an error type.
     *
     * `hasShare`, `getShareMetadata`, `listAllShares` and `getActiveShareKey` are
     * infallible across the FFI, so a throw from one of them is an unexpected-callback
     * error rather than something the core can handle, and the core panics on it. The
     * reads are not fault-free: resolving a key name goes through the file's HMAC key,
     * whose own decrypt is unguarded, so a Keystore alias that no longer matches the
     * stored ciphertext raises out of `contains` and every typed getter.
     *
     * [onFault] is per caller and is chosen for what cannot destroy anything, not for
     * what looks like a neutral default. The fallible methods raise instead, through
     * [fallibleStorage], which gives the core a declared error to act on.
     *
     * The catch is deliberately `Exception` rather than `Throwable`, to mirror the
     * uniffi wrapper: an `Error` was never converted into a callback error there
     * either, so widening this would only start swallowing failures that have nothing
     * to do with a storage fault.
     */
    private fun <T> infallibleRead(what: String, onFault: T, read: () -> T): T =
        try {
            read()
        } catch (e: Exception) {
            // Ungated, unlike most logging in this file: this fault changes the answer
            // of a read whose caller cannot be told it failed, so a release build going
            // quiet here leaves nothing at all to go on. The class name is the whole
            // diagnostic, so the throwable is left out rather than logged.
            Log.e(TAG, "$what could not be completed: ${e::class.simpleName}")
            onFault
        }

    /**
     * Resolves a [SecureStorage] method that uniffi generates *with* an error type.
     *
     * uniffi lowers only the declared error: `uniffiTraitInterfaceCallWithError` sends
     * a [KeepMobileException] across as a call error and anything else as an
     * unexpected-callback error carrying a stack-trace string. Unlike the infallible
     * methods that does not panic, because the core converts it through its own
     * `From<UnexpectedUniFFICallbackError>`; it arrives as a generic error naming no
     * fault the core can act on, where a [KeepMobileException.StorageException] is a
     * storage failure it already handles. The faults here are raw crypto and argument
     * exceptions, so they are translated. The declared exception is rethrown untouched.
     */
    private fun <T> fallibleStorage(what: String, block: () -> T): T =
        try {
            block()
        } catch (e: KeepMobileException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, "$what could not be completed: ${e::class.simpleName}")
            throw KeepMobileException.StorageException("$what failed: ${e::class.simpleName}")
        }

    private fun isDkgSecretKey(key: String): Boolean = key == DKG_SECRET_STORAGE_KEY

    private fun sanitizeKey(key: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(key.toByteArray(Charsets.UTF_8))
        return hash.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    }

    private fun getLegacyKeystoreAlias(key: String): String {
        val legacySanitized = key.map { c ->
            if (c.isLetterOrDigit() || c == '_' || c == '.' || c == '-') c else '_'
        }.joinToString("")
        return "$KEYSTORE_PREFIX$legacySanitized"
    }

    private fun getSharePrefs(key: String): ReadablePrefs = createEncryptedPrefs(sharePrefsNameFor(key))

    private fun getKeystoreAlias(key: String): String = "$KEYSTORE_PREFIX${sanitizeKey(key)}"

    @Synchronized
    private fun getOrCreateKey(): SecretKey = getOrCreateKeyWithAlias(keystoreAlias, requireUserAuth)

    private fun isStrongBoxAvailable(): Boolean = runCatching {
        context.packageManager.hasSystemFeature("android.hardware.strongbox_keystore")
    }.getOrDefault(false)

    /**
     * How the active account's key is protected, "none" while there is no account, or
     * "unknown" when a fault or a missing key leaves it unproven.
     */
    fun getSecurityLevel(): String {
        val active = getActiveShareKey()
        if (active == null && readActiveShareKey() == StorageRead.Unavailable) return "unknown"
        val aliases = active?.let(::shareKeyAliases) ?: listOf(keystoreAlias)
        val keyInfo = runCatching {
            // getKey throws on a Keystore fault, where containsAlias would report no key.
            val key = aliases.firstNotNullOfOrNull { keyStore.getKey(it, null) }
                ?: return if (active == null) "none" else "unknown"
            val factory = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            factory.getKeySpec(key as SecretKey, KeyInfo::class.java) as KeyInfo
        }.getOrNull() ?: return "unknown"
        return when (keyInfo.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
            else -> "unknown"
        }
    }

    fun getCipherForEncryption(): Cipher = initCipherForEncryption(getOrCreateKey())

    // The active registry share first: the core signs with it, and a legacy slot kept
    // beside another share of its group must not hand the core the legacy key and iv.
    // The core reads the legacy slot only when the registry is empty.
    fun getCipherForDecryption(): Cipher? {
        getActiveShareKey()?.let { return getCipherForShareDecryption(it) }

        val legacyIv = prefs.getString(KEY_SHARE_IV, null)
        val legacyData = prefs.getString(KEY_SHARE_DATA, null)
        if (legacyIv != null && legacyData != null) {
            return initCipherForDecryption(getOrCreateKey(), legacyIv)
        }
        return null
    }

    // Encryption and decryption are separate entry points on purpose, rather than
    // one function taking a mode and a nullable IV. Under AES-GCM, reusing an IV
    // with one key destroys both confidentiality and authenticity.
    //
    // For these particular keys the platform is expected to catch it: Keystore
    // keys are generated with randomized encryption required by default, which
    // rejects a caller-supplied IV at init time. That is a runtime backstop from
    // another component, it does not hold for a key that is not Keystore-backed,
    // and it is not what a reader of this call site can see. Every caller
    // happened to pass null on the encrypt path; nothing stopped one from
    // passing an IV. Splitting the functions makes it a compile error here, and
    // leaves the provider to draw a fresh IV.
    private fun initCipherForEncryption(key: SecretKey): Cipher = runCatching {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher
    }.getOrElse { e -> throw cipherInitFailure(e, "encryption") }

    private fun initCipherForDecryption(key: SecretKey, ivBase64: String): Cipher = runCatching {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Base64.decode(ivBase64, Base64.NO_WRAP)))
        cipher
    }.getOrElse { e -> throw cipherInitFailure(e, "decryption") }

    private fun cipherInitFailure(e: Throwable, operation: String): KeepMobileException {
        if (e is KeyPermanentlyInvalidatedException) {
            return KeepMobileException.StorageException("Biometric enrollment changed - please re-import your share")
        }
        return KeepMobileException.StorageException("Failed to initialize cipher for $operation")
    }

    private fun encryptWithCipher(cipher: Cipher, data: ByteArray): ByteArray = runCatching {
        cipher.doFinal(data)
    }.getOrElse { e ->
        if (BuildConfig.DEBUG) Log.e(TAG, "Encryption failed: ${e::class.simpleName}: ${e.message}", e)
        throw KeepMobileException.StorageException("Failed to encrypt share")
    }

    private fun decryptWithCipher(cipher: Cipher, encryptedBase64: String): ByteArray = runCatching {
        cipher.doFinal(Base64.decode(encryptedBase64, Base64.NO_WRAP))
    }.getOrElse { e ->
        if (BuildConfig.DEBUG) Log.e(TAG, "Decryption failed: ${e::class.simpleName}: ${e.message}", e)
        throw KeepMobileException.StorageException("Failed to decrypt share")
    }

    fun storeShareWithCipher(cipher: Cipher, data: ByteArray, metadata: ShareMetadataInfo) {
        saveShareData(encryptWithCipher(cipher, data), cipher.iv, metadata)
    }

    fun loadShareWithCipher(cipher: Cipher): ByteArray {
        val legacyIv = prefs.getString(KEY_SHARE_IV, null)
        val legacyData = prefs.getString(KEY_SHARE_DATA, null)
        val encryptedData = if (legacyIv != null && legacyData != null) {
            legacyData
        } else {
            getActiveShareKey()?.let { getSharePrefs(it).getString(KEY_SHARE_DATA, null) }
        } ?: throw KeepMobileException.StorageException("No share stored")
        return decryptWithCipher(cipher, encryptedData)
    }

    @Suppress("DEPRECATION")
    fun setPendingCipher(
        requestId: String,
        cipher: Cipher,
        role: CipherRole? = null,
        timeoutMs: Long = PENDING_CIPHER_TIMEOUT_MS,
        shareKey: String? = null,
        onConsumed: (() -> Unit)? = null,
    ) {
        cleanupExpiredCiphers()
        val data = PendingCipherData(
            cipher = cipher,
            role = role,
            shareKey = shareKey,
            creatingThreadId = Thread.currentThread().id,
            createdAtMs = SystemClock.elapsedRealtime(),
            timeoutMs = timeoutMs,
            onConsumed = onConsumed
        )
        while (true) {
            // compute() atomically inserts a queue if absent, but a concurrent clearPendingCipher
            // or cleanupExpiredCiphers may remove it before we take its lock. Re-check identity
            // under the lock and retry if the map no longer points at our queue instance.
            val queue = pendingCiphers.compute(requestId) { _, existing -> existing ?: ArrayDeque() }!!
            val added = synchronized(queue) {
                if (pendingCiphers[requestId] === queue) {
                    queue.add(data)
                    true
                } else false
            }
            if (added) break
        }
    }

    private fun cleanupExpiredCiphers() {
        val now = SystemClock.elapsedRealtime()
        pendingCiphers.entries.forEach { entry ->
            synchronized(entry.value) {
                // Drop only the stale entries, preserving fresh ones that may sit behind them.
                entry.value.removeAll { now - it.createdAtMs > it.timeoutMs }
                if (entry.value.isEmpty()) {
                    pendingCiphers.remove(entry.key, entry.value)
                }
            }
        }
    }

    // Drops all pending ciphers and callbacks for the given requestId.
    fun clearPendingCipher(requestId: String) {
        val queue = pendingCiphers[requestId] ?: return
        synchronized(queue) {
            queue.clear()
            pendingCiphers.remove(requestId, queue)
        }
    }

    // Consumes a pending cipher for [requestId]. When [requiredRole] is given and a queued
    // cipher carries that role, that one is taken (so the decrypt vs encrypt cipher is
    // selected by the operation, not by enqueue order). Untagged ciphers fall back to FIFO,
    // so single-cipher flows are unaffected; this makes the two-cipher flows (decrypt +
    // encrypt under one requestId, e.g. markShareBackedUp/renameShare) order-independent.
    // A cipher staged for a [shareKey] opens only that share, so it is taken only by a
    // call for that key, before any untagged one.
    fun consumePendingCipher(
        requestId: String,
        requiredRole: CipherRole? = null,
        shareKey: String? = null,
    ): Cipher? {
        val queue = pendingCiphers[requestId] ?: return null
        var poppedCipher: Cipher? = null
        var callbackToFire: (() -> Unit)? = null
        synchronized(queue) {
            val now = SystemClock.elapsedRealtime()
            // Strip stale entries before popping so a stale head does not mask fresh followers
            // and stale tails do not linger past their expiry.
            queue.removeAll { now - it.createdAtMs > it.timeoutMs }
            if (queue.isEmpty()) {
                pendingCiphers.remove(requestId, queue)
                return null
            }
            fun matches(entry: PendingCipherData) = requiredRole == null || entry.role == requiredRole
            val keyed = if (shareKey != null) queue.indexOfFirst { it.shareKey == shareKey && matches(it) } else -1
            val untagged = queue.indexOfFirst { it.shareKey == null && matches(it) }
            val fallback = if (requiredRole != null) queue.indexOfFirst { it.shareKey == null } else -1
            val idx = listOf(keyed, untagged, fallback).firstOrNull { it >= 0 } ?: return null
            val popped = queue.removeAt(idx)
            poppedCipher = popped.cipher
            callbackToFire = popped.onConsumed
            if (queue.isEmpty()) {
                pendingCiphers.remove(requestId, queue)
            }
        }
        callbackToFire?.invoke()
        return poppedCipher
    }

    private val requestIdContext = ThreadLocal<String>()

    /** Supplies an authenticated cipher for a share no staged cipher covers, or null to refuse. */
    fun interface CipherProvider {
        fun authenticate(shareKey: String, role: CipherRole): Cipher?
    }

    private val cipherProviders = ConcurrentHashMap<String, CipherProvider>()

    // A share key authorizes one operation per authentication, and every open operation
    // holds one of the Keystore's few slots, so a request touching several shares asks for
    // each cipher when it is needed instead of holding them all.
    fun setCipherProvider(requestId: String, provider: CipherProvider) {
        cipherProviders[requestId] = provider
    }

    fun clearCipherProvider(requestId: String) {
        cipherProviders.remove(requestId)
    }

    private fun takeCipher(requestId: String, role: CipherRole, shareKey: String): Cipher? =
        consumePendingCipher(requestId, role, shareKey)
            ?: cipherProviders[requestId]?.authenticate(shareKey, role)

    fun setRequestIdContext(requestId: String) {
        requestIdContext.set(requestId)
    }

    fun clearRequestIdContext() {
        requestIdContext.remove()
    }

    override fun storeShare(data: ByteArray, metadata: ShareMetadataInfo) =
        fallibleStorage("storeShare") { storeShareUnguarded(data, metadata) }

    private fun storeShareUnguarded(data: ByteArray, metadata: ShareMetadataInfo) {
        require(data.isNotEmpty()) { "Share data must not be empty" }
        val requestId = requestIdContext.get()
            ?: throw KeepMobileException.StorageException("No request context - call setRequestIdContext first")
        val cipher = consumePendingCipher(requestId, CipherRole.ENCRYPT)
            ?: throw KeepMobileException.StorageException("No authenticated cipher available for this request")
        storeShareWithCipher(cipher, data, metadata)
    }

    private fun saveShareData(encrypted: ByteArray, iv: ByteArray, metadata: ShareMetadataInfo) {
        writeShareToPrefs(prefs, encrypted, iv, metadata)
    }

    private fun writeShareToPrefs(
        sharePrefs: SharedPreferences,
        encrypted: ByteArray,
        iv: ByteArray,
        metadata: ShareMetadataInfo
    ) {
        val saved = sharePrefs.edit()
            .putString(KEY_SHARE_DATA, Base64.encodeToString(encrypted, Base64.NO_WRAP))
            .putString(KEY_SHARE_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(KEY_SHARE_NAME, metadata.name)
            .putInt(KEY_SHARE_INDEX, metadata.identifier.toInt())
            .putInt(KEY_SHARE_THRESHOLD, metadata.threshold.toInt())
            .putInt(KEY_SHARE_TOTAL, metadata.totalShares.toInt())
            .putString(KEY_SHARE_GROUP_PUBKEY, Base64.encodeToString(metadata.groupPubkey, Base64.NO_WRAP))
            .putBoolean(KEY_SHARE_DID_BACKUP, metadata.didBackup)
            .commit()
        if (!saved) {
            throw KeepMobileException.StorageException("Failed to save share data")
        }
    }

    override fun loadShare(): ByteArray =
        fallibleStorage("loadShare") { loadShareUnguarded() }

    private fun loadShareUnguarded(): ByteArray {
        val requestId = requestIdContext.get()
            ?: throw KeepMobileException.StorageException("No request context - call setRequestIdContext first")
        val cipher = consumePendingCipher(requestId, CipherRole.DECRYPT)
            ?: throw KeepMobileException.StorageException("No authenticated cipher available for this request")
        val data = loadShareWithCipher(cipher)
        check(data.isNotEmpty()) { "Loaded share data must not be empty" }
        return data
    }

    /**
     * Whether any share is stored.
     *
     * A fault resolves to `true`, which is the opposite of what a read normally
     * defaults to. `false` is a positive claim about what is durably on disk, and a
     * read that failed cannot support it: the callers that take `false` as final go on
     * to report "no key stored", which misdescribes a device whose share is intact and
     * merely unreadable. `true` instead lets the next step reach a fallible method,
     * which reports the real fault. Nothing destructive hangs on either answer: every
     * share write is keyed by group pubkey, and the single-share slot this once wrote
     * has no writer left in the core.
     *
     * `true` is not a guarantee the person is kept off the no-account screen, since
     * that screen also appears when `getShareMetadata` resolves to null on the same
     * fault. Surfacing an unreadable store to the person is its own change.
     */
    @Synchronized
    override fun hasShare(): Boolean =
        infallibleRead("hasShare", onFault = true) { hasShareUnguarded() }

    private fun hasShareUnguarded(): Boolean {
        if (prefs.contains(KEY_SHARE_DATA)) return true

        val activeKey = getActiveShareKey()
        if (activeKey != null && getSharePrefs(activeKey).contains(KEY_SHARE_DATA)) {
            return true
        }

        // An unreadable registry must not reach the clear below: it would delete the
        // active pointer because the registry could not be read, which is a write this
        // method has no way to report, being one of the infallible ones. `true` is the
        // same answer the outer guard gives for the same reason.
        val registryKeys = when (val read = multiSharePrefs.readStringSet(KEY_ALL_SHARE_KEYS)) {
            is PrefRead.Found -> read.value
            PrefRead.Absent -> emptySet()
            PrefRead.Unreadable -> return true
        }
        val hasRegistryShares = registryKeys.isNotEmpty()

        if (activeKey != null && !hasRegistryShares) {
            multiSharePrefs.edit().remove(KEY_ACTIVE_SHARE).commit()
        }

        return hasRegistryShares
    }

    override fun getShareMetadata(): ShareMetadataInfo? =
        infallibleRead("getShareMetadata", onFault = null) {
            // The active share first, as for the cipher: a legacy slot kept beside it
            // must not describe a share the core is not signing with.
            getActiveShareKey()?.let(::getShareMetadataByKey)
                ?: if (prefs.contains(KEY_SHARE_DATA)) readMetadataFromPrefs(prefs) else null
        }

    private fun readMetadataFromPrefs(sharePrefs: SharedPreferences): ShareMetadataInfo? = try {
        val groupPubkeyB64 = sharePrefs.getString(KEY_SHARE_GROUP_PUBKEY, "") ?: ""
        val identifier = sharePrefs.getInt(KEY_SHARE_INDEX, 0)
        val threshold = sharePrefs.getInt(KEY_SHARE_THRESHOLD, 0)
        val totalShares = sharePrefs.getInt(KEY_SHARE_TOTAL, 0)
        val ushortRange = UShort.MIN_VALUE.toInt()..UShort.MAX_VALUE.toInt()
        require(identifier in ushortRange && threshold in ushortRange && totalShares in ushortRange) {
            "Share metadata values out of UShort range"
        }
        ShareMetadataInfo(
            name = sharePrefs.getString(KEY_SHARE_NAME, "") ?: "",
            identifier = identifier.toUShort(),
            threshold = threshold.toUShort(),
            totalShares = totalShares.toUShort(),
            groupPubkey = Base64.decode(groupPubkeyB64, Base64.NO_WRAP),
            didBackup = sharePrefs.getBoolean(KEY_SHARE_DID_BACKUP, false)
        )
    } catch (e: Exception) {
        if (BuildConfig.DEBUG) Log.e(TAG, "Failed to parse stored key metadata", e)
        null
    }

    override fun deleteShare() = fallibleStorage("deleteShare") { deleteShareUnguarded() }

    private fun deleteShareUnguarded() {
        val cleared = prefs.edit().clear().commit()
        if (!cleared) {
            throw KeepMobileException.StorageException("Failed to clear share metadata")
        }
        try {
            if (keyStore.containsAlias(keystoreAlias)) {
                keyStore.deleteEntry(keystoreAlias)
            }
        } catch (e: Exception) {
            throw KeepMobileException.StorageException("Failed to delete keystore entry")
        }
    }

    // Under the process-wide lock, fast path included: while another instance is between
    // generating a StrongBox key and probing it, the alias already exists, and the key it
    // would hand back may be deleted and regenerated when the probe fails.
    private fun getOrCreateKeyForShare(key: String): SecretKey = synchronized(keyCreationLock) {
        val newAlias = getKeystoreAlias(key)
        if (keyStore.containsAlias(newAlias)) {
            return keyStore.getKey(newAlias, null) as? SecretKey
                ?: throw KeepMobileException.StorageException("Key $newAlias is not a SecretKey")
        }
        val legacyAlias = getLegacyKeystoreAlias(key)
        if (keyStore.containsAlias(legacyAlias)) {
            return keyStore.getKey(legacyAlias, null) as? SecretKey
                ?: throw KeepMobileException.StorageException("Key $legacyAlias is not a SecretKey")
        }
        if (keyStore.containsAlias(keystoreAlias) && isLegacyAccount(key)) {
            return keyStore.getKey(keystoreAlias, null) as? SecretKey
                ?: throw KeepMobileException.StorageException("Key $keystoreAlias is not a SecretKey")
        }
        getOrCreateKeyWithAlias(newAlias, requireUserAuth)
    }

    // Creates (but does not use) the per-share key, so a test can trigger the
    // auth-gated creation path without a biometric-bound cipher operation.
    @VisibleForTesting
    internal fun ensureShareKey(key: String): SecretKey = getOrCreateKeyForShare(key)

    @VisibleForTesting
    internal fun keystoreAliasFor(key: String): String = getKeystoreAlias(key)

    @VisibleForTesting
    internal fun sharePrefsNameFor(key: String): String = "$PREFS_PREFIX${sanitizeKey(key)}$prefsSuffix"

    private fun isLegacyAccount(key: String): Boolean {
        val sharePrefs = getSharePrefs(key)
        if (!sharePrefs.contains(KEY_SHARE_DATA)) return false
        return !keyStore.containsAlias(getKeystoreAlias(key)) &&
            !keyStore.containsAlias(getLegacyKeystoreAlias(key))
    }

    private fun getOrCreateKeyWithAlias(alias: String, requireUserAuth: Boolean = true): SecretKey = synchronized(keyCreationLock) {
        if (!keyStore.containsAlias(alias)) {
            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                "AndroidKeyStore"
            )

            fun buildSpec(useStrongBox: Boolean): KeyGenParameterSpec =
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                ).apply {
                    setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    setKeySize(256)
                    if (requireUserAuth) {
                        setUserAuthenticationRequired(true)
                        setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                        setInvalidatedByBiometricEnrollment(true)
                    }
                    if (useStrongBox) {
                        setIsStrongBoxBacked(true)
                    }
                }.build()

            if (isStrongBoxAvailable()) {
                // StrongBox can generate an AES-GCM key cleanly and still fail at
                // use time (some Keymint implementations reject the operation only
                // when the cipher runs, e.g. Pixel 9a on Android 17 throwing at
                // doFinal). Generation-only fallback misses that, so a non-auth key
                // is probed directly with a throwaway encrypt. An auth-gated key
                // cannot be exercised without a biometric, so its use-time behaviour
                // is checked against a throwaway non-auth key with the same StrongBox
                // params; a failure on either falls back to TEE.
                val strongBoxOk = try {
                    keyGenerator.init(buildSpec(useStrongBox = true))
                    keyGenerator.generateKey()
                    // The elvis fallback to the production probe belongs at every use of
                    // strongBoxUseTimeProbe: it is nullable, so a call site that omits the
                    // fallback would silently skip the use-time check for auth-gated keys.
                    if (requireUserAuth) (strongBoxUseTimeProbe ?: ::canEncryptWithStrongBoxProbe)() else canEncryptWithKey(alias)
                } catch (e: Exception) {
                    if (e !is ProviderException && e !is InvalidAlgorithmParameterException) throw e
                    if (BuildConfig.DEBUG) Log.w(TAG, "StrongBox key generation failed, falling back to TEE", e)
                    false
                }
                if (!strongBoxOk) {
                    if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
                    keyGenerator.init(buildSpec(useStrongBox = false))
                    keyGenerator.generateKey()
                }
            } else {
                keyGenerator.init(buildSpec(useStrongBox = false))
                keyGenerator.generateKey()
            }
        }

        keyStore.getKey(alias, null) as? SecretKey
            ?: throw KeepMobileException.StorageException("Key $alias is not a SecretKey")
    }

    // A non-auth AES key is exercised with a throwaway encrypt so a StrongBox key
    // that generated cleanly but rejects the operation at use time is caught here
    // rather than surfacing later as "Failed to encrypt share".
    private fun canEncryptWithKey(alias: String): Boolean = runCatching {
        val key = keyStore.getKey(alias, null) as? SecretKey ?: return false
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.doFinal(ByteArray(1))
        true
    }.getOrElse { e ->
        if (BuildConfig.DEBUG) Log.w(TAG, "StrongBox key failed use-time probe, falling back to TEE", e)
        false
    }

    // An auth-gated key cannot be exercised without a biometric, so its StrongBox
    // use-time capability is checked against a throwaway non-auth key built with the
    // same StrongBox AES params. This costs one extra keygen the first time a key is
    // created; the probe key is deleted regardless of outcome.
    private fun canEncryptWithStrongBoxProbe(): Boolean {
        val probeAlias = "keep_strongbox_aes_probe_${java.util.UUID.randomUUID()}"
        return try {
            if (keyStore.containsAlias(probeAlias)) keyStore.deleteEntry(probeAlias)
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                init(
                    KeyGenParameterSpec.Builder(
                        probeAlias,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                    )
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .setIsStrongBoxBacked(true)
                        .build()
                )
            }.generateKey()
            canEncryptWithKey(probeAlias)
        } catch (e: Exception) {
            if (BuildConfig.DEBUG) Log.w(TAG, "StrongBox probe key generation failed, falling back to TEE", e)
            false
        } finally {
            if (keyStore.containsAlias(probeAlias)) keyStore.deleteEntry(probeAlias)
        }
    }

    fun getCipherForShareEncryption(key: String): Cipher =
        initCipherForEncryption(getOrCreateKeyForShare(key))

    fun getCipherForShareDecryption(key: String): Cipher? {
        val sharePrefs = getSharePrefs(key)
        val iv = sharePrefs.getString(KEY_SHARE_IV, null) ?: return null
        return initCipherForDecryption(getOrCreateKeyForShare(key), iv)
    }

    fun storeShareByKeyWithCipher(cipher: Cipher, key: String, data: ByteArray, metadata: ShareMetadataInfo) {
        saveShareDataByKey(key, encryptWithCipher(cipher, data), cipher.iv, metadata)
    }

    fun loadShareByKeyWithCipher(cipher: Cipher, key: String): ByteArray {
        val encryptedData = getSharePrefs(key).getString(KEY_SHARE_DATA, null)
            ?: throw KeepMobileException.StorageException("No share stored for key: $key")
        return decryptWithCipher(cipher, encryptedData)
    }

    private fun saveShareDataByKey(key: String, encrypted: ByteArray, iv: ByteArray, metadata: ShareMetadataInfo) {
        if (key in quarantinedKeys()) {
            throw KeepMobileException.StorageException("This share is set aside. Restore or discard it first")
        }
        requireWritableShareSlot(key, metadata)
        writeShareToPrefs(getSharePrefs(key), encrypted, iv, metadata)
        addKeyToRegistry(key)
    }

    /**
     * Refuses a write over share data the registry does not list, unless that record
     * holds this same group and share index.
     *
     * The core guards a restore or import with [readShareRegistry], and a share file the
     * registry does not list looks absent to it, so its write would replace a different
     * share of the same group. Share files are named by a digest of the key, so an
     * unlisted one cannot be enumerated for the registry read and is caught here instead.
     * The same group and index is let through: that is the write a crash between the data
     * and the registry add leaves to be redone. A record that will not read is refused,
     * as the core refuses one it lists. Reading the registry first also keeps an
     * unreadable registry from leaving share data behind that [addKeyToRegistry] then
     * refuses to list.
     */
    private fun requireWritableShareSlot(key: String, metadata: ShareMetadataInfo) {
        val listed = when (val read = multiSharePrefs.readStringSet(KEY_ALL_SHARE_KEYS)) {
            is PrefRead.Found -> key in read.value
            PrefRead.Absent -> false
            PrefRead.Unreadable ->
                throw KeepMobileException.StorageException("Share registry could not be read")
        }
        if (listed) return
        when (val record = shareRecord(key)) {
            ShareRecord.Absent -> return
            is ShareRecord.Readable -> if (record.metadata.identifier == metadata.identifier) return
            ShareRecord.Unreadable -> Unit
        }
        throw KeepMobileException.StorageException("An unlisted share is stored for this group")
    }

    private sealed interface ShareRecord {
        data object Absent : ShareRecord
        data object Unreadable : ShareRecord
        data class Readable(val metadata: ShareMetadataInfo) : ShareRecord
    }

    /**
     * One share file as stored. Metadata that will not parse, or that names a group other
     * than [key], is unreadable: the encrypted prefs answer a value that will not decrypt
     * with the default, so an empty group key is a fault and not a share.
     */
    private fun shareRecord(key: String): ShareRecord = try {
        val sharePrefs = getSharePrefs(key)
        when (sharePrefs.readString(KEY_SHARE_DATA)) {
            PrefRead.Absent -> ShareRecord.Absent
            PrefRead.Unreadable -> ShareRecord.Unreadable
            is PrefRead.Found -> readMetadataFromPrefs(sharePrefs)
                ?.takeIf { meta ->
                    meta.groupPubkey.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
                        .equals(key, ignoreCase = true)
                }
                ?.let { ShareRecord.Readable(it) }
                ?: ShareRecord.Unreadable
        }
    } catch (e: Exception) {
        Log.e(TAG, "share record read could not be completed: ${e::class.simpleName}")
        ShareRecord.Unreadable
    }

    override fun readShareRegistry(): ShareRegistryRead =
        infallibleRead("readShareRegistry", onFault = ShareRegistryRead.Unavailable) {
            val keys = when (val read = multiSharePrefs.readStringSet(KEY_ALL_SHARE_KEYS)) {
                is PrefRead.Found -> read.value
                PrefRead.Absent -> emptySet()
                PrefRead.Unreadable -> return@infallibleRead ShareRegistryRead.Unavailable
            }
            val shares = mutableListOf<ShareMetadataInfo>()
            val unreadable = mutableListOf<String>()
            for (key in keys) {
                when (val record = shareRecord(key)) {
                    ShareRecord.Absent -> Unit
                    ShareRecord.Unreadable -> unreadable += key
                    is ShareRecord.Readable -> shares += record.metadata
                }
            }
            ShareRegistryRead.Readable(shares, unreadable)
        }

    private fun addKeyToRegistry(key: String) {
        // This write replaces the whole registry, so it cannot proceed from a read that
        // did not complete: the set would persist holding only this key and every other
        // group would be deregistered. Their share files and Keystore aliases survive
        // while becoming invisible to listing, the active-share lookup, the has-share
        // check and the backup readability gate, none of which rebuild it. Reporting
        // the fault is available here because this runs under a fallible method.
        val existingKeys = when (val read = multiSharePrefs.readStringSet(KEY_ALL_SHARE_KEYS)) {
            is PrefRead.Found -> read.value
            PrefRead.Absent -> emptySet()
            PrefRead.Unreadable ->
                throw KeepMobileException.StorageException("Share registry could not be read")
        }
        if (existingKeys.contains(key)) return
        val registryUpdated = multiSharePrefs.edit()
            .putStringSet(KEY_ALL_SHARE_KEYS, existingKeys + key)
            .commit()
        if (!registryUpdated) {
            throw KeepMobileException.StorageException("Failed to update share registry")
        }
    }

    override fun storeShareByKey(key: String, data: ByteArray, metadata: ShareMetadataInfo) =
        fallibleStorage("storeShareByKey") { storeShareByKeyUnguarded(key, data, metadata) }

    private fun storeShareByKeyUnguarded(key: String, data: ByteArray, metadata: ShareMetadataInfo) {
        require(key.isNotBlank()) { "Share key must not be blank" }
        // Checked before anything is written: the registry cannot list it, so the share
        // would otherwise land on disk unlisted.
        require(KeystoreEncryptedPrefs.canHoldSetMember(key)) { "Share key must not contain NUL" }
        require(data.isNotEmpty()) { "Share data must not be empty" }
        if (isDkgSecretKey(key)) {
            storeDkgSecret(data)
            return
        }
        if (key == APPROVER_STATE_KEY) {
            approverState.store(data)
            return
        }
        if (isMetadataKey(key)) {
            storeMetadata(key, data, metadata)
            return
        }
        val requestId = requestIdContext.get()
            ?: throw KeepMobileException.StorageException("No request context - call setRequestIdContext first")
        val cipher = takeCipher(requestId, CipherRole.ENCRYPT, key)
            ?: throw KeepMobileException.StorageException("No authenticated cipher available for this request")
        storeShareByKeyWithCipher(cipher, key, data, metadata)
    }

    override fun loadShareByKey(key: String): ByteArray =
        fallibleStorage("loadShareByKey") { loadShareByKeyUnguarded(key) }

    private fun loadShareByKeyUnguarded(key: String): ByteArray {
        require(key.isNotBlank()) { "Share key must not be blank" }
        if (isDkgSecretKey(key)) {
            return loadDkgSecret()
        }
        if (key == APPROVER_STATE_KEY) {
            return approverState.load()
        }
        if (isMetadataKey(key)) {
            return loadMetadata(key)
        }
        // Before a request or its cipher is needed: the core tells an absent share from one it
        // cannot read, and asks outside a request. It also probes for a share it is about to write,
        // and a probe that spent the request's only cipher left the write without one.
        // Only a record that is not there skips it. One that is there and will not read
        // goes on to the decrypt, so the probe never reports a stored share as absent
        // and invites a write over it.
        if (getSharePrefs(key).readString(KEY_SHARE_DATA) == PrefRead.Absent) {
            // Listed or set aside with its file gone is a share lost, not one that never was.
            // The core would read the latter as leave to start a new wallet chain.
            if (key in registryKeys() || key in quarantinedKeys()) {
                throw KeepMobileException.StorageException("The record of a listed share is missing")
            }
            throw KeepMobileException.StorageNotFound()
        }
        val requestId = requestIdContext.get()
            ?: throw KeepMobileException.StorageException("No request context - call setRequestIdContext first")
        val cipher = takeCipher(requestId, CipherRole.DECRYPT, key)
            ?: throw KeepMobileException.StorageException("No authenticated cipher available for this request")
        return loadShareByKeyWithCipher(cipher, key)
    }

    override fun listAllShares(): List<ShareMetadataInfo> =
        infallibleRead("listAllShares", onFault = emptyList()) {
            val keys = multiSharePrefs.getStringSet(KEY_ALL_SHARE_KEYS, emptySet()) ?: emptySet()
            // Per share rather than per call: every share has its own file under its own
            // Keystore alias, so one of them faulting must not drop the rest of the list.
            // The outer guard still covers the registry read itself.
            keys.mapNotNull { key ->
                infallibleRead("share metadata read", onFault = null) { getShareMetadataByKey(key) }
            }
        }

    private fun getShareMetadataByKey(key: String): ShareMetadataInfo? {
        val sharePrefs = getSharePrefs(key)
        if (!sharePrefs.contains(KEY_SHARE_DATA)) return null
        return readMetadataFromPrefs(sharePrefs)
    }

    override fun deleteShareByKey(key: String) =
        fallibleStorage("deleteShareByKey") { deleteShareByKeyUnguarded(key) }

    private fun deleteShareByKeyUnguarded(key: String) {
        require(key.isNotBlank()) { "Share key must not be blank" }
        if (isDkgSecretKey(key)) {
            deleteDkgSecret()
            return
        }
        if (key == APPROVER_STATE_KEY) {
            approverState.delete()
            return
        }
        if (isMetadataKey(key)) {
            val cleared = getSharePrefs(key).edit().clear().commit()
            if (!cleared) {
                throw KeepMobileException.StorageException("Failed to clear metadata")
            }
            return
        }

        // Read the registry before destroying anything. This write replaces the whole
        // registry, and an empty read would deregister every remaining group rather than
        // just this one, so an unreadable registry has to stop the delete. Refusing after
        // the share data was already cleared would be the worst of both: the share gone,
        // its registry entry left behind, and the call reporting failure.
        val existingKeys = when (val read = multiSharePrefs.readStringSet(KEY_ALL_SHARE_KEYS)) {
            is PrefRead.Found -> read.value
            PrefRead.Absent -> emptySet()
            PrefRead.Unreadable ->
                throw KeepMobileException.StorageException("Share registry could not be read")
        }
        val quarantined = quarantinedKeys()

        // The key goes before the data. A share whose data was cleared while its key
        // stayed looks absent, so a restore or import writes it under the default key
        // and every later read picks the leftover key instead.
        val alias = getKeystoreAlias(key)
        val legacyAlias = getLegacyKeystoreAlias(key)
        try {
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
            if (keyStore.containsAlias(legacyAlias)) {
                keyStore.deleteEntry(legacyAlias)
            }
        } catch (e: Exception) {
            throw KeepMobileException.StorageException("Failed to delete keystore entry")
        }

        // A file whose own key will not load cannot be opened, and is the very share an
        // owner removes as unreadable, so it is emptied without opening it.
        val sharePrefs = runCatching { getSharePrefs(key) }.getOrNull()
        val cleared = sharePrefs?.edit()?.clear()?.commit()
            ?: KeystoreEncryptedPrefs.discard(context, sharePrefsNameFor(key))
        if (!cleared) {
            throw KeepMobileException.StorageException("Failed to clear share metadata")
        }

        val updatedKeys = existingKeys - key
        val activeKey = multiSharePrefs.getString(KEY_ACTIVE_SHARE, null)
        val editor = multiSharePrefs.edit().putStringSet(KEY_ALL_SHARE_KEYS, updatedKeys)
        if (key in quarantined) {
            editor.putStringSet(KEY_QUARANTINED_SHARE_KEYS, quarantined - key)
        }
        if (activeKey == key) {
            editor.remove(KEY_ACTIVE_SHARE)
        }
        val registryUpdated = editor.commit()
        if (!registryUpdated) {
            throw KeepMobileException.StorageException("Failed to update share registry")
        }
    }

    /** The keys set aside, or a StorageException when the set cannot be read. */
    private fun quarantinedKeys(): Set<String> =
        when (val read = multiSharePrefs.readStringSet(KEY_QUARANTINED_SHARE_KEYS)) {
            is PrefRead.Found -> read.value
            PrefRead.Absent -> emptySet()
            PrefRead.Unreadable ->
                throw KeepMobileException.StorageException("The set-aside shares could not be read")
        }

    private fun registryKeys(): Set<String> =
        when (val read = multiSharePrefs.readStringSet(KEY_ALL_SHARE_KEYS)) {
            is PrefRead.Found -> read.value
            PrefRead.Absent -> emptySet()
            PrefRead.Unreadable -> throw KeepMobileException.StorageException("Share registry could not be read")
        }

    @Synchronized
    override fun quarantineShareByKey(key: String) = fallibleStorage("quarantineShareByKey") {
        require(key.isNotBlank()) { "Share key must not be blank" }
        val registry = registryKeys()
        val quarantined = quarantinedKeys()
        if (key in quarantined && key !in registry) return@fallibleStorage
        if (key !in registry) throw KeepMobileException.StorageException("No listed share to set aside")
        val moved = multiSharePrefs.edit()
            .putStringSet(KEY_ALL_SHARE_KEYS, registry - key)
            .putStringSet(KEY_QUARANTINED_SHARE_KEYS, quarantined + key)
            .commit()
        if (!moved) throw KeepMobileException.StorageException("Failed to set the share aside")
    }

    @Synchronized
    override fun restoreQuarantinedShare(key: String) = fallibleStorage("restoreQuarantinedShare") {
        val registry = registryKeys()
        val quarantined = quarantinedKeys()
        if (key !in quarantined) throw KeepMobileException.StorageException("No set-aside share for this group")
        if (key in registry) throw KeepMobileException.StorageException("A share of this group is already listed")
        val moved = multiSharePrefs.edit()
            .putStringSet(KEY_ALL_SHARE_KEYS, registry + key)
            .putStringSet(KEY_QUARANTINED_SHARE_KEYS, quarantined - key)
            .commit()
        if (!moved) throw KeepMobileException.StorageException("Failed to restore the share")
    }

    @Synchronized
    override fun listQuarantinedShareKeys(): List<String> =
        fallibleStorage("listQuarantinedShareKeys") { quarantinedKeys().sorted() }

    /** Every alias a share's key could live under, as [getOrCreateKeyForShare] looks. */
    internal fun shareKeyAliases(key: String): List<String> =
        listOf(getKeystoreAlias(key), getLegacyKeystoreAlias(key), keystoreAlias).distinct()

    private inner class KeystoreProbe : ShareProbeKeystore {
        private val canary = KeystoreEncryptedPrefs.keyAliasFor("$MULTI_PREFS_NAME$prefsSuffix")

        override fun canaryPresent(): Boolean = keyStore.getKey(canary, null) != null

        // getKey answers null only for a key the Keystore reports absent and throws on
        // any service fault, unlike containsAlias, which reads every fault as absent.
        override fun secretKey(alias: String): SecretKey? = when (val k = keyStore.getKey(alias, null)) {
            null -> null
            is SecretKey -> k
            else -> throw IllegalStateException("not a secret key")
        }

        override fun requiresUserAuth(key: SecretKey): Boolean =
            (SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                .getKeySpec(key, KeyInfo::class.java) as KeyInfo).isUserAuthenticationRequired

        override fun open(key: SecretKey, iv: ByteArray): OpenedKey = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            OpenedKey.Ready(cipher)
        } catch (e: KeyPermanentlyInvalidatedException) {
            OpenedKey.Invalidated
        } catch (e: UserNotAuthenticatedException) {
            OpenedKey.NeedsAuth
        }

        override fun authenticatedCipher(): Cipher? =
            requestIdContext.get()?.let { consumePendingCipher(it, CipherRole.DECRYPT) }
    }

    override fun probeShareByKey(key: String): ShareProbe = try {
        if (key.isBlank() || isDkgSecretKey(key) || key == APPROVER_STATE_KEY || isMetadataKey(key)) {
            ShareProbe.Unknown
        } else {
            // Checked on disk before the file is opened: a read can write the file's own
            // key, and over a file that failed to load that write would replace it.
            val prefsName = sharePrefsNameFor(key)
            val empty = KeystoreEncryptedPrefs.holdsNoEntries(context, prefsName)
            val sharePrefs = if (empty) null else runCatching { KeystoreEncryptedPrefs.openExisting(context, prefsName) }.getOrNull()
            fun read(name: String) = (sharePrefs?.readString(name) as? PrefRead.Found)?.value
                ?.let { Base64.decode(it, Base64.NO_WRAP) }
            classifyShare(shareKeyAliases(key), read(KEY_SHARE_IV), read(KEY_SHARE_DATA), KeystoreProbe(), recordEmpty = empty)
        }
    } catch (e: Exception) {
        Log.w(TAG, "share probe could not complete: ${e::class.simpleName}")
        ShareProbe.Unknown
    }

    /**
     * A decrypt cipher on the one existing key of [key] that needs the owner's
     * authentication, for the owner to authenticate before a probe. Never creates a key,
     * unlike [getCipherForShareDecryption]. Null when no such key exists, when more than
     * one does, or when it will not open, in which case the probe needs no cipher or
     * cannot use one.
     */
    fun cipherForShareProbe(key: String): Cipher? = runCatching {
        val sharePrefs = KeystoreEncryptedPrefs.openExisting(context, sharePrefsNameFor(key)) ?: return null
        val iv = (sharePrefs.readString(KEY_SHARE_IV) as? PrefRead.Found)?.value ?: return null
        val probe = KeystoreProbe()
        val only = shareKeyAliases(key).mapNotNull(probe::secretKey).filter(probe::requiresUserAuth).singleOrNull()
            ?: return null
        (probe.open(only, Base64.decode(iv, Base64.NO_WRAP)) as? OpenedKey.Ready)?.cipher
    }.getOrNull()

    @Synchronized
    override fun getActiveShareKey(): String? =
        infallibleRead("getActiveShareKey", onFault = null) { activeShareKeyUnguarded() }

    /**
     * The stored pointer as it is, for the core's decisions to set or clear it: no
     * registry check, no inference and no write, unlike [getActiveShareKey]. A pointer
     * that will not decrypt, or a lookup that throws, is [StorageRead.Unavailable], so it
     * is never taken for an unset pointer.
     */
    override fun readActiveShareKey(): StorageRead =
        infallibleRead("readActiveShareKey", onFault = StorageRead.Unavailable) {
            when (val read = multiSharePrefs.readString(KEY_ACTIVE_SHARE)) {
                is PrefRead.Found -> StorageRead.Found(read.value)
                PrefRead.Absent -> StorageRead.Absent
                PrefRead.Unreadable -> StorageRead.Unavailable
            }
        }

    /**
     * Whether one share's own file holds share data, answering `true` when the file
     * cannot be read.
     *
     * For the stored active pointer that keeps the account: falling through to the scan
     * would silently sign as a different account, while NIP-55 grants are keyed on the
     * calling package alone and are cleared only by an explicit switch. For the scan it
     * keeps an unreadable share in the count, so a fault cannot make a device with
     * several accounts look like it has one. Either way the caller's own fallible read
     * reports the fault. `hasShare` uses neither: there the question is whether a share
     * might exist at all.
     */
    private fun storesShareData(key: String): Boolean =
        infallibleRead("share presence check", onFault = true) {
            // Not contains(): it answers false for an entry the file refuses to read.
            getSharePrefs(key).readString(KEY_SHARE_DATA) != PrefRead.Absent
        }

    private fun activeShareKeyUnguarded(): String? {
        val keys = when (val read = multiSharePrefs.readStringSet(KEY_ALL_SHARE_KEYS)) {
            is PrefRead.Found -> read.value
            PrefRead.Absent -> emptySet()
            // An unreadable registry cannot say which groups exist, and treating that as
            // "none" reports no active account for a device whose account is intact. The
            // pointer is its own entry and still answers for itself, so fall back to it
            // under the same fault rule the membership path below uses.
            PrefRead.Unreadable -> {
                val stored = multiSharePrefs.readString(KEY_ACTIVE_SHARE)
                val setAside = when (val read = multiSharePrefs.readStringSet(KEY_QUARANTINED_SHARE_KEYS)) {
                    is PrefRead.Found -> stored is PrefRead.Found && stored.value in read.value
                    PrefRead.Absent -> false
                    PrefRead.Unreadable -> true
                }
                return if (!setAside && stored is PrefRead.Found && storesShareData(stored.value)) {
                    stored.value
                } else {
                    null
                }
            }
        }
        // Read the pointer through [PrefRead] and decide without writing. The
        // getString this replaces resolved an unreadable pointer to null, which
        // read as "no pointer" and sent the scan on to pin whichever account
        // sorts first; and the inferred key used to be persisted here, which is
        // the write keep-mobile's resolve_active_share removed from its own layer
        // for turning a transient fault into a permanent repoint. Inference now
        // answers only when the registry leaves nothing to choose.
        val decided = activePointer(
            registry = keys,
            pointer = multiSharePrefs.readString(KEY_ACTIVE_SHARE),
            holdsShareData = ::storesShareData,
        )
        return when (decided) {
            is ActivePointer.Use -> decided.key
            ActivePointer.None -> null
        }
    }

    @Synchronized
    override fun setActiveShareKey(key: String?) =
        fallibleStorage("setActiveShareKey") { setActiveShareKeyUnguarded(key) }

    private fun setActiveShareKeyUnguarded(key: String?) {
        if (key != null) require(key.isNotBlank()) { "Active share key must not be blank" }
        val editor = multiSharePrefs.edit()
        if (key != null) {
            editor.putString(KEY_ACTIVE_SHARE, key)
        } else {
            editor.remove(KEY_ACTIVE_SHARE)
        }
        if (!editor.commit()) {
            throw KeepMobileException.StorageException("Failed to save active share key")
        }
    }

    fun migrateLegacyShareToRegistrySync() {
        migrateLegacyShareToRegistryInternal()
    }

    suspend fun migrateLegacyShareToRegistry() = withContext(Dispatchers.IO) {
        migrateLegacyShareToRegistryInternal()
    }

    private fun migrateLegacyShareToRegistryInternal() {
        if (!prefs.contains(KEY_SHARE_DATA)) return
        val metadata = readMetadataFromPrefs(prefs) ?: return
        val groupPubkeyHex = metadata.groupPubkey.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        if (groupPubkeyHex.isBlank()) return
        // Listing a set-aside group would leave it in both sets, which neither restore
        // nor delete accepts.
        if (groupPubkeyHex in quarantinedKeys()) return

        val sharePrefs = getSharePrefs(groupPubkeyHex)

        // The legacy copy is only ever discarded once the destination is holding
        // the share, and "holding" means the values come back, not that their
        // names resolve. Two weaker checks were used here before and both erased
        // the source with nothing to show for it: the registry key list, which
        // records that a group exists rather than that its data survived, and a
        // presence check, which resolves a name without decrypting and is
        // satisfied by an entry that will not open. Reading both values is the
        // only test that means what the sentence above says.
        //
        // The iv is checked too because a share without it is unusable: the
        // decryption path returns nothing when it is missing, so keeping the
        // data alone would still lose the share.
        //
        // A destination value that will not read may be another share hit by a
        // transient fault, and copying over it would destroy that share, so the
        // migration waits for a later start with both copies left as they are.
        val destData = sharePrefs.readString(KEY_SHARE_DATA)
        val destIv = sharePrefs.readString(KEY_SHARE_IV)
        if (destData is PrefRead.Unreadable || destIv is PrefRead.Unreadable) return
        if (destData is PrefRead.Found && destIv is PrefRead.Found) {
            addKeyToRegistry(groupPubkeyHex)
            // The group's store can hold another share of the same group, imported
            // while this one sat unmigrated, so the legacy copy goes only when the
            // stored share is this one. A matching index does not show that, since a
            // re-split of the key reuses indexes. Matching ciphertext does: the copy
            // below is verbatim, and any other write encrypts under a fresh iv.
            val sameShare = destData == prefs.readString(KEY_SHARE_DATA) && destIv == prefs.readString(KEY_SHARE_IV)
            val record = shareRecord(groupPubkeyHex)
            if (sameShare && record is ShareRecord.Readable && record.metadata.identifier == metadata.identifier) {
                // The start that made the copy may have died before its directory sync.
                syncPrefsDirectory(File(context.dataDir, "shared_prefs"))
                prefs.edit().clear().commit()
            }
            return
        }

        // Read into locals and refuse to proceed on a null. Encrypted prefs
        // return the default when a value cannot be decrypted, so a failed read
        // is indistinguishable from an absent one here, and writing null removes
        // the destination key rather than storing nothing. The commit would then
        // report success having written no share, and the clear below would
        // destroy the only copy. This is the one failure in this file that
        // cannot be recovered from.
        val shareData = prefs.getString(KEY_SHARE_DATA, null)
        val shareIv = prefs.getString(KEY_SHARE_IV, null)
        if (shareData == null || shareIv == null) {
            return
        }

        val saved = sharePrefs.edit()
            .putString(KEY_SHARE_DATA, shareData)
            .putString(KEY_SHARE_IV, shareIv)
            .putString(KEY_SHARE_NAME, metadata.name)
            .putInt(KEY_SHARE_INDEX, metadata.identifier.toInt())
            .putInt(KEY_SHARE_THRESHOLD, metadata.threshold.toInt())
            .putInt(KEY_SHARE_TOTAL, metadata.totalShares.toInt())
            .putString(KEY_SHARE_GROUP_PUBKEY, Base64.encodeToString(metadata.groupPubkey, Base64.NO_WRAP))
            .putBoolean(KEY_SHARE_DID_BACKUP, metadata.didBackup)
            .commit()
        if (!saved) return

        // Confirm the destination reads back before the source is destroyed. The
        // commit reports that the write reached disk, not that what landed can
        // be retrieved, and the gap between those two is where a share would be
        // lost. Compared against what was written rather than merely non-null,
        // and covering the iv, since data without it cannot be decrypted.
        if (sharePrefs.getString(KEY_SHARE_DATA, null) != shareData) return
        if (sharePrefs.getString(KEY_SHARE_IV, null) != shareIv) return

        addKeyToRegistry(groupPubkeyHex)
        // The stored pointer rather than getActiveShareKey(): that resolver now hides a
        // storage fault behind null, and repointing the active share on a fault would
        // move the account out from under the NIP-55 grants, which are keyed on the
        // calling package alone and are cleared only by an explicit account switch. A
        // pointer left dangling is the lesser cost: the resolver no longer heals it,
        // because it writes nothing now, but it still answers an unambiguous registry,
        // so one listed share keeps working and several, readable or not, ask for a choice.
        if (multiSharePrefs.readString(KEY_ACTIVE_SHARE) == PrefRead.Absent) {
            multiSharePrefs.edit().putString(KEY_ACTIVE_SHARE, groupPubkeyHex).commit()
        }
        prefs.edit().clear().commit()
    }

    // ---- Pending-DKG secret: auth-gated RSA hybrid envelope --------------------
    //
    // The secret is written during the headless ceremony (no biometric on hand)
    // yet must only be read behind one. A single AES key with requireUserAuth
    // can't express that — it gates encrypt too — so the alias is an RSA keypair:
    // the public key hybrid-wraps a fresh AES key (headless), and only the
    // private-key unwrap is auth-gated. The larger share+passphrase blob rides
    // under AES-GCM, whose key is the only thing RSA-wrapped (RSA-OAEP can't span
    // it directly).

    private val dkgSecretPrefs: ReadablePrefs by lazy { createEncryptedPrefs(DKG_SECRET_PREFS) }

    private fun getOrCreateDkgSecretKeypair(): Unit = synchronized(keyCreationLock) {
        if (keyStore.containsAlias(DKG_SECRET_ALIAS)) {
            // Reusing an existing alias is correct only if it carries the auth
            // gate this key exists to provide. A non-auth key at this alias (e.g.
            // a crash between a test's headless seed and its teardown) would wrap
            // every DKG stash with the biometric gate silently absent. Refuse
            // rather than regenerate: regeneration would orphan a live pending
            // stash and lose the share. Skipped when this instance is explicitly
            // not auth-gated (test/dev), which is the only path that seeds a
            // non-auth twin here — mirrors the encrypt-probe waiver above.
            if (requireUserAuth) {
                val privateKey = keyStore.getKey(DKG_SECRET_ALIAS, null) as? PrivateKey
                    ?: throw KeepMobileException.StorageException("DKG secret alias is not a private key")
                val keyInfo = KeyFactory.getInstance(privateKey.algorithm, "AndroidKeyStore")
                    .getKeySpec(privateKey, KeyInfo::class.java) as KeyInfo
                if (!keyInfo.isUserAuthenticationRequired) {
                    throw KeepMobileException.StorageException("DKG secret key is not auth-gated; refusing to use it")
                }
            }
            return
        }
        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_RSA,
            "AndroidKeyStore"
        )

        fun buildSpec(useStrongBox: Boolean): KeyGenParameterSpec =
            KeyGenParameterSpec.Builder(
                DKG_SECRET_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setKeySize(2048)
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true)
                .apply { if (useStrongBox) setIsStrongBoxBacked(true) }
                .build()

        if (isStrongBoxAvailable()) {
            try {
                generator.initialize(buildSpec(useStrongBox = true))
                generator.generateKeyPair()
            } catch (e: Exception) {
                if (e !is ProviderException && e !is InvalidAlgorithmParameterException) throw e
                if (BuildConfig.DEBUG) Log.w(TAG, "StrongBox DKG keypair generation failed, falling back to TEE", e)
                if (keyStore.containsAlias(DKG_SECRET_ALIAS)) keyStore.deleteEntry(DKG_SECRET_ALIAS)
                generator.initialize(buildSpec(useStrongBox = false))
                generator.generateKeyPair()
            }
        } else {
            generator.initialize(buildSpec(useStrongBox = false))
            generator.generateKeyPair()
        }
    }

    // OAEP digest SHA-256 with an MGF1-SHA1 mask. AndroidKeyStore authorizes only
    // MGF1-SHA1 for an OAEP key unless `setMgf1Digests` says otherwise, and that
    // setter is API 35 while `minSdk` is 33 — calling it throws NoSuchMethodError
    // on 33/34, and gating it by version would instead desync the two halves,
    // since the authorized digest is fixed when the key is generated and does not
    // change if the device later upgrades. Matching AndroidKeyStore's default on
    // every API level keeps generation and cipher init consistent for the life of
    // the key. RFC 8017 permits a different hash for the mask function, and
    // MGF1-SHA1 is not a weakness in OAEP.
    private fun oaepSpec(): OAEPParameterSpec =
        OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    /** Headless write: hybrid-encrypt under the RSA public key. No auth required. */
    @Synchronized
    private fun storeDkgSecret(data: ByteArray) {
        getOrCreateDkgSecretKeypair()
        // The Keystore-returned public key carries the auth restriction, which some
        // OEM providers reject at encrypt-init. Reconstruct an unrestricted public
        // key from its encoding so the headless wrap always succeeds.
        val certKey = keyStore.getCertificate(DKG_SECRET_ALIAS)?.publicKey
            ?: throw KeepMobileException.StorageException("No DKG secret key available")
        val publicKey = KeyFactory.getInstance(certKey.algorithm)
            .generatePublic(X509EncodedKeySpec(certKey.encoded))

        val aesKey = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        val gcm = Cipher.getInstance("AES/GCM/NoPadding")
        gcm.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"))
        val ciphertext = gcm.doFinal(data)
        val iv = gcm.iv

        val rsa = Cipher.getInstance(RSA_TRANSFORMATION)
        rsa.init(Cipher.ENCRYPT_MODE, publicKey, oaepSpec())
        val wrapped = runCatching { rsa.doFinal(aesKey) }
            .getOrElse { throw KeepMobileException.StorageException("Failed to wrap DKG secret") }
        java.util.Arrays.fill(aesKey, 0)

        val saved = dkgSecretPrefs.edit()
            .putString(KEY_DKG_WRAPPED, Base64.encodeToString(wrapped, Base64.NO_WRAP))
            .putString(KEY_DKG_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(KEY_DKG_DATA, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .commit()
        if (!saved) {
            throw KeepMobileException.StorageException("Failed to save DKG secret")
        }
    }

    /**
     * Auth-gated read: unwrap the AES key with the biometric-authorized RSA
     * private-key [Cipher] queued for this request, then AES-GCM decrypt. The
     * cipher must be produced by [getDkgSecretDecryptCipher] behind a
     * BiometricPrompt and queued via [setPendingCipher] (role DECRYPT), the same
     * shape as the per-share path but on the dedicated DKG alias.
     */
    private fun loadDkgSecret(): ByteArray {
        val requestId = requestIdContext.get()
            ?: throw KeepMobileException.StorageException("No request context - call setRequestIdContext first")
        val rsa = consumePendingCipher(requestId, CipherRole.DECRYPT)
            ?: throw KeepMobileException.StorageException("No authenticated cipher available for this request")

        // Through [PrefRead] for the same reason as loadMetadata: getString
        // resolves an unreadable entry to null, which reports a stash that is
        // present and will not decrypt as never having been written. Here that
        // surfaces as "pending DKG marker has no matching secret to recover"
        // rather than as a permissive default, so it is the wrong reason rather
        // than a silent one, but it is the same collapse.
        val wrappedRead = dkgSecretPrefs.readString(KEY_DKG_WRAPPED)
        val ivRead = dkgSecretPrefs.readString(KEY_DKG_IV)
        val dataRead = dkgSecretPrefs.readString(KEY_DKG_DATA)
        when (metadataRead(wrappedRead, ivRead, dataRead)) {
            MetadataRead.NotStored -> throw KeepMobileException.StorageNotFound()
            MetadataRead.Faulted -> throw KeepMobileException.StorageException(
                "the DKG secret is stored but unreadable"
            )
            MetadataRead.Stored -> Unit
        }
        check(
            wrappedRead is PrefRead.Found &&
                ivRead is PrefRead.Found &&
                dataRead is PrefRead.Found
        ) { "Stored means all three entries read" }
        val wrapped = wrappedRead.value
        val ivB64 = ivRead.value
        val dataB64 = dataRead.value

        val aesKey = runCatching { rsa.doFinal(Base64.decode(wrapped, Base64.NO_WRAP)) }
            .getOrElse { throw KeepMobileException.StorageException("Failed to unwrap DKG secret") }
        return try {
            val gcm = Cipher.getInstance("AES/GCM/NoPadding")
            gcm.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(aesKey, "AES"),
                GCMParameterSpec(128, Base64.decode(ivB64, Base64.NO_WRAP))
            )
            gcm.doFinal(Base64.decode(dataB64, Base64.NO_WRAP))
        } catch (e: Exception) {
            // A decrypt failure here is not proof of corruption (e.g. a spent
            // cipher). Never wipe the stash on a read error — it guards a live
            // share (INVARIANTS #1); the caller retries or discards explicitly.
            throw KeepMobileException.StorageException("Failed to decrypt DKG secret")
        } finally {
            java.util.Arrays.fill(aesKey, 0)
        }
    }

    /**
     * A biometric-bindable RSA-decrypt [Cipher] for the pending-DKG secret, to be
     * wrapped in a BiometricPrompt.CryptoObject and, once authorized, queued via
     * [setPendingCipher] before calling `recoverDkgShare`. Null when no secret is
     * stored, so the UI can skip the prompt.
     */
    fun getDkgSecretDecryptCipher(): Cipher? {
        if (!dkgSecretPrefs.contains(KEY_DKG_WRAPPED)) return null
        if (!keyStore.containsAlias(DKG_SECRET_ALIAS)) return null
        val privateKey = keyStore.getKey(DKG_SECRET_ALIAS, null)
            ?: throw KeepMobileException.StorageException("DKG secret key missing")
        return runCatching {
            Cipher.getInstance(RSA_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, privateKey, oaepSpec())
            }
        }.getOrElse { e -> throw cipherInitFailure(e, "decryption") }
    }

    @Synchronized
    private fun deleteDkgSecret() {
        if (!dkgSecretPrefs.edit().clear().commit()) {
            throw KeepMobileException.StorageException("Failed to clear DKG secret")
        }
        try {
            if (keyStore.containsAlias(DKG_SECRET_ALIAS)) {
                keyStore.deleteEntry(DKG_SECRET_ALIAS)
            }
        } catch (e: Exception) {
            throw KeepMobileException.StorageException("Failed to delete DKG secret key")
        }
    }
}
