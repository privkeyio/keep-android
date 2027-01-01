package io.privkey.keep

import io.privkey.keep.ui.components.KeepCard
import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import android.content.ContextWrapper
import android.graphics.Bitmap
import android.os.Build
import android.os.Looper
import android.os.PersistableBundle
import android.view.WindowManager
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import io.privkey.keep.BuildConfig
import io.privkey.keep.ui.components.KeepOutlinedButton
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.lang.ref.WeakReference
import java.security.MessageDigest
import java.util.Arrays

private const val MAX_PASSPHRASE_LENGTH = 256
private const val QR_SIZE = 300
private const val FRAME_DURATION_MS = 800
private const val CLIPBOARD_CLEAR_DELAY_MS = 10_000L

internal class SecurePassphrase {
    private var chars: CharArray = CharArray(0)

    val length: Int get() = chars.size

    fun update(newValue: String) {
        if (newValue.length <= MAX_PASSPHRASE_LENGTH) {
            Arrays.fill(chars, '\u0000')
            chars = newValue.toCharArray()
        }
    }

    fun updateFromChars(newValue: CharArray) {
        if (newValue.size <= MAX_PASSPHRASE_LENGTH) {
            Arrays.fill(chars, '\u0000')
            chars = newValue.copyOf()
        }
    }

    fun clear() {
        Arrays.fill(chars, '\u0000')
        chars = CharArray(0)
    }

    fun toCharArray(): CharArray = chars.copyOf()

    // UTF-8 encode the passphrase into a fresh ByteArray without ever materializing
    // an immutable String (which could not be wiped and would linger on the heap).
    // Caller owns the result and must zero it after use.
    fun toUtf8Bytes(): ByteArray {
        val encoded = Charsets.UTF_8.encode(java.nio.CharBuffer.wrap(chars))
        val out = ByteArray(encoded.remaining())
        encoded.get(out)
        if (encoded.hasArray()) Arrays.fill(encoded.array(), 0.toByte())
        return out
    }

    fun contentEquals(other: SecurePassphrase): Boolean = chars.contentEquals(other.chars)

    fun any(predicate: (Char) -> Boolean): Boolean = chars.any(predicate)
}

internal class SecureShareData(private val maxLength: Int) {
    private var chars: CharArray = CharArray(0)

    val length: Int get() = chars.size

    fun update(newValue: String): Boolean {
        if (newValue.length > maxLength) return false
        Arrays.fill(chars, '\u0000')
        chars = newValue.toCharArray()
        return true
    }

    // Decode UTF-8 bytes into the backing CharArray without ever materializing a String.
    // The caller still owns `bytes` and is responsible for wiping them.
    fun updateFromBytes(bytes: ByteArray): Boolean {
        val decoded = Charsets.UTF_8.decode(java.nio.ByteBuffer.wrap(bytes))
        if (decoded.remaining() > maxLength) {
            if (decoded.hasArray()) Arrays.fill(decoded.array(), 0.toChar())
            return false
        }
        Arrays.fill(chars, 0.toChar())
        val out = CharArray(decoded.remaining())
        decoded.get(out)
        chars = out
        if (decoded.hasArray()) Arrays.fill(decoded.array(), 0.toChar())
        return true
    }

    fun clear() {
        Arrays.fill(chars, '\u0000')
        chars = CharArray(0)
    }

    fun isNotBlank(): Boolean = chars.isNotEmpty() && chars.any { !it.isWhitespace() }

    fun words(): List<String> =
        wordsAsCharArrays().map { word -> String(word).also { Arrays.fill(word, '\u0000') } }

    fun valueUnsafe(): String = String(chars)

    // UTF-8 encode the stored chars into a fresh ByteArray without ever constructing an
    // immutable String (which could not be wiped and would linger on the heap). The
    // caller owns the result and must zero it after use.
    fun toUtf8Bytes(): ByteArray {
        val encoded = Charsets.UTF_8.encode(java.nio.CharBuffer.wrap(chars))
        val out = ByteArray(encoded.remaining())
        encoded.get(out)
        if (encoded.hasArray()) Arrays.fill(encoded.array(), 0.toByte())
        return out
    }

    // Splits the stored chars into per-word CharArrays without ever constructing a full
    // String over the sensitive data. Returned arrays are owned by the caller and should
    // be wiped (Arrays.fill(..., '\u0000')) as soon as they are no longer needed.
    fun wordsAsCharArrays(): List<CharArray> {
        if (chars.isEmpty()) return emptyList()
        val result = mutableListOf<CharArray>()
        var start = -1
        for (i in chars.indices) {
            val isWs = chars[i].isWhitespace()
            if (!isWs && start == -1) {
                start = i
            } else if (isWs && start != -1) {
                result.add(chars.copyOfRange(start, i))
                start = -1
            }
        }
        if (start != -1) {
            result.add(chars.copyOfRange(start, chars.size))
        }
        return result
    }

    override fun toString(): String = "<redacted>"
}

@Composable
private fun QrDisplayContainer(
    label: String,
    copyData: String,
    onCopied: () -> Unit,
    modifier: Modifier = Modifier,
    onTapToCopy: (() -> Unit)? = null,
    extraContent: @Composable (ColumnScope.() -> Unit)? = null,
    qrContent: @Composable BoxScope.() -> Unit
) {
    val context = LocalContext.current

    Column(
        modifier = modifier,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Box(
            modifier = Modifier
                .size(QR_SIZE.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(Color.White)
                .clickable {
                    if (onTapToCopy != null) {
                        onTapToCopy()
                    } else {
                        copySensitiveText(context, copyData)
                        onCopied()
                    }
                },
            contentAlignment = Alignment.Center,
            content = qrContent
        )

        if (extraContent != null) {
            Spacer(modifier = Modifier.height(8.dp))
            extraContent()
        }

        Spacer(modifier = Modifier.height(12.dp))

        Text(
            text = label,
            style = MaterialTheme.typography.titleMedium
        )

        Text(
            text = stringResource(R.string.qr_code_tap_to_copy),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun rememberAnimatedFrameIndex(frameCount: Int): Int {
    val safeCount = frameCount.coerceAtLeast(1)
    val infiniteTransition = rememberInfiniteTransition(label = "qr_frame")
    val frameProgress by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = safeCount.toFloat(),
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = safeCount * FRAME_DURATION_MS,
                easing = LinearEasing
            )
        ),
        label = "frame_index"
    )
    return frameProgress.toInt().coerceIn(0, safeCount - 1)
}

@Composable
fun QrCodeDisplay(
    data: String,
    label: String,
    modifier: Modifier = Modifier,
    onTapToCopy: (() -> Unit)? = null,
    onCopied: () -> Unit = {}
) {
    val bitmapState = produceState<Bitmap?>(initialValue = null, key1 = data) {
        value = null
        value = generateQrCodes(listOf(data)).firstOrNull()
    }
    val bitmap = bitmapState.value
    DisposableEffect(bitmap) {
        onDispose { bitmap?.wipe() }
    }
    // Catches a bitmap written in the same frame the screen leaves, before the keyed effect sees it.
    DisposableEffect(Unit) {
        onDispose { bitmapState.value?.wipe() }
    }

    QrDisplayContainer(
        label = label,
        copyData = data,
        onCopied = onCopied,
        modifier = modifier,
        onTapToCopy = onTapToCopy,
        qrContent = {
            val bmp = bitmap
            if (bmp != null) {
                Image(
                    bitmap = bmp.asImageBitmap(),
                    contentDescription = label,
                    modifier = Modifier.size((QR_SIZE - 32).dp)
                )
            } else {
                CircularProgressIndicator()
            }
        }
    )
}

@Composable
fun AnimatedQrCodeDisplay(
    frames: List<String>,
    label: String,
    fullData: String,
    modifier: Modifier = Modifier,
    onCopied: () -> Unit = {}
) {
    var bitmaps by remember { mutableStateOf<List<Bitmap>>(emptyList()) }
    var generationError by remember { mutableStateOf(false) }

    LaunchedEffect(frames) {
        val generated = generateQrCodes(frames)
        generationError = generated.size != frames.size
        bitmaps = generated
    }

    // Zeroed once the UI has moved off these bitmaps.
    DisposableEffect(bitmaps) {
        val shown = bitmaps
        onDispose { shown.forEach { it.wipe() } }
    }
    DisposableEffect(Unit) {
        onDispose { bitmaps.forEach { it.wipe() } }
    }

    val currentFrame = rememberAnimatedFrameIndex(bitmaps.size)

    QrDisplayContainer(
        label = label,
        copyData = fullData,
        onCopied = onCopied,
        modifier = modifier,
        extraContent = {
            if (generationError) {
                Text(
                    text = stringResource(R.string.qr_code_frames_failed),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            if (bitmaps.size > 1) {
                LinearProgressIndicator(
                    progress = { (currentFrame + 1).toFloat() / bitmaps.size },
                    modifier = Modifier.width(QR_SIZE.dp)
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.qr_code_frame_progress, currentFrame + 1, bitmaps.size),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        },
        qrContent = {
            if (bitmaps.isNotEmpty() && currentFrame < bitmaps.size) {
                Image(
                    bitmap = bitmaps[currentFrame].asImageBitmap(),
                    contentDescription = label,
                    modifier = Modifier.size((QR_SIZE - 32).dp)
                )
            } else {
                CircularProgressIndicator()
            }
        }
    )
}

// A mutable bitmap is only zeroed and left for the collector to free, about 360 KB of native
// memory each until then. A layer was seen recording a draw of a bitmap already wiped, which a
// recycled bitmap crashes and a zeroed one draws blank. Recycle again once that draw is explained.
internal fun Bitmap.wipe() {
    if (isRecycled) return
    if (isMutable) eraseColor(0) else recycle()
}

// withContext returns only after its block finishes, so a cancelled caller still sees and wipes what was made.
internal suspend fun generateQrCodes(
    contents: List<String>,
    generate: (String) -> Bitmap? = ::generateQrCode
): List<Bitmap> {
    val made = ArrayList<Bitmap>(contents.size)
    try {
        withContext(Dispatchers.Default) { contents.mapNotNullTo(made, generate) }
    } catch (t: Throwable) {
        made.forEach { it.wipe() }
        throw t
    }
    return made
}

internal fun generateQrCode(content: String): Bitmap? {
    return try {
        val hints = mapOf(
            EncodeHintType.MARGIN to 1,
            EncodeHintType.ERROR_CORRECTION to com.google.zxing.qrcode.decoder.ErrorCorrectionLevel.M
        )
        val bitMatrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, QR_SIZE, QR_SIZE, hints)
        val black = Color.Black.toArgb()
        val white = Color.White.toArgb()
        val pixels = IntArray(bitMatrix.width * bitMatrix.height) { i ->
            if (bitMatrix[i % bitMatrix.width, i / bitMatrix.width]) black else white
        }
        try {
            Bitmap.createBitmap(bitMatrix.width, bitMatrix.height, Bitmap.Config.ARGB_8888).apply {
                setPixels(pixels, 0, bitMatrix.width, 0, 0, bitMatrix.width, bitMatrix.height)
            }
        } finally {
            pixels.fill(0)
            bitMatrix.clear()
        }
    } catch (e: Exception) {
        if (BuildConfig.DEBUG) {
            android.util.Log.w("QrCodeDisplay", "Failed to generate QR code", e)
        }
        null
    }
}

private object ClipboardClearManager {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var clearJob: Job? = null

    private fun hashContent(text: String): ByteArray {
        return MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
    }

    fun scheduleClear(clipboard: ClipboardManager, text: String, delayMs: Long) {
        clearJob?.cancel()
        val localHash = hashContent(text)
        clearJob = scope.launch {
            try {
                delay(delayMs)
                val currentText = clipboard.primaryClip?.getItemAt(0)?.text?.toString() ?: return@launch
                if (!localHash.contentEquals(hashContent(currentText))) return@launch

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    clipboard.clearPrimaryClip()
                } else {
                    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            } finally {
                Arrays.fill(localHash, 0.toByte())
            }
        }
    }
}

internal fun copyPublicText(context: Context, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    clipboard.setPrimaryClip(ClipData.newPlainText("", text))
}

internal fun copySensitiveText(context: Context, text: String, autoClear: Boolean = true) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    val clip = ClipData.newPlainText("", text)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
    }
    clipboard.setPrimaryClip(clip)
    if (autoClear) ClipboardClearManager.scheduleClear(clipboard, text, CLIPBOARD_CLEAR_DELAY_MS)
}

private object SecureScreenManager {
    private var refCount = 0
    private var activityRef: WeakReference<Activity>? = null

    fun acquire(activity: Activity) {
        checkMainThread()
        val currentActivity = activityRef?.get()
        if (currentActivity !== activity) {
            refCount = 0
            activityRef = WeakReference(activity)
        }
        if (refCount == 0) {
            activity.window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
        }
        refCount++
    }

    fun release(activity: Activity) {
        checkMainThread()
        if (activityRef?.get() !== activity) return
        if (refCount <= 0) {
            refCount = 0
            return
        }
        refCount--
        if (refCount == 0) {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    private fun checkMainThread() {
        check(Looper.myLooper() == Looper.getMainLooper()) {
            "SecureScreenManager must be called from the main thread"
        }
    }
}

private fun Context.findActivity(): Activity? {
    var ctx = this
    while (ctx is ContextWrapper) {
        if (ctx is Activity) return ctx
        ctx = ctx.baseContext
    }
    return null
}

internal fun setSecureScreen(context: Context, secure: Boolean) {
    val activity = context.findActivity() ?: run {
        if (BuildConfig.DEBUG) {
            android.util.Log.w("SecureScreen", "setSecureScreen called with non-Activity context: ${context.javaClass.name}")
        }
        return
    }
    if (secure) SecureScreenManager.acquire(activity) else SecureScreenManager.release(activity)
}

/** Keeps the screen out of screenshots and recordings while this is part of it. */
@Composable
internal fun BlockScreenshots() {
    val context = LocalContext.current
    DisposableEffect(context) {
        setSecureScreen(context, true)
        onDispose { setSecureScreen(context, false) }
    }
}

@Composable
internal fun NpubDisplay(npub: String) {
    val context = LocalContext.current
    val copiedToastMessage = stringResource(R.string.qr_code_npub_copied)
    KeepCard(contentPadding = PaddingValues(0.dp)) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = stringResource(R.string.qr_code_npub_label),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = io.privkey.keep.uniffi.truncateStr(npub, 12u, 8u),
                style = MaterialTheme.typography.bodyMedium
            )
        }
    }
    Spacer(modifier = Modifier.height(8.dp))
    KeepOutlinedButton(
        onClick = {
            copyPublicText(context, npub)
            Toast.makeText(context, copiedToastMessage, Toast.LENGTH_SHORT).show()
        },
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(stringResource(R.string.qr_code_copy_npub))
    }
}
