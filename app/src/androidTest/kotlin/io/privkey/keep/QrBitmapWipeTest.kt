package io.privkey.keep

import android.graphics.Bitmap
import android.graphics.Color
import androidx.compose.foundation.layout.Column
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.test.captureToImage
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.privkey.keep.ui.theme.KeepAndroidTheme
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking

@RunWith(AndroidJUnit4::class)
class QrBitmapWipeTest {

    @Suppress("DEPRECATION")
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun qrDisplaysSwapFramesAndLeaveWithTheShownQrIntact() {
        var shown by mutableStateOf(true)
        var single by mutableStateOf("single-a")
        var frames by mutableStateOf(listOf("frame-a1", "frame-a2"))
        var alpha by mutableStateOf(1f)
        compose.setContent {
            KeepAndroidTheme {
                if (shown) {
                    Column(Modifier.graphicsLayer { this.alpha = alpha }) {
                        QrCodeDisplay(data = single, label = "single-qr")
                        AnimatedQrCodeDisplay(frames = frames, label = "animated-qr", fullData = "full")
                    }
                }
            }
        }
        compose.waitUntil(10_000) {
            compose.onAllNodesWithContentDescription("single-qr").fetchSemanticsNodes().isNotEmpty() &&
                compose.onAllNodesWithContentDescription("animated-qr").fetchSemanticsNodes().isNotEmpty()
        }
        single = "single-b"
        frames = listOf("frame-b1", "frame-b2", "frame-b3")
        compose.mainClock.advanceTimeBy(2_000)
        compose.waitForIdle()
        compose.waitUntil(10_000) {
            compose.onAllNodesWithContentDescription("single-qr").fetchSemanticsNodes().isNotEmpty()
        }
        compose.waitUntil(10_000) {
            compose.onAllNodesWithText("of 3", substring = true).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithContentDescription("animated-qr").assertExists()
        // Zeroed pixels show only once a frame is drawn again, so one is forced before the capture.
        alpha = 0.99f
        compose.waitForIdle()
        assertTrue("the QR on screen was wiped while shown", compose.onNodeWithContentDescription("single-qr").captureToImage().hasDarkPixels())
        assertTrue("the QR on screen was wiped while shown", compose.onNodeWithContentDescription("animated-qr").captureToImage().hasDarkPixels())
        shown = false
        compose.waitForIdle()
        compose.onNodeWithContentDescription("single-qr").assertDoesNotExist()
    }

    @Test
    fun aGeneratedQrCodeCanBeErasedBeforeItIsReleased() {
        val bmp = generateQrCode("ncryptsec1qgg9947rlpvqu76pj5ecreduyjvj")
        assertNotNull(bmp)
        bmp!!
        assertTrue("the QR bitmap must be mutable so its pixels can be zeroed", bmp.isMutable)
        val pixels = IntArray(bmp.width * bmp.height)
        bmp.getPixels(pixels, 0, bmp.width, 0, 0, bmp.width, bmp.height)
        assertTrue(pixels.any { it == Color.BLACK })

        bmp.eraseColor(0)
        bmp.getPixels(pixels, 0, bmp.width, 0, 0, bmp.width, bmp.height)
        assertTrue(pixels.all { it == 0 })

        bmp.wipe()
        assertTrue(bmp.isZeroed())
    }
    @Test
    fun wipingTwiceOrWipingAnImmutableBitmapDoesNotThrow() {
        val qr = generateQrCode("x")!!
        qr.wipe()
        qr.wipe()
        assertTrue(qr.isZeroed())
        // A draw of a wiped bitmap draws blank rather than crash.
        android.graphics.Canvas(Bitmap.createBitmap(qr.width, qr.height, Bitmap.Config.ARGB_8888)).drawBitmap(qr, 0f, 0f, null)

        val immutable = Bitmap.createBitmap(IntArray(4), 2, 2, Bitmap.Config.ARGB_8888)
        assertFalse(immutable.isMutable)
        immutable.wipe()
        assertTrue(immutable.isRecycled)
    }

    @Test
    fun qrCodesMadeForACallerCancelledMidGenerationAreWiped() = runBlocking {
        val made = mutableListOf<Bitmap>()
        val firstMade = CompletableDeferred<Unit>()
        val release = CountDownLatch(1)
        val job = async(Dispatchers.IO) {
            generateQrCodes(listOf("frame-1", "frame-2")) { content ->
                if (content == "frame-2") {
                    firstMade.complete(Unit)
                    release.await(10, TimeUnit.SECONDS)
                }
                generateQrCode(content)!!.also { synchronized(made) { made += it } }
            }
        }
        firstMade.await()
        job.cancel()
        release.countDown()
        val thrown = runCatching { job.await() }.exceptionOrNull()
        assertTrue(thrown is CancellationException)
        assertTrue(made.size == 2)
        assertTrue("every bitmap made for a cancelled caller is wiped", made.all { it.isZeroed() })
    }

    private fun Bitmap.isZeroed(): Boolean {
        val pixels = IntArray(width * height)
        getPixels(pixels, 0, width, 0, 0, width, height)
        return pixels.all { it == 0 }
    }

    private fun ImageBitmap.hasDarkPixels(): Boolean {
        val map = toPixelMap()
        return (0 until map.width).any { x -> (0 until map.height).any { y -> map[x, y].luminance() < 0.5f } }
    }
}
