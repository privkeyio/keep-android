package io.privkey.keep

import android.content.Context
import android.content.ContextWrapper
import android.content.pm.ProviderInfo
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.privkey.keep.nip55.Nip55ContentProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** A background request can arrive before Keep has started, and waits for this. */
@RunWith(AndroidJUnit4::class)
class AppStartTest {

    @Test
    fun startingIsOverOnceTheAppRuns() =
        assertTrue(ApplicationProvider.getApplicationContext<KeepMobileApp>().awaitStarted(0))

    @Test
    fun anAppThatHasNotStartedIsNotReady() = assertFalse(KeepMobileApp().awaitStarted(50))

    @Test
    fun aFewRequestsWaitForTheStartAndTheRestAreToldToTryAgain() {
        val notStarted = KeepMobileApp()
        val context = object : ContextWrapper(ApplicationProvider.getApplicationContext()) {
            override fun getApplicationContext(): Context = notStarted
        }
        val provider = Nip55ContentProvider().apply { attachInfo(context, ProviderInfo()) }
        val uri = Uri.parse("content://io.privkey.keep.GET_PUBLIC_KEY")
        val answers = LinkedBlockingQueue<String>()

        repeat(9) {
            thread {
                answers.add(
                    runCatching {
                        provider.query(uri, null, null, null, null).use { cursor ->
                            requireNotNull(cursor).moveToFirst()
                            cursor.getString(cursor.getColumnIndexOrThrow("error"))
                        }
                    }.getOrElse { it.toString() }
                )
            }
        }

        val starting = "Keep is starting, please try again"
        assertEquals(starting, answers.poll(5, TimeUnit.SECONDS))
        assertNull("the others should still be waiting", answers.poll(3, TimeUnit.SECONDS))
        repeat(8) { assertEquals(starting, answers.poll(15, TimeUnit.SECONDS)) }
    }
}
