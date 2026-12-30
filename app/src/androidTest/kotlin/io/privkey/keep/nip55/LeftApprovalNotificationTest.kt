package io.privkey.keep.nip55

import android.Manifest
import android.accessibilityservice.AccessibilityService
import android.app.Activity
import android.app.Application
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.service.ReopenApprovalActivity
import io.privkey.keep.service.SigningNotificationManager
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** An approval left without an answer is only reachable from its notification. */
@RunWith(AndroidJUnit4::class)
class LeftApprovalNotificationTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val notifications = context.getSystemService(NotificationManager::class.java)

    @Before
    fun allowNotifications() = instrumentation.uiAutomation
        .grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)

    @After
    fun clear() = notifications.cancelAll()

    private fun approval() = Intent(context, Nip55Activity::class.java).apply {
        action = Intent.ACTION_VIEW
        data = Uri.parse("nostrsigner:hi")
        putExtra("type", "nip44_encrypt")
        val callers = (context.applicationContext as KeepMobileApp).getCallerVerificationStore()!!
        putExtra("nip55_nonce", callers.generateNonce(instrumentation.context.packageName))
    }

    private fun shown() = notifications.activeNotifications.firstOrNull { it.tag == SigningNotificationManager.TAG }

    private fun <T> eventually(what: String, check: () -> T?): T {
        val deadline = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < deadline) {
            check()?.let { return it }
            Thread.sleep(100)
        }
        throw AssertionError("not within 10 s: $what")
    }

    @Test
    fun leavingAnApproval_notifies_andTheTapBringsItBack() {
        ActivityScenario.launchActivityForResult<Nip55Activity>(approval()).use { scenario ->
            lateinit var before: Nip55Activity
            scenario.onActivity { before = it }
            Thread.sleep(3_000)
            assertNull("nothing while it is on screen", shown())

            instrumentation.uiAutomation.performGlobalAction(AccessibilityService.GLOBAL_ACTION_HOME)
            val notification = eventually("the notification") { shown() }
            assertEquals(Lifecycle.State.CREATED, scenario.state)

            notification.notification.contentIntent.send()
            eventually("the approval in front") { true.takeIf { scenario.state == Lifecycle.State.RESUMED } }
            scenario.onActivity { assertEquals("the same approval", before, it) }
            eventually("the notification gone") { true.takeIf { shown() == null } }
        }
    }

    /** The asking app can put a screen of its own over the approval, and the tap would lead to that screen. */
    @Test
    fun coveringAnApproval_doesNotNotify() {
        ActivityScenario.launchActivityForResult<Nip55Activity>(approval()).use { scenario ->
            scenario.onActivity {
                it.startActivity(Intent().setClassName(it, "androidx.activity.ComponentActivity"))
            }
            eventually("the approval covered") { true.takeIf { scenario.state == Lifecycle.State.CREATED } }
            Thread.sleep(3_000)
            assertNull(shown())
        }
    }

    /** Once the approval is in front, this screen is paused, and Android may stop it only much later. */
    @Test
    fun aPausedReopenScreen_doesNotOpenTheAppPage() {
        val app = context.applicationContext as Application
        val reopen = CompletableFuture<ReopenApprovalActivity>()
        val pauseAtOnce = object : Application.ActivityLifecycleCallbacks {
            override fun onActivityPostResumed(activity: Activity) {
                if (activity is ReopenApprovalActivity && !reopen.isDone) {
                    instrumentation.callActivityOnPause(activity)
                    reopen.complete(activity)
                }
            }
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityResumed(activity: Activity) = Unit
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) = Unit
        }
        app.registerActivityLifecycleCallbacks(pauseAtOnce)
        try {
            context.startActivity(ReopenApprovalActivity.intent(context, -1, context.packageName))
            val activity = reopen.get(10, TimeUnit.SECONDS)
            Thread.sleep(2_500)
            assertFalse(activity.isFinishing)
            instrumentation.runOnMainSync { activity.finish() }
        } finally {
            app.unregisterActivityLifecycleCallbacks(pauseAtOnce)
        }
    }

    @Test
    fun switchingAccounts_removesTheNotification() {
        ActivityScenario.launchActivityForResult<Nip55Activity>(approval()).use {
            instrumentation.uiAutomation.performGlobalAction(AccessibilityService.GLOBAL_ACTION_HOME)
            assertNotNull(eventually("the notification") { shown() })
            runBlocking { (context.applicationContext as KeepMobileApp).onAccountSwitched() }
            eventually("the notification gone") { true.takeIf { shown() == null } }
        }
    }

    @Test
    fun closingAnApprovalInTheBackground_removesItsNotification() {
        ActivityScenario.launchActivityForResult<Nip55Activity>(approval()).use { scenario ->
            lateinit var activity: Nip55Activity
            scenario.onActivity { activity = it }
            instrumentation.uiAutomation.performGlobalAction(AccessibilityService.GLOBAL_ACTION_HOME)
            assertNotNull(eventually("the notification") { shown() })
            instrumentation.runOnMainSync { activity.finish() }
            eventually("the notification gone") { true.takeIf { shown() == null } }
        }
    }
}
