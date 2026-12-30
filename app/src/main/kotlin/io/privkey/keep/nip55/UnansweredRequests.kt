package io.privkey.keep.nip55

import android.Manifest
import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import io.privkey.keep.MainActivity
import io.privkey.keep.R
import io.privkey.keep.nip46.nostrconnectDisplayName
import io.privkey.keep.uniffi.Nip55RequestType
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.security.MessageDigest

/**
 * Finds background requests that needed the user but never reached them.
 *
 * A null provider result tells the calling app to open the approval screen, so most of
 * them are answered there moments later. [notify] runs only for a request whose approval
 * screen did not open within [graceMs], at most once per app every [quietMs].
 *
 * Everything is keyed by the caller Android verified, so an app can only affect
 * notifications about itself. While a screen for that app is open its other requests
 * wait, since apps ask for several and then open them one at a time.
 */
internal class UnansweredRequests(
    private val graceMs: Long,
    private val quietMs: Long,
    private val now: () -> Long,
    private val schedule: (Long, () -> Unit) -> Unit,
    private val notify: (String, Nip55RequestType) -> Unit,
) {
    private data class Request(val type: Nip55RequestType, val contentHash: String)
    private class Screen(val callerPackage: String, val shown: MutableSet<Request> = mutableSetOf())

    private val waiting = HashMap<String, LinkedHashMap<Request, Long>>()
    private val screens = HashMap<Any, Screen>()
    private val notifiedAt = HashMap<String, Long>()
    private val reportedAt = HashMap<Pair<String, Nip55RequestType>, Long>()

    /** Whether to log the request: once per app and type every [quietMs], so none can flood the log. */
    @Synchronized
    fun shouldLog(callerPackage: String, type: Nip55RequestType): Boolean {
        val time = now()
        if (reportedAt[callerPackage to type]?.let { time - it < quietMs } == true) return false
        reportedAt[callerPackage to type] = time
        return true
    }

    /** Forgets every app. */
    @Synchronized
    fun reset() {
        waiting.clear()
        notifiedAt.clear()
        reportedAt.clear()
    }

    @Synchronized
    fun needsApproval(callerPackage: String, type: Nip55RequestType, content: String) {
        val request = requestOf(type, content)
        if (screens.values.any { it.callerPackage == callerPackage && request in it.shown }) return
        val requests = waiting.getOrPut(callerPackage) { LinkedHashMap() }
        if (request in requests || requests.size >= MAX_WAITING_PER_APP) return
        requests[request] = now() + graceMs
        schedule(graceMs) { check(callerPackage) }
    }

    @Synchronized
    fun screenShows(screen: Any, callerPackage: String, type: Nip55RequestType, content: String) {
        if (screens[screen]?.callerPackage != callerPackage) {
            screenClosed(screen)
            screens[screen] = Screen(callerPackage)
        }
        val request = requestOf(type, content)
        screens.getValue(screen).shown += request
        waiting[callerPackage]?.remove(request)
    }

    @Synchronized
    fun screenClosed(screen: Any) {
        val callerPackage = screens.remove(screen)?.callerPackage ?: return
        val requests = waiting[callerPackage]?.takeIf { it.isNotEmpty() } ?: return
        val due = now() + graceMs
        requests.keys.toList().forEach { requests[it] = due }
        schedule(graceMs) { check(callerPackage) }
    }

    @Synchronized
    private fun check(callerPackage: String) {
        if (screens.values.any { it.callerPackage == callerPackage }) return
        val requests = waiting[callerPackage] ?: return
        val time = now()
        val due = requests.filterValues { it <= time }.keys.toList()
        requests.keys.removeAll(due.toSet())
        if (requests.isEmpty()) waiting.remove(callerPackage)
        val latest = due.lastOrNull() ?: return
        if (notifiedAt[callerPackage]?.let { time - it < quietMs } == true) return
        notifiedAt[callerPackage] = time
        notify(callerPackage, latest.type)
    }

    // The public key request has no content of its own, and apps fill it in differently.
    private fun requestOf(type: Nip55RequestType, content: String) =
        Request(type, if (type == Nip55RequestType.GET_PUBLIC_KEY) "" else sha256(content))

    private fun sha256(value: String): String =
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray())
            .joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    private companion object {
        const val MAX_WAITING_PER_APP = 100
    }
}

/** Names the app and the kind of request, never its content. */
internal class UnansweredRequestNotifier(private val context: Context) {
    private val manager = NotificationManagerCompat.from(context)

    init {
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.notification_channel_unanswered),
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply {
            description = context.getString(R.string.notification_channel_unanswered_description)
        }
        context.getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    fun requests(scope: CoroutineScope) = UnansweredRequests(
        graceMs = GRACE_MS,
        quietMs = QUIET_MS,
        now = SystemClock::elapsedRealtime,
        schedule = { wait, check ->
            scope.launch {
                delay(wait + TIMER_SLACK_MS)
                check()
            }
        },
        notify = ::post,
    )

    fun cancel(callerPackage: String) = manager.cancel(callerPackage, NOTIFICATION_ID)

    /** Asks Android what is showing, so notices from before a restart go too. */
    fun cancelAll() = manager.activeNotifications.filter { it.id == NOTIFICATION_ID }
        .forEach { manager.cancel(it.tag, it.id) }

    /** Posted once, when the choice opens. Opening Keep shows the choice itself. */
    @SuppressLint("MissingPermission")
    fun postManualChoice() {
        if (!canPost()) return
        val contentIntent = PendingIntent.getActivity(
            context, MANUAL_CHOICE_ID, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val text = context.getString(R.string.manual_choice_card)
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.manual_choice_title))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setContentIntent(contentIntent)
            .build()
        manager.notify(MANUAL_CHOICE_ID, notification)
    }

    fun cancelManualChoice() = manager.cancel(MANUAL_CHOICE_ID)

    private fun canPost() = ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
        PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    private fun post(callerPackage: String, type: Nip55RequestType) {
        if (!canPost()) return
        val appLabel = nostrconnectDisplayName(
            runCatching {
                val pm = context.packageManager
                pm.getApplicationLabel(pm.getApplicationInfo(callerPackage, 0)).toString()
            }.getOrNull()
        ) ?: callerPackage
        val intent = Intent().setClassName(context, SHOW_APP_ALIAS)
            .setIdentifier(callerPackage)
            .putExtra(EXTRA_PACKAGE, callerPackage)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        val contentIntent = PendingIntent.getActivity(
            context, NOTIFICATION_ID, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val text = context.getString(R.string.notification_unanswered_text, type.headerTitle(context), appLabel)
        val lockScreen = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(context.getString(R.string.notification_unanswered_public))
            .build()
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.notification_unanswered_title, appLabel))
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText("$text\n$callerPackage"))
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(lockScreen)
            .setAutoCancel(true)
            .setContentIntent(contentIntent)
            .build()
        manager.notify(callerPackage, NOTIFICATION_ID, notification)
    }

    companion object {
        // Not exported, so only Keep's own notification can open an app's page.
        const val SHOW_APP_ALIAS = "io.privkey.keep.ShowApp"
        const val EXTRA_PACKAGE = "extra_package"
        const val CHANNEL_ID = "unanswered_requests"
        const val NOTIFICATION_ID = 0x4B43
        const val MANUAL_CHOICE_ID = 0x4B44
        const val GRACE_MS = 4_000L
        private const val QUIET_MS = 5 * 60_000L
        private const val TIMER_SLACK_MS = 100L
    }
}
