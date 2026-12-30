package io.privkey.keep.service

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import io.privkey.keep.R
import io.privkey.keep.nip46.nostrconnectDisplayName
import io.privkey.keep.nip55.headerTitle
import io.privkey.keep.uniffi.Nip55RequestType

/** Leads back to an approval the user left without answering, one for each task that holds one. */
class SigningNotificationManager(private val context: Context) {
    private val manager = NotificationManagerCompat.from(context)

    init {
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.notification_channel_signing_requests),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = context.getString(R.string.notification_channel_signing_requests_description)
            setShowBadge(true)
            enableVibration(true)
            enableLights(true)
            lockscreenVisibility = Notification.VISIBILITY_SECRET
        }
        manager.createNotificationChannel(channel)
    }

    @SuppressLint("MissingPermission")
    fun show(requestType: Nip55RequestType, callerPackage: String, taskId: Int) {
        if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val open = PendingIntent.getActivity(
            context,
            taskId,
            ReopenApprovalActivity.intent(context, taskId, callerPackage),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val label = nostrconnectDisplayName(getAppLabel(callerPackage)) ?: callerPackage
        val public = builder(context.getString(R.string.app_name), context.getString(R.string.notification_signing_request_pending), open)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .build()
        val notification = builder(requestType.headerTitle(context), context.getString(R.string.notification_request_from, label), open)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setPublicVersion(public)
            .build()
        manager.notify(TAG, taskId, notification)
    }

    fun cancel(taskId: Int) = manager.cancel(TAG, taskId)

    fun cancelAll() = manager.activeNotifications.filter { it.tag == TAG }.forEach { manager.cancel(it.tag, it.id) }

    private fun getAppLabel(packageName: String): String? = runCatching {
        val appInfo = context.packageManager.getApplicationInfo(packageName, 0)
        context.packageManager.getApplicationLabel(appInfo).toString()
    }.getOrNull()

    private fun builder(title: String, text: String, open: PendingIntent) = NotificationCompat.Builder(context, CHANNEL_ID)
        .setSmallIcon(R.drawable.ic_notification)
        .setContentTitle(title)
        .setContentText(text)
        .setPriority(NotificationCompat.PRIORITY_HIGH)
        .setCategory(NotificationCompat.CATEGORY_MESSAGE)
        .setAutoCancel(true)
        .setContentIntent(open)

    companion object {
        const val CHANNEL_ID = "signing_requests"
        const val TAG = "approval"
    }
}
