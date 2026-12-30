package io.privkey.keep.service

import android.app.Activity
import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import io.privkey.keep.nip55.UnansweredRequestNotifier

/**
 * Brings back the task that holds a waiting approval. It shows nothing itself. Starting the approval
 * again instead would lose the way to answer the app that asked.
 */
class ReopenApprovalActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Restored, it was already used.
        if (savedInstanceState != null) finish()
    }

    override fun onResume() {
        super.onResume()
        if (isFinishing) return
        val _ = runCatching { getSystemService(ActivityManager::class.java).moveTaskToFront(intent.getIntExtra(EXTRA_TASK_ID, -1), 0) }
        // Android does not say when the task is gone, but then this stays in front.
        handler.postDelayed(::openAppPage, TASK_WAIT_MS)
    }

    // Pausing is what shows the task came forward. Stopping can follow much later.
    override fun onPause() {
        handler.removeCallbacksAndMessages(null)
        super.onPause()
    }

    override fun onStop() {
        super.onStop()
        finish()
    }

    private fun openAppPage() {
        startActivity(
            Intent().setClassName(this, UnansweredRequestNotifier.SHOW_APP_ALIAS)
                .putExtra(UnansweredRequestNotifier.EXTRA_PACKAGE, intent.getStringExtra(UnansweredRequestNotifier.EXTRA_PACKAGE))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        )
        finish()
    }

    companion object {
        private const val EXTRA_TASK_ID = "extra_task_id"
        private const val TASK_WAIT_MS = 1_000L

        fun intent(context: Context, taskId: Int, callerPackage: String): Intent =
            Intent(context, ReopenApprovalActivity::class.java)
                .putExtra(EXTRA_TASK_ID, taskId)
                .putExtra(UnansweredRequestNotifier.EXTRA_PACKAGE, callerPackage)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
    }
}
