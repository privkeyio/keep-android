package io.privkey.keep.nip55

import android.Manifest
import android.content.Context
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.service.SigningNotificationManager
import io.privkey.keep.service.SigningNotificationReceiver
import io.privkey.keep.uniffi.Nip55RequestType
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SigningNotificationTapTest {
    private val context: Context = ApplicationProvider.getApplicationContext()

    // A throw in a receiver ends the app and its services.
    @Test
    fun tappingTheNotificationOfARequest_doesNotThrow() {
        InstrumentationRegistry.getInstrumentation().uiAutomation
            .grantRuntimePermission(context.packageName, Manifest.permission.POST_NOTIFICATIONS)
        val notifications = (context as KeepMobileApp).getSigningNotificationManager()!!
        for (link in listOf("nostrsigner:hi", "nostrsigner:%7B%7D?type=sign_event", "nostrsigner:")) {
            val id = notifications.showSigningRequest(Nip55RequestType.NIP44_ENCRYPT, "com.example.client", link, null)
            assertNotNull("the notification must be up", id)
            val tap = Intent(SigningNotificationManager.ACTION_OPEN_SIGNING_REQUEST).putExtra(SigningNotificationManager.EXTRA_REQUEST_ID, id)
            try {
                SigningNotificationReceiver().onReceive(context, tap)
                assertNull("the tap must be handled", notifications.popPendingRequestInfo(id!!))
            } finally {
                notifications.cancelNotification(id)
            }
        }
    }
}
