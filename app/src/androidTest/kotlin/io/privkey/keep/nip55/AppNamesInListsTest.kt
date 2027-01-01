package io.privkey.keep.nip55

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.privkey.keep.KeepMobileApp
import io.privkey.keep.ui.theme.KeepAndroidTheme
import io.privkey.keep.uniffi.Nip55RequestType
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/** An app is listed by its name, with its package shown too, since any app can pick any name. */
@RunWith(AndroidJUnit4::class)
class AppNamesInListsTest {

    @get:Rule
    val compose = createComposeRule()

    @get:Rule
    val auditAnchor = AuditAnchorIsolation()

    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val installed = context.packageName
    private val name = checkNotNull(appName(context, installed))
    private val removed = "com.example.removed"
    private lateinit var database: Nip55Database
    private lateinit var store: PermissionStore

    @Before
    fun setup() {
        database = Room.inMemoryDatabaseBuilder(context, Nip55Database::class.java).build()
        store = PermissionStore(database)
    }

    @After
    fun teardown() = database.close()

    private fun waitFor(text: String) =
        compose.waitUntil(10_000) { compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty() }

    @Test
    fun history() {
        runBlocking {
            listOf(installed, removed).forEach { store.logOperation(it, Nip55RequestType.SIGN_EVENT, 1, "allow", wasAutomatic = false) }
        }
        compose.setContent { KeepAndroidTheme { SigningHistoryScreen(null, store) {} } }
        waitFor(name)
        compose.onNodeWithText(installed).assertIsDisplayed()
        compose.onNodeWithText(removed).assertIsDisplayed()
    }

    @Test
    fun permissions() {
        runBlocking {
            listOf(installed, removed).forEach { store.grantPermission(it, Nip55RequestType.SIGN_EVENT, 1, PermissionDuration.ONE_HOUR) }
        }
        val policies = checkNotNull((context.applicationContext as KeepMobileApp).getSignPolicyStore())
        compose.setContent { KeepAndroidTheme { PermissionsManagementScreen(store, policies, null) {} } }
        waitFor(name)
        compose.onNodeWithText(installed).assertIsDisplayed()
        waitFor(removed)
    }
}
