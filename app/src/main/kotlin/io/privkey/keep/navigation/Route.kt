package io.privkey.keep.navigation

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Settings
import androidx.compose.ui.graphics.vector.ImageVector

sealed class Route(val route: String, val label: String, val icon: ImageVector) {
    data object Home : Route("home", "Home", Icons.Filled.Home)
    data object Apps : Route("apps", "Apps", Icons.Filled.Apps)
    data object Settings : Route("settings", "Settings", Icons.Filled.Settings)
    data object Account : Route("account", "Keys", Icons.Filled.Key)

    companion object {
        // Lazy, as a tab that is touched first would otherwise be null in here.
        val items by lazy { listOf(Home, Apps, Settings, Account) }
    }
}
