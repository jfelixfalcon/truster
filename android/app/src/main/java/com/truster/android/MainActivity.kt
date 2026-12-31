package com.truster.android

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.truster.android.ui.MainViewModel
import com.truster.android.ui.screens.DashboardScreen
import com.truster.android.ui.screens.DiagnosticsScreen
import com.truster.android.ui.screens.EnrollScreen
import com.truster.android.ui.screens.SettingsScreen
import com.truster.android.ui.theme.TrusterTheme

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleIntent(intent)

        setContent {
            TrusterTheme {
                TrusterRoot(viewModel = viewModel)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        viewModel.onActivityResumed()
    }

    private fun handleIntent(intent: Intent?) {
        val data = intent?.dataString ?: return
        if (data.startsWith("truster://", ignoreCase = true)) {
            viewModel.handleIncomingEnrollmentUri(data)
        }
    }
}

@Composable
private fun TrusterRoot(viewModel: MainViewModel) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }

    LaunchedEffect(state.statusBanner) {
        val msg = state.statusBanner
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearStatusBanner()
        }
    }

    if (state.config == null) {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                EnrollScreen(
                    state = state,
                    onParseUri = viewModel::handleIncomingEnrollmentUri,
                    onConsumePending = viewModel::consumePendingEnrollment,
                    onEnroll = viewModel::enroll,
                    onRequestRoot = viewModel::requestRootAccess,
                )
            }
        }
    } else {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHostState) },
            bottomBar = {
                NavigationBar {
                    NavigationBarItem(
                        selected = selectedTab == 0,
                        onClick = { selectedTab = 0 },
                        icon = { Icon(Icons.Outlined.VerifiedUser, contentDescription = "Certificates") },
                        label = { Text("Trust") },
                    )
                    NavigationBarItem(
                        selected = selectedTab == 1,
                        onClick = { selectedTab = 1 },
                        icon = { Icon(Icons.Outlined.Info, contentDescription = "Diagnostics") },
                        label = { Text("Activity") },
                    )
                    NavigationBarItem(
                        selected = selectedTab == 2,
                        onClick = { selectedTab = 2 },
                        icon = { Icon(Icons.Outlined.Settings, contentDescription = "Settings") },
                        label = { Text("Settings") },
                    )
                }
            },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                when (selectedTab) {
                    0 -> DashboardScreen(
                        state = state,
                        onSyncNow = viewModel::syncNow,
                        onRequestGuidedInstall = viewModel::prepareGuidedInstall,
                        onDismissGuidedInstall = viewModel::dismissGuidedInstallPrompt,
                    )
                    1 -> DiagnosticsScreen(
                        state = state,
                        onSyncNow = viewModel::syncNow,
                    )
                    2 -> SettingsScreen(
                        state = state,
                        onSelectTrustMode = viewModel::updatePreferredTrustMode,
                        onRequestRoot = viewModel::requestRootAccess,
                        onToggleRootSystemStore = viewModel::updateRootInstallToSystem,
                        onUpdateBackgroundSync = viewModel::updateBackgroundSync,
                        onUnenroll = viewModel::unenroll,
                    )
                }
            }
        }
    }
}
