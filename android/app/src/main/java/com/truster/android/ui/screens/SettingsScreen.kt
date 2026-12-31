package com.truster.android.ui.screens

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Logout
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.truster.android.model.PreferredTrustMode
import com.truster.android.ui.MainUiState
import com.truster.android.ui.theme.TrusterRose

private const val ADB_DEVICE_OWNER_CMD =
    "adb shell dpm set-device-owner com.truster.android/.dpc.TrusterDeviceAdminReceiver"

@Composable
fun SettingsScreen(
    state: MainUiState,
    onSelectTrustMode: (PreferredTrustMode) -> Unit,
    onRequestRoot: () -> Unit,
    onToggleRootSystemStore: (Boolean) -> Unit,
    onUpdateBackgroundSync: (enabled: Boolean, intervalMinutes: Long) -> Unit,
    onUnenroll: () -> Unit,
) {
    val context = LocalContext.current
    val cfg = state.config ?: return
    val caps = state.capabilities
    var showUnenrollDialog by remember { mutableStateOf(false) }

    var hasNotifPerm by remember {
        mutableStateOf(
            Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS,
                ) == PackageManager.PERMISSION_GRANTED,
        )
    }

    val notifPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasNotifPerm = granted
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text(
            text = "Settings",
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
        )

        // Adaptive Trust Mode Card
        Card(
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Trust Store Mode",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = "Active: ${state.activeMode.displayTitle}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Medium,
                )

                val options = listOf(
                    Triple(
                        PreferredTrustMode.AUTO,
                        "Auto-Detect (Recommended)",
                        "Uses Device Owner -> Root -> Standard Guided automatically.",
                    ),
                    Triple(
                        PreferredTrustMode.DEVICE_OWNER,
                        "Device Owner / Work Profile (MDM)",
                        if (caps.hasMdmAccess) "Available — silent zero-touch CA sync." else "Not provisioned as Device/Profile Owner.",
                    ),
                    Triple(
                        PreferredTrustMode.ROOT,
                        "Root / Magisk (su)",
                        if (caps.hasRootAccess) {
                            "Granted (${caps.suPath}) — silent User/System CA sync."
                        } else {
                            "Root access not granted yet. Tap Request / Test Root Access below."
                        },
                    ),
                    Triple(
                        PreferredTrustMode.GUIDED,
                        "Standard Android (Guided)",
                        "Always works unrooted: live AndroidCAStore verification + guided install.",
                    ),
                )

                for ((mode, title, subtitle) in options) {
                    val enabled = when (mode) {
                        PreferredTrustMode.DEVICE_OWNER -> caps.hasMdmAccess
                        PreferredTrustMode.ROOT -> caps.hasRootAccess
                        else -> true
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = enabled) { onSelectTrustMode(mode) }
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(
                            selected = cfg.preferredTrustMode == mode,
                            onClick = { if (enabled) onSelectTrustMode(mode) },
                            enabled = enabled,
                        )
                        Spacer(Modifier.width(6.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = title,
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                text = subtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }

                if (caps.rootDiagnostic.isNotBlank()) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = caps.rootDiagnostic,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }

                OutlinedButton(
                    onClick = onRequestRoot,
                    enabled = !state.isProbingRoot,
                    shape = RoundedCornerShape(10.dp),
                ) {
                    if (state.isProbingRoot) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(8.dp))
                        Text("Waiting for Magisk Superuser...")
                    } else {
                        Icon(Icons.Outlined.AdminPanelSettings, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(if (caps.hasRootAccess) "Re-verify Root Access" else "Request / Test Root Access")
                    }
                }

                if (caps.hasRootAccess) {
                    HorizontalDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Sync System CA Store (Root / Magisk)",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium,
                            )
                            Text(
                                text = "Mounts Truster CAs into System/APEX cacerts and creates /data/adb/modules/truster-cacerts for reboot persistence.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(
                            checked = cfg.rootInstallToSystem,
                            onCheckedChange = onToggleRootSystemStore,
                        )
                    }
                }
            }
        }

        // Device Owner Provisioning Helper
        if (!caps.hasMdmAccess) {
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Optional: Enable Zero-Touch MDM Mode",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "On a dedicated or freshly provisioned Android device without Google accounts, grant Device Owner via ADB for silent CA install & revocation:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier.padding(start = 10.dp, top = 6.dp, bottom = 6.dp, end = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = ADB_DEVICE_OWNER_CMD,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(
                                onClick = {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                    cm?.setPrimaryClip(ClipData.newPlainText("ADB Command", ADB_DEVICE_OWNER_CMD))
                                },
                            ) {
                                Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy ADB command", modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
            }
        }

        // Background Sync Card
        Card(
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Background Sync (WorkManager)",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "Periodically verifies signed manifests and notifies on drift.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = cfg.backgroundSyncEnabled,
                        onCheckedChange = { enabled ->
                            onUpdateBackgroundSync(enabled, cfg.backgroundSyncIntervalMinutes)
                        },
                    )
                }

                if (cfg.backgroundSyncEnabled) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        val intervals = listOf(15L to "15m", 30L to "30m", 60L to "1h", 360L to "6h")
                        for ((mins, label) in intervals) {
                            FilterChip(
                                selected = cfg.backgroundSyncIntervalMinutes == mins,
                                onClick = { onUpdateBackgroundSync(true, mins) },
                                label = { Text(label) },
                            )
                        }
                    }
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNotifPerm) {
                    OutlinedButton(
                        onClick = { notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS) },
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Icon(Icons.Outlined.NotificationsActive, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Allow Drift Alerts (Notifications)")
                    }
                }
            }
        }

        // Danger Zone: Unenroll
        Card(
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = "Unenroll Device",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = TrusterRose,
                )
                Text(
                    text = "Clears this device's bearer token and pinned keys locally, and stops background sync.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(
                    onClick = { showUnenrollDialog = true },
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = TrusterRose),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Icon(Icons.AutoMirrored.Outlined.Logout, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Unenroll Device")
                }
            }
        }

        Spacer(Modifier.height(16.dp))
    }

    if (showUnenrollDialog) {
        AlertDialog(
            onDismissRequest = { showUnenrollDialog = false },
            title = { Text("Unenroll this device?") },
            text = {
                Text("Truster will stop syncing manifests and clear its local enrollment token. Already-installed CA certificates are not automatically deleted.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        showUnenrollDialog = false
                        onUnenroll()
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = TrusterRose),
                ) {
                    Text("Unenroll")
                }
            },
            dismissButton = {
                TextButton(onClick = { showUnenrollDialog = false }) {
                    Text("Cancel")
                }
            },
        )
    }
}
