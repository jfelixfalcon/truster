package com.truster.android.ui.screens

import android.content.Intent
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.truster.android.crypto.CertUtil
import com.truster.android.model.CertSyncStatus
import com.truster.android.model.ManagedCertRecord
import com.truster.android.model.ManifestCert
import com.truster.android.trust.GuidedTrustStore
import com.truster.android.ui.GuidedInstallPrompt
import com.truster.android.ui.MainUiState
import com.truster.android.ui.theme.TrusterAmber
import com.truster.android.ui.theme.TrusterEmerald
import com.truster.android.ui.theme.TrusterRose
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DashboardScreen(
    state: MainUiState,
    onSyncNow: () -> Unit,
    onRequestGuidedInstall: (ManifestCert) -> Unit,
    onDismissGuidedInstall: () -> Unit,
) {
    val context = LocalContext.current
    val snapshot = state.snapshot
    val statusByFp = remember(snapshot.certStatuses) {
        snapshot.certStatuses.associateBy { it.sha256.lowercase() }
    }
    val installedCount = snapshot.certStatuses.count { it.state == "installed" }
    val expectedCount = snapshot.desiredCerts.size
    val missingCount = snapshot.certStatuses.count { it.state == "missing" }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Spacer(Modifier.height(12.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = state.config?.endpointName ?: "Truster",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = state.activeMode.displayTitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                FilledTonalButton(
                    onClick = onSyncNow,
                    enabled = !state.isSyncing,
                    shape = RoundedCornerShape(12.dp),
                ) {
                    if (state.isSyncing) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Syncing")
                    } else {
                        Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Sync Now")
                    }
                }
            }
        }

        // Compliance Hero Card
        item {
            ComplianceHeroCard(
                synced = snapshot.synced,
                hasError = snapshot.lastError.isNotBlank(),
                installedCount = installedCount,
                expectedCount = expectedCount,
                staleCount = snapshot.staleManagedCerts.size,
                manifestVersion = snapshot.manifestVersion,
                lastSyncEpochMs = snapshot.lastSyncEpochMs,
                lastError = snapshot.lastError,
            )
        }

        // Stale / Revoked CA Action Card
        if (snapshot.staleManagedCerts.isNotEmpty()) {
            item {
                RevokedCertsBanner(
                    staleCerts = snapshot.staleManagedCerts,
                    isAutomaticMode = state.activeMode.isAutomatic,
                    onOpenTrustedCredentials = {
                        GuidedTrustStore.openTrustedCredentialsSettings(context)
                    },
                )
            }
        }

        // Guided mode helper banner when certificates need installation
        if (!state.activeMode.isAutomatic && missingCount > 0) {
            item {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Shield,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = "$missingCount certificate(s) awaiting user approval",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                            Text(
                                text = "Android requires manual confirmation to trust User CA certificates on unrooted devices. Tap Install CA on any missing certificate below; Truster automatically verifies installation when you return.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                        }
                    }
                }
            }
        }

        // Certificates section header
        item {
            Text(
                text = "Desired Certificates ($installedCount/$expectedCount)",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 4.dp),
            )
        }

        if (snapshot.desiredCerts.isEmpty()) {
            item {
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.CheckCircle,
                            contentDescription = null,
                            tint = TrusterEmerald,
                            modifier = Modifier.size(32.dp),
                        )
                        Text(
                            text = "No certificates assigned",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "Upload an enabled CA certificate in Truster and tap Sync Now.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(snapshot.desiredCerts, key = { it.sha256 }) { cert ->
                val status = statusByFp[cert.sha256.lowercase()]
                CertificateCard(
                    cert = cert,
                    status = status,
                    isAutomaticMode = state.activeMode.isAutomatic,
                    onInstallClick = { onRequestGuidedInstall(cert) },
                )
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }

    // Guided Installation Dialog (Android 11+ Downloads/Truster flow + legacy KeyChain support)
    val prompt = state.guidedInstallPrompt
    if (prompt != null) {
        GuidedInstallDialog(
            prompt = prompt,
            onDismiss = onDismissGuidedInstall,
            onLaunchLegacyInstall = { intent ->
                runCatching { context.startActivity(intent) }
                onDismissGuidedInstall()
            },
            onOpenSecuritySettings = {
                GuidedTrustStore.openCertificateInstallSettings(context)
                onDismissGuidedInstall()
            },
            onShareCert = {
                val shareIntent = Intent.createChooser(
                    GuidedTrustStore.createShareCertIntent(prompt.exported),
                    "Share ${prompt.exported.filename}",
                )
                runCatching { context.startActivity(shareIntent) }
            },
        )
    }
}

@Composable
private fun ComplianceHeroCard(
    synced: Boolean,
    hasError: Boolean,
    installedCount: Int,
    expectedCount: Int,
    staleCount: Int,
    manifestVersion: Long,
    lastSyncEpochMs: Long,
    lastError: String,
) {
    val (accent, label, icon) = when {
        hasError -> Triple(TrusterRose, "Error", Icons.Outlined.ErrorOutline)
        synced -> Triple(TrusterEmerald, "Compliant & Synced", Icons.Outlined.CheckCircle)
        else -> Triple(TrusterAmber, "Action Needed (Drifted)", Icons.Outlined.WarningAmber)
    }

    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(28.dp),
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = accent,
                    )
                    Text(
                        text = buildString {
                            append("$installedCount / $expectedCount certificates trusted")
                            if (staleCount > 0) append(" · $staleCount revoked")
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = if (manifestVersion > 0) "Manifest rev v$manifestVersion" else "Not synced yet",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = if (lastSyncEpochMs > 0) "Last sync ${formatTime(lastSyncEpochMs)}" else "—",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            if (lastError.isNotBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = lastError,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun RevokedCertsBanner(
    staleCerts: List<ManagedCertRecord>,
    isAutomaticMode: Boolean,
    onOpenTrustedCredentials: () -> Unit,
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.DeleteOutline,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onErrorContainer,
                )
                Text(
                    text = "Revoked CA Certificate(s) Still Installed",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
            }
            for (rec in staleCerts) {
                Text(
                    text = "• ${rec.name} (${rec.subject.ifBlank { CertUtil.shortFingerprint(rec.sha256) }})",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
            }
            if (!isAutomaticMode) {
                Text(
                    text = "Open Android Trusted Credentials → User tab, select the certificate above, and tap Remove.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
                Button(
                    onClick = onOpenTrustedCredentials,
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text("Open Trusted Credentials")
                }
            }
        }
    }
}

@Composable
private fun CertificateCard(
    cert: ManifestCert,
    status: CertSyncStatus?,
    isAutomaticMode: Boolean,
    onInstallClick: () -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    val stateStr = status?.state ?: "missing"
    val (badgeColor, badgeText) = when (stateStr) {
        "installed" -> TrusterEmerald to "Trusted"
        "error" -> TrusterRose to "Error"
        else -> TrusterAmber to "Missing"
    }

    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier
            .fillMaxWidth()
            .clickable { expanded = !expanded },
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = cert.name,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = CertUtil.shortFingerprint(cert.sha256),
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = badgeColor.copy(alpha = 0.14f),
                    ) {
                        Text(
                            text = badgeText,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = badgeColor,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        )
                    }
                    Icon(
                        imageVector = if (expanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            if (!status?.error.isNullOrBlank()) {
                Text(
                    text = status!!.error,
                    style = MaterialTheme.typography.bodySmall,
                    color = TrusterRose,
                )
            }

            if (stateStr != "installed" && !isAutomaticMode) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onInstallClick,
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Icon(Icons.Outlined.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Install CA")
                    }
                }
            }

            if (expanded) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = "SHA-256",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            text = cert.sha256,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                        if (cert.sha1.isNotBlank()) {
                            Text(
                                text = "SHA-1: ${cert.sha1}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(
                            text = if (cert.isCa) "Type: Root / Intermediate CA" else "Type: Leaf Certificate",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                if (stateStr == "installed" && !isAutomaticMode) {
                    OutlinedButton(
                        onClick = onInstallClick,
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Icon(Icons.Outlined.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Export .crt Copy")
                    }
                }
            }
        }
    }
}

@Composable
private fun GuidedInstallDialog(
    prompt: GuidedInstallPrompt,
    onDismiss: () -> Unit,
    onLaunchLegacyInstall: (Intent) -> Unit,
    onOpenSecuritySettings: () -> Unit,
    onShareCert: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = "Install ${prompt.cert.name}",
                fontWeight = FontWeight.SemiBold,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "Verified certificate saved to:",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = prompt.exported.displayLocation,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.padding(10.dp),
                    )
                }
                if (prompt.legacyKeyChainIntent != null) {
                    Text(
                        text = "Tap Install Now to open Android's system certificate prompt directly.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                } else {
                    Text(
                        text = "On Android 11+, install the CA certificate from Settings:\n" +
                            "1. Tap Open Security Settings below\n" +
                            "2. Go to Encryption & credentials → Install a certificate → CA certificate → Install anyway\n" +
                            "3. Select Downloads → Truster → ${prompt.exported.filename}\n" +
                            "4. Return to Truster — status will automatically flip to Trusted.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            if (prompt.legacyKeyChainIntent != null) {
                Button(onClick = { onLaunchLegacyInstall(prompt.legacyKeyChainIntent) }) {
                    Text("Install Now")
                }
            } else {
                Button(onClick = onOpenSecuritySettings) {
                    Text("Open Security Settings")
                }
            }
        },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = onShareCert) {
                    Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Share .crt")
                }
                TextButton(onClick = onDismiss) {
                    Text("Close")
                }
            }
        },
    )
}

private fun formatTime(epochMs: Long): String {
    val fmt = SimpleDateFormat("HH:mm:ss", Locale.getDefault())
    return fmt.format(Date(epochMs))
}
