package com.truster.android.ui

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.truster.android.BuildConfig
import com.truster.android.data.ConfigStore
import com.truster.android.data.DeviceInfoProvider
import com.truster.android.model.AgentConfig
import com.truster.android.model.EnrollRequest
import com.truster.android.model.EnrollmentParams
import com.truster.android.model.ManifestCert
import com.truster.android.model.PreferredTrustMode
import com.truster.android.model.SyncLogEntry
import com.truster.android.model.SyncSnapshot
import com.truster.android.net.TrusterApiClient
import com.truster.android.sync.Reconciler
import com.truster.android.sync.SyncScheduler
import com.truster.android.trust.ActiveTrustMode
import com.truster.android.trust.AndroidCaStoreInspector
import com.truster.android.trust.ExportedCertFile
import com.truster.android.trust.GuidedTrustStore
import com.truster.android.trust.TrustCapabilities
import com.truster.android.trust.TrustModeDetector
import com.truster.android.trust.TrustStoreFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class GuidedInstallPrompt(
    val cert: ManifestCert,
    val exported: ExportedCertFile,
    val legacyKeyChainIntent: Intent?,
)

data class MainUiState(
    val config: AgentConfig? = null,
    val capabilities: TrustCapabilities = TrustCapabilities(),
    val activeMode: ActiveTrustMode = ActiveTrustMode.GUIDED,
    val snapshot: SyncSnapshot = SyncSnapshot(),
    val syncLogs: List<SyncLogEntry> = emptyList(),
    val isSyncing: Boolean = false,
    val isEnrolling: Boolean = false,
    val isProbingRoot: Boolean = false,
    val enrollError: String? = null,
    val pendingEnrollment: EnrollmentParams? = null,
    val guidedInstallPrompt: GuidedInstallPrompt? = null,
    val statusBanner: String? = null,
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val appContext = application.applicationContext
    private val store = ConfigStore(appContext)
    private val hostProvider = DeviceInfoProvider(appContext)
    private val caInspector = AndroidCaStoreInspector()

    private val _uiState = MutableStateFlow(MainUiState())
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    private var lastAutoResumeSyncMs: Long = 0L

    init {
        loadInitialState()
    }

    private fun loadInitialState() {
        viewModelScope.launch {
            val savedConfig = withContext(Dispatchers.IO) { store.loadConfig() }
            val savedSnapshot = withContext(Dispatchers.IO) { store.loadLastSnapshot() }
            val savedLogs = withContext(Dispatchers.IO) { store.loadSyncLogs() }
            val caps = withContext(Dispatchers.IO) { TrustModeDetector.detect(appContext, probeRootShell = true) }
            val preferred = savedConfig?.preferredTrustMode ?: PreferredTrustMode.AUTO
            val activeMode = caps.resolveActiveMode(preferred)

            // Refresh live AndroidCAStore counts right away even before hitting network
            val caSnap = withContext(Dispatchers.IO) { runCatching { caInspector.inspect() }.getOrNull() }
            val mergedSnapshot = if (caSnap != null) {
                savedSnapshot.copy(
                    activeTrustMode = activeMode.name,
                    userCaTotalCount = caSnap.userCerts.size,
                    systemCaTotalCount = caSnap.systemCerts.size,
                )
            } else {
                savedSnapshot.copy(activeTrustMode = activeMode.name)
            }

            _uiState.update {
                it.copy(
                    config = savedConfig,
                    capabilities = caps,
                    activeMode = activeMode,
                    snapshot = mergedSnapshot,
                    syncLogs = savedLogs,
                )
            }

            if (savedConfig != null) {
                if (savedConfig.backgroundSyncEnabled) {
                    SyncScheduler.schedulePeriodic(appContext, savedConfig.backgroundSyncIntervalMinutes)
                }
                syncNow()
            }
        }
    }

    fun handleIncomingEnrollmentUri(rawUri: String) {
        val parsed = EnrollmentParams.parseUri(rawUri)
        parsed.onSuccess { params ->
            _uiState.update {
                it.copy(
                    pendingEnrollment = params,
                    enrollError = null,
                    statusBanner = "Loaded enrollment parameters for ${params.serverUrl}",
                )
            }
        }.onFailure { err ->
            _uiState.update {
                it.copy(enrollError = err.message ?: "Invalid enrollment link")
            }
        }
    }

    fun consumePendingEnrollment() {
        _uiState.update { it.copy(pendingEnrollment = null) }
    }

    fun clearStatusBanner() {
        _uiState.update { it.copy(statusBanner = null) }
    }

    fun enroll(
        serverUrl: String,
        token: String,
        tlsPin: String,
        endpointName: String,
    ) {
        val cleanUrl = serverUrl.trim().trimEnd('/')
        val cleanToken = token.trim()
        val cleanPin = EnrollmentParams.normalizeHexPin(tlsPin)
        val cleanName = endpointName.trim()

        if (cleanUrl.isEmpty() || cleanToken.isEmpty()) {
            _uiState.update { it.copy(enrollError = "Server URL and enrollment token are required.") }
            return
        }
        if (!cleanUrl.startsWith("https://", ignoreCase = true) && !cleanUrl.startsWith("http://", ignoreCase = true)) {
            _uiState.update { it.copy(enrollError = "Server URL must begin with https:// or http://") }
            return
        }
        if (cleanPin.isNotEmpty() && !EnrollmentParams.isValidSha256Hex(cleanPin)) {
            _uiState.update { it.copy(enrollError = "TLS pin must be a 64-character SHA-256 hex fingerprint.") }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(isEnrolling = true, enrollError = null) }
            try {
                val caps = withContext(Dispatchers.IO) { TrustModeDetector.detect(appContext, probeRootShell = true) }
                val activeMode = caps.resolveActiveMode(PreferredTrustMode.AUTO)
                val host = withContext(Dispatchers.IO) { hostProvider.detect(activeMode) }
                val api = TrusterApiClient(serverUrl = cleanUrl, tlsPin = cleanPin)

                val resp = api.enroll(
                    EnrollRequest(
                        token = cleanToken,
                        name = cleanName,
                        hostname = host.hostname,
                        os = host.os,
                        arch = host.arch,
                        distro = host.distro,
                        ipAddress = host.ipAddress,
                        agentVersion = BuildConfig.VERSION_NAME,
                    ),
                )

                val newConfig = AgentConfig(
                    serverUrl = cleanUrl,
                    endpointId = resp.endpointId,
                    endpointName = resp.endpointName,
                    deviceToken = resp.deviceToken,
                    manifestPublicKey = resp.manifestPublicKey,
                    manifestKeyId = resp.manifestKeyId,
                    tlsPin = cleanPin,
                    pollIntervalSeconds = resp.pollIntervalSeconds,
                    preferredTrustMode = PreferredTrustMode.AUTO,
                    rootInstallToSystem = false,
                    backgroundSyncEnabled = true,
                    backgroundSyncIntervalMinutes = 15L,
                )

                withContext(Dispatchers.IO) {
                    store.saveConfig(newConfig)
                }
                SyncScheduler.schedulePeriodic(appContext, newConfig.backgroundSyncIntervalMinutes)

                _uiState.update {
                    it.copy(
                        config = newConfig,
                        capabilities = caps,
                        activeMode = activeMode,
                        isEnrolling = false,
                        enrollError = null,
                        pendingEnrollment = null,
                        statusBanner = "Enrolled as ${resp.endpointName}",
                    )
                }
                syncNow()
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isEnrolling = false,
                        enrollError = e.message ?: "Enrollment failed",
                    )
                }
            }
        }
    }

    fun syncNow() {
        val currentConfig = _uiState.value.config ?: return
        if (_uiState.value.isSyncing) return

        viewModelScope.launch {
            _uiState.update { it.copy(isSyncing = true) }
            try {
                val caps = withContext(Dispatchers.IO) {
                    TrustModeDetector.detect(appContext, probeRootShell = true)
                }
                val activeMode = caps.resolveActiveMode(currentConfig.preferredTrustMode)
                val backend = TrustStoreFactory.create(appContext, currentConfig, caps, caInspector)
                val api = TrusterApiClient(
                    serverUrl = currentConfig.serverUrl,
                    endpointId = currentConfig.endpointId,
                    deviceToken = currentConfig.deviceToken,
                    tlsPin = currentConfig.tlsPin,
                )
                val reconciler = Reconciler(
                    config = currentConfig,
                    api = api,
                    backend = backend,
                    stateRepo = store,
                    hostProvider = hostProvider,
                    agentVersion = BuildConfig.VERSION_NAME,
                )

                val outcome = withContext(Dispatchers.IO) { reconciler.reconcileOnce() }
                val logs = withContext(Dispatchers.IO) { store.loadSyncLogs() }

                _uiState.update {
                    it.copy(
                        capabilities = caps,
                        activeMode = activeMode,
                        snapshot = outcome.snapshot,
                        syncLogs = logs,
                        isSyncing = false,
                    )
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isSyncing = false,
                        statusBanner = "Sync error: ${e.message}",
                    )
                }
            }
        }
    }

    /**
     * Triggered when the user returns to Truster (e.g. after installing or removing a CA
     * certificate in Android Settings). Automatically re-verifies AndroidCAStore and updates the server.
     */
    fun onActivityResumed() {
        val cfg = _uiState.value.config ?: return
        val now = System.currentTimeMillis()
        if (now - lastAutoResumeSyncMs < 3_000L) return
        lastAutoResumeSyncMs = now
        if (!_uiState.value.isSyncing && cfg.endpointId.isNotEmpty()) {
            syncNow()
        }
    }

    fun prepareGuidedInstall(cert: ManifestCert) {
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                GuidedTrustStore.exportCertToDownloads(appContext, cert)
            }
            result.onSuccess { exported ->
                val legacyIntent = GuidedTrustStore.createLegacyKeyChainInstallIntent(cert)
                _uiState.update {
                    it.copy(
                        guidedInstallPrompt = GuidedInstallPrompt(
                            cert = cert,
                            exported = exported,
                            legacyKeyChainIntent = legacyIntent,
                        ),
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(statusBanner = "Failed to export certificate: ${err.message}")
                }
            }
        }
    }

    fun dismissGuidedInstallPrompt() {
        _uiState.update { it.copy(guidedInstallPrompt = null) }
    }

    fun updatePreferredTrustMode(mode: PreferredTrustMode) {
        val cfg = _uiState.value.config ?: return
        val updated = cfg.copy(preferredTrustMode = mode)
        viewModelScope.launch {
            withContext(Dispatchers.IO) { store.saveConfig(updated) }
            val caps = withContext(Dispatchers.IO) {
                TrustModeDetector.detect(appContext, probeRootShell = true, timeoutSeconds = 20L)
            }
            _uiState.update {
                it.copy(
                    config = updated,
                    capabilities = caps,
                    activeMode = caps.resolveActiveMode(mode),
                )
            }
            syncNow()
        }
    }

    fun requestRootAccess() {
        if (_uiState.value.isProbingRoot) return
        viewModelScope.launch {
            _uiState.update { it.copy(isProbingRoot = true) }
            val caps = withContext(Dispatchers.IO) {
                TrustModeDetector.detect(appContext, probeRootShell = true, timeoutSeconds = 20L)
            }
            val cfg = _uiState.value.config
            val preferred = cfg?.preferredTrustMode ?: PreferredTrustMode.AUTO
            val activeMode = caps.resolveActiveMode(preferred)
            _uiState.update {
                it.copy(
                    capabilities = caps,
                    activeMode = activeMode,
                    isProbingRoot = false,
                    statusBanner = if (caps.hasRootAccess) {
                        "Root access granted (${caps.suPath})"
                    } else {
                        caps.rootDiagnostic.ifBlank { "Root access not granted" }
                    },
                )
            }
            if (caps.hasRootAccess && cfg != null) {
                syncNow()
            }
        }
    }

    fun updateRootInstallToSystem(enabled: Boolean) {
        val cfg = _uiState.value.config ?: return
        val updated = cfg.copy(rootInstallToSystem = enabled)
        viewModelScope.launch {
            withContext(Dispatchers.IO) { store.saveConfig(updated) }
            _uiState.update { it.copy(config = updated) }
            syncNow()
        }
    }

    fun updateBackgroundSync(enabled: Boolean, intervalMinutes: Long) {
        val cfg = _uiState.value.config ?: return
        val safeMinutes = intervalMinutes.coerceAtLeast(15L)
        val updated = cfg.copy(
            backgroundSyncEnabled = enabled,
            backgroundSyncIntervalMinutes = safeMinutes,
        )
        viewModelScope.launch {
            withContext(Dispatchers.IO) { store.saveConfig(updated) }
            if (enabled) {
                SyncScheduler.schedulePeriodic(appContext, safeMinutes)
            } else {
                SyncScheduler.cancel(appContext)
            }
            _uiState.update {
                it.copy(
                    config = updated,
                    statusBanner = if (enabled) {
                        "Background sync scheduled every ${safeMinutes}m"
                    } else {
                        "Background sync paused"
                    },
                )
            }
        }
    }

    fun unenroll() {
        viewModelScope.launch {
            SyncScheduler.cancel(appContext)
            withContext(Dispatchers.IO) { store.clearAll() }
            val caps = withContext(Dispatchers.IO) { TrustModeDetector.detect(appContext, probeRootShell = true) }
            _uiState.value = MainUiState(
                config = null,
                capabilities = caps,
                activeMode = caps.resolveActiveMode(PreferredTrustMode.AUTO),
                statusBanner = "Device unenrolled from Truster",
            )
        }
    }
}
