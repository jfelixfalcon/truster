package com.truster.android

import com.truster.android.crypto.CertUtil
import com.truster.android.crypto.VerifiedCertificate
import com.truster.android.data.HostMetadataProvider
import com.truster.android.data.StateRepository
import com.truster.android.model.AgentConfig
import com.truster.android.model.AgentReportRequest
import com.truster.android.model.AgentReportResponse
import com.truster.android.model.EnrollRequest
import com.truster.android.model.EnrollResponse
import com.truster.android.model.HostMetadata
import com.truster.android.model.ManagedCertRecord
import com.truster.android.model.ManifestCert
import com.truster.android.model.ManifestPayload
import com.truster.android.model.SyncLogEntry
import com.truster.android.model.SyncSnapshot
import com.truster.android.net.TrusterApi
import com.truster.android.sync.Reconciler
import com.truster.android.trust.ActiveTrustMode
import com.truster.android.trust.CaStoreSnapshot
import com.truster.android.trust.InstalledCaCert
import com.truster.android.trust.TrustStoreBackend
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64

class ReconcilerTest {
    private val json = Json { encodeDefaults = true }
    private val fixedClock = Clock.fixed(Instant.parse("2026-12-30T12:05:00Z"), ZoneOffset.UTC)

    private class FakeStateRepo : StateRepository {
        var config: AgentConfig? = null
        var managed: Map<String, ManagedCertRecord> = emptyMap()
        var snapshot: SyncSnapshot = SyncSnapshot()
        val logs = mutableListOf<SyncLogEntry>()

        override fun loadConfig(): AgentConfig? = config
        override fun saveConfig(config: AgentConfig) { this.config = config }
        override fun clearAll() {
            config = null
            managed = emptyMap()
            snapshot = SyncSnapshot()
            logs.clear()
        }
        override fun loadManagedCerts(): Map<String, ManagedCertRecord> = managed
        override fun saveManagedCerts(certs: Map<String, ManagedCertRecord>) { managed = certs }
        override fun loadLastSnapshot(): SyncSnapshot = snapshot
        override fun saveLastSnapshot(snapshot: SyncSnapshot) { this.snapshot = snapshot }
        override fun loadSyncLogs(): List<SyncLogEntry> = logs.toList()
        override fun appendSyncLog(entry: SyncLogEntry) { logs.add(0, entry) }
    }

    private class FakeApi : TrusterApi {
        var nextRawManifest: ByteArray = ByteArray(0)
        val reports = mutableListOf<AgentReportRequest>()

        override suspend fun enroll(request: EnrollRequest): EnrollResponse =
            throw UnsupportedOperationException()

        override suspend fun fetchRawManifest(): ByteArray = nextRawManifest

        override suspend fun sendReport(request: AgentReportRequest): AgentReportResponse {
            reports.add(request)
            val status = when {
                request.lastError.isNotEmpty() -> "error"
                request.synced -> "synced"
                else -> "drifted"
            }
            return AgentReportResponse(status = status, pollIntervalSeconds = 30)
        }
    }

    private class FakeTrustBackend(
        override val mode: ActiveTrustMode,
        override val supportsSilentMutation: Boolean,
    ) : TrustStoreBackend {
        override val displayName: String = mode.displayTitle
        val installedUserCerts = mutableMapOf<String, InstalledCaCert>()
        var installCalls = 0
        var removeCalls = 0

        override fun inspectSystemTrustStore(): CaStoreSnapshot =
            CaStoreSnapshot(userCerts = installedUserCerts.toMap())

        override fun install(cert: VerifiedCertificate): Result<Unit> {
            installCalls++
            val fp = cert.sha256.lowercase()
            installedUserCerts[fp] = InstalledCaCert("user:${cert.subjectHashOld}.0", fp, cert.manifestCert.name, true)
            return Result.success(Unit)
        }

        override fun remove(record: ManagedCertRecord): Result<Unit> {
            removeCalls++
            installedUserCerts.remove(record.sha256.lowercase())
            return Result.success(Unit)
        }
    }

    private val fakeHost = object : HostMetadataProvider {
        override fun detect(activeMode: ActiveTrustMode) = HostMetadata(
            hostname = "pixel-9",
            os = "android",
            arch = "arm64",
            distro = "Android 15 (${activeMode.shortLabel})",
            ipAddress = "192.168.50.42",
        )
    }

    @Test
    fun automaticModeInstallsHealsDriftAndRevokesCleanly() = runTest {
        val priv = Ed25519PrivateKeyParameters(SecureRandom())
        val pubB64 = Base64.getEncoder().encodeToString(priv.generatePublicKey().encoded)
        val (caCert, _) = CryptoAndVerifierTest.createSelfSignedCa("Homelab Root CA")
        val caPem = CertUtil.toPem(caCert)
        val caSha256 = CertUtil.sha256Hex(caCert)

        val config = AgentConfig(
            serverUrl = "https://truster.local",
            endpointId = "ep-01",
            endpointName = "pixel-9",
            deviceToken = "trst_dev_123",
            manifestPublicKey = pubB64,
            manifestKeyId = "k1",
        )
        val repo = FakeStateRepo().apply { saveConfig(config) }
        val api = FakeApi()
        val backend = FakeTrustBackend(ActiveTrustMode.DEVICE_OWNER, supportsSilentMutation = true)
        val reconciler = Reconciler(config, api, backend, repo, fakeHost, "0.1.0", fixedClock)

        // 1. Initial sync installs the CA automatically and reports synced
        val manifestV1 = ManifestPayload(
            version = 1,
            endpointId = "ep-01",
            issuedAt = "2026-12-30T12:00:00Z",
            expiresAt = "2026-12-30T12:15:00Z",
            certificates = listOf(ManifestCert("c1", "Homelab Root CA", caSha256, CertUtil.sha1Hex(caCert), true, caPem)),
        )
        api.nextRawManifest = CryptoAndVerifierTest.signPayloadForTest(json.encodeToString(manifestV1), priv)

        val res1 = reconciler.reconcileOnce()
        assertTrue(res1.snapshot.synced)
        assertEquals(0, res1.missingCount)
        assertEquals(1, backend.installCalls)
        assertEquals(listOf(caSha256), api.reports.last().installedFingerprints)
        assertTrue(api.reports.last().synced)

        // 2. Simulate drift (CA deleted externally) -> reconciler automatically heals it
        backend.installedUserCerts.clear()
        val res2 = reconciler.reconcileOnce()
        assertTrue(res2.snapshot.synced)
        assertEquals(2, backend.installCalls)
        assertTrue(backend.installedUserCerts.containsKey(caSha256))

        // 3. Admin revokes CA -> reconciler removes it and prunes managed record
        val manifestV2 = manifestV1.copy(version = 2, certificates = emptyList())
        api.nextRawManifest = CryptoAndVerifierTest.signPayloadForTest(json.encodeToString(manifestV2), priv)

        val res3 = reconciler.reconcileOnce()
        assertTrue(res3.snapshot.synced)
        assertEquals(1, backend.removeCalls)
        assertTrue(backend.installedUserCerts.isEmpty())
        assertTrue(repo.loadManagedCerts().isEmpty())
        assertTrue(api.reports.last().installedFingerprints.isEmpty())
    }

    @Test
    fun guidedModeTracksMissingInstalledAndRevokedStaleCertsAccurately() = runTest {
        val priv = Ed25519PrivateKeyParameters(SecureRandom())
        val pubB64 = Base64.getEncoder().encodeToString(priv.generatePublicKey().encoded)
        val (caCert, _) = CryptoAndVerifierTest.createSelfSignedCa("LAN Root CA")
        val caPem = CertUtil.toPem(caCert)
        val caSha256 = CertUtil.sha256Hex(caCert)

        val config = AgentConfig(
            serverUrl = "https://truster.local",
            endpointId = "ep-guided",
            endpointName = "pixel-9",
            deviceToken = "trst_dev_456",
            manifestPublicKey = pubB64,
            manifestKeyId = "k1",
        )
        val repo = FakeStateRepo().apply { saveConfig(config) }
        val api = FakeApi()
        val backend = FakeTrustBackend(ActiveTrustMode.GUIDED, supportsSilentMutation = false)
        val reconciler = Reconciler(config, api, backend, repo, fakeHost, "0.1.0", fixedClock)

        val manifestV1 = ManifestPayload(
            version = 1,
            endpointId = "ep-guided",
            issuedAt = "2026-12-30T12:00:00Z",
            expiresAt = "2026-12-30T12:15:00Z",
            certificates = listOf(ManifestCert("c1", "LAN Root CA", caSha256, CertUtil.sha1Hex(caCert), true, caPem)),
        )
        api.nextRawManifest = CryptoAndVerifierTest.signPayloadForTest(json.encodeToString(manifestV1), priv)

        // 1. Cert not yet installed by user -> drifted (NOT error!)
        val res1 = reconciler.reconcileOnce()
        assertFalse(res1.snapshot.synced)
        assertEquals(1, res1.missingCount)
        assertNull(res1.errorMessage)
        assertEquals("drifted", res1.snapshot.serverStatus)
        assertEquals("", api.reports.last().lastError)
        assertEquals("missing", api.reports.last().certStatuses.single().state)
        assertEquals(0, backend.installCalls)

        // 2. User installs CA in Android Settings -> AndroidCAStore now reports it -> synced!
        backend.installedUserCerts[caSha256] = InstalledCaCert("user:12345678.0", caSha256, "LAN Root CA", true)
        val res2 = reconciler.reconcileOnce()
        assertTrue(res2.snapshot.synced)
        assertEquals(0, res2.missingCount)
        assertEquals("installed", api.reports.last().certStatuses.single().state)

        // 3. Admin removes cert on server while still installed on phone -> flags stale revoked cert
        val manifestV2 = manifestV1.copy(version = 2, certificates = emptyList())
        api.nextRawManifest = CryptoAndVerifierTest.signPayloadForTest(json.encodeToString(manifestV2), priv)
        val res3 = reconciler.reconcileOnce()
        assertFalse(res3.snapshot.synced)
        assertEquals(1, res3.staleCount)
        assertEquals(listOf(caSha256), api.reports.last().installedFingerprints)

        // 4. User removes CA in Android Trusted Credentials -> synced 0/0!
        backend.installedUserCerts.clear()
        val res4 = reconciler.reconcileOnce()
        assertTrue(res4.snapshot.synced)
        assertEquals(0, res4.staleCount)
        assertTrue(repo.loadManagedCerts().isEmpty())
    }
}
