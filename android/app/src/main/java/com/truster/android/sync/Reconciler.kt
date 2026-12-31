package com.truster.android.sync

import com.truster.android.crypto.CertUtil
import com.truster.android.crypto.ManifestVerificationException
import com.truster.android.crypto.ManifestVerifier
import com.truster.android.data.HostMetadataProvider
import com.truster.android.data.StateRepository
import com.truster.android.model.AgentConfig
import com.truster.android.model.AgentReportRequest
import com.truster.android.model.CertSyncStatus
import com.truster.android.model.ManagedCertRecord
import com.truster.android.model.SyncLogEntry
import com.truster.android.model.SyncSnapshot
import com.truster.android.net.TrusterApi
import com.truster.android.trust.TrustStoreBackend
import java.time.Clock

data class ReconcileResult(
    val snapshot: SyncSnapshot,
    val missingCount: Int,
    val staleCount: Int,
    val errorMessage: String? = null,
)

/**
 * Full verify -> diff -> apply (if automatic) -> re-verify (AndroidCAStore) -> report cycle,
 * mirroring the Go agent reconciler while cleanly supporting Guided, Device Owner, and Root modes.
 */
class Reconciler(
    private val config: AgentConfig,
    private val api: TrusterApi,
    private val backend: TrustStoreBackend,
    private val stateRepo: StateRepository,
    private val hostProvider: HostMetadataProvider,
    private val agentVersion: String,
    private val clock: Clock = Clock.systemUTC(),
) {
    suspend fun reconcileOnce(): ReconcileResult {
        val nowMs = clock.millis()
        val rawManifest = try {
            api.fetchRawManifest()
        } catch (e: Exception) {
            val msg = "Fetch manifest failed: ${e.message ?: e::class.java.simpleName}"
            return recordFailureWithoutReport(nowMs, msg)
        }

        val verified = try {
            ManifestVerifier.verify(
                rawResponseBytes = rawManifest,
                pinnedPublicKeyBase64 = config.manifestPublicKey,
                expectedEndpointId = config.endpointId,
                clock = clock,
            )
        } catch (e: ManifestVerificationException) {
            val msg = e.message ?: "Manifest verification failed"
            return reportAndRecordFailure(nowMs, 0L, msg)
        }

        val payload = verified.payload
        val desiredByFp = verified.certificates.associateBy { it.sha256.lowercase() }

        // Load previously tracked Truster-managed certificates and merge current desired certs.
        val managed = stateRepo.loadManagedCerts().toMutableMap()
        for ((fp, vc) in desiredByFp) {
            val existing = managed[fp]
            managed[fp] = ManagedCertRecord(
                sha256 = fp,
                sha1 = vc.sha1,
                name = vc.manifestCert.name,
                subject = CertUtil.subjectCommonName(vc.x509),
                subjectHashOld = vc.subjectHashOld,
                pem = vc.canonicalPem,
                isCa = vc.manifestCert.isCa,
                installedVia = existing?.installedVia ?: backend.mode.name,
                firstSeenEpochMs = existing?.firstSeenEpochMs ?: nowMs,
            )
        }

        var caSnapshot = try {
            backend.inspectSystemTrustStore()
        } catch (e: Exception) {
            return reportAndRecordFailure(
                nowMs,
                payload.version,
                "Inspect AndroidCAStore failed: ${e.message}",
            )
        }

        val certErrors = mutableMapOf<String, String>()
        val errMessages = mutableListOf<String>()
        var mutated = false

        if (backend.supportsSilentMutation) {
            // 1. Install any missing desired certificates automatically.
            for ((fp, vc) in desiredByFp) {
                val alreadyInstalled = caSnapshot.containsFingerprint(fp)
                if (!alreadyInstalled) {
                    val res = backend.install(vc)
                    if (res.isFailure) {
                        val err = res.exceptionOrNull()?.message ?: "Install failed"
                        certErrors[fp] = err
                        errMessages.add("install ${vc.manifestCert.name}: $err")
                    } else {
                        managed[fp] = managed[fp]!!.copy(installedVia = backend.mode.name)
                        mutated = true
                    }
                }
            }

            // 2. Remove any previously managed certificates no longer in the desired manifest.
            for ((fp, record) in managed.toMap()) {
                if (!desiredByFp.containsKey(fp) && caSnapshot.containsFingerprint(fp)) {
                    val res = backend.remove(record)
                    if (res.isFailure) {
                        val err = res.exceptionOrNull()?.message ?: "Remove failed"
                        errMessages.add("remove ${record.name}: $err")
                    } else {
                        mutated = true
                    }
                }
            }

            // 3. Refresh system overlay (no-op for Device Owner; updates Magisk/APEX overlay in Root system mode).
            val needsSystemRefresh = mutated || (
                config.rootInstallToSystem &&
                    desiredByFp.keys.any { !caSnapshot.isInSystemStore(it) }
                )
            if (needsSystemRefresh) {
                val refreshRes = backend.refresh(verified.certificates)
                if (refreshRes.isFailure) {
                    errMessages.add("refresh store: ${refreshRes.exceptionOrNull()?.message}")
                }
            }

            // 4. Re-verify live AndroidCAStore state after mutation.
            caSnapshot = runCatching { backend.inspectSystemTrustStore() }.getOrDefault(caSnapshot)
        }

        // Prune revoked managed records that are confirmed absent from AndroidCAStore.
        val staleManaged = mutableListOf<ManagedCertRecord>()
        val iter = managed.entries.iterator()
        while (iter.hasNext()) {
            val (fp, rec) = iter.next()
            if (!desiredByFp.containsKey(fp)) {
                if (caSnapshot.containsFingerprint(fp)) {
                    staleManaged.add(rec)
                } else {
                    iter.remove()
                }
            }
        }
        stateRepo.saveManagedCerts(managed)

        // Build per-certificate status and verified managed fingerprint list.
        val certStatuses = mutableListOf<CertSyncStatus>()
        val verifiedInstalledFps = sortedSetOf<String>()
        var allInstalled = true
        var missingCount = 0

        for (vc in verified.certificates) {
            val fp = vc.sha256.lowercase()
            val err = certErrors[fp]
            val present = caSnapshot.containsFingerprint(fp)
            if (present) {
                verifiedInstalledFps.add(fp)
            }
            val status = when {
                err != null -> {
                    allInstalled = false
                    CertSyncStatus(sha256 = fp, name = vc.manifestCert.name, state = "error", error = err)
                }
                present -> CertSyncStatus(sha256 = fp, name = vc.manifestCert.name, state = "installed")
                else -> {
                    allInstalled = false
                    missingCount++
                    CertSyncStatus(sha256 = fp, name = vc.manifestCert.name, state = "missing")
                }
            }
            certStatuses.add(status)
        }

        // Include still-installed revoked certs so server detects extraManaged drift.
        for (stale in staleManaged) {
            verifiedInstalledFps.add(stale.sha256.lowercase())
        }

        val lastError = errMessages.joinToString("; ")
        val synced = allInstalled && staleManaged.isEmpty() && lastError.isEmpty()

        val host = hostProvider.detect(backend.mode)
        val reportReq = AgentReportRequest(
            hostname = host.hostname,
            os = host.os,
            arch = host.arch,
            distro = host.distro,
            ipAddress = host.ipAddress,
            agentVersion = agentVersion,
            manifestVersion = payload.version,
            installedFingerprints = verifiedInstalledFps.toList(),
            certStatuses = certStatuses,
            lastError = lastError,
            synced = synced,
        )

        var serverStatus = if (synced) "synced" else if (lastError.isNotEmpty()) "error" else "drifted"
        var reportErr: String? = null
        try {
            val resp = api.sendReport(reportReq)
            if (resp.status.isNotBlank()) {
                serverStatus = resp.status
            }
        } catch (e: Exception) {
            reportErr = "Report failed: ${e.message}"
        }

        val finalError = listOfNotNull(lastError.ifBlank { null }, reportErr).joinToString("; ")
        val installedDesiredCount = certStatuses.count { it.state == "installed" }

        val snapshot = SyncSnapshot(
            lastSyncEpochMs = nowMs,
            manifestVersion = payload.version,
            synced = synced && reportErr == null,
            serverStatus = serverStatus,
            activeTrustMode = backend.mode.name,
            lastError = finalError,
            desiredCerts = payload.certificates,
            certStatuses = certStatuses,
            staleManagedCerts = staleManaged,
            userCaTotalCount = caSnapshot.userCerts.size,
            systemCaTotalCount = caSnapshot.systemCerts.size,
        )
        stateRepo.saveLastSnapshot(snapshot)

        val logMsg = when {
            finalError.isNotEmpty() -> finalError
            synced -> "All $installedDesiredCount/${certStatuses.size} certificates trusted"
            staleManaged.isNotEmpty() && missingCount > 0 ->
                "$missingCount missing, ${staleManaged.size} revoked CA still installed"
            staleManaged.isNotEmpty() ->
                "${staleManaged.size} revoked CA certificate(s) still installed"
            else -> "$missingCount certificate(s) awaiting installation"
        }

        stateRepo.appendSyncLog(
            SyncLogEntry(
                timestampEpochMs = nowMs,
                manifestVersion = payload.version,
                trustMode = backend.mode.shortLabel,
                synced = synced && reportErr == null,
                installedCount = installedDesiredCount,
                expectedCount = certStatuses.size,
                message = logMsg,
            ),
        )

        return ReconcileResult(
            snapshot = snapshot,
            missingCount = missingCount,
            staleCount = staleManaged.size,
            errorMessage = finalError.ifBlank { null },
        )
    }

    private suspend fun reportAndRecordFailure(
        nowMs: Long,
        manifestVersion: Long,
        errMsg: String,
    ): ReconcileResult {
        val caSnapshot = runCatching { backend.inspectSystemTrustStore() }.getOrNull()
        val managed = stateRepo.loadManagedCerts()
        val installed = if (caSnapshot != null) {
            managed.keys.filter { caSnapshot.containsFingerprint(it) }.sorted()
        } else {
            emptyList()
        }
        val host = hostProvider.detect(backend.mode)
        runCatching {
            api.sendReport(
                AgentReportRequest(
                    hostname = host.hostname,
                    os = host.os,
                    arch = host.arch,
                    distro = host.distro,
                    ipAddress = host.ipAddress,
                    agentVersion = agentVersion,
                    manifestVersion = manifestVersion,
                    installedFingerprints = installed,
                    certStatuses = emptyList(),
                    lastError = errMsg,
                    synced = false,
                ),
            )
        }
        return recordFailureWithoutReport(nowMs, errMsg, manifestVersion)
    }

    private fun recordFailureWithoutReport(
        nowMs: Long,
        errMsg: String,
        manifestVersion: Long = 0L,
    ): ReconcileResult {
        val prev = stateRepo.loadLastSnapshot()
        val snapshot = prev.copy(
            lastSyncEpochMs = nowMs,
            manifestVersion = if (manifestVersion > 0) manifestVersion else prev.manifestVersion,
            synced = false,
            serverStatus = "error",
            activeTrustMode = backend.mode.name,
            lastError = errMsg,
        )
        stateRepo.saveLastSnapshot(snapshot)
        stateRepo.appendSyncLog(
            SyncLogEntry(
                timestampEpochMs = nowMs,
                manifestVersion = snapshot.manifestVersion,
                trustMode = backend.mode.shortLabel,
                synced = false,
                installedCount = snapshot.certStatuses.count { it.state == "installed" },
                expectedCount = snapshot.certStatuses.size,
                message = errMsg,
            ),
        )
        return ReconcileResult(
            snapshot = snapshot,
            missingCount = snapshot.certStatuses.count { it.state == "missing" },
            staleCount = snapshot.staleManagedCerts.size,
            errorMessage = errMsg,
        )
    }
}
