package com.truster.android.model

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

// --- Wire DTOs matching Truster Go server internal/model/model.go ---
// NOTE: Truster server uses json.Decoder.DisallowUnknownFields(), so every field
// sent in EnrollRequest and AgentReportRequest must match the server schema exactly.

@Serializable
data class EnrollRequest(
    @SerialName("token") val token: String,
    @SerialName("name") val name: String = "",
    @SerialName("hostname") val hostname: String,
    @SerialName("os") val os: String = "android",
    @SerialName("arch") val arch: String,
    @SerialName("distro") val distro: String,
    @SerialName("ip_address") val ipAddress: String = "",
    @SerialName("agent_version") val agentVersion: String,
)

@Serializable
data class EnrollResponse(
    @SerialName("endpoint_id") val endpointId: String,
    @SerialName("endpoint_name") val endpointName: String,
    @SerialName("device_token") val deviceToken: String,
    @SerialName("manifest_public_key") val manifestPublicKey: String,
    @SerialName("manifest_key_id") val manifestKeyId: String,
    @SerialName("poll_interval_seconds") val pollIntervalSeconds: Int = 30,
)

@Serializable
data class ManifestCert(
    @SerialName("id") val id: String = "",
    @SerialName("name") val name: String,
    @SerialName("sha256") val sha256: String,
    @SerialName("sha1") val sha1: String = "",
    @SerialName("is_ca") val isCa: Boolean = true,
    @SerialName("pem") val pem: String,
)

@Serializable
data class ManifestPayload(
    @SerialName("version") val version: Long,
    @SerialName("endpoint_id") val endpointId: String = "",
    @SerialName("issued_at") val issuedAt: String,
    @SerialName("expires_at") val expiresAt: String,
    @SerialName("poll_interval_seconds") val pollIntervalSeconds: Int = 30,
    @SerialName("certificates") val certificates: List<ManifestCert> = emptyList(),
)

@Serializable
data class SignedManifestEnvelope(
    @SerialName("signature") val signature: String,
    @SerialName("key_id") val keyId: String = "",
)

@Serializable
data class CertSyncStatus(
    @SerialName("sha256") val sha256: String,
    @SerialName("name") val name: String,
    @SerialName("state") val state: String, // "installed" | "missing" | "error"
    @SerialName("error") val error: String = "",
)

@Serializable
data class AgentReportRequest(
    @SerialName("hostname") val hostname: String,
    @SerialName("os") val os: String = "android",
    @SerialName("arch") val arch: String,
    @SerialName("distro") val distro: String,
    @SerialName("ip_address") val ipAddress: String = "",
    @SerialName("agent_version") val agentVersion: String,
    @SerialName("manifest_version") val manifestVersion: Long,
    @SerialName("installed_fingerprints") val installedFingerprints: List<String>,
    @SerialName("cert_statuses") val certStatuses: List<CertSyncStatus>,
    @SerialName("last_error") val lastError: String = "",
    @SerialName("synced") val synced: Boolean,
)

@Serializable
data class AgentReportResponse(
    @SerialName("status") val status: String = "",
    @SerialName("poll_interval_seconds") val pollIntervalSeconds: Int = 30,
)

@Serializable
data class ApiErrorResponse(
    @SerialName("error") val error: String = "",
)

// --- Local Persisted Config & State ---

@Serializable
enum class PreferredTrustMode {
    AUTO,
    DEVICE_OWNER,
    ROOT,
    GUIDED,
}

@Serializable
data class AgentConfig(
    val serverUrl: String,
    val endpointId: String,
    val endpointName: String,
    val deviceToken: String,
    val manifestPublicKey: String,
    val manifestKeyId: String,
    val tlsPin: String = "",
    val pollIntervalSeconds: Int = 30,
    val preferredTrustMode: PreferredTrustMode = PreferredTrustMode.AUTO,
    val rootInstallToSystem: Boolean = false,
    val backgroundSyncEnabled: Boolean = true,
    val backgroundSyncIntervalMinutes: Long = 15L,
)

@Serializable
data class ManagedCertRecord(
    val sha256: String,
    val sha1: String = "",
    val name: String,
    val subject: String = "",
    val subjectHashOld: String = "",
    val pem: String = "",
    val isCa: Boolean = true,
    val installedVia: String = "",
    val firstSeenEpochMs: Long = System.currentTimeMillis(),
)

@Serializable
data class SyncLogEntry(
    val timestampEpochMs: Long,
    val manifestVersion: Long,
    val trustMode: String,
    val synced: Boolean,
    val installedCount: Int,
    val expectedCount: Int,
    val message: String,
)

@Serializable
data class SyncSnapshot(
    val lastSyncEpochMs: Long = 0L,
    val manifestVersion: Long = 0L,
    val synced: Boolean = false,
    val serverStatus: String = "",
    val activeTrustMode: String = "GUIDED",
    val lastError: String = "",
    val desiredCerts: List<ManifestCert> = emptyList(),
    val certStatuses: List<CertSyncStatus> = emptyList(),
    val staleManagedCerts: List<ManagedCertRecord> = emptyList(),
    val userCaTotalCount: Int = 0,
    val systemCaTotalCount: Int = 0,
)

data class HostMetadata(
    val hostname: String,
    val os: String = "android",
    val arch: String,
    val distro: String,
    val ipAddress: String,
)

// --- Enrollment Deep-Link & QR Parser ---

data class EnrollmentParams(
    val serverUrl: String,
    val token: String,
    val tlsPin: String = "",
    val endpointName: String = "",
) {
    companion object {
        /**
         * Parses a Truster enrollment URI of the form:
         * truster://enroll?server=https://...&token=trst_enr_...&pin=...&name=...
         */
        fun parseUri(raw: String): Result<EnrollmentParams> {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) {
                return Result.failure(IllegalArgumentException("Enrollment link is empty"))
            }
            val uri = try {
                URI(trimmed)
            } catch (e: Exception) {
                return Result.failure(IllegalArgumentException("Invalid enrollment URI: ${e.message}"))
            }

            if (!"truster".equals(uri.scheme, ignoreCase = true)) {
                return Result.failure(IllegalArgumentException("Expected truster:// enrollment link"))
            }
            val hostOrPath = (uri.host ?: "").ifEmpty { (uri.path ?: "").trimStart('/') }
            if (!"enroll".equals(hostOrPath, ignoreCase = true)) {
                return Result.failure(IllegalArgumentException("Unsupported truster:// action: $hostOrPath"))
            }

            val query = uri.rawQuery ?: ""
            val params = mutableMapOf<String, String>()
            for (pair in query.split('&')) {
                if (pair.isBlank()) continue
                val idx = pair.indexOf('=')
                if (idx <= 0) continue
                val key = decodeQueryPart(pair.substring(0, idx)).lowercase()
                val value = decodeQueryPart(pair.substring(idx + 1))
                params[key] = value
            }

            val server = (params["server"] ?: "").trim().trimEnd('/')
            val token = (params["token"] ?: "").trim()
            val pin = normalizeHexPin(params["pin"] ?: params["tls_pin"] ?: "")
            val name = (params["name"] ?: "").trim()

            if (server.isEmpty()) {
                return Result.failure(IllegalArgumentException("Enrollment link is missing server URL"))
            }
            if (!server.startsWith("https://", ignoreCase = true) && !server.startsWith("http://", ignoreCase = true)) {
                return Result.failure(IllegalArgumentException("Server URL must start with https:// or http://"))
            }
            if (token.isEmpty()) {
                return Result.failure(IllegalArgumentException("Enrollment link is missing enrollment token"))
            }
            if (pin.isNotEmpty() && !isValidSha256Hex(pin)) {
                return Result.failure(IllegalArgumentException("TLS pin must be a 64-character SHA-256 hex fingerprint"))
            }

            return Result.success(
                EnrollmentParams(
                    serverUrl = server,
                    token = token,
                    tlsPin = pin,
                    endpointName = name,
                ),
            )
        }

        fun normalizeHexPin(raw: String): String =
            raw.trim().replace(":", "").replace(" ", "").lowercase()

        fun isValidSha256Hex(hex: String): Boolean =
            hex.length == 64 && hex.all { it in '0'..'9' || it in 'a'..'f' }

        private fun decodeQueryPart(part: String): String =
            URLDecoder.decode(part, StandardCharsets.UTF_8.name())
    }
}
