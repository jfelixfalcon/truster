package com.truster.android.crypto

import com.truster.android.model.ManifestCert
import com.truster.android.model.ManifestPayload
import com.truster.android.model.SignedManifestEnvelope
import kotlinx.serialization.json.Json
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.nio.charset.StandardCharsets
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Duration
import java.time.OffsetDateTime
import java.util.Base64

data class VerifiedCertificate(
    val manifestCert: ManifestCert,
    val x509: X509Certificate,
    val sha256: String,
    val sha1: String,
    val subjectHashOld: String,
    val canonicalPem: String,
)

data class VerifiedManifest(
    val payload: ManifestPayload,
    val keyId: String,
    val certificates: List<VerifiedCertificate>,
)

class ManifestVerificationException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/**
 * Verifies Truster Ed25519-signed manifests identically to the Go agent:
 * 1. Extract exact raw UTF-8 `payload` bytes.
 * 2. Verify Ed25519 signature using pinned server public key.
 * 3. Verify endpoint ID binding.
 * 4. Reject expired manifests beyond a 5-minute clock-skew grace window.
 * 5. Parse every X.509 certificate, enforce no private key material, and verify SHA-256 integrity.
 */
object ManifestVerifier {
    private val CLOCK_SKEW_GRACE: Duration = Duration.ofMinutes(5)
    private val json = Json { ignoreUnknownKeys = true }

    fun verify(
        rawResponseBytes: ByteArray,
        pinnedPublicKeyBase64: String,
        expectedEndpointId: String,
        clock: Clock = Clock.systemUTC(),
    ): VerifiedManifest {
        if (rawResponseBytes.isEmpty()) {
            throw ManifestVerificationException("Empty signed manifest response")
        }

        val envelope = try {
            json.decodeFromString(
                SignedManifestEnvelope.serializer(),
                String(rawResponseBytes, StandardCharsets.UTF_8),
            )
        } catch (e: Exception) {
            throw ManifestVerificationException("Failed to decode signed manifest envelope: ${e.message}", e)
        }

        if (envelope.signature.isBlank()) {
            throw ManifestVerificationException("Manifest signature is empty")
        }

        val rawPayloadBytes = JsonRawExtractor.extractTopLevelFieldRawBytes(rawResponseBytes, "payload")
            ?: throw ManifestVerificationException("Signed manifest is missing raw payload field")

        val pubBytes = try {
            Base64.getDecoder().decode(pinnedPublicKeyBase64.trim())
        } catch (e: Exception) {
            throw ManifestVerificationException("Invalid pinned Ed25519 public key encoding", e)
        }
        if (pubBytes.size != 32) {
            throw ManifestVerificationException("Invalid pinned Ed25519 public key length (${pubBytes.size} bytes)")
        }

        val sigBytes = try {
            Base64.getDecoder().decode(envelope.signature.trim())
        } catch (e: Exception) {
            throw ManifestVerificationException("Invalid manifest signature encoding", e)
        }
        if (sigBytes.size != 64) {
            throw ManifestVerificationException("Invalid manifest signature length (${sigBytes.size} bytes)")
        }

        val signer = Ed25519Signer()
        signer.init(false, Ed25519PublicKeyParameters(pubBytes, 0))
        signer.update(rawPayloadBytes, 0, rawPayloadBytes.size)
        if (!signer.verifySignature(sigBytes)) {
            throw ManifestVerificationException("Manifest Ed25519 signature verification failed")
        }

        val payload = try {
            json.decodeFromString(
                ManifestPayload.serializer(),
                String(rawPayloadBytes, StandardCharsets.UTF_8),
            )
        } catch (e: Exception) {
            throw ManifestVerificationException("Failed to decode verified manifest payload: ${e.message}", e)
        }

        if (payload.endpointId.isNotEmpty() && expectedEndpointId.isNotEmpty() &&
            payload.endpointId != expectedEndpointId
        ) {
            throw ManifestVerificationException(
                "Manifest endpoint mismatch: got ${payload.endpointId}, expected $expectedEndpointId",
            )
        }

        val expiresAt = try {
            OffsetDateTime.parse(payload.expiresAt).toInstant()
        } catch (e: Exception) {
            throw ManifestVerificationException("Invalid manifest expires_at timestamp: ${payload.expiresAt}", e)
        }

        val now = clock.instant()
        if (now.isAfter(expiresAt.plus(CLOCK_SKEW_GRACE))) {
            throw ManifestVerificationException("Manifest expired at ${payload.expiresAt}")
        }

        val verifiedCerts = payload.certificates.map { mc ->
            val x509 = try {
                CertUtil.parsePemCertificate(mc.pem)
            } catch (e: Exception) {
                throw ManifestVerificationException("Invalid certificate \"${mc.name}\" in manifest: ${e.message}", e)
            }
            val actualSha256 = CertUtil.sha256Hex(x509)
            if (!actualSha256.equals(mc.sha256.trim(), ignoreCase = true)) {
                throw ManifestVerificationException(
                    "Certificate \"${mc.name}\" SHA-256 mismatch (got $actualSha256, expected ${mc.sha256})",
                )
            }
            val actualSha1 = CertUtil.sha1Hex(x509)
            val canonicalPem = CertUtil.toPem(x509)
            VerifiedCertificate(
                manifestCert = mc.copy(sha256 = actualSha256, sha1 = actualSha1, pem = canonicalPem),
                x509 = x509,
                sha256 = actualSha256,
                sha1 = actualSha1,
                subjectHashOld = CertUtil.subjectHashOld(x509),
                canonicalPem = canonicalPem,
            )
        }

        return VerifiedManifest(
            payload = payload.copy(certificates = verifiedCerts.map { it.manifestCert }),
            keyId = envelope.keyId,
            certificates = verifiedCerts,
        )
    }
}
