package com.truster.android

import com.truster.android.crypto.CertUtil
import com.truster.android.crypto.JsonRawExtractor
import com.truster.android.crypto.ManifestVerificationException
import com.truster.android.crypto.ManifestVerifier
import com.truster.android.crypto.PinnedTlsFactory
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.Date
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException

class CryptoAndVerifierTest {

    // Golden cross-language test vector signed by Truster Go server internal/crypto/signing.go
    private val goPubKeyB64 = "Do4HS7k9NMTjlSa5+PtqJRCfx0k+2b/a6guKzXALb9M="
    private val goExpectedSha256 = "d0f28208f0f4018138b7c36426988cd5a35a176c6e199f8bd965fb13462ed299"
    private val goExpectedSubjectHashOld = "b5584175"
    private val goSignedManifestJson = """{"payload":{"version":7,"endpoint_id":"ep-android-interop-01","issued_at":"2026-12-30T12:00:00Z","expires_at":"2026-12-30T12:15:00Z","poll_interval_seconds":30,"certificates":[{"id":"cert-01","name":"Truster Interop Root CA","sha256":"d0f28208f0f4018138b7c36426988cd5a35a176c6e199f8bd965fb13462ed299","sha1":"b7b65a879737146b306573c6c345d6cdc19aa023","is_ca":true,"pem":"-----BEGIN CERTIFICATE-----\nMIIBkDCCATegAwIBAgIBKjAKBggqhkjOPQQDAjA4MRQwEgYDVQQKEwtUcnVzdGVy\nIExhYjEgMB4GA1UEAxMXVHJ1c3RlciBJbnRlcm9wIFJvb3QgQ0EwHhcNMjYwMTAx\nMDAwMDAwWhcNMzYwMTAxMDAwMDAwWjA4MRQwEgYDVQQKEwtUcnVzdGVyIExhYjEg\nMB4GA1UEAxMXVHJ1c3RlciBJbnRlcm9wIFJvb3QgQ0EwWTATBgcqhkjOPQIBBggq\nhkjOPQMBBwNCAARaiVUfezNjRc8QYJY5i8csrREil9ouZJnzHCNzclK0nTKq/ebb\n0PqzodyU5p8KFAm4/CxlgTzwhDnRml1rs8pGozIwMDAPBgNVHRMBAf8EBTADAQH/\nMB0GA1UdDgQWBBRpVK5G3QAa3nxkwWc72b885k6g0zAKBggqhkjOPQQDAgNHADBE\nAiBjOR0fQMKGtopzxAT9sa/l9ho2pSPS9QNnmg2/bObjlQIgO9M1nJF38v/MQVzC\nP6qaZywzg9uKgg+Vgd3WKPei3jU=\n-----END CERTIFICATE-----\n"}]},"signature":"X4KjLLqmCBwhPrRjTGVsDHQ498kLWdN4DtH2SonRN5dlSm0cqerKjgzpsnopDs2Mwm2iAxDvIJihJfvoI3K5Bw==","key_id":"f63a78f4be8c85a3"}"""

    @Test
    fun verifiesGoServerSignedManifestAndMatchesOpenSslSubjectHashOld() {
        val clock = Clock.fixed(Instant.parse("2026-12-30T12:05:00Z"), ZoneOffset.UTC)
        val verified = ManifestVerifier.verify(
            rawResponseBytes = goSignedManifestJson.toByteArray(StandardCharsets.UTF_8),
            pinnedPublicKeyBase64 = goPubKeyB64,
            expectedEndpointId = "ep-android-interop-01",
            clock = clock,
        )

        assertEquals(7L, verified.payload.version)
        assertEquals("f63a78f4be8c85a3", verified.keyId)
        assertEquals(1, verified.certificates.size)

        val cert = verified.certificates.first()
        assertEquals(goExpectedSha256, cert.sha256)
        assertEquals(goExpectedSubjectHashOld, cert.subjectHashOld)
        assertEquals("Truster Interop Root CA", cert.manifestCert.name)
    }

    @Test
    fun rejectsTamperedPayload() {
        val tampered = goSignedManifestJson.replace("\"version\":7", "\"version\":8")
        val clock = Clock.fixed(Instant.parse("2026-12-30T12:05:00Z"), ZoneOffset.UTC)
        try {
            ManifestVerifier.verify(
                rawResponseBytes = tampered.toByteArray(StandardCharsets.UTF_8),
                pinnedPublicKeyBase64 = goPubKeyB64,
                expectedEndpointId = "ep-android-interop-01",
                clock = clock,
            )
            fail("Expected tampered manifest to fail Ed25519 verification")
        } catch (e: ManifestVerificationException) {
            assertTrue(e.message!!.contains("signature", ignoreCase = true))
        }
    }

    @Test
    fun rejectsEndpointMismatch() {
        val clock = Clock.fixed(Instant.parse("2026-12-30T12:05:00Z"), ZoneOffset.UTC)
        try {
            ManifestVerifier.verify(
                rawResponseBytes = goSignedManifestJson.toByteArray(StandardCharsets.UTF_8),
                pinnedPublicKeyBase64 = goPubKeyB64,
                expectedEndpointId = "wrong-endpoint-id",
                clock = clock,
            )
            fail("Expected endpoint mismatch to be rejected")
        } catch (e: ManifestVerificationException) {
            assertTrue(e.message!!.contains("endpoint mismatch", ignoreCase = true))
        }
    }

    @Test
    fun enforcesFiveMinuteClockSkewGraceAndRejectsExpiredManifest() {
        // 4 minutes past expiry -> allowed
        val withinGrace = Clock.fixed(Instant.parse("2026-12-30T12:19:00Z"), ZoneOffset.UTC)
        val ok = ManifestVerifier.verify(
            rawResponseBytes = goSignedManifestJson.toByteArray(StandardCharsets.UTF_8),
            pinnedPublicKeyBase64 = goPubKeyB64,
            expectedEndpointId = "ep-android-interop-01",
            clock = withinGrace,
        )
        assertEquals(7L, ok.payload.version)

        // 6 minutes past expiry -> rejected
        val expiredClock = Clock.fixed(Instant.parse("2026-12-30T12:21:00Z"), ZoneOffset.UTC)
        try {
            ManifestVerifier.verify(
                rawResponseBytes = goSignedManifestJson.toByteArray(StandardCharsets.UTF_8),
                pinnedPublicKeyBase64 = goPubKeyB64,
                expectedEndpointId = "ep-android-interop-01",
                clock = expiredClock,
            )
            fail("Expected expired manifest to be rejected")
        } catch (e: ManifestVerificationException) {
            assertTrue(e.message!!.contains("expired", ignoreCase = true))
        }
    }

    @Test
    fun rejectsPrivateKeyGuardrail() {
        val badPem = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n-----BEGIN EC PRIVATE KEY-----\nBBB\n-----END EC PRIVATE KEY-----"
        try {
            CertUtil.parsePemCertificate(badPem)
            fail("Expected private key material to be rejected")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("private key", ignoreCase = true))
        }
    }

    @Test
    fun jsonRawExtractorHandlesEscapedStringsAndReorderedFields() {
        val payloadRaw = """{"a":"hello \"world\"","nested":{"arr":[1,2,3]}}"""
        val doc = """  { "key_id" : "k1" , "payload" : $payloadRaw , "signature" : "sig" } """
        val extracted = JsonRawExtractor.extractTopLevelFieldRawBytes(
            doc.toByteArray(StandardCharsets.UTF_8),
            "payload",
        )
        assertNotNull(extracted)
        assertEquals(payloadRaw, String(extracted!!, StandardCharsets.UTF_8))
    }

    @Test
    fun pinnedTlsAcceptsExactPinAndRejectsMismatch() {
        val (cert, sslContext) = createSelfSignedTlsContext("localhost")
        val actualPin = CertUtil.sha256Hex(cert)

        val server = MockWebServer()
        server.useHttps(sslContext.socketFactory, false)
        server.enqueue(MockResponse().setBody("""{"status":"ok"}""").setResponseCode(200))
        server.enqueue(MockResponse().setBody("""{"status":"ok"}""").setResponseCode(200))
        server.start()

        try {
            val url = server.url("/api/v1/health")

            // Exact pin succeeds even though cert is self-signed
            val goodClient = PinnedTlsFactory.buildOkHttpClient(actualPin)
            goodClient.newCall(Request.Builder().url(url).build()).execute().use { resp ->
                assertEquals(200, resp.code)
            }

            // Wrong pin fails TLS handshake
            val badClient = PinnedTlsFactory.buildOkHttpClient("0".repeat(64))
            try {
                badClient.newCall(Request.Builder().url(url).build()).execute().close()
                fail("Expected TLS pin mismatch to fail handshake")
            } catch (_: SSLHandshakeException) {
                // expected
            }
        } finally {
            server.shutdown()
        }
    }

    companion object {
        fun signPayloadForTest(payloadJson: String, priv: Ed25519PrivateKeyParameters, keyId: String = "testkey1"): ByteArray {
            val payloadBytes = payloadJson.toByteArray(StandardCharsets.UTF_8)
            val signer = Ed25519Signer()
            signer.init(true, priv)
            signer.update(payloadBytes, 0, payloadBytes.size)
            val sigB64 = Base64.getEncoder().encodeToString(signer.generateSignature())
            return """{"payload":$payloadJson,"signature":"$sigB64","key_id":"$keyId"}"""
                .toByteArray(StandardCharsets.UTF_8)
        }

        fun createSelfSignedCa(cn: String): Pair<X509Certificate, java.security.KeyPair> {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
            val kp = kpg.generateKeyPair()
            val subject = X500Name("CN=$cn,O=Truster Test")
            val now = System.currentTimeMillis()
            val builder = JcaX509v3CertificateBuilder(
                subject,
                BigInteger.valueOf(now),
                Date(now - 3600_000L),
                Date(now + 365L * 86400_000L),
                subject,
                kp.public,
            )
            builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            val signer = JcaContentSignerBuilder("SHA256withECDSA").build(kp.private)
            val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))
            return cert to kp
        }

        private fun createSelfSignedTlsContext(cn: String): Pair<X509Certificate, SSLContext> {
            val (cert, kp) = createSelfSignedCa(cn)
            val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setKeyEntry("server", kp.private, "changeit".toCharArray(), arrayOf(cert))
            }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(ks, "changeit".toCharArray())
            }
            val ctx = SSLContext.getInstance("TLS").apply {
                init(kmf.keyManagers, null, SecureRandom())
            }
            return cert to ctx
        }
    }
}
