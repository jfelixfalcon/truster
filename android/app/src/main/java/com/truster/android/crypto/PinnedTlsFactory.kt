package com.truster.android.crypto

import com.truster.android.model.EnrollmentParams
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * Builds OkHttpClient instances with optional exact SHA-256 leaf TLS certificate pinning.
 *
 * When tlsPin is provided, peer verification compares the server leaf certificate SHA-256
 * fingerprint in constant time (MessageDigest.isEqual), allowing safe communication with a
 * self-signed Truster server on a LAN before any CA is installed in the Android trust store.
 */
object PinnedTlsFactory {
    fun buildOkHttpClient(tlsPin: String): OkHttpClient {
        val normalizedPin = EnrollmentParams.normalizeHexPin(tlsPin)

        val modernTls = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
            .build()

        val builder = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .connectionSpecs(listOf(modernTls, ConnectionSpec.CLEARTEXT))

        if (normalizedPin.isNotEmpty()) {
            require(EnrollmentParams.isValidSha256Hex(normalizedPin)) {
                "Invalid TLS SHA-256 pin (expected 64 hex characters)"
            }
            val expectedBytes = hexToBytes(normalizedPin)
            val pinningTrustManager = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit

                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    if (chain.isNullOrEmpty()) {
                        throw CertificateException("Server presented no TLS certificate")
                    }
                    val actualBytes = MessageDigest.getInstance("SHA-256").digest(chain[0].encoded)
                    if (!MessageDigest.isEqual(actualBytes, expectedBytes)) {
                        val actualHex = CertUtil.sha256Hex(chain[0])
                        throw CertificateException(
                            "TLS certificate pin mismatch: got $actualHex, expected $normalizedPin",
                        )
                    }
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }

            val sslContext = SSLContext.getInstance("TLS")
            sslContext.init(null, arrayOf(pinningTrustManager), SecureRandom())
            builder.sslSocketFactory(sslContext.socketFactory, pinningTrustManager)
            // Exact leaf cert is pinned above; hostname verification is skipped when pinning
            // (identical to Go agent's InsecureSkipVerify + VerifyPeerCertificate).
            builder.hostnameVerifier(HostnameVerifier { _, _ -> true })
        }

        return builder.build()
    }

    private fun hexToBytes(hex: String): ByteArray {
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
