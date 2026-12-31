package com.truster.android.crypto

import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

object CertUtil {
    private val PRIVATE_KEY_MARKERS = listOf(
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
    )

    fun parsePemCertificate(pem: String): X509Certificate {
        val trimmed = pem.trim()
        for (marker in PRIVATE_KEY_MARKERS) {
            if (trimmed.contains("BEGIN $marker", ignoreCase = true)) {
                throw IllegalArgumentException("Refusing certificate payload containing private key material")
            }
        }
        val factory = CertificateFactory.getInstance("X.509")
        val cert = ByteArrayInputStream(trimmed.toByteArray(StandardCharsets.UTF_8)).use {
            factory.generateCertificate(it)
        } as? X509Certificate ?: throw IllegalArgumentException("Payload is not a valid X.509 certificate")
        return cert
    }

    fun sha256Hex(derBytes: ByteArray): String = digestHex("SHA-256", derBytes)

    fun sha256Hex(cert: X509Certificate): String = sha256Hex(cert.encoded)

    fun sha1Hex(cert: X509Certificate): String = digestHex("SHA-1", cert.encoded)

    /**
     * Computes OpenSSL's X509_NAME_hash_old (MD5 of DER-encoded Subject, first 4 bytes LE as 8 hex chars).
     * Android's TrustedCertificateStore names CA certificate files "<hash>.0".
     */
    fun subjectHashOld(cert: X509Certificate): String {
        val md5 = MessageDigest.getInstance("MD5").digest(cert.subjectX500Principal.encoded)
        val value = (md5[0].toInt() and 0xFF) or
            ((md5[1].toInt() and 0xFF) shl 8) or
            ((md5[2].toInt() and 0xFF) shl 16) or
            ((md5[3].toInt() and 0xFF) shl 24)
        return String.format("%08x", value)
    }

    fun toPem(cert: X509Certificate): String {
        val b64 = Base64.getMimeEncoder(64, "\n".toByteArray(StandardCharsets.US_ASCII))
            .encodeToString(cert.encoded)
        return "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n"
    }

    fun subjectCommonName(cert: X509Certificate): String {
        val dn = cert.subjectX500Principal.name
        val cnPart = dn.split(',').firstOrNull { it.trim().startsWith("CN=", ignoreCase = true) }
        return cnPart?.substringAfter('=')?.trim()?.ifEmpty { dn } ?: dn
    }

    fun shortFingerprint(sha256: String, chars: Int = 16): String {
        if (sha256.isBlank()) return "—"
        return sha256.uppercase().take(chars).chunked(4).joinToString(":")
    }

    fun safeFilename(name: String, sha256: String): String {
        val cleaned = name.trim()
            .replace(Regex("[^A-Za-z0-9._-]+"), "-")
            .trim('-')
            .take(40)
            .ifEmpty { "truster-ca" }
        val suffix = sha256.lowercase().take(8).ifEmpty { "cert" }
        return "$cleaned-$suffix.crt"
    }

    private fun digestHex(algorithm: String, data: ByteArray): String {
        val digest = MessageDigest.getInstance(algorithm).digest(data)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format("%02x", b))
        }
        return sb.toString()
    }
}
