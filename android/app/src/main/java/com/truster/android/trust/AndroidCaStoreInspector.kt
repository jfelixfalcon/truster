package com.truster.android.trust

import com.truster.android.crypto.CertUtil
import java.security.KeyStore
import java.security.cert.X509Certificate

data class InstalledCaCert(
    val alias: String,
    val sha256: String,
    val subject: String,
    val isUserStore: Boolean,
)

data class CaStoreSnapshot(
    val userCerts: Map<String, InstalledCaCert> = emptyMap(),
    val systemCerts: Map<String, InstalledCaCert> = emptyMap(),
) {
    fun containsFingerprint(sha256: String): Boolean {
        val fp = sha256.lowercase()
        return userCerts.containsKey(fp) || systemCerts.containsKey(fp)
    }

    fun isInUserStore(sha256: String): Boolean = userCerts.containsKey(sha256.lowercase())

    fun isInSystemStore(sha256: String): Boolean = systemCerts.containsKey(sha256.lowercase())

    val allFingerprints: Set<String>
        get() = userCerts.keys + systemCerts.keys
}

interface CaStoreInspector {
    fun inspect(): CaStoreSnapshot
}

/**
 * Inspects Android's live `AndroidCAStore` KeyStore (readable without elevated privileges
 * on all Android versions). Accurately verifies whether any Truster-managed certificate is
 * currently installed in Android's User (`user:*`) or System (`system:*`) CA store.
 */
class AndroidCaStoreInspector : CaStoreInspector {
    override fun inspect(): CaStoreSnapshot {
        val userMap = mutableMapOf<String, InstalledCaCert>()
        val systemMap = mutableMapOf<String, InstalledCaCert>()

        val ks = KeyStore.getInstance("AndroidCAStore")
        ks.load(null, null)

        val aliases = ks.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            val cert = runCatching { ks.getCertificate(alias) as? X509Certificate }.getOrNull() ?: continue
            val fp = runCatching { CertUtil.sha256Hex(cert) }.getOrNull() ?: continue
            val subject = runCatching { CertUtil.subjectCommonName(cert) }.getOrDefault(alias)
            val isUser = alias.startsWith("user:")
            val entry = InstalledCaCert(
                alias = alias,
                sha256 = fp,
                subject = subject,
                isUserStore = isUser,
            )
            if (isUser) {
                userMap[fp] = entry
            } else {
                systemMap[fp] = entry
            }
        }
        return CaStoreSnapshot(userCerts = userMap, systemCerts = systemMap)
    }
}
