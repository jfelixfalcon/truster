package com.truster.android.trust

import android.content.Context
import android.os.Build
import com.truster.android.crypto.CertUtil
import com.truster.android.crypto.VerifiedCertificate
import com.truster.android.model.ManagedCertRecord
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

/**
 * Silent root-mode trust store backend for rooted devices (Magisk / KernelSU / APatch).
 *
 * - Always manages the User CA directory `/data/misc/user/0/cacerts-added/<hash>.<idx>`
 *   using strict SHA-256 matching so unrelated user CAs are never touched.
 * - Optionally (when `installToSystem` is enabled) maintains a persistent Magisk/KernelSU
 *   module under `/data/adb/modules/truster-cacerts/` AND applies an immediate global-namespace
 *   tmpfs + `nsenter` bind-mount overlay onto `/apex/com.android.conscrypt/cacerts` (Android 14+)
 *   or `/system/etc/security/cacerts` (Android <= 13) so apps that ignore User CAs also trust
 *   Truster-managed roots immediately.
 */
class RootTrustStore(
    private val context: Context,
    private val installToSystem: Boolean,
    private val suBinary: String = TrustModeDetector.resolveSuBinary(),
    private val inspector: CaStoreInspector = AndroidCaStoreInspector(),
) : TrustStoreBackend {

    override val mode: ActiveTrustMode = ActiveTrustMode.ROOT
    override val displayName: String =
        if (installToSystem) "Root / Magisk (User + System Store)" else "Root / Magisk (User Store)"
    override val supportsSilentMutation: Boolean = true

    override fun inspectSystemTrustStore(): CaStoreSnapshot = inspector.inspect()

    override fun install(cert: VerifiedCertificate): Result<Unit> = runCatching {
        val hash = validateHash8(cert.subjectHashOld)
        val fp = validateSha256(cert.sha256)

        val tempDir = File(context.cacheDir, "root-stage").apply { mkdirs() }
        val tempFile = File(tempDir, "truster-${fp.take(16)}.pem")
        tempFile.writeText(cert.canonicalPem, StandardCharsets.UTF_8)

        try {
            val userDir = "/data/misc/user/0/cacerts-added"
            val targetName = findAvailableSlot(userDir, hash, fp)
            val targetPath = "$userDir/$targetName"
            val cmd = buildString {
                append("mkdir -p $userDir && ")
                append("cp '${tempFile.absolutePath}' '$targetPath' && ")
                append("chown system:system '$targetPath' 2>/dev/null || chown root:root '$targetPath' 2>/dev/null || true && ")
                append("chmod 0644 '$targetPath' && ")
                append("(restorecon '$targetPath' 2>/dev/null || chcon u:object_r:misc_user_data_file:s0 '$targetPath' 2>/dev/null || true)")
            }
            execRoot(cmd)
        } finally {
            tempFile.delete()
        }
    }

    override fun remove(record: ManagedCertRecord): Result<Unit> = runCatching {
        val fp = validateSha256(record.sha256)
        val hash = record.subjectHashOld.takeIf { it.matches(HASH8_REGEX) }
        val userDir = "/data/misc/user/0/cacerts-added"

        val candidates = listFilesInDir(userDir, hash)
        for (fileName in candidates) {
            val fullPath = "$userDir/$fileName"
            val fileFp = readRemoteCertSha256(fullPath)
            if (fileFp != null && fileFp.equals(fp, ignoreCase = true)) {
                execRoot("rm -f '$fullPath'")
            }
        }
    }

    override fun refresh(desiredCerts: List<VerifiedCertificate>): Result<Unit> = runCatching {
        if (!installToSystem) return@runCatching
        syncSystemStoreAndMagiskModule(desiredCerts)
    }

    private fun syncSystemStoreAndMagiskModule(desiredCerts: List<VerifiedCertificate>) {
        val stageDir = File(context.cacheDir, "root-sys-stage").apply {
            deleteRecursively()
            mkdirs()
        }
        try {
            val slotCounts = mutableMapOf<String, Int>()
            for (cert in desiredCerts) {
                val hash = validateHash8(cert.subjectHashOld)
                val idx = slotCounts.getOrDefault(hash, 0)
                slotCounts[hash] = idx + 1
                File(stageDir, "$hash.$idx").writeText(cert.canonicalPem, StandardCharsets.UTF_8)
            }

            val moduleDir = "/data/adb/modules/truster-cacerts"
            val moduleCertsDir = "$moduleDir/cacerts"
            val legacySystemDir = "$moduleDir/system/etc/security/cacerts"
            val isApex = Build.VERSION.SDK_INT >= 34

            val moduleProp = """
                id=truster-cacerts
                name=Truster Managed CA Certificates
                version=v1
                versionCode=1
                author=Truster
                description=Synchronizes Truster-verified CA certificates into the Android System trust store.
            """.trimIndent() + "\n"

            // Runs on boot in Magisk/KernelSU service.sh after APEX & zygote are ready
            val bootScript = """
                #!/system/bin/sh
                MODDIR=${'$'}{0%/*}
                SRC="${'$'}MODDIR/cacerts"
                [ -d "${'$'}SRC" ] || exit 0

                if [ -d /apex/com.android.conscrypt/cacerts ]; then
                  STOCK=/apex/com.android.conscrypt/cacerts
                  IS_APEX=1
                else
                  STOCK=/system/etc/security/cacerts
                  IS_APEX=0
                fi

                TMP=/data/local/tmp/truster-sys-cacerts
                rm -rf "${'$'}TMP" && mkdir -p "${'$'}TMP"
                cp -a "${'$'}STOCK/"* "${'$'}TMP/" 2>/dev/null || true
                cp -f "${'$'}SRC/"* "${'$'}TMP/" 2>/dev/null || true

                mount -t tmpfs tmpfs /system/etc/security/cacerts
                cp -a "${'$'}TMP/"* /system/etc/security/cacerts/ 2>/dev/null || true
                chown root:root /system/etc/security/cacerts/* 2>/dev/null || true
                chmod 0644 /system/etc/security/cacerts/* 2>/dev/null || true
                chcon u:object_r:system_security_cacerts_file:s0 /system/etc/security/cacerts/* 2>/dev/null || chcon u:object_r:system_file:s0 /system/etc/security/cacerts/* 2>/dev/null || true
                rm -rf "${'$'}TMP"

                if [ "${'$'}IS_APEX" = "1" ]; then
                  mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true
                  for pid in $(pidof zygote zygote64 system_server 2>/dev/null); do
                    nsenter --mount=/proc/"${'$'}pid"/ns/mnt -- /bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true
                  done
                fi
            """.trimIndent() + "\n"

            val propFile = File(stageDir, "module.prop").apply { writeText(moduleProp) }
            val scriptFile = File(stageDir, "service.sh").apply { writeText(bootScript) }

            val cmd = buildString {
                append("mkdir -p '$moduleCertsDir' '$legacySystemDir' && ")
                append("rm -f '$moduleCertsDir/'* '$legacySystemDir/'* '$moduleDir/post-fs-data.sh' && ")
                append("cp '${propFile.absolutePath}' '$moduleDir/module.prop' && ")
                append("cp '${scriptFile.absolutePath}' '$moduleDir/service.sh' && ")
                append("chmod 0755 '$moduleDir/service.sh' && ")
                for (certFile in stageDir.listFiles().orEmpty()) {
                    if (certFile.name == "module.prop" || certFile.name == "service.sh") continue
                    append("cp '${certFile.absolutePath}' '$moduleCertsDir/${certFile.name}' && ")
                    append("cp '${certFile.absolutePath}' '$legacySystemDir/${certFile.name}' && ")
                    append("chmod 0644 '$moduleCertsDir/${certFile.name}' '$legacySystemDir/${certFile.name}' && ")
                }

                // Apply live tmpfs mount + Android 14/15 Conscrypt APEX namespace injection
                val stockSource = if (isApex) "/apex/com.android.conscrypt/cacerts" else "/system/etc/security/cacerts"
                append("TMP=/data/local/tmp/truster-live-cacerts && ")
                append("rm -rf \"\$TMP\" && mkdir -p \"\$TMP\" && ")
                append("if mountpoint -q /system/etc/security/cacerts 2>/dev/null; then umount -l /system/etc/security/cacerts 2>/dev/null || true; fi && ")
                if (isApex) {
                    append("if mountpoint -q /apex/com.android.conscrypt/cacerts 2>/dev/null; then umount -l /apex/com.android.conscrypt/cacerts 2>/dev/null || true; fi && ")
                }
                append("cp -a '$stockSource/'* \"\$TMP/\" 2>/dev/null || true && ")
                append("cp -f '$moduleCertsDir/'* \"\$TMP/\" 2>/dev/null || true && ")
                append("mount -t tmpfs tmpfs /system/etc/security/cacerts && ")
                append("cp -a \"\$TMP/\"* /system/etc/security/cacerts/ 2>/dev/null || true && ")
                append("chown root:root /system/etc/security/cacerts/* 2>/dev/null || true && ")
                append("chmod 0644 /system/etc/security/cacerts/* 2>/dev/null || true && ")
                append("(chcon u:object_r:system_security_cacerts_file:s0 /system/etc/security/cacerts/* 2>/dev/null || chcon u:object_r:system_file:s0 /system/etc/security/cacerts/* 2>/dev/null || true) && ")
                if (isApex) {
                    append("mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true && ")
                    append("for pid in \$(pidof zygote zygote64 system_server 2>/dev/null); do ")
                    append("nsenter --mount=/proc/\"\$pid\"/ns/mnt -- /bin/mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts 2>/dev/null || true; ")
                    append("done && ")
                }
                append("rm -rf \"\$TMP\"")
            }
            execRoot(cmd, mountMaster = true)
        } finally {
            stageDir.deleteRecursively()
        }
    }

    private fun findAvailableSlot(dir: String, hash: String, targetSha256: String): String {
        for (idx in 0..15) {
            val candidate = "$hash.$idx"
            val fullPath = "$dir/$candidate"
            val existingFp = readRemoteCertSha256(fullPath) ?: return candidate
            if (existingFp.equals(targetSha256, ignoreCase = true)) {
                return candidate
            }
        }
        return "$hash.0"
    }

    private fun listFilesInDir(dir: String, hashPrefix: String?): List<String> {
        val out = runCatching { execRoot("ls -1 '$dir' 2>/dev/null || true") }.getOrDefault("")
        return out.lines()
            .map { it.trim() }
            .filter { name ->
                name.matches(CERT_SLOT_REGEX) &&
                    (hashPrefix == null || name.startsWith("$hashPrefix."))
            }
    }

    private fun readRemoteCertSha256(path: String): String? {
        val pem = runCatching { execRoot("[ -f '$path' ] && cat '$path'") }.getOrNull() ?: return null
        if (pem.isBlank()) return null
        return runCatching {
            val cert = CertUtil.parsePemCertificate(pem)
            CertUtil.sha256Hex(cert)
        }.getOrNull()
    }

    private fun execRoot(command: String, mountMaster: Boolean = false): String {
        if (mountMaster) {
            // Try Magisk's --mount-master first so mounts affect the global namespace
            val mmRes = runCatching { runSuArgs(listOf(suBinary, "--mount-master", "-c", command)) }
            if (mmRes.isSuccess) return mmRes.getOrThrow()
        }
        return runSuArgs(listOf(suBinary, "-c", command))
    }

    private fun runSuArgs(args: List<String>): String {
        val proc = ProcessBuilder(args)
            .redirectErrorStream(true)
            .start()
        val completed = proc.waitFor(20, TimeUnit.SECONDS)
        if (!completed) {
            proc.destroyForcibly()
            throw IllegalStateException("Root command timed out")
        }
        val output = proc.inputStream.bufferedReader().readText()
        if (proc.exitValue() != 0) {
            throw IllegalStateException("Root command failed (exit ${proc.exitValue()}): ${output.trim().take(240)}")
        }
        return output
    }

    private fun validateHash8(hash: String): String {
        val normalized = hash.trim().lowercase()
        require(normalized.matches(HASH8_REGEX)) { "Invalid subject hash: $hash" }
        return normalized
    }

    private fun validateSha256(fp: String): String {
        val normalized = fp.trim().lowercase()
        require(normalized.matches(SHA256_REGEX)) { "Invalid SHA-256 fingerprint" }
        return normalized
    }

    companion object {
        private val HASH8_REGEX = Regex("^[0-9a-f]{8}$")
        private val SHA256_REGEX = Regex("^[0-9a-f]{64}$")
        private val CERT_SLOT_REGEX = Regex("^[0-9a-f]{8}\\.[0-9]+$")
    }
}
