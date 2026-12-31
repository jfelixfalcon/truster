package com.truster.android.trust

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.provider.Settings
import android.security.KeyChain
import androidx.core.content.FileProvider
import com.truster.android.crypto.CertUtil
import com.truster.android.crypto.VerifiedCertificate
import com.truster.android.model.ManagedCertRecord
import com.truster.android.model.ManifestCert
import java.io.File
import java.nio.charset.StandardCharsets

data class ExportedCertFile(
    val filename: String,
    val displayLocation: String,
    val shareUri: Uri,
)

/**
 * Standard unrooted Android mode:
 * - Reads Android's live `AndroidCAStore` with zero elevated privileges for exact compliance & drift tracking.
 * - Exports verified `.crt` files into `Downloads/Truster/` (via scoped MediaStore on API 29+)
 *   and launches Android's Certificate Installer or Trusted Credentials settings for user approval.
 */
class GuidedTrustStore(
    private val context: Context,
    private val inspector: CaStoreInspector = AndroidCaStoreInspector(),
) : TrustStoreBackend {

    override val mode: ActiveTrustMode = ActiveTrustMode.GUIDED
    override val displayName: String = mode.displayTitle
    override val supportsSilentMutation: Boolean = false

    override fun inspectSystemTrustStore(): CaStoreSnapshot = inspector.inspect()

    override fun install(cert: VerifiedCertificate): Result<Unit> =
        Result.failure(UnsupportedOperationException("Guided mode requires user confirmation in Android Settings"))

    override fun remove(record: ManagedCertRecord): Result<Unit> =
        Result.failure(UnsupportedOperationException("Guided mode requires user removal in Android Trusted Credentials"))

    companion object {
        /**
         * Exports a verified CA certificate into both the app cache (for FileProvider sharing)
         * and public `Downloads/Truster/<name>.crt` (for Android 11+ Settings -> Install a certificate).
         */
        fun exportCertToDownloads(context: Context, cert: ManifestCert): Result<ExportedCertFile> = runCatching {
            val filename = CertUtil.safeFilename(cert.name, cert.sha256)
            val pemBytes = cert.pem.toByteArray(StandardCharsets.UTF_8)

            // Always stage in app cache for FileProvider sharing
            val cacheDir = File(context.cacheDir, "certs").apply { mkdirs() }
            val cacheFile = File(cacheDir, filename)
            cacheFile.writeBytes(pemBytes)
            val shareUri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                cacheFile,
            )

            val displayLocation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val resolver = context.contentResolver
                val relPath = "${Environment.DIRECTORY_DOWNLOADS}/Truster"
                // Replace any previous export with the same filename
                resolver.delete(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    "${MediaStore.Downloads.DISPLAY_NAME} = ? AND ${MediaStore.Downloads.RELATIVE_PATH} = ?",
                    arrayOf(filename, "$relPath/"),
                )
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, filename)
                    put(MediaStore.Downloads.MIME_TYPE, "application/x-x509-ca-cert")
                    put(MediaStore.Downloads.RELATIVE_PATH, relPath)
                    put(MediaStore.Downloads.IS_PENDING, 1)
                }
                val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                    ?: throw IllegalStateException("Failed to create file in Downloads/Truster")
                resolver.openOutputStream(uri)?.use { it.write(pemBytes) }
                    ?: throw IllegalStateException("Failed to write certificate to Downloads/Truster")
                values.clear()
                values.put(MediaStore.Downloads.IS_PENDING, 0)
                resolver.update(uri, values, null, null)
                "Downloads/Truster/$filename"
            } else {
                @Suppress("DEPRECATION")
                val dlDir = File(
                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                    "Truster",
                )
                runCatching {
                    dlDir.mkdirs()
                    File(dlDir, filename).writeBytes(pemBytes)
                    "Downloads/Truster/$filename"
                }.getOrDefault("App Cache ($filename)")
            }

            ExportedCertFile(
                filename = filename,
                displayLocation = displayLocation,
                shareUri = shareUri,
            )
        }

        /**
         * Creates a direct KeyChain install intent on Android 8-10 (API 26-29), where Android
         * still permits third-party apps to hand CA bytes directly to CertInstaller.
         */
        fun createLegacyKeyChainInstallIntent(cert: ManifestCert): Intent? {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) return null
            val intent = KeyChain.createInstallIntent()
            intent.putExtra(KeyChain.EXTRA_NAME, cert.name)
            intent.putExtra(KeyChain.EXTRA_CERTIFICATE, cert.pem.toByteArray(StandardCharsets.UTF_8))
            return intent
        }

        /**
         * Opens Android's Security / Credential Installation Settings screen so the user
         * can select the exported `.crt` from `Downloads/Truster/`.
         */
        fun openCertificateInstallSettings(context: Context): Boolean {
            val candidates = listOf(
                Intent(Settings.ACTION_SECURITY_SETTINGS),
                Intent("android.credentials.INSTALL"),
                Intent(Settings.ACTION_SETTINGS),
            )
            for (intent in candidates) {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (runCatching { context.startActivity(intent); true }.getOrDefault(false)) {
                    return true
                }
            }
            return false
        }

        /**
         * Opens Android's Trusted Credentials screen (or Security Settings fallback) so the user
         * can remove a revoked User CA certificate.
         */
        fun openTrustedCredentialsSettings(context: Context): Boolean {
            val candidates = listOf(
                Intent("com.android.settings.TRUSTED_CREDENTIALS"),
                Intent(Settings.ACTION_SECURITY_SETTINGS),
                Intent(Settings.ACTION_SETTINGS),
            )
            for (intent in candidates) {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                if (runCatching { context.startActivity(intent); true }.getOrDefault(false)) {
                    return true
                }
            }
            return false
        }

        fun createShareCertIntent(exported: ExportedCertFile): Intent {
            return Intent(Intent.ACTION_SEND).apply {
                type = "application/x-x509-ca-cert"
                putExtra(Intent.EXTRA_STREAM, exported.shareUri)
                putExtra(Intent.EXTRA_SUBJECT, exported.filename)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
        }
    }
}
