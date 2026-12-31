package com.truster.android.trust

import android.app.admin.DevicePolicyManager
import android.content.Context
import com.truster.android.crypto.VerifiedCertificate
import com.truster.android.dpc.TrusterDeviceAdminReceiver
import com.truster.android.model.ManagedCertRecord
import java.nio.charset.StandardCharsets

/**
 * Zero-touch silent CA certificate management using Android's official DevicePolicyManager API.
 * Active automatically whenever Truster is provisioned as Device Owner or Work Profile Owner.
 */
class DeviceOwnerTrustStore(
    private val context: Context,
    override val mode: ActiveTrustMode,
    private val inspector: CaStoreInspector = AndroidCaStoreInspector(),
) : TrustStoreBackend {

    override val displayName: String = mode.displayTitle
    override val supportsSilentMutation: Boolean = true

    private val dpm: DevicePolicyManager
        get() = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager

    private val adminComponent
        get() = TrusterDeviceAdminReceiver.getComponentName(context)

    override fun inspectSystemTrustStore(): CaStoreSnapshot = inspector.inspect()

    override fun install(cert: VerifiedCertificate): Result<Unit> = runCatching {
        val pemBytes = cert.canonicalPem.toByteArray(StandardCharsets.UTF_8)
        if (dpm.hasCaCertInstalled(adminComponent, pemBytes)) {
            return@runCatching
        }
        val ok = dpm.installCaCert(adminComponent, pemBytes)
        if (!ok) {
            throw IllegalStateException("DevicePolicyManager.installCaCert rejected \"${cert.manifestCert.name}\"")
        }
    }

    override fun remove(record: ManagedCertRecord): Result<Unit> = runCatching {
        if (record.pem.isBlank()) {
            throw IllegalStateException("Cannot uninstall ${record.name}: missing cached PEM bytes")
        }
        val pemBytes = record.pem.toByteArray(StandardCharsets.UTF_8)
        dpm.uninstallCaCert(adminComponent, pemBytes)
    }
}
