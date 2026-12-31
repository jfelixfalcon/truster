package com.truster.android.trust

import android.content.Context
import com.truster.android.crypto.VerifiedCertificate
import com.truster.android.model.AgentConfig
import com.truster.android.model.ManagedCertRecord

/**
 * Abstraction over Android's three trust-store integration modes:
 * - DeviceOwnerTrustStore (silent MDM / DPC via DevicePolicyManager)
 * - RootTrustStore (silent su / Magisk user + optional system CA store)
 * - GuidedTrustStore (standard unrooted Android via AndroidCAStore verification + guided export)
 */
interface TrustStoreBackend {
    val mode: ActiveTrustMode
    val displayName: String
    val supportsSilentMutation: Boolean

    fun inspectSystemTrustStore(): CaStoreSnapshot
    fun install(cert: VerifiedCertificate): Result<Unit>
    fun remove(record: ManagedCertRecord): Result<Unit>
    fun refresh(desiredCerts: List<VerifiedCertificate>): Result<Unit> = Result.success(Unit)
}

object TrustStoreFactory {
    fun create(
        context: Context,
        config: AgentConfig,
        capabilities: TrustCapabilities,
        inspector: CaStoreInspector = AndroidCaStoreInspector(),
    ): TrustStoreBackend {
        return when (capabilities.resolveActiveMode(config.preferredTrustMode)) {
            ActiveTrustMode.DEVICE_OWNER ->
                DeviceOwnerTrustStore(context, ActiveTrustMode.DEVICE_OWNER, inspector)
            ActiveTrustMode.PROFILE_OWNER ->
                DeviceOwnerTrustStore(context, ActiveTrustMode.PROFILE_OWNER, inspector)
            ActiveTrustMode.ROOT ->
                RootTrustStore(
                    context = context,
                    installToSystem = config.rootInstallToSystem,
                    suBinary = capabilities.suPath,
                    inspector = inspector,
                )
            ActiveTrustMode.GUIDED ->
                GuidedTrustStore(context, inspector)
        }
    }
}
