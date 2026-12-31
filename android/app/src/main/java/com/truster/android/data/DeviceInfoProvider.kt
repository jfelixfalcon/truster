package com.truster.android.data

import android.content.Context
import android.os.Build
import android.provider.Settings
import com.truster.android.model.HostMetadata
import com.truster.android.trust.ActiveTrustMode
import java.net.Inet4Address
import java.net.NetworkInterface

interface HostMetadataProvider {
    fun detect(activeMode: ActiveTrustMode): HostMetadata
}

class DeviceInfoProvider(private val context: Context) : HostMetadataProvider {
    override fun detect(activeMode: ActiveTrustMode): HostMetadata {
        val deviceName = runCatching {
            Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME)
        }.getOrNull()?.trim().orEmpty()

        val modelLabel = buildString {
            val mfg = Build.MANUFACTURER.orEmpty().trim()
            val model = Build.MODEL.orEmpty().trim()
            if (model.startsWith(mfg, ignoreCase = true)) {
                append(model)
            } else {
                append(mfg)
                if (mfg.isNotEmpty() && model.isNotEmpty()) append(' ')
                append(model)
            }
        }.ifEmpty { "android-device" }

        val hostname = (deviceName.ifEmpty { modelLabel })
            .replace(Regex("\\s+"), "-")
            .take(63)

        val arch = mapAbiToGoArch(Build.SUPPORTED_ABIS.firstOrNull().orEmpty())
        val distro = "Android ${Build.VERSION.RELEASE} (${activeMode.shortLabel})"
        val ip = detectLocalIPv4()

        return HostMetadata(
            hostname = hostname,
            os = "android",
            arch = arch,
            distro = distro,
            ipAddress = ip,
        )
    }

    private fun mapAbiToGoArch(abi: String): String = when (abi.lowercase()) {
        "arm64-v8a" -> "arm64"
        "armeabi-v7a", "armeabi" -> "arm"
        "x86_64" -> "amd64"
        "x86" -> "386"
        else -> abi.ifEmpty { "arm64" }
    }

    private fun detectLocalIPv4(): String {
        return runCatching {
            val interfaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            // Prefer wlan / eth interfaces over cellular/tun interfaces
            val sorted = interfaces.sortedBy { iface ->
                when {
                    iface.name.startsWith("wlan") -> 0
                    iface.name.startsWith("eth") -> 1
                    iface.name.startsWith("tun") || iface.name.startsWith("wg") -> 2
                    else -> 3
                }
            }
            for (iface in sorted) {
                if (!iface.isUp || iface.isLoopback) continue
                for (addr in iface.inetAddresses.toList()) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        return@runCatching addr.hostAddress.orEmpty()
                    }
                }
            }
            ""
        }.getOrDefault("")
    }
}
