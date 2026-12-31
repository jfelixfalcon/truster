package com.truster.android.trust

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.os.Build
import com.truster.android.model.PreferredTrustMode
import java.io.File
import java.util.concurrent.TimeUnit

enum class ActiveTrustMode(
    val shortLabel: String,
    val displayTitle: String,
    val isAutomatic: Boolean,
) {
    DEVICE_OWNER("Device Owner", "Device Owner (MDM Auto)", true),
    PROFILE_OWNER("Work Profile", "Work Profile Owner (MDM Auto)", true),
    ROOT("Root", "Root / Magisk (Auto)", true),
    GUIDED("Guided", "Standard Android (Guided)", false),
}

data class TrustCapabilities(
    val isDeviceOwner: Boolean = false,
    val isProfileOwner: Boolean = false,
    val hasRootAccess: Boolean = false,
    val rootBinaryPresent: Boolean = false,
    val suPath: String = "su",
    val rootDiagnostic: String = "",
    val sdkInt: Int = Build.VERSION.SDK_INT,
) {
    val hasMdmAccess: Boolean get() = isDeviceOwner || isProfileOwner

    fun resolveActiveMode(preferred: PreferredTrustMode): ActiveTrustMode {
        return when (preferred) {
            PreferredTrustMode.DEVICE_OWNER -> when {
                isDeviceOwner -> ActiveTrustMode.DEVICE_OWNER
                isProfileOwner -> ActiveTrustMode.PROFILE_OWNER
                else -> ActiveTrustMode.GUIDED
            }
            PreferredTrustMode.ROOT -> if (hasRootAccess) ActiveTrustMode.ROOT else ActiveTrustMode.GUIDED
            PreferredTrustMode.GUIDED -> ActiveTrustMode.GUIDED
            PreferredTrustMode.AUTO -> when {
                isDeviceOwner -> ActiveTrustMode.DEVICE_OWNER
                isProfileOwner -> ActiveTrustMode.PROFILE_OWNER
                hasRootAccess -> ActiveTrustMode.ROOT
                else -> ActiveTrustMode.GUIDED
            }
        }
    }
}

data class RootProbeResult(
    val granted: Boolean,
    val suBinary: String,
    val binaryFound: Boolean,
    val diagnostic: String,
)

object TrustModeDetector {
    private val KNOWN_SU_PATHS = listOf(
        "/debug_ramdisk/su",
        "/sbin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/vendor/bin/su",
        "/product/bin/su",
        "/su/bin/su",
        "/magisk/.core/bin/su",
        "/data/adb/ksu/bin/su",
        "/data/adb/ap/bin/su",
    )

    fun resolveSuBinary(): String {
        val pathDirs = System.getenv("PATH")
            ?.split(':')
            ?.map { it.trim().trimEnd('/') }
            ?.filter { it.isNotEmpty() }
            .orEmpty()

        for (dir in pathDirs) {
            val candidate = File(dir, "su")
            if (runCatching { candidate.exists() && candidate.canExecute() }.getOrDefault(false)) {
                return candidate.absolutePath
            }
        }
        for (path in KNOWN_SU_PATHS) {
            val candidate = File(path)
            if (runCatching { candidate.exists() && candidate.canExecute() }.getOrDefault(false)) {
                return candidate.absolutePath
            }
        }
        // Always fall back to PATH lookup via exec("su") because modern Magisk / KernelSU
        // may inject su into the process environment or intercept execve("su") directly.
        return "su"
    }

    fun detect(
        context: Context,
        probeRootShell: Boolean = true,
        timeoutSeconds: Long = 15L,
    ): TrustCapabilities {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val pkg = context.packageName
        val isDeviceOwner = runCatching { dpm?.isDeviceOwnerApp(pkg) == true }.getOrDefault(false)
        val isProfileOwner = runCatching { dpm?.isProfileOwnerApp(pkg) == true }.getOrDefault(false)

        val probe = if (probeRootShell) {
            probeSuUidZero(timeoutSeconds = timeoutSeconds)
        } else {
            val suBin = resolveSuBinary()
            RootProbeResult(
                granted = false,
                suBinary = suBin,
                binaryFound = suBin != "su",
                diagnostic = "Not probed yet",
            )
        }

        return TrustCapabilities(
            isDeviceOwner = isDeviceOwner,
            isProfileOwner = isProfileOwner,
            hasRootAccess = probe.granted,
            rootBinaryPresent = probe.binaryFound || probe.granted,
            suPath = probe.suBinary,
            rootDiagnostic = probe.diagnostic,
            sdkInt = Build.VERSION.SDK_INT,
        )
    }

    /**
     * Unconditionally attempts to execute `su -c id` (never gated by File.exists(), which fails
     * on modern Magisk /debug_ramdisk or SELinux-restricted /data/adb paths).
     * Uses a long timeout so Magisk's interactive Grant/Deny superuser dialog does not time out.
     */
    fun probeSuUidZero(timeoutSeconds: Long = 15L): RootProbeResult {
        val primary = resolveSuBinary()
        val candidates = linkedSetOf(primary, "su") + KNOWN_SU_PATHS

        var lastExitCode: Int? = null
        var lastOutput = ""
        var anyBinaryInvoked = false
        var invokedPath = primary

        for (bin in candidates) {
            // Skip explicit absolute paths that definitely don't exist, EXCEPT always try "su" and primary
            if (bin != "su" && bin != primary) {
                if (!runCatching { File(bin).exists() }.getOrDefault(false)) continue
            }

            try {
                val proc = ProcessBuilder(bin, "-c", "id")
                    .redirectErrorStream(true)
                    .start()
                anyBinaryInvoked = true
                invokedPath = bin

                val finished = proc.waitFor(timeoutSeconds, TimeUnit.SECONDS)
                if (!finished) {
                    proc.destroyForcibly()
                    return RootProbeResult(
                        granted = false,
                        suBinary = bin,
                        binaryFound = true,
                        diagnostic = "Timed out waiting for Superuser approval ($bin). Tap Request Root Access and grant the Magisk prompt.",
                    )
                }

                val output = proc.inputStream.bufferedReader().readText().trim()
                val exit = proc.exitValue()
                if (exit == 0 && output.contains("uid=0")) {
                    return RootProbeResult(
                        granted = true,
                        suBinary = bin,
                        binaryFound = true,
                        diagnostic = "Root granted via $bin (${output.lineSequence().firstOrNull().orEmpty().take(48)})",
                    )
                }
                lastExitCode = exit
                lastOutput = output
                // If su actually ran and denied permission, stop trying duplicates
                break
            } catch (_: Exception) {
                // Binary not executable at this path; try next candidate
            }
        }

        val diag = if (anyBinaryInvoked) {
            val detail = lastOutput.take(120).ifBlank { "exit code $lastExitCode" }
            "su denied ($invokedPath: $detail). In Magisk, verify Truster is enabled in Superuser and NOT checked in DenyList."
        } else {
            "No su binary found. If rooted with Magisk, make sure Truster is NOT checked in Magisk DenyList."
        }

        return RootProbeResult(
            granted = false,
            suBinary = invokedPath,
            binaryFound = anyBinaryInvoked,
            diagnostic = diag,
        )
    }
}
