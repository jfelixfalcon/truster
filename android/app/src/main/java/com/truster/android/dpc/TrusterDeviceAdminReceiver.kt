package com.truster.android.dpc

import android.app.admin.DeviceAdminReceiver
import android.content.ComponentName
import android.content.Context

/**
 * DeviceAdminReceiver enabling silent, zero-touch CA certificate management via
 * DevicePolicyManager.installCaCert() / uninstallCaCert() when provisioned as
 * Device Owner (e.g. `adb shell dpm set-device-owner com.truster.android/.dpc.TrusterDeviceAdminReceiver`)
 * or Work Profile Owner.
 */
class TrusterDeviceAdminReceiver : DeviceAdminReceiver() {
    companion object {
        fun getComponentName(context: Context): ComponentName =
            ComponentName(context.applicationContext, TrusterDeviceAdminReceiver::class.java)
    }
}
