package com.truster.android.sync

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.truster.android.data.ConfigStore

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val config = ConfigStore(context).loadConfig() ?: return
        if (config.backgroundSyncEnabled) {
            SyncScheduler.schedulePeriodic(context, config.backgroundSyncIntervalMinutes)
            SyncScheduler.triggerImmediate(context)
        }
    }
}
