package com.truster.android.sync

import android.Manifest
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.truster.android.BuildConfig
import com.truster.android.MainActivity
import com.truster.android.R
import com.truster.android.TrusterApp
import com.truster.android.data.ConfigStore
import com.truster.android.data.DeviceInfoProvider
import com.truster.android.net.TrusterApiClient
import com.truster.android.trust.TrustModeDetector
import com.truster.android.trust.TrustStoreFactory

class SyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val store = ConfigStore(applicationContext)
        val config = store.loadConfig() ?: return Result.success()

        val capabilities = TrustModeDetector.detect(applicationContext, probeRootShell = true)
        val backend = TrustStoreFactory.create(applicationContext, config, capabilities)
        val api = TrusterApiClient(
            serverUrl = config.serverUrl,
            endpointId = config.endpointId,
            deviceToken = config.deviceToken,
            tlsPin = config.tlsPin,
        )
        val reconciler = Reconciler(
            config = config,
            api = api,
            backend = backend,
            stateRepo = store,
            hostProvider = DeviceInfoProvider(applicationContext),
            agentVersion = BuildConfig.VERSION_NAME,
        )

        val outcome = reconciler.reconcileOnce()

        when {
            outcome.missingCount > 0 || outcome.staleCount > 0 -> {
                val parts = mutableListOf<String>()
                if (outcome.missingCount > 0) {
                    parts.add("${outcome.missingCount} CA certificate(s) ready to install")
                }
                if (outcome.staleCount > 0) {
                    parts.add("${outcome.staleCount} revoked CA certificate(s) should be removed")
                }
                postDriftNotification(
                    title = "Truster CA Action Needed",
                    text = parts.joinToString(" • "),
                )
            }
            outcome.snapshot.synced -> {
                // Clear previous drift alert once device is back in compliance
                NotificationManagerCompat.from(applicationContext).cancel(NOTIFICATION_ID_DRIFT)
            }
        }

        return if (outcome.errorMessage != null && outcome.errorMessage.startsWith("Fetch manifest failed")) {
            Result.retry()
        } else {
            Result.success()
        }
    }

    private fun postDriftNotification(title: String, text: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                applicationContext,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }

        val openIntent = Intent(applicationContext, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            applicationContext,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notification = NotificationCompat.Builder(applicationContext, TrusterApp.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_stat_truster)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()

        runCatching {
            NotificationManagerCompat.from(applicationContext).notify(NOTIFICATION_ID_DRIFT, notification)
        }
    }

    companion object {
        private const val NOTIFICATION_ID_DRIFT = 1001
    }
}
