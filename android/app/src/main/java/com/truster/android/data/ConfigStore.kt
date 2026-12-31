package com.truster.android.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.truster.android.model.AgentConfig
import com.truster.android.model.ManagedCertRecord
import com.truster.android.model.SyncLogEntry
import com.truster.android.model.SyncSnapshot
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.builtins.serializer
import kotlinx.serialization.json.Json

interface StateRepository {
    fun loadConfig(): AgentConfig?
    fun saveConfig(config: AgentConfig)
    fun clearAll()

    fun loadManagedCerts(): Map<String, ManagedCertRecord>
    fun saveManagedCerts(certs: Map<String, ManagedCertRecord>)

    fun loadLastSnapshot(): SyncSnapshot
    fun saveLastSnapshot(snapshot: SyncSnapshot)

    fun loadSyncLogs(): List<SyncLogEntry>
    fun appendSyncLog(entry: SyncLogEntry)
}

class ConfigStore(context: Context) : StateRepository {
    private val appContext = context.applicationContext
    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    // Encrypted preferences for device bearer token, server URL, and cryptographic pins
    private val securePrefs: SharedPreferences by lazy { createEncryptedPrefs() }

    // Regular app-private preferences for non-secret UI snapshots & sync history
    private val statePrefs: SharedPreferences by lazy {
        appContext.getSharedPreferences(STATE_PREFS_NAME, Context.MODE_PRIVATE)
    }

    private fun createEncryptedPrefs(): SharedPreferences {
        return try {
            val masterKey = MasterKey.Builder(appContext)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            EncryptedSharedPreferences.create(
                appContext,
                SECURE_PREFS_NAME,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        } catch (_: Exception) {
            // Fallback on devices/emulators with broken Keystore hardware backing
            appContext.getSharedPreferences(SECURE_PREFS_FALLBACK_NAME, Context.MODE_PRIVATE)
        }
    }

    @Synchronized
    override fun loadConfig(): AgentConfig? {
        val raw = securePrefs.getString(KEY_CONFIG, null) ?: return null
        return runCatching { json.decodeFromString(AgentConfig.serializer(), raw) }.getOrNull()
    }

    @Synchronized
    override fun saveConfig(config: AgentConfig) {
        val raw = json.encodeToString(AgentConfig.serializer(), config)
        securePrefs.edit().putString(KEY_CONFIG, raw).apply()
    }

    @Synchronized
    override fun clearAll() {
        securePrefs.edit().clear().apply()
        statePrefs.edit().clear().apply()
    }

    @Synchronized
    override fun loadManagedCerts(): Map<String, ManagedCertRecord> {
        val raw = statePrefs.getString(KEY_MANAGED_CERTS, null) ?: return emptyMap()
        return runCatching {
            json.decodeFromString(
                MapSerializer(String.serializer(), ManagedCertRecord.serializer()),
                raw,
            )
        }.getOrDefault(emptyMap())
    }

    @Synchronized
    override fun saveManagedCerts(certs: Map<String, ManagedCertRecord>) {
        val raw = json.encodeToString(
            MapSerializer(String.serializer(), ManagedCertRecord.serializer()),
            certs,
        )
        statePrefs.edit().putString(KEY_MANAGED_CERTS, raw).apply()
    }

    @Synchronized
    override fun loadLastSnapshot(): SyncSnapshot {
        val raw = statePrefs.getString(KEY_LAST_SNAPSHOT, null) ?: return SyncSnapshot()
        return runCatching { json.decodeFromString(SyncSnapshot.serializer(), raw) }
            .getOrDefault(SyncSnapshot())
    }

    @Synchronized
    override fun saveLastSnapshot(snapshot: SyncSnapshot) {
        val raw = json.encodeToString(SyncSnapshot.serializer(), snapshot)
        statePrefs.edit().putString(KEY_LAST_SNAPSHOT, raw).apply()
    }

    @Synchronized
    override fun loadSyncLogs(): List<SyncLogEntry> {
        val raw = statePrefs.getString(KEY_SYNC_LOGS, null) ?: return emptyList()
        return runCatching {
            json.decodeFromString(ListSerializer(SyncLogEntry.serializer()), raw)
        }.getOrDefault(emptyList())
    }

    @Synchronized
    override fun appendSyncLog(entry: SyncLogEntry) {
        val updated = (listOf(entry) + loadSyncLogs()).take(MAX_LOG_ENTRIES)
        val raw = json.encodeToString(ListSerializer(SyncLogEntry.serializer()), updated)
        statePrefs.edit().putString(KEY_SYNC_LOGS, raw).apply()
    }

    companion object {
        private const val SECURE_PREFS_NAME = "truster_secure_config"
        private const val SECURE_PREFS_FALLBACK_NAME = "truster_config_fallback"
        private const val STATE_PREFS_NAME = "truster_state"
        private const val KEY_CONFIG = "agent_config_json"
        private const val KEY_MANAGED_CERTS = "managed_certs_json"
        private const val KEY_LAST_SNAPSHOT = "last_snapshot_json"
        private const val KEY_SYNC_LOGS = "sync_logs_json"
        private const val MAX_LOG_ENTRIES = 50
    }
}
