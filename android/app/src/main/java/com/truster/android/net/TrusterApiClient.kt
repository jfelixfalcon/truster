package com.truster.android.net

import com.truster.android.crypto.PinnedTlsFactory
import com.truster.android.model.AgentReportRequest
import com.truster.android.model.AgentReportResponse
import com.truster.android.model.ApiErrorResponse
import com.truster.android.model.EnrollRequest
import com.truster.android.model.EnrollResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException

class TrusterApiException(
    val statusCode: Int,
    override val message: String,
) : IOException(message)

interface TrusterApi {
    suspend fun enroll(request: EnrollRequest): EnrollResponse
    suspend fun fetchRawManifest(): ByteArray
    suspend fun sendReport(request: AgentReportRequest): AgentReportResponse
}

class TrusterApiClient(
    serverUrl: String,
    private val endpointId: String = "",
    private val deviceToken: String = "",
    tlsPin: String = "",
    httpClient: OkHttpClient? = null,
) : TrusterApi {
    private val baseUrl = serverUrl.trim().trimEnd('/')
    private val client: OkHttpClient = httpClient ?: PinnedTlsFactory.buildOkHttpClient(tlsPin)

    private val jsonEncode = Json {
        encodeDefaults = true
    }
    private val jsonDecode = Json {
        ignoreUnknownKeys = true
    }

    override suspend fun enroll(request: EnrollRequest): EnrollResponse = withContext(Dispatchers.IO) {
        val body = jsonEncode.encodeToString(request).toRequestBody(JSON_MEDIA_TYPE)
        val httpReq = Request.Builder()
            .url("$baseUrl/api/v1/agent/enroll")
            .post(body)
            .header("Accept", "application/json")
            .build()
        val respBytes = execute(httpReq)
        jsonDecode.decodeFromString(EnrollResponse.serializer(), respBytes.decodeToString())
    }

    override suspend fun fetchRawManifest(): ByteArray = withContext(Dispatchers.IO) {
        val httpReq = Request.Builder()
            .url("$baseUrl/api/v1/agent/manifest")
            .get()
            .header("Accept", "application/json")
            .header("Authorization", "Bearer $deviceToken")
            .header("X-Truster-Endpoint-ID", endpointId)
            .build()
        execute(httpReq)
    }

    override suspend fun sendReport(request: AgentReportRequest): AgentReportResponse =
        withContext(Dispatchers.IO) {
            val body = jsonEncode.encodeToString(request).toRequestBody(JSON_MEDIA_TYPE)
            val httpReq = Request.Builder()
                .url("$baseUrl/api/v1/agent/report")
                .post(body)
                .header("Accept", "application/json")
                .header("Authorization", "Bearer $deviceToken")
                .header("X-Truster-Endpoint-ID", endpointId)
                .build()
            val respBytes = execute(httpReq)
            jsonDecode.decodeFromString(AgentReportResponse.serializer(), respBytes.decodeToString())
        }

    private fun execute(request: Request): ByteArray {
        client.newCall(request).execute().use { resp ->
            val bodyBytes = resp.body?.bytes() ?: ByteArray(0)
            if (bodyBytes.size > MAX_RESPONSE_BYTES) {
                throw IOException("Server response exceeded maximum allowed size")
            }
            if (!resp.isSuccessful) {
                val parsedErr = runCatching {
                    jsonDecode.decodeFromString(ApiErrorResponse.serializer(), bodyBytes.decodeToString()).error
                }.getOrNull()
                val msg = if (!parsedErr.isNullOrBlank()) {
                    "Server HTTP ${resp.code}: $parsedErr"
                } else {
                    "Server HTTP ${resp.code}: ${bodyBytes.decodeToString().trim().take(200)}"
                }
                throw TrusterApiException(resp.code, msg)
            }
            return bodyBytes
        }
    }

    companion object {
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024 // 4 MiB, matching Go client
    }
}
