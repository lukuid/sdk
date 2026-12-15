// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import android.content.Context
import java.io.Closeable
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import com.lukuid.sdk.internal.BleTransport
import com.lukuid.sdk.internal.RevocationManager
import com.lukuid.sdk.internal.SerialTransport
import com.lukuid.sdk.internal.DeviceInfoCache
import com.lukuid.sdk.internal.BleTransportEvent
import com.lukuid.sdk.internal.JsonUtils
import com.lukuid.sdk.internal.UrlUtils
import com.lukuid.sdk.internal.debugLog
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.withContext

data class SelfTestResult(
    val alg: String,
    val operation: String,
    val passed: Boolean,
    val id: String
)

class LukuSdk(
    context: Context,
    private val options: LukuSdkOptions = LukuSdkOptions()
) : Closeable {

    private val appContext = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val infoCache = DeviceInfoCache()
    private val deviceListeners = CopyOnWriteArraySet<(DeviceLifecycleEvent) -> Unit>()
    private val errorListeners = CopyOnWriteArraySet<(SdkError) -> Unit>()
    val revocationManager = RevocationManager(appContext, options, scope)
    private val bleTransport = BleTransport(appContext, scope, infoCache, options, ::emitError, { this })
    private val serialTransport = SerialTransport(appContext, scope, infoCache, options, ::emitError, revocationManager)
    private val lifecycleSubscription = bleTransport.onLifecycle(::handleLifecycle)
    private val watching = AtomicBoolean(false)

    private fun normalizeTelemetryRows(rows: JSONArray): JSONArray {
        val normalized = JSONArray()
        for (i in 0 until rows.length()) {
            val row = rows.opt(i)
            if (row is JSONObject) {
                val normalizedRow = JSONObject(row.toString())
                if (!normalizedRow.has("index")) {
                    normalizedRow.put("index", i)
                }
                normalized.put(normalizedRow)
            } else {
                val values = when (row) {
                    is JSONArray -> row
                    else -> JSONArray().put(row)
                }
                normalized.put(JSONObject().put("index", i).put("values", values))
            }
        }
        return normalized
    }

    suspend fun getConnectedDevices(options: EnumerateOptions = EnumerateOptions()): List<Device> {
        debugLog(
            this.options,
            "Enumerating connected devices",
            mapOf("transports" to options.transports.map { it.wireName })
        )
        val result = mutableListOf<Device>()
        if (options.transports.contains(TransportType.BLE)) {
            result += bleTransport.enumerateConnected()
        }
        if (options.transports.contains(TransportType.USB)) {
            result += serialTransport.enumerateConnected()
        }
        debugLog(this.options, "Connected device enumeration finished", mapOf("count" to result.size))
        return result
    }

    suspend fun getDiscoveredDevices(options: EnumerateOptions = EnumerateOptions()): List<DiscoveredDevice> {
        debugLog(
            this.options,
            "Enumerating discovered devices",
            mapOf("transports" to options.transports.map { it.wireName })
        )
        val result = mutableListOf<DiscoveredDevice>()
        if (options.transports.contains(TransportType.BLE)) {
            result += bleTransport.enumerateDiscovered()
        }
        if (options.transports.contains(TransportType.USB)) {
            result += serialTransport.enumerateDiscovered()
        }
        val distinct = result.distinctBy { "${it.transport.wireName}:${it.id}" }
        debugLog(this.options, "Discovered device enumeration finished", mapOf("count" to distinct.size))
        return distinct
    }

    suspend fun requestDevice(options: RequestDeviceOptions = RequestDeviceOptions()): Device {
        if (options.transports.contains(TransportType.BLE)) {
            val shouldStopScan = !watching.get()
            return try {
                bleTransport.requestDevice(options)
            } finally {
                if (shouldStopScan) {
                    bleTransport.stopWatching()
                }
            }
        }
        if (options.transports.contains(TransportType.USB)) {
            return serialTransport.requestDevice(options)
        }
        throw UnsupportedOperationException("Requested transports not supported on Android")
    }

    fun startWatching(options: WatchOptions = WatchOptions()) {
        if (options.transports.contains(TransportType.BLE)) {
            debugLog(this.options, "Starting BLE watcher")
            watching.set(true)
            bleTransport.startWatching()
        }
    }

    fun stopWatching() {
        debugLog(this.options, "Stopping BLE watcher")
        watching.set(false)
        bleTransport.stopWatching()
    }

    fun onDevice(listener: (DeviceLifecycleEvent) -> Unit): Closeable {
        deviceListeners += listener
        return Closeable { deviceListeners -= listener }
    }

    fun onDiscovery(listener: (DiscoveredDevice) -> Unit): Closeable {
        return bleTransport.onDiscovery(listener)
    }

    suspend fun connect(deviceId: String, transport: TransportType = TransportType.BLE): Device {
        debugLog(this.options, "Connecting to device", mapOf("transport" to transport.wireName, "deviceId" to deviceId))
        return when (transport) {
            TransportType.BLE -> bleTransport.connect(deviceId)
            TransportType.USB -> serialTransport.connect(deviceId)
            else -> throw UnsupportedOperationException("Transport not supported")
        }
    }

    /**
     * Performs an optional Level 2 Cloud Attestation check.
     */
    suspend fun check(attestations: List<AttestationItem>): CheckResult = withContext(Dispatchers.IO) {
        val apiUrl = options.apiUrl.trimEnd('/')
        val url = URL("$apiUrl/check")
        val conn = url.openConnection() as HttpURLConnection
        conn.applyExtraHeaders(options)
        conn.requestMethod = "POST"
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")

        val payload = JSONObject()
        val attestationArray = JSONArray()
        attestations.forEach { item ->
            val obj = JSONObject()
            obj.put("type", item.type)
            obj.put("data", JsonUtils.toJson(item.data))
            obj.put("signature", item.signature)
            attestationArray.put(obj)
        }
        payload.put("attestations", attestationArray)

        conn.outputStream.use { os ->
            os.write(payload.toString().toByteArray(Charsets.UTF_8))
        }

        if (conn.responseCode !in 200..299) {
            val errorBody = conn.errorStream?.bufferedReader()?.use { it.readText() }
            throw Exception("Cloud check failed with status ${conn.responseCode}: $errorBody")
        }

        val responseBody = conn.inputStream.bufferedReader().use { it.readText() }
        val responseJson = JSONObject(responseBody)
        
        val status = responseJson.getString("status")
        val resultAttestations = mutableListOf<AttestationResult>()
        val resultsArray = responseJson.getJSONArray("attestations")
        for (i in 0 until resultsArray.length()) {
            val resObj = resultsArray.getJSONObject(i)
            val metaMap = mutableMapOf<String, Any?>()
            val keys = resObj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                if (k !in listOf("type", "verified", "status")) {
                    metaMap[k] = JsonUtils.fromJsonValue(resObj.get(k))
                }
            }
            resultAttestations.add(
                AttestationResult(
                    type = resObj.getString("type"),
                    verified = resObj.getBoolean("verified"),
                    status = resObj.getString("status"),
                    meta = metaMap
                )
            )
        }

        CheckResult(status, resultAttestations)
    }

    /**
     * Fetches a signed heartbeat payload from the LukuID API.
     */
    suspend fun heartbeat(
        deviceId: String,
        publicKey: String,
        signature: String,
        csr: String,
        attestationCertificate: String,
        attestationRootFingerprint: String? = null,
        counter: Long,
        previousState: JSONObject,
        source: JSONObject,
        networkParticipationEnabled: Boolean,
        telemetry: JSONObject? = null,
        customUrl: String? = null,
        firmware: String? = null,
        alg: String? = null
    ): JSONObject = withContext(Dispatchers.IO) {
        val apiUrl = (customUrl ?: options.apiUrl).trimEnd('/')
        
        if (!UrlUtils.isExternalCallAllowed(apiUrl, options.disableExternalCalls)) {
            val res = JSONObject()
            res.put("status", "dropped")
            res.put("reason", "LUKUID_DISABLE_EXTERNAL_CALLS")
            return@withContext res
        }

        val url = URL("$apiUrl/heartbeat")
        val conn = url.openConnection() as HttpURLConnection
        conn.applyExtraHeaders(options)
        conn.requestMethod = "POST"
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")

        val payload = JSONObject()
        payload.put("device_id", deviceId)
        payload.put("public_key", publicKey)
        payload.put("signature", signature)
        payload.put("csr", csr)
        payload.put("attestation", attestationCertificate)
        if (!attestationRootFingerprint.isNullOrBlank()) {
            payload.put("attestation_root_fingerprint", attestationRootFingerprint)
        }
        payload.put("counter", counter)
        payload.put("previous_state", previousState)
        payload.put("source", source)
        payload.put("network_participation_enabled", networkParticipationEnabled)
        // The device signs "device_id:public_key:counter:firmware"; the API only
        // includes the firmware in the verified string when it is sent.
        firmware?.trim()?.takeIf { it.isNotEmpty() }?.let { payload.put("firmware", it) }
        // Algorithm Binding: firmware that reports its key alg signs
        // "device_id:public_key:alg:counter:firmware"; without one the API verifies the legacy form.
        alg?.takeIf { it.isNotEmpty() }?.let { payload.put("alg", it) }

        val disableTelemetry = System.getenv("LUKUID_DISABLE_TELEMETRY") == "1"
        if (telemetry != null && !disableTelemetry) {
            val telWithCounter = JSONObject(telemetry.toString())
            telWithCounter.put("device_counter", counter)
            payload.put("telemetry", telWithCounter)
        }

        conn.outputStream.use { os ->
            os.write(payload.toString().toByteArray(Charsets.UTF_8))
        }

        if (conn.responseCode !in 200..299) {
            val errorBody = conn.errorStream?.bufferedReader()?.use { it.readText() }
            throw Exception("API Heartbeat failed with status ${conn.responseCode}: $errorBody")
        }

        val responseBody = conn.inputStream.bufferedReader().use { it.readText() }
        JSONObject(responseBody)
    }

    /**
     * Pushes telemetry data to the LukuID API.
     */
    suspend fun telemetry(
        deviceId: String,
        deviceCounter: Long,
        rows: JSONArray,
        signature: String? = null,
        canonicalString: String? = null,
        telemetryChainVersion: Int? = null,
        telemetryChainTail: String? = null,
        customUrl: String? = null
    ): JSONObject = withContext(Dispatchers.IO) {
        val apiUrl = (customUrl ?: options.apiUrl).trimEnd('/')
        
        if (!UrlUtils.isExternalCallAllowed(apiUrl, options.disableExternalCalls)) {
            val res = JSONObject()
            res.put("status", "dropped")
            res.put("reason", "LUKUID_DISABLE_EXTERNAL_CALLS")
            return@withContext res
        }

        if (System.getenv("LUKUID_DISABLE_TELEMETRY") == "1") {
            val res = JSONObject()
            res.put("status", "dropped")
            res.put("reason", "LUKUID_DISABLE_TELEMETRY")
            return@withContext res
        }

        val normalizedRows = normalizeTelemetryRows(rows)
        val payload = JSONObject()
        payload.put("device_id", deviceId)
        payload.put("device_counter", deviceCounter)
        payload.put("rows", normalizedRows)
        payload.put("row_count", normalizedRows.length())
        if (signature != null) {
            payload.put("signature", signature)
        }
        if (canonicalString != null) {
            payload.put("canonical_string", canonicalString)
        }
        if (telemetryChainVersion != null) {
            payload.put("telemetry_chain_version", telemetryChainVersion)
        }
        if (telemetryChainTail != null) {
            payload.put("telemetry_chain_tail", telemetryChainTail)
        }

        val url = URL("$apiUrl/participate")
        val conn = url.openConnection() as HttpURLConnection
        conn.applyExtraHeaders(options)
        conn.requestMethod = "POST"
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")

        conn.outputStream.use { os ->
            os.write(payload.toString().toByteArray(Charsets.UTF_8))
        }

        if (conn.responseCode !in 200..299) {
            val errorBody = conn.errorStream?.bufferedReader()?.use { it.readText() }
            throw Exception("API Telemetry failed with status ${conn.responseCode}: $errorBody")
        }

        val responseBody = conn.inputStream.bufferedReader().use { it.readText() }
        JSONObject(responseBody)
    }

    /**
     * Requests the latest firmware information from the LukuID API.
     */
    suspend fun requestOta(
        deviceId: String,
        publicKey: String,
        signature: String
    ): JSONObject = withContext(Dispatchers.IO) {
        val apiUrl = options.apiUrl.trimEnd('/')
        val url = URL("$apiUrl/firmware/request")
        val conn = url.openConnection() as HttpURLConnection
        conn.applyExtraHeaders(options)
        conn.requestMethod = "POST"
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")

        val payload = JSONObject()
        payload.put("device_id", deviceId)
        payload.put("public_key", publicKey)
        payload.put("attestation", signature) // API expects 'attestation' for legacy reasons but it's the signature

        conn.outputStream.use { os ->
            os.write(payload.toString().toByteArray(Charsets.UTF_8))
        }

        if (conn.responseCode !in 200..299) {
            val errorBody = conn.errorStream?.bufferedReader()?.use { it.readText() }
            throw Exception("Firmware request failed with status ${conn.responseCode}: $errorBody")
        }

        val responseBody = conn.inputStream.bufferedReader().use { it.readText() }
        JSONObject(responseBody)
    }

    fun onError(listener: (SdkError) -> Unit): Closeable {
        errorListeners += listener
        return Closeable { errorListeners -= listener }
    }

    /**
     * Parses a .luku file from binary data.
     */
    fun parse(data: ByteArray): LukuParseResult = LukuFile.parse(data)

    /**
     * Parses a .luku file from a local File.
     */
    fun parse(file: java.io.File): LukuParseResult = LukuFile.parse(file)

    /**
     * Verifies a single JSON envelope (record) without archive-level continuity checks.
     */
    fun verifyEnvelope(envelopeMap: Map<String, Any?>, options: LukuVerifyOptions = LukuVerifyOptions()): List<VerificationIssue> {
        return LukuFile.verifyEnvelope(envelopeMap, options)
    }

    /**
     * Verifies a .luku file and returns a detailed result.
     * Alias for parse().
     */
    fun verifyFile(file: java.io.File): LukuParseResult = parse(file)

    fun verifyFile(data: ByteArray): LukuParseResult = parse(data)

    override fun close() {
        stopWatching()
        lifecycleSubscription.close()
        bleTransport.close()
        serialTransport.close()
        revocationManager.close()
        scope.cancel()
    }

    private fun handleLifecycle(event: BleTransportEvent) {
        if (!watching.get()) return
        val type = when (event.type) {
            BleTransportEvent.Type.Added -> DeviceLifecycleEvent.Type.Added
            BleTransportEvent.Type.Removed -> DeviceLifecycleEvent.Type.Removed
        }
        emitDeviceEvent(DeviceLifecycleEvent(type, event.session))
    }

    private fun emitDeviceEvent(event: DeviceLifecycleEvent) {
        deviceListeners.forEach { listener ->
            scope.launch { listener(event) }
        }
    }

    private fun emitError(error: SdkError) {
        errorListeners.forEach { listener ->
            scope.launch { listener(error) }
        }
    }

    companion object {
        fun selfTest(): List<SelfTestResult> {
            val results = mutableListOf<SelfTestResult>()

            // 1. SHA-256 (FIPS 180-4 "abc")
            try {
                val passed = sha256Hex("abc".toByteArray()) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                results.add(SelfTestResult("SHA-256", "HASH", passed, "NIST-KAT-SHA256-01"))
            } catch (e: Exception) {
                results.add(SelfTestResult("SHA-256", "HASH", false, "NIST-KAT-SHA256-01"))
            }

            // 2. A known-answer test per Signature Algorithm Registry entry (pure mode, empty context):
            // key generation from seed 0x00..0x1f and deterministic signing must reproduce
            // SignatureAlgorithms.selfTestKnownAnswers (samples/algorithms/vectors.json), the signature
            // must verify, and a changed message or a flipped signature bit must be rejected. An
            // algorithm without a known answer fails.
            for (alg in SignatureAlgorithms.all) {
                val tag = alg.name.replace("-", "")
                val keygenId = "LUKUID-KAT-$tag-KEYGEN-01"
                val signId = "LUKUID-KAT-$tag-SIGN-01"
                val verifyId = "LUKUID-KAT-$tag-VERIFY-01"
                val rejectMessageId = "LUKUID-KAT-$tag-REJECT-MSG-01"
                val rejectSignatureId = "LUKUID-KAT-$tag-REJECT-SIG-01"
                try {
                    val known = SignatureAlgorithms.selfTestKnownAnswers[alg.name]
                        ?: throw IllegalStateException("No known answer for ${alg.name}")
                    val seed = ByteArray(32) { it.toByte() }
                    val message = "LUKUID-KAT-${alg.name}".toByteArray(Charsets.UTF_8)
                    val pair = alg.generate(seed)
                    results.add(SelfTestResult(alg.name, "KEYGEN",
                        sha256Hex(pair.publicKey) == known.publicKeySha256 && sha256Hex(pair.secretKey) == known.secretKeySha256, keygenId))
                    val signature = alg.signDeterministic(pair, message)
                    results.add(SelfTestResult(alg.name, "SIGN",
                        signature.size == alg.signatureBytes && sha256Hex(signature) == known.signatureSha256, signId))
                    results.add(SelfTestResult(alg.name, "VERIFY", alg.verify(pair.publicKey, signature, message), verifyId))
                    results.add(SelfTestResult(alg.name, "REJECT",
                        !alg.verify(pair.publicKey, signature, "LUKUID-KAT-${alg.name}!".toByteArray(Charsets.UTF_8)), rejectMessageId))
                    val tampered = signature.copyOf()
                    tampered[100] = (tampered[100].toInt() xor 0x01).toByte()
                    results.add(SelfTestResult(alg.name, "REJECT", !alg.verify(pair.publicKey, tampered, message), rejectSignatureId))
                } catch (e: Exception) {
                    results.add(SelfTestResult(alg.name, "KEYGEN", false, keygenId))
                    results.add(SelfTestResult(alg.name, "SIGN", false, signId))
                    results.add(SelfTestResult(alg.name, "VERIFY", false, verifyId))
                    results.add(SelfTestResult(alg.name, "REJECT", false, rejectMessageId))
                    results.add(SelfTestResult(alg.name, "REJECT", false, rejectSignatureId))
                }
            }

            return results
        }

        private fun sha256Hex(input: ByteArray): String =
            java.security.MessageDigest.getInstance("SHA-256").digest(input).joinToString("") { "%02x".format(it) }
    }
}
