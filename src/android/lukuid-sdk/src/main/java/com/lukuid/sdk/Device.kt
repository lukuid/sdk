// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import java.io.Closeable

/** Supported transports. */
enum class TransportType(val wireName: String) {
    BLE("ble"),
    USB("usb")
}

/** Device identity populated by INFO. */
data class DeviceInfo(
    val transportId: String,
    val transport: TransportType,
    val name: String? = null,
    val meta: Map<String, Any?> = emptyMap(),
    val id: String,
    val key: String,
    val capabilities: List<String> = emptyList(),
    val firmware: String? = null,
    val model: String? = null,
    val signature: String? = null,
    val customHeartbeatUrl: String? = null,
    val attestationDacDer: String? = null,
    val attestationManufacturerDer: String? = null,
    val attestationIntermediateDer: String? = null,
    val attestationRootFingerprint: String? = null,
    val heartbeatSlacDer: String? = null,
    val heartbeatDer: String? = null,
    val heartbeatIntermediateDer: String? = null,
    val heartbeatRootFingerprint: String? = null,
    val verified: Boolean,
    val networkParticipationEnabled: Boolean = false,
    val lastSync: Long? = null,
    val counter: Long = 0,
    val syncRequired: Boolean = false,
    /** Signature Algorithm Registry name of the device key (`ML-DSA-65` for firmware that predates the field). */
    val alg: String = SignatureAlgorithms.LEGACY_UNDECLARED_DEVICE_ALG
)

/** Wire level event payload. */
data class DeviceEventPayload(
    val key: String,
    val data: Map<String, Any?>
)

/** Lifecycle signalling used by onDevice(). */
data class DeviceLifecycleEvent(
    val type: Type,
    val device: Device
) {
    enum class Type { Added, Removed }
}

/** SDK level error wrapper emitted via onError(). */
data class SdkError(
    val where: String,
    val error: Throwable
)

/** Snapshot options for getConnectedDevices(). */
data class EnumerateOptions(
    val transports: List<TransportType> = listOf(TransportType.BLE)
)

/** Scanning/watch options. */
data class WatchOptions(
    val transports: List<TransportType> = listOf(TransportType.BLE)
)

/** Device selection options. */
data class RequestDeviceOptions(
    val transports: List<TransportType> = listOf(TransportType.BLE),
    val timeoutMillis: Long = 20_000L,
    val selector: DeviceSelector? = null
)

/** Lightweight descriptor used when presenting pickers. */
data class DiscoveredDevice(
    val id: String,
    val label: String?,
    val transport: TransportType,
    val info: DeviceInfo? = null
)

typealias DeviceSelector = suspend (List<DiscoveredDevice>) -> DiscoveredDevice?

/** SDK level configuration. */
data class LukuSdkOptions(
    /**
     * If true, emit verbose discovery and validation diagnostics through Logcat.
     * Default is `false`.
     */
    val debugLogging: Boolean = false,
    /**
     * Deprecated compatibility flag. Devices that fail cryptographic attestation
     * are always exposed with `verified = false`.
     */
    val allowUnverifiedDevices: Boolean = false,
    /**
     * Base URL for the LukuID API. Defaults to https://api.lukuid.com.
     */
    val apiUrl: String = "https://api.lukuid.com",
    val trustProfile: String = System.getenv("LUKUID_TRUST_PROFILE") ?: "prod",
    /**
     * Completely disables network calls to LukuID (e.g. heartbeats, CRL fetches).
     * Defaults to false.
     * Custom endpoints configured on the device bypass this check.
     */
    val disableExternalCalls: Boolean = false,
    /**
     * If true, certificate revocation list (CRL) is only kept in memory.
     * Default is `false`.
     */
    val crlMemoryOnly: Boolean = false,
    /**
     * Local folder for storing the CRL cache.
     * Defaults to the application's internal files directory.
     */
    val crlCachePath: String? = null,
    /**
     * Frequency of CRL background refresh in hours.
     * Set to 0 to disable auto-refresh.
     * Default is 4 hours.
     */
    val crlRefreshIntervalHours: Int = 4,
    /**
     * Extra HTTP headers sent with every request the SDK makes to LukuID (heartbeat,
     * telemetry, firmware, CRL, check). Apps use it to identify themselves
     * (`X-LukuID-App`, `X-LukuID-App-Version`, `X-LukuID-Platform`) and to state a firmware
     * channel preference (`X-LukuID-Firmware-Channel`). Default: none.
     */
    val extraHeaders: Map<String, String> = emptyMap()
)

/** Applies [LukuSdkOptions.extraHeaders]; entries with line breaks are skipped. */
internal fun java.net.HttpURLConnection.applyExtraHeaders(options: LukuSdkOptions) {
    for ((name, value) in options.extraHeaders) {
        if (name.isBlank() || name.any { it.isWhitespace() || it == ':' } || value.any { it == '\r' || it == '\n' }) continue
        setRequestProperty(name, value)
    }
}

/** Item for Level 2 Cloud Attestation. */
data class AttestationItem(
    val type: String,
    val data: Map<String, Any?>,
    val signature: String
)

/** Result of Level 2 Cloud Attestation. */
data class CheckResult(
    val status: String,
    val attestations: List<AttestationResult>
)

/** Individual attestation result. */
data class AttestationResult(
    val type: String,
    val verified: Boolean,
    val status: String,
    val meta: Map<String, Any?> = emptyMap()
)

/** Base device contract shared by transports. */
interface Device {
    val info: DeviceInfo

    suspend fun action(
        key: String,
        opts: Map<String, Any?> = emptyMap()
    )

    suspend fun call(
        key: String,
        opts: Map<String, Any?> = emptyMap(),
        timeoutMillis: Long = DEFAULT_CALL_TIMEOUT
    ): Any?

    /**
     * Performs an INFO command, verifies the device's cryptographic attestation,
     * and triggers automatic lifecycle syncs (telemetry/heartbeat).
     */
    suspend fun verify(): DeviceInfo

    /**
     * Sends raw binary data to the device (e.g. for OTA updates).
     */
    suspend fun send(data: ByteArray)

    fun onEvent(listener: (DeviceEventPayload) -> Unit): Closeable

    fun onMessage(listener: (Map<String, Any?>) -> Unit): Closeable

    suspend fun close()

    companion object {
        const val DEFAULT_CALL_TIMEOUT = 30_000L
        const val DEFAULT_RPC_TIMEOUT = 5_000L
    }
}
