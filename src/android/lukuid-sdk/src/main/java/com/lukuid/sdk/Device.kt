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

    /**
     * Requests a hardware-signed archive seal (`LUKUID-ARCHIVE-SEAL-V1`) over the 64-char
     * lowercase hex SHA-256 [manifestHash]. Firmware requires trusted time and never mutates
     * `ctr` or `last_link`.
     */
    suspend fun sealArchive(
        manifestHash: String,
        createdAtUtc: Long = 0L,
        timeoutMillis: Long = DEFAULT_CALL_TIMEOUT
    ): DeviceArchiveSeal {
        require(manifestHash.matches(Regex("^[0-9a-f]{64}$"))) {
            "manifestHash must be 64-char lowercase SHA-256 hex"
        }
        require(createdAtUtc >= 0L) { "createdAtUtc must be non-negative" }
        @Suppress("UNCHECKED_CAST")
        val response = call(
            "seal_archive",
            mapOf("manifest_hash" to manifestHash, "created_at_utc" to createdAtUtc),
            timeoutMillis
        ) as? Map<String, Any?> ?: error("seal_archive returned empty response")
        if (response["success"] == false) {
            val code = response["error_code"] as? String ?: "SEAL_FAILED"
            val msg = response["message"] as? String ?: "device rejected seal_archive"
            error("seal_archive rejected ($code): $msg")
        }
        val algName = response["alg"] as? String ?: error("seal_archive missing alg")
        val alg = requireNotNull(SignatureAlgorithms.byName(algName)) {
            "seal_archive returned unsupported alg $algName"
        }
        val ts = (response["created_at_utc"] as? Number)?.toLong()
            ?: error("seal_archive missing created_at_utc")
        val devId = response["device_id"] as? String ?: error("seal_archive missing device_id")
        val pk = response["public_key"] as? String ?: error("seal_archive missing public_key")
        val sig = response["signature"] as? String ?: error("seal_archive missing signature")
        val rawPk = requireNotNull(alg.decodePublicKey(pk)) { "seal_archive public_key invalid" }
        val derivedId = ArchiveSeals.deviceIdForPublicKey(rawPk)
        require(derivedId == devId) { "seal_archive device_id mismatch ($devId vs $derivedId)" }
        val payload = ArchiveSeals.payload(manifestHash, ts)
        require(alg.verifyBase64(pk, payload, sig)) { "seal_archive signature failed local verification" }
        return DeviceArchiveSeal(
            alg = alg.name,
            createdAtUtc = ts,
            deviceId = devId,
            publicKey = pk,
            signature = sig
        )
    }

    suspend fun close()

    companion object {
        const val DEFAULT_CALL_TIMEOUT = 30_000L
        const val DEFAULT_RPC_TIMEOUT = 5_000L
    }
}

/**
 * Collects hardware `device` archive seals from connected devices sharing the archive's trust root.
 * Originating devices (matching archive blocks) sign first (without redundant certs), followed by
 * same-root connected witness devices (attaching their DAC chain). Failures on any individual
 * device (e.g. TIME_UNTRUSTED) are logged and skipped rather than aborting export.
 */
suspend fun sealArchiveWithConnectedDevices(
    manifestBytes: ByteArray,
    blocks: List<LukuBlock>,
    devices: List<Device>,
    sharedTimestampUtc: Long? = null
): List<DeviceArchiveSeal> {
    if (devices.isEmpty()) return emptyList()
    val manifestHash = ArchiveSeals.hash(manifestBytes)
    val originKeys = blocks.map { it.device.deviceId to it.device.publicKey }.toSet()
    val archiveRoots = blocks.mapNotNull { it.attestationRootFingerprint?.takeIf { s -> s.isNotBlank() } }.toSet()

    val originating = mutableListOf<Device>()
    val witnesses = mutableListOf<Device>()
    val seenIds = linkedSetOf<String>()
    for (dev in devices) {
        val info = dev.info
        if (info.id.isBlank() || !seenIds.add(info.id)) continue
        if ((info.id to info.key) in originKeys) {
            originating += dev
        } else {
            val hasDac = !info.attestationDacDer.isNullOrBlank()
            val rootOk = archiveRoots.isEmpty() ||
                (!info.attestationRootFingerprint.isNullOrBlank() && info.attestationRootFingerprint in archiveRoots)
            if (hasDac && rootOk) {
                witnesses += dev
            }
        }
    }

    var canonicalTs = sharedTimestampUtc ?: 0L
    val results = mutableListOf<DeviceArchiveSeal>()

    for (dev in originating) {
        try {
            val seal = dev.sealArchive(manifestHash, canonicalTs)
            if (canonicalTs == 0L) canonicalTs = seal.createdAtUtc
            if (seal.createdAtUtc == canonicalTs) results += seal
        } catch (_: Exception) {
            // Skip devices without trusted time or unsupported firmware.
        }
    }
    for (dev in witnesses) {
        try {
            val seal = dev.sealArchive(manifestHash, canonicalTs)
            if (canonicalTs == 0L) canonicalTs = seal.createdAtUtc
            if (seal.createdAtUtc == canonicalTs) {
                val info = dev.info
                results += seal.copy(
                    attestationDacDer = info.attestationDacDer,
                    attestationManufacturerDer = info.attestationManufacturerDer,
                    attestationIntermediateDer = info.attestationIntermediateDer,
                    attestationRootFingerprint = info.attestationRootFingerprint
                )
            }
        } catch (_: Exception) {
            // Skip witness devices without trusted time or unsupported firmware.
        }
    }
    return results
}
