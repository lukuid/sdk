// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk.internal

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import com.lukuid.sdk.proto.LukuIDProto

// The device signs `metrics` as comma-separated 2-decimal values and sends that text
// (`metrics_csv`); LUKU.md carries it as a numeric array. Each value has at most two
// decimals, so formatting it again with two decimals gives back the signed text.
// Returns null when the field is absent or any element is not a plain number.
internal fun scanMetricsFromCsv(csv: String): List<Double>? {
    if (csv.isEmpty()) return null
    val values = mutableListOf<Double>()
    for (part in csv.split(',')) {
        val trimmed = part.trim()
        if (!Regex("^-?\\d+(\\.\\d+)?$").matches(trimmed)) return null
        val value = trimmed.toDoubleOrNull() ?: return null
        if (!value.isFinite()) return null
        values.add(value)
    }
    return values
}

internal class LukuCodec(
    private val onMessage: (Map<String, Any?>) -> Unit,
    private val onError: (Throwable) -> Unit
) {
    private var buffer = ByteArray(0)
    private val MAGIC = byteArrayOf(0x4C, 0x55, 0x4B, 0x55, 0x49, 0x44, 0x01, 0x7E) // "LUKUID\x01~"

    fun feed(chunk: ByteArray) {
        buffer += chunk
        scan()
    }

    private fun scan() {
        var consumed = 0
        val magicSize = MAGIC.size
        
        while (true) {
            val currentSize = buffer.size
            if (currentSize - consumed < magicSize) break

            // Scan for MAGIC
            var magicIdx = -1
            for (i in consumed..currentSize - magicSize) {
                if (isMagic(buffer, i)) {
                    magicIdx = i
                    break
                }
            }

            if (magicIdx == -1) {
                consumed = maxOf(consumed, currentSize - (magicSize - 1))
                break
            }

            if (currentSize - magicIdx < magicSize + 4) {
                consumed = magicIdx
                break
            }

            val len = ByteBuffer.wrap(buffer).order(ByteOrder.LITTLE_ENDIAN).getInt(magicIdx + magicSize)
            
            if (len < 0 || len > 10 * 1024 * 1024) { // 10MB sanity limit
                 consumed = magicIdx + 1
                 continue
            }

            val totalFrameSize = magicSize + 4 + len + magicSize
            if (currentSize - magicIdx < totalFrameSize) {
                consumed = magicIdx
                break
            }

            // Verify trailing MAGIC
            if (!isMagic(buffer, magicIdx + magicSize + 4 + len)) {
                consumed = magicIdx + 1
                continue
            }

            // Parse Payload
            try {
                val payloadBytes = buffer.copyOfRange(magicIdx + magicSize + 4, magicIdx + magicSize + 4 + len)
                if (!looksLikeCommandResponsePayload(payloadBytes)) {
                    consumed = magicIdx + totalFrameSize
                    continue
                }
                val response = LukuIDProto.CommandResponse.parseFrom(payloadBytes)
                onMessage(responseToMap(response))
            } catch (t: Throwable) {
                onError(t)
            }

            consumed = magicIdx + totalFrameSize
        }

        if (consumed > 0) {
            buffer = if (consumed >= buffer.size) {
                ByteArray(0)
            } else {
                buffer.copyOfRange(consumed, buffer.size)
            }
        }
    }

    private fun isMagic(data: ByteArray, offset: Int): Boolean {
        if (offset + MAGIC.size > data.size) return false
        return MAGIC.indices.all { index -> data[offset + index] == MAGIC[index] }
    }
    
    private fun maxOf(a: Int, b: Int): Int {
        return if (a >= b) a else b
    }

    private fun looksLikeCommandResponsePayload(payload: ByteArray): Boolean {
        var offset = 0
        var sawStatus = false
        var sawSuccess = false

        while (offset < payload.size) {
            val key = readVarint(payload, offset) ?: return false
            offset = key.nextOffset
            val field = key.value ushr 3
            val wireType = key.value and 0x07

            if (field == 2) {
                sawStatus = true
            } else if (field == 3) {
                sawSuccess = true
            }

            offset = skipField(payload, offset, wireType) ?: return false
        }

        return sawStatus || sawSuccess
    }

    private data class VarintRead(val value: Int, val nextOffset: Int)

    private fun readVarint(payload: ByteArray, start: Int): VarintRead? {
        var shift = 0
        var value = 0
        var offset = start

        while (offset < payload.size && shift < 35) {
            val byte = payload[offset].toInt() and 0xFF
            value = value or ((byte and 0x7F) shl shift)
            offset += 1
            if ((byte and 0x80) == 0) {
                return VarintRead(value, offset)
            }
            shift += 7
        }

        return null
    }

    private fun skipField(payload: ByteArray, start: Int, wireType: Int): Int? {
        return when (wireType) {
            0 -> readVarint(payload, start)?.nextOffset
            1 -> if (start + 8 <= payload.size) start + 8 else null
            2 -> {
                val length = readVarint(payload, start) ?: return null
                val end = length.nextOffset + length.value
                if (end <= payload.size) end else null
            }
            5 -> if (start + 4 <= payload.size) start + 4 else null
            else -> null
        }
    }

    private fun responseToMap(response: LukuIDProto.CommandResponse): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>()
        map["action"] = response.action
        map["status"] = response.status.name
        map["success"] = response.success
        map["ok"] = response.success // Maintain legacy API support

        // Use a dedicated key: "id" is already used above for the device's own
        // serial number (STATUS_RESPONSE/DEVICE_INFO payloads), so it can't also
        // carry the request correlation id without colliding.
        if (response.requestId.isNotEmpty()) map["request_id"] = response.requestId
        if (response.hasHasMore()) map["has_more"] = response.hasMore
        if (response.hasFrameSeq()) map["frame_seq"] = response.frameSeq.toLong() and 0xFFFFFFFFL

        if (response.errorCode.isNotEmpty()) map["error_code"] = response.errorCode
        if (response.message.isNotEmpty()) {
            map["message"] = response.message
            map["error"] = response.message // Maintain legacy API support
        }
        if (!response.success) {
            map["err"] = mapOf(
                "code" to (if (response.errorCode.isNotEmpty()) response.errorCode else "DEVICE_ERROR"),
                "msg" to (if (response.message.isNotEmpty()) response.message else "Command failed")
            )
        }
        
        when (response.payloadCase) {
            LukuIDProto.CommandResponse.PayloadCase.STATUS_RESPONSE -> {
                val status = response.statusResponse
                if (status.id.isNotEmpty()) map["id"] = status.id
                if (status.name.isNotEmpty()) map["name"] = status.name
                if (!status.publicKey.isEmpty) map["public_key"] = status.publicKey.toByteArray()
                map["battery_health"] = status.batteryHealth
                map["timestamp"] = status.timestamp
                map["has_attestation"] = status.hasAttestation
                map["has_heartbeat"] = status.hasHeartbeat
                map["needs_sync"] = status.needsSync
                if (status.product.isNotEmpty()) map["product"] = status.product
                if (status.model.isNotEmpty()) map["model"] = status.model
                // Absent battery_percent means the device detected no battery.
                map["battery_percent"] = if (status.hasBatteryPercent()) status.batteryPercent else null
            }
            LukuIDProto.CommandResponse.PayloadCase.DEVICE_INFO -> {
                val info = response.deviceInfo
                if (info.handshake.isNotEmpty()) map["handshake"] = info.handshake
                map["uptime_ms"] = info.uptimeMs
                if (!info.token.isEmpty) map["token"] = info.token.toByteArray()
                map["battery"] = info.battery
                map["voltage"] = info.voltage
                map["vbus"] = info.vbus
                map["counter"] = info.counter
                map["sync_required"] = info.syncRequired
                if (info.name.isNotEmpty()) map["name"] = info.name
                if (info.id.isNotEmpty()) map["id"] = info.id
                if (info.product.isNotEmpty()) map["product"] = info.product
                if (info.model.isNotEmpty()) map["model"] = info.model
                if (info.firmware.isNotEmpty()) map["firmware"] = info.firmware
                if (info.revision.isNotEmpty()) map["revision"] = info.revision
                map["pairing"] = info.pairing
                if (info.customHeartbeatUrl.isNotEmpty()) map["custom_heartbeat_url"] = info.customHeartbeatUrl
                map["network_participation_enabled"] = info.networkParticipationEnabled
                if (info.managedBy.isNotEmpty()) map["managed_by"] = info.managedBy
                if (!info.attestationDacDer.isEmpty) map["attestation_dac_der"] = info.attestationDacDer.toByteArray()
                if (!info.attestationManufacturerDer.isEmpty) map["attestation_manufacturer_der"] = info.attestationManufacturerDer.toByteArray()
                if (!info.attestationIntermediateDer.isEmpty) map["attestation_intermediate_der"] = info.attestationIntermediateDer.toByteArray()
                if (info.attestationRootFingerprint.isNotEmpty()) map["attestation_root_fingerprint"] = info.attestationRootFingerprint
                if (!info.heartbeatSlacDer.isEmpty) map["heartbeat_slac_der"] = info.heartbeatSlacDer.toByteArray()
                if (!info.heartbeatDer.isEmpty) map["heartbeat_der"] = info.heartbeatDer.toByteArray()
                if (!info.heartbeatIntermediateDer.isEmpty) map["heartbeat_intermediate_der"] = info.heartbeatIntermediateDer.toByteArray()
                if (info.heartbeatRootFingerprint.isNotEmpty()) map["heartbeat_root_fingerprint"] = info.heartbeatRootFingerprint
                if (!info.signature.isEmpty) map["signature"] = info.signature.toByteArray()
                if (!info.key.isEmpty) map["key"] = info.key.toByteArray()
                // Registry name of the device key; empty from firmware that predates the field.
                if (info.alg.isNotEmpty()) map["alg"] = info.alg
                
                map["upload_mode"] = info.uploadModeValue
                if (info.uploadDestination.isNotEmpty()) map["upload_destination"] = info.uploadDestination
                map["upload_auth"] = info.uploadAuthValue
            }
            LukuIDProto.CommandResponse.PayloadCase.NETWORK_CONFIG -> {
                val config = response.networkConfig
                if (config.wifiSsid.isNotEmpty()) map["wifi_ssid"] = config.wifiSsid
                map["wifi_password_set"] = config.wifiPasswordSet
                if (!config.csr.isEmpty) map["csr"] = config.csr.toByteArray()

                map["upload_mode"] = config.uploadModeValue
                if (config.uploadDestination.isNotEmpty()) map["upload_destination"] = config.uploadDestination
                map["upload_auth"] = config.uploadAuthValue
                if (config.uploadTokenKey.isNotEmpty()) map["upload_token_key"] = config.uploadTokenKey
                map["upload_token_type"] = config.uploadTokenTypeValue
                if (config.uploadTopic.isNotEmpty()) map["upload_topic"] = config.uploadTopic
                map["upload_frequency"] = config.uploadFrequency
                map["record_interval"] = config.recordInterval
            }
            LukuIDProto.CommandResponse.PayloadCase.SCAN_RECORD -> {
                map["scan_record"] = scanRecordToMap(response.scanRecord)
            }
            LukuIDProto.CommandResponse.PayloadCase.ENV_RECORD -> {
                map["env_record"] = envRecordToMap(response.envRecord)
            }
            LukuIDProto.CommandResponse.PayloadCase.FETCH_RESPONSE -> {
                map["data"] = response.fetchResponse.dataList.map { dataEntryToMap(it) }
            }
            LukuIDProto.CommandResponse.PayloadCase.FULL_RECORD_RESPONSE -> {
                map["full_record"] = fullRecordToMap(response.fullRecordResponse)
            }
            LukuIDProto.CommandResponse.PayloadCase.RECORD_BATCHES -> {
                map["record_batches"] = recordBatchesToMap(response.recordBatches)
            }
            LukuIDProto.CommandResponse.PayloadCase.HISTORICAL_EXPORT -> {
                map["historical_export"] = historicalExportResponseToMap(response.historicalExport)
            }
            LukuIDProto.CommandResponse.PayloadCase.HEARTBEAT_INIT -> {
                val heartbeat = response.heartbeatInit
                if (heartbeat.signatureB64.isNotEmpty()) map["signature"] = heartbeat.signatureB64
                if (heartbeat.csrPem.isNotEmpty()) map["csr"] = heartbeat.csrPem
                if (heartbeat.attestationB64.isNotEmpty()) map["attestation"] = heartbeat.attestationB64
                map["counter"] = heartbeat.counter
                map["last_sync_bucket"] = heartbeat.lastSyncBucket
                map["latest_timestamp"] = heartbeat.latestTimestamp
                map["current_timestamp"] = heartbeat.currentTimestamp
                if (heartbeat.lastIntermediateSerial.isNotEmpty()) map["last_intermediate_serial"] = heartbeat.lastIntermediateSerial
                if (heartbeat.lastSlacSerial.isNotEmpty()) map["last_slac_serial"] = heartbeat.lastSlacSerial
                // Algorithm Binding: when set, signature_b64 signs "{device_id}:{public_key}:{alg}:{counter}:{firmware}".
                if (heartbeat.alg.isNotEmpty()) map["alg"] = heartbeat.alg
            }
            LukuIDProto.CommandResponse.PayloadCase.CERTIFICATE_RESPONSE -> {
                val der = response.certificateResponse.der
                if (!der.isEmpty) map["der"] = der.toByteArray()
            }
            LukuIDProto.CommandResponse.PayloadCase.CHAIN_RESPONSE -> {
                val der = response.chainResponse.der
                if (!der.isEmpty) map["der"] = der.toByteArray()
            }
            LukuIDProto.CommandResponse.PayloadCase.SEAL_ARCHIVE -> {
                val seal = response.sealArchive
                if (seal.alg.isNotEmpty()) map["alg"] = seal.alg
                map["created_at_utc"] = seal.createdAtUtc
                if (seal.deviceId.isNotEmpty()) map["device_id"] = seal.deviceId
                if (!seal.publicKey.isEmpty) {
                    map["public_key"] = Base64.getEncoder().encodeToString(seal.publicKey.toByteArray())
                }
                if (!seal.signature.isEmpty) {
                    map["signature"] = Base64.getEncoder().encodeToString(seal.signature.toByteArray())
                }
            }
            LukuIDProto.CommandResponse.PayloadCase.TELEMETRY -> {
                val telemetry = response.telemetry
                map["data"] = telemetry.rowsList.map { row ->
                    row.valuesList.map { telemetryValueToValue(it) }
                }
                if (telemetry.hasSignature()) {
                    map["signature"] = Base64.getEncoder().encodeToString(telemetry.signature.toByteArray())
                }
                if (telemetry.hasCanonicalString()) {
                    map["canonical_string"] = telemetry.canonicalString
                }
                if (telemetry.hasTelemetryChainVersion()) {
                    map["telemetry_chain_version"] = telemetry.telemetryChainVersion
                }
                if (telemetry.hasTelemetryChainTail()) {
                    map["telemetry_chain_tail"] = telemetry.telemetryChainTail
                }
                if (telemetry.hasRowCount()) {
                    map["row_count"] = telemetry.rowCount
                }
            }
            else -> {}
        }
        return map
    }

    private fun telemetryValueToValue(v: LukuIDProto.TelemetryValue): Any? {
        return when (v.kindCase) {
            LukuIDProto.TelemetryValue.KindCase.FVAL -> v.fval
            LukuIDProto.TelemetryValue.KindCase.SVAL -> v.sval
            LukuIDProto.TelemetryValue.KindCase.IVAL -> v.ival
            LukuIDProto.TelemetryValue.KindCase.BVAL -> v.bval
            else -> null
        }
    }

    private fun metricValueToMap(metric: LukuIDProto.MetricValue): Any? {
        return when (metric.kindCase) {
            LukuIDProto.MetricValue.KindCase.VALUE -> metric.value
            LukuIDProto.MetricValue.KindCase.STATS -> mapOf(
                "avg" to metric.stats.avg,
                "min" to metric.stats.min,
                "max" to metric.stats.max,
                "variance" to metric.stats.variance,
                "count" to metric.stats.count
            )
            else -> null
        }
    }

    private fun dataEntryToMap(entry: LukuIDProto.DataEntry): Map<String, Any?> {
        return when (entry.minRecordCase) {
            LukuIDProto.DataEntry.MinRecordCase.SCAN_MIN -> mapOf(
                "view" to "animalreader_list",
                "type" to "scan_min",
                "record" to mapOf(
                    "version" to entry.scanMin.version,
                    "record_id" to entry.scanMin.id,
                    "timestamp_utc" to entry.scanMin.timestampUtc,
                    "tag_id" to entry.scanMin.tagId
                )
            )
            LukuIDProto.DataEntry.MinRecordCase.ENVIRONMENT_MIN -> mapOf(
                "view" to "environment_list",
                "type" to "environment_min",
                "record" to mapOf(
                    "version" to entry.environmentMin.version,
                    "record_id" to entry.environmentMin.id,
                    "timestamp_utc" to entry.environmentMin.timestampUtc,
                    "lux" to metricValueToMap(entry.environmentMin.lux),
                    "temp_c" to metricValueToMap(entry.environmentMin.tempC),
                    "humidity_pct" to metricValueToMap(entry.environmentMin.humidityPct),
                    "voc_raw" to metricValueToMap(entry.environmentMin.vocRaw),
                    "voc_index" to metricValueToMap(entry.environmentMin.vocIndex),
                    "tamper" to entry.environmentMin.tamper,
                    "wake_event" to entry.environmentMin.wakeEvent,
                    "vbus_present" to entry.environmentMin.vbusPresent
                )
            )
            else -> mapOf("type" to "unknown")
        }
    }

    private fun fullRecordToMap(full: LukuIDProto.FullRecordResponse): Map<String, Any?> {
        val out = mutableMapOf<String, Any?>()
        out["record_id"] = full.id
        when (full.fullRecordCase) {
            LukuIDProto.FullRecordResponse.FullRecordCase.SCAN_FULL -> {
                out["view"] = "animalreader_detail"
                out["scan_record"] = scanRecordToMap(full.scanFull)
            }
            LukuIDProto.FullRecordResponse.FullRecordCase.ENVIRONMENT_FULL -> {
                out["view"] = "environment_detail"
                out["env_record"] = envRecordToMap(full.environmentFull)
            }
            else -> out["view"] = "unknown"
        }
        return out
    }

    private fun recordBatchesToMap(batches: LukuIDProto.RecordBatches): Map<String, Any?> {
        return mapOf("batches" to batches.batchesList.map { recordBatchToMap(it) })
    }

    private fun recordBatchToMap(batch: LukuIDProto.RecordBatch): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>(
            "environment_records" to batch.environmentRecordsList.map { envRecordToMap(it) },
            "scan_records" to batch.scanRecordsList.map { scanRecordToMap(it) }
        )
        if (!batch.attestationDacDer.isEmpty) map["attestation_dac_der"] = batch.attestationDacDer.toByteArray()
        if (!batch.attestationManufacturerDer.isEmpty) map["attestation_manufacturer_der"] = batch.attestationManufacturerDer.toByteArray()
        if (!batch.attestationIntermediateDer.isEmpty) map["attestation_intermediate_der"] = batch.attestationIntermediateDer.toByteArray()
        if (!batch.heartbeatSlacDer.isEmpty) map["heartbeat_slac_der"] = batch.heartbeatSlacDer.toByteArray()
        if (!batch.heartbeatDer.isEmpty) map["heartbeat_der"] = batch.heartbeatDer.toByteArray()
        if (!batch.heartbeatIntermediateDer.isEmpty) map["heartbeat_intermediate_der"] = batch.heartbeatIntermediateDer.toByteArray()
        if (batch.attestationRootFingerprint.isNotEmpty()) map["attestation_root_fingerprint"] = batch.attestationRootFingerprint
        if (batch.heartbeatRootFingerprint.isNotEmpty()) map["heartbeat_root_fingerprint"] = batch.heartbeatRootFingerprint
        if (batch.hasDevice()) {
            map["device"] = mapOf(
                "device_id" to batch.device.deviceId,
                "public_key" to batch.device.publicKey.toByteArray()
            )
        }
        if (batch.attachmentRecordsCount > 0) {
            map["attachment_records"] = batch.attachmentRecordsList.map { attachmentRecordToMap(it) }
        }
        return map
    }

    private fun attachmentRecordToMap(record: LukuIDProto.AttachmentRecord): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>(
            "version" to record.version,
            "id" to record.id,
            "parent_record_id" to record.parentId,
            "signature" to record.signature.toByteArray(),
            "parent_signature" to record.parentSignature.toByteArray(),
            "checksum" to record.checksum,
            "timestamp_utc" to record.timestampUtc,
            "mime" to record.mime,
            "type" to record.type,
            "title" to record.title,
            "lat" to record.lat,
            "lng" to record.lng,
            "content" to record.content,
            "merkle_root" to record.merkleRoot,
            "alg" to record.alg,
            "canonical_string" to record.canonicalString
        )
        if (record.firmware.isNotEmpty()) map["firmware"] = record.firmware
        if (record.hasExternalIdentity()) {
            map["external_identity"] = externalIdentityToMap(record.externalIdentity)
        }
        // Custody-kind attachment records carry their event/status/context fields nested
        // under "payload", matching the JS/Rust SDK decoders' shape for this record type.
        if (record.type == "custody") {
            map["payload"] = mapOf(
                "event" to record.event,
                "status" to record.status,
                "context_ref" to record.contextRef
            )
        }
        return map
    }

    private fun externalIdentityToMap(identity: LukuIDProto.ExternalIdentity): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>(
            "endorser_id" to identity.endorserId,
            "root_fingerprint" to identity.rootFingerprint,
            "signature" to identity.signature.toByteArray()
        )
        if (identity.certChainDerCount > 0) {
            map["cert_chain_der"] = identity.certChainDerList.map { it.toByteArray() }
        }
        return map
    }

    private fun historicalExportResponseToMap(response: LukuIDProto.HistoricalExportResponse): Map<String, Any?> {
        return mapOf(
            "entries" to response.entriesList.map { historicalExportEntryToMap(it) },
            "has_more" to response.hasMore
        )
    }

    private fun historicalExportEntryToMap(entry: LukuIDProto.HistoricalExportEntry): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>(
            "device_id" to entry.deviceId,
            "public_key" to entry.publicKey.toByteArray(),
            "attestation_dac_ref" to entry.attestationDacRef,
            "attestation_manufacturer_ref" to entry.attestationManufacturerRef,
            "attestation_intermediate_ref" to entry.attestationIntermediateRef,
            "heartbeat_slac_ref" to entry.heartbeatSlacRef,
            "heartbeat_ref" to entry.heartbeatRef,
            "heartbeat_intermediate_ref" to entry.heartbeatIntermediateRef,
            "attestation_root_fingerprint" to entry.attestationRootFingerprint,
            "heartbeat_root_fingerprint" to entry.heartbeatRootFingerprint
        )
        when (entry.recordCase) {
            LukuIDProto.HistoricalExportEntry.RecordCase.ENV -> {
                val record = envRecordToMap(entry.env).toMutableMap()
                record["type"] = "environment"
                map["record"] = record
            }
            LukuIDProto.HistoricalExportEntry.RecordCase.SCAN -> {
                val record = scanRecordToMap(entry.scan).toMutableMap()
                record["type"] = "scan"
                map["record"] = record
            }
            else -> {}
        }
        return map
    }

    private fun scanRecordToMap(record: LukuIDProto.ScanRecord): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>()
        map["version"] = record.version
        map["scan_id"] = record.id
        map["id"] = record.id
        map["signature"] = record.signature
        map["previous_signature"] = record.previousSignature
        map["canonical_string"] = record.canonicalString
        map["alg"] = record.alg
        if (record.hasPayload()) {
            val p = record.payload
            map["payload"] = mutableMapOf<String, Any?>().apply {
                put("ctr", p.ctr)
                // LUKU.md "scan" record, profile "animal" (fields 2, 30, 31, 36-38). The
                // transponder ID is `tag_id`, signed in the canonical string; no unsigned `id` copy.
                put("tag_id", p.id)
                if (p.profile.isNotEmpty()) put("profile", p.profile)
                if (p.protocol.isNotEmpty()) put("protocol", p.protocol)
                if (p.scanVersion.isNotEmpty()) put("scan_version", p.scanVersion)
                if (p.genesisHash.isNotEmpty()) put("genesis_hash", p.genesisHash)
                scanMetricsFromCsv(p.metricsCsv)?.let { put("metrics", it) }
                put("timestamp_utc", p.timestampUtc)
                put("uptime_us", p.uptimeUs)
                put("temperature_c", p.temperatureC)
                put("nonce", p.nonce)
                put("firmware", p.firmware)
                put("tmp", p.tmp)
                put("hum", p.hum)
                put("rssi", p.rssi)
                put("jit", p.jit)
                put("lat", p.lat)
                put("dur", p.dur)
                put("v_sag", p.vSag)
                put("v_avg", p.vAvg)
                put("p_cnt", p.pCnt)
            }
        }
        if (record.hasIdentity()) {
            map["identity"] = identityToMap(record.identity)
        }
        return map
    }

    private fun envRecordToMap(record: LukuIDProto.EnvironmentRecord): Map<String, Any?> {
        val map = mutableMapOf<String, Any?>()
        map["version"] = record.version
        map["event_id"] = record.id
        map["id"] = record.id
        map["signature"] = record.signature
        map["previous_signature"] = record.previousSignature
        map["canonical_string"] = record.canonicalString
        map["alg"] = record.alg
        if (record.hasPayload()) {
            val p = record.payload
            val payload = mutableMapOf<String, Any?>(
                "ctr" to p.ctr,
                "timestamp_utc" to p.timestampUtc,
                "uptime_us" to p.uptimeUs,
                "nonce" to p.nonce,
                "firmware" to p.firmware,
                "lux" to p.lux,
                "temp_c" to p.tempC,
                "humidity_pct" to p.humidityPct,
                "pressure_hpa" to p.pressureHpa,
                "voc_raw" to p.vocRaw,
                "voc_index" to p.vocIndex,
                "tamper" to p.tamper,
                "wake_event" to p.wakeEvent,
                "vbus_present" to p.vbusPresent,
                "battery_percent" to p.batteryPercent
            )
            if (p.hasInitialTempC()) {
                payload["initial_temp_c"] = p.initialTempC
            }
            if (p.hasAccelG()) {
                payload["accel_g"] = mapOf(
                    "x" to p.accelG.x,
                    "y" to p.accelG.y,
                    "z" to p.accelG.z
                )
            }
            map["payload"] = payload
        }
        if (record.hasIdentity()) {
            map["identity"] = identityToMap(record.identity)
        }
        return map
    }

    private fun identityToMap(identity: LukuIDProto.Identity): Map<String, Any?> {
        return mapOf(
            "identity_version" to identity.identityVersion,
            "dac_serial" to identity.dacSerial,
            "slac_serial" to identity.slacSerial,
            "last_sync_utc" to identity.lastSyncUtc,
            "attestation_dac_der" to identity.dacDer.toByteArray(),
            "slac_der" to identity.slacDer.toByteArray()
        )
    }

    companion object {
        fun encode(map: Map<String, Any?>): ByteArray {
            val builder = LukuIDProto.CommandRequest.newBuilder()
            val action = map["action"] as? String ?: ""
            builder.action = action

            ((map["request_id"] as? String) ?: (map["id"] as? String))?.let { builder.requestId = it }

            val opts = map["opts"] as? Map<String, Any?>
            val source = opts ?: map

            fun asString(key: String): String? = source[key] as? String
            fun asInt(key: String): Int? = (source[key] as? Number)?.toInt()
            fun asLong(key: String): Long? = (source[key] as? Number)?.toLong()
            fun asDouble(key: String): Double? = (source[key] as? Number)?.toDouble()
            fun asBool(key: String): Boolean? = source[key] as? Boolean
            fun asBytes(key: String): com.google.protobuf.ByteString? {
                return when (val v = source[key]) {
                    is ByteArray -> com.google.protobuf.ByteString.copyFrom(v)
                    is String -> {
                        if (v.startsWith("-----BEGIN")) {
                            com.google.protobuf.ByteString.copyFromUtf8(v)
                        } else {
                            try {
                                com.google.protobuf.ByteString.copyFrom(Base64.getDecoder().decode(v))
                            } catch (_: IllegalArgumentException) {
                                com.google.protobuf.ByteString.copyFromUtf8(v)
                            }
                        }
                    }
                    else -> null
                }
            }

            when (action) {
                "fetch", "history" -> {
                    val fetch = LukuIDProto.FetchRequest.newBuilder()
                    (asString("query") ?: asString("id") ?: asString("device_id"))?.let { fetch.query = it }
                    asInt("offset")?.let { fetch.offset = it }
                    asInt("limit")?.let { fetch.limit = it }
                    asBool("fetch_full")?.let { fetch.fetchFull = it }
                    asLong("starts")?.let { fetch.starts = it }
                    asLong("ends")?.let { fetch.ends = it }
                    when (val window = source["window"]) {
                        is Number -> fetch.window = LukuIDProto.FetchWindow.forNumber(window.toInt()) ?: fetch.window
                        is String -> mapFetchWindow(window)?.let { fetch.window = it }
                    }
                    builder.fetch = fetch.build()
                }
                "get" -> {
                    val get = LukuIDProto.GetRecordRequest.newBuilder()
                    (asString("record_id") ?: asString("id") ?: asString("device_id"))?.let { get.id = it }
                    builder.get = get.build()
                }
                "attest" -> {
                    val attest = LukuIDProto.AttestRequest.newBuilder()
                    (asString("parent_record_id") ?: asString("record_id") ?: asString("id"))?.let {
                        attest.parentId = it
                    }
                    asBytes("signature")?.let { attest.signature = it }
                    asString("checksum")?.let { attest.checksum = it }
                    asString("mime")?.let { attest.mime = it }
                    asString("type")?.let { attest.type = it }
                    asString("title")?.let { attest.title = it }
                    asDouble("lat")?.let { attest.lat = it }
                    asDouble("lng")?.let { attest.lng = it }
                    asString("content")?.let { attest.content = it }
                    asString("merkle_root")?.let { attest.merkleRoot = it }
                    asString("custody_id")?.let { attest.id = it }
                    asString("event")?.let { attest.event = it }
                    asString("status")?.let { attest.status = it }
                    asString("context_ref")?.let { attest.contextRef = it }
                    builder.attest = attest.build()
                }
                "config" -> {
                    val config = LukuIDProto.ConfigRequest.newBuilder()
                    asString("name")?.let { config.name = it }
                    asString("wifi_ssid")?.let { config.wifiSsid = it }
                    asString("wifi_password")?.let { config.wifiPassword = it }
                    asString("custom_heartbeat_url")?.let { config.customHeartbeatUrl = it }
                    asBool("network_participation_enabled")?.let { config.networkParticipationEnabled = it }

                    asInt("upload_mode")?.let { config.uploadModeValue = it }
                    asString("upload_destination")?.let { config.uploadDestination = it }
                    asInt("upload_auth")?.let { config.uploadAuthValue = it }
                    asString("upload_token_key")?.let { config.uploadTokenKey = it }
                    asString("upload_token_value")?.let { config.uploadTokenValue = it }
                    asInt("upload_token_type")?.let { config.uploadTokenTypeValue = it }
                    asString("upload_topic")?.let { config.uploadTopic = it }
                    asBytes("upload_certificate_der")?.let { config.uploadCertificateDer = it }
                    asBytes("upload_ca_der")?.let { config.uploadCaDer = it }
                    asInt("upload_frequency")?.let { config.uploadFrequency = it }
                    asInt("record_interval")?.let { config.recordInterval = it }
                    builder.config = config.build()
                }
                "configure" -> {
                    val configure = LukuIDProto.SetConfigureRequest.newBuilder()
                    asBytes("config_der")?.let { configure.configDer = it }
                    asBytes("signature")?.let { configure.signature = it }
                    asBytes("certificate_der")?.let { configure.certificateDer = it }
                    asBytes("intermediate_der")?.let { configure.intermediateDer = it }
                    asLong("counter")?.let { configure.counter = it }
                    builder.configure = configure.build()
                }
                "ota_begin" -> {
                    val ota = LukuIDProto.OtaBeginRequest.newBuilder()
                    asInt("size")?.let { ota.size = it }
                    asBytes("public_key")?.let { ota.publicKey = it }
                    asBool("binary_mode")?.let { ota.binaryMode = it }
                    asString("update_uid")?.let { ota.updateUid = it }
                    asString("from_version")?.let { ota.fromVersion = it }
                    asString("target_version")?.let { ota.targetVersion = it }
                    asString("sha256")?.let { ota.sha256 = it }
                    asLong("counter")?.let { ota.counter = it }
                    asBytes("certificate_der")?.let { ota.certificateDer = it }
                    asBytes("intermediate_der")?.let { ota.intermediateDer = it }
                    asBytes("ota_start_signature")?.let { ota.otaStartSignature = it }
                    builder.otaBegin = ota.build()
                }
                "ota_data" -> {
                    val ota = LukuIDProto.OtaDataRequest.newBuilder()
                    asBytes("data")?.let { ota.data = it }
                    asInt("offset")?.let { ota.offset = it }
                    builder.otaData = ota.build()
                }
                "ota_end" -> {
                    val ota = LukuIDProto.OtaEndRequest.newBuilder()
                    asBytes("signature")?.let { ota.signature = it }
                    builder.otaDataV2 = ota.build()
                }
                "set_attestation" -> {
                    val sa = LukuIDProto.SetAttestationRequest.newBuilder()
                    asBytes("dac_der")?.let { sa.dacDer = it }
                    asBytes("manufacturer_der")?.let { sa.manufacturerDer = it }
                    asBytes("intermediate_der")?.let { sa.intermediateDer = it }
                    asBytes("signature")?.let { sa.signature = it }
                    asLong("counter")?.let { sa.counter = it }
                    asString("nonce")?.let { sa.nonce = it }
                    builder.setAttestation = sa.build()
                }
                "set_heartbeat" -> {
                    val sh = LukuIDProto.SetHeartbeatRequest.newBuilder()
                    asBytes("slac_der")?.let { sh.slacDer = it }
                    asBytes("heartbeat_der")?.let { sh.heartbeatDer = it }
                    asBytes("signature")?.let { sh.signature = it }
                    asLong("timestamp")?.let { sh.timestamp = it }
                    asBytes("intermediate_der")?.let { sh.intermediateDer = it }
                    builder.setHeartbeat = sh.build()
                }
                "scan_enable" -> {
                    val se = LukuIDProto.ScanEnableRequest.newBuilder()
                    asBool("enabled")?.let { se.enabled = it }
                    builder.scanEnable = se.build()
                }
                "challenge" -> {
                    // Optional host token: becomes the nonce of the next record.
                    val ch = LukuIDProto.ChallengeRequest.newBuilder()
                    asString("token")?.takeIf { it.isNotEmpty() }?.let { ch.token = it }
                    builder.challenge = ch.build()
                }
                "capture" -> {
                    // Optional host token: becomes the nonce of the captured record.
                    val cp = LukuIDProto.CaptureRequest.newBuilder()
                    asString("token")?.takeIf { it.isNotEmpty() }?.let { cp.token = it }
                    builder.capture = cp.build()
                }
                "generate_heartbeat" -> {
                    builder.generateHeartbeat = LukuIDProto.GenerateHeartbeatRequest.getDefaultInstance()
                }
                "telemetry" -> {
                    builder.telemetry = LukuIDProto.TelemetryRequest.getDefaultInstance()
                }
                "get_certificate" -> {
                    builder.setGetCertificate(
                        LukuIDProto.GetCertificateRequest.newBuilder().setName(asString("name") ?: "").build()
                    )
                }
                "get_chain" -> {
                    builder.setGetChain(
                        LukuIDProto.GetChainRequest.newBuilder().setRef(asString("ref") ?: "").build()
                    )
                }
                "seal_archive" -> {
                    val req = LukuIDProto.SealArchiveRequest.newBuilder()
                    asString("manifest_hash")?.let { req.manifestHash = it }
                    asLong("created_at_utc")?.let { req.createdAtUtc = it }
                    builder.sealArchive = req.build()
                }
            }

            return framePayload(builder.build().toByteArray())
        }

        private fun mapFetchWindow(value: String): LukuIDProto.FetchWindow? {
            return when (value.trim().lowercase()) {
                "none", "fetch_window_none" -> LukuIDProto.FetchWindow.FETCH_WINDOW_NONE
                "hourly", "fetch_window_hourly" -> LukuIDProto.FetchWindow.FETCH_WINDOW_HOURLY
                "daily", "fetch_window_daily" -> LukuIDProto.FetchWindow.FETCH_WINDOW_DAILY
                "weekly", "fetch_window_weekly" -> LukuIDProto.FetchWindow.FETCH_WINDOW_WEEKLY
                "monthly", "fetch_window_monthly" -> LukuIDProto.FetchWindow.FETCH_WINDOW_MONTHLY
                else -> null
            }
        }

        private fun framePayload(payload: ByteArray): ByteArray {
            val framed = ByteBuffer.allocate(MAGIC_BYTES.size + 4 + payload.size + MAGIC_BYTES.size)
                .order(ByteOrder.LITTLE_ENDIAN)
            framed.put(MAGIC_BYTES)
            framed.putInt(payload.size)
            framed.put(payload)
            framed.put(MAGIC_BYTES)
            return framed.array()
        }

        private val MAGIC_BYTES = byteArrayOf(0x4C, 0x55, 0x4B, 0x55, 0x49, 0x44, 0x01, 0x7E)
    }
}
