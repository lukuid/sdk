// SPDX-License-Identifier: Apache-2.0
import Foundation
import SwiftProtobuf

final class LukuCodec {
    private var buffer = Data()
    private let onMessage: ([String: Any]) -> Void
    private let onError: (Error) -> Void
    private let magic = Data([0x4C, 0x55, 0x4B, 0x55, 0x49, 0x44, 0x01, 0x7E]) // "LUKUID\x01~"

    init(onMessage: @escaping ([String: Any]) -> Void, onError: @escaping (Error) -> Void) {
        self.onMessage = onMessage
        self.onError = onError
    }

    func feed(_ chunk: Data) {
        buffer.append(chunk)
        scan()
    }

    private func scan() {
        var consumed = 0
        let magicSize = magic.count
        
        while true {
            // Check if we have enough data for magic
            if buffer.count - consumed < magicSize {
                break
            }
            
            // Scan for Magic
            let searchRange = consumed..<(buffer.count)
            guard let range = buffer.range(of: magic, in: searchRange) else {
                consumed = max(consumed, buffer.count - (magicSize - 1))
                break
            }
            
            let startIdx = range.lowerBound
            consumed = startIdx
            
            if buffer.count - consumed < magicSize + 4 {
                break
            }
            
            // Read LEN (Little Endian UInt32)
            let lenBytes = buffer.subdata(in: (consumed + magicSize)..<(consumed + magicSize + 4))
            let rawLen = lenBytes.withUnsafeBytes { $0.load(as: UInt32.self) }
            let len = UInt32(littleEndian: rawLen)
            
            if len > 10 * 1024 * 1024 { // Sanity check
                consumed += 1
                continue
            }
            
            let payloadLen = Int(len)
            let totalSize = magicSize + 4 + payloadLen + magicSize
            
            if buffer.count - consumed < totalSize {
                break
            }
            
            // Check trailing magic
            let trailingStart = consumed + magicSize + 4 + payloadLen
            if buffer.subdata(in: trailingStart..<(trailingStart + magicSize)) != magic {
                consumed += 1
                continue
            }
            
            // Parse Payload
            let payloadData = buffer.subdata(in: (consumed + magicSize + 4)..<(consumed + magicSize + 4 + payloadLen))
            decodePayload(payloadData)
            
            consumed += totalSize
        }
        
        if consumed > 0 {
            if consumed >= buffer.count {
                buffer.removeAll(keepingCapacity: true)
            } else {
                buffer.removeSubrange(0..<consumed)
            }
        }
    }

    private func decodePayload(_ data: Data) {
        guard looksLikeCommandResponsePayload(data) else {
            return
        }
        do {
            let response = try LukuIDCommandResponse(serializedBytes: data)
            let dict = mapResponseToDictionary(response)
            onMessage(dict)
        } catch {
            onError(error)
        }
    }

    private func looksLikeCommandResponsePayload(_ data: Data) -> Bool {
        var offset = 0
        var sawStatus = false
        var sawSuccess = false

        while offset < data.count {
            guard let key = readVarint(in: data, offset: &offset) else {
                return false
            }

            let field = key >> 3
            let wireType = Int(key & 0x07)
            if field == 2 {
                sawStatus = true
            } else if field == 3 {
                sawSuccess = true
            }

            guard skipField(in: data, offset: &offset, wireType: wireType) else {
                return false
            }
        }

        return sawStatus || sawSuccess
    }

    private func readVarint(in data: Data, offset: inout Int) -> UInt64? {
        var shift: UInt64 = 0
        var value: UInt64 = 0

        while offset < data.count && shift < 70 {
            let byte = UInt64(data[offset])
            offset += 1
            value |= (byte & 0x7F) << shift
            if (byte & 0x80) == 0 {
                return value
            }
            shift += 7
        }

        return nil
    }

    private func skipField(in data: Data, offset: inout Int, wireType: Int) -> Bool {
        switch wireType {
        case 0:
            return readVarint(in: data, offset: &offset) != nil
        case 1:
            guard offset + 8 <= data.count else { return false }
            offset += 8
            return true
        case 2:
            guard let length = readVarint(in: data, offset: &offset) else { return false }
            let intLength = Int(length)
            guard intLength >= 0, offset + intLength <= data.count else { return false }
            offset += intLength
            return true
        case 5:
            guard offset + 4 <= data.count else { return false }
            offset += 4
            return true
        default:
            return false
        }
    }

    static func encode(_ dict: [String: Any]) throws -> Data {
        var request = LukuIDCommandRequest()
        let action = dict["action"] as? String ?? ""
        request.action = action

        if let requestId = (dict["request_id"] as? String) ?? (dict["id"] as? String), !requestId.isEmpty {
            request.requestID = requestId
        }

        let opts = dict["opts"] as? [String: Any]
        let source = opts ?? dict

        func asString(_ key: String) -> String? { return source[key] as? String }
        func asUInt32(_ key: String) -> UInt32? { return (source[key] as? NSNumber)?.uint32Value }
        func asInt64(_ key: String) -> Int64? { return (source[key] as? NSNumber)?.int64Value }
        func asDouble(_ key: String) -> Double? { return (source[key] as? NSNumber)?.doubleValue }
        func asBool(_ key: String) -> Bool? { return source[key] as? Bool }
        func asData(_ key: String) -> Data? {
            if let d = source[key] as? Data { return d }
            if let s = source[key] as? String {
                if s.hasPrefix("-----BEGIN") {
                    return s.data(using: .utf8)
                }
                if let decoded = Data(base64Encoded: s, options: [.ignoreUnknownCharacters]) {
                    return decoded
                }
                return s.data(using: .utf8)
            }
            return nil
        }

        switch action {
        case "fetch", "history":
            var fetch = LukuIDFetchRequest()
            fetch.query = asString("query") ?? asString("id") ?? asString("device_id") ?? ""
            if let v = asUInt32("offset") { fetch.offset = v }
            if let v = asUInt32("limit") { fetch.limit = v }
            if let v = asBool("fetch_full") { fetch.fetchFull = v }
            if let v = asInt64("starts") { fetch.starts = v }
            if let v = asInt64("ends") { fetch.ends = v }
            if let value = source["window"] {
                if let number = value as? NSNumber, let window = LukuIDFetchWindow(rawValue: number.intValue) {
                    fetch.window = window
                } else if let name = value as? String, let window = fetchWindow(name) {
                    fetch.window = window
                }
            }
            request.fetch = fetch
        case "get":
            var get = LukuIDGetRecordRequest()
            get.id = asString("record_id") ?? asString("id") ?? asString("device_id") ?? ""
            request.get = get
        case "attest":
            var attest = LukuIDAttestRequest()
            attest.parentID = asString("parent_record_id") ?? asString("record_id") ?? asString("id") ?? ""
            if let v = asData("signature") { attest.signature = v }
            if let v = asString("checksum") { attest.checksum = v }
            if let v = asString("mime") { attest.mime = v }
            if let v = asString("type") { attest.type = v }
            if let v = asString("title") { attest.title = v }
            if let v = asDouble("lat") { attest.lat = v }
            if let v = asDouble("lng") { attest.lng = v }
            if let v = asString("content") { attest.content = v }
            if let v = asString("merkle_root") { attest.merkleRoot = v }
            if let v = asString("custody_id") { attest.id = v }
            if let v = asString("event") { attest.event = v }
            if let v = asString("status") { attest.status = v }
            if let v = asString("context_ref") { attest.contextRef = v }
            request.attest = attest
        case "config":
            var config = LukuIDConfigRequest()
            if let v = asString("name") { config.name = v }
            if let v = asString("wifi_ssid") { config.wifiSsid = v }
            if let v = asString("wifi_password") { config.wifiPassword = v }
            if let v = asString("custom_heartbeat_url") { config.customHeartbeatURL = v }
            if let v = asBool("network_participation_enabled") { config.networkParticipationEnabled = v }
            if let v = asUInt32("upload_mode") { config.uploadMode = LukuIDUploadMode(rawValue: Int(v)) ?? .none }
            if let v = asString("upload_destination") { config.uploadDestination = v }
            if let v = asUInt32("upload_auth") { config.uploadAuth = LukuIDUploadAuth(rawValue: Int(v)) ?? .none }
            if let v = asString("upload_token_key") { config.uploadTokenKey = v }
            if let v = asString("upload_token_value") { config.uploadTokenValue = v }
            if let v = asUInt32("upload_token_type") { config.uploadTokenType = LukuIDUploadTokenType(rawValue: Int(v)) ?? .header }
            if let v = asString("upload_topic") { config.uploadTopic = v }
            if let v = asData("upload_certificate_der") { config.uploadCertificateDer = v }
            if let v = asData("upload_ca_der") { config.uploadCaDer = v }
            if let v = asUInt32("upload_frequency") { config.uploadFrequency = v }
            if let v = asBool("auto_update_enabled") { config.autoUpdateEnabled = v }
            if let v = asUInt32("record_interval") { config.recordInterval = v }
            request.config = config
        case "configure":
            var configure = LukuIDSetConfigureRequest()
            if let v = asData("config_der") { configure.configDer = v }
            if let v = asData("signature") { configure.signature = v }
            if let v = asData("certificate_der") { configure.certificateDer = v }
            if let v = asData("intermediate_der") { configure.intermediateDer = v }
            if let v = asInt64("counter") { configure.counter = UInt64(v) }
            request.configure = configure
        case "ota_begin":
            var ota = LukuIDOtaBeginRequest()
            if let v = asUInt32("size") { ota.size = v }
            if let v = asData("public_key") { ota.publicKey = v }
            if let v = asBool("binary_mode") { ota.binaryMode = v }
            if let v = asString("update_uid") { ota.updateUid = v }
            if let v = asString("from_version") { ota.fromVersion = v }
            if let v = asString("target_version") { ota.targetVersion = v }
            if let v = asString("sha256") { ota.sha256 = v }
            if let v = asInt64("counter") { ota.counter = UInt64(v) }
            if let v = asData("certificate_der") { ota.certificateDer = v }
            if let v = asData("intermediate_der") { ota.intermediateDer = v }
            if let v = asData("ota_start_signature") { ota.otaStartSignature = v }
            request.otaBegin = ota
        case "ota_data":
            var ota = LukuIDOtaDataRequest()
            if let v = asData("data") { ota.data = v }
            if let v = asUInt32("offset") { ota.offset = v }
            request.otaData = ota
        case "ota_end":
            var ota = LukuIDOtaEndRequest()
            if let v = asData("signature") { ota.signature = v }
            request.otaDataV2 = ota
        case "set_attestation":
            var sa = LukuIDSetAttestationRequest()
            if let v = asData("dac_der") { sa.dacDer = v }
            if let v = asData("manufacturer_der") { sa.manufacturerDer = v }
            if let v = asData("intermediate_der") { sa.intermediateDer = v }
            if let v = asData("signature") { sa.signature = v }
            if let v = asInt64("counter") { sa.counter = UInt64(v) }
            if let v = asString("nonce") { sa.nonce = v }
            request.setAttestation = sa
        case "set_heartbeat":
            var sh = LukuIDSetHeartbeatRequest()
            if let v = asData("slac_der") { sh.slacDer = v }
            if let v = asData("heartbeat_der") { sh.heartbeatDer = v }
            if let v = asData("signature") { sh.signature = v }
            if let v = asInt64("timestamp") { sh.timestamp = v }
            if let v = asData("intermediate_der") { sh.intermediateDer = v }
            request.setHeartbeat = sh
        case "scan_enable":
            var se = LukuIDScanEnableRequest()
            if let v = asBool("enabled") { se.enabled = v }
            request.scanEnable = se
        case "challenge":
            // Optional host token: becomes the nonce of the next record.
            var ch = LukuIDChallengeRequest()
            if let v = asString("token"), !v.isEmpty { ch.token = v }
            request.challenge = ch
        case "capture":
            // Optional host token: becomes the nonce of the captured record.
            var cp = LukuIDCaptureRequest()
            if let v = asString("token"), !v.isEmpty { cp.token = v }
            request.capture = cp
        case "generate_heartbeat":
            request.generateHeartbeat = LukuIDGenerateHeartbeatRequest()
        case "telemetry":
            request.telemetry = LukuIDTelemetryRequest()
        case "get_certificate":
            var cert = LukuIDGetCertificateRequest()
            cert.name = asString("name") ?? ""
            request.getCertificate = cert
        case "get_chain":
            var chain = LukuIDGetChainRequest()
            chain.ref = asString("ref") ?? ""
            request.getChain = chain
        case "seal_archive":
            var req = LukuIDSealArchiveRequest()
            req.manifestHash = asString("manifest_hash") ?? ""
            if let ts = asInt64("created_at_utc") { req.createdAtUtc = ts }
            request.sealArchive = req
        default:
            break
        }
        
        return frame(try request.serializedData())
    }

    private func mapResponseToDictionary(_ response: LukuIDCommandResponse) -> [String: Any] {
        var dict: [String: Any] = [:]
        dict["action"] = response.action
        dict["status"] = statusName(response.status)
        dict["success"] = response.success
        dict["ok"] = response.success

        // Dedicated key: "id" is already used below for the device's own serial
        // number (statusResponse/deviceInfo payloads), so it can't also carry the
        // request correlation id without colliding.
        if !response.requestID.isEmpty {
            dict["request_id"] = response.requestID
        }
        if response.hasHasMore_p {
            dict["has_more"] = response.hasMore_p
        }
        if response.hasFrameSeq {
            dict["frame_seq"] = Int(response.frameSeq)
        }

        if !response.errorCode.isEmpty {
            dict["error_code"] = response.errorCode
        }
        
        if !response.message.isEmpty {
            dict["message"] = response.message
            dict["error"] = response.message
        }

        if !response.success {
            dict["err"] = [
                "code": response.errorCode.isEmpty ? "DEVICE_ERROR" : response.errorCode,
                "msg": response.message.isEmpty ? "Command failed" : response.message
            ]
        }

        switch response.payload {
        case .deviceInfo(let info):
            dict["handshake"] = info.handshake
            dict["uptime_ms"] = info.uptimeMs
            dict["token"] = info.token
            dict["battery"] = info.battery
            dict["voltage"] = info.voltage
            dict["vbus"] = info.vbus
            dict["counter"] = info.counter
            dict["sync_required"] = info.syncRequired
            dict["name"] = info.name
            dict["id"] = info.id
            dict["product"] = info.product
            dict["model"] = info.model
            dict["firmware"] = info.firmware
            dict["revision"] = info.revision
            dict["pairing"] = info.pairing
            dict["custom_heartbeat_url"] = info.customHeartbeatURL
            dict["network_participation_enabled"] = info.networkParticipationEnabled
            dict["managed_by"] = info.managedBy
            dict["attestation_dac_der"] = info.attestationDacDer
            dict["attestation_manufacturer_der"] = info.attestationManufacturerDer
            dict["attestation_intermediate_der"] = info.attestationIntermediateDer
            dict["attestation_root_fingerprint"] = info.attestationRootFingerprint
            dict["heartbeat_slac_der"] = info.heartbeatSlacDer
            dict["heartbeat_der"] = info.heartbeatDer
            dict["heartbeat_intermediate_der"] = info.heartbeatIntermediateDer
            dict["heartbeat_root_fingerprint"] = info.heartbeatRootFingerprint
            dict["signature"] = info.signature
            dict["key"] = info.key
            dict["alg"] = info.alg
        case .networkConfig(let config):
            dict["wifi_ssid"] = config.wifiSsid
            dict["wifi_password_set"] = config.wifiPasswordSet
            dict["csr"] = config.csr
            dict["upload_mode"] = config.uploadMode.rawValue
            dict["upload_destination"] = config.uploadDestination
            dict["upload_auth"] = config.uploadAuth.rawValue
            dict["upload_token_key"] = config.uploadTokenKey
            dict["upload_token_type"] = config.uploadTokenType.rawValue
            dict["upload_topic"] = config.uploadTopic
            dict["upload_frequency"] = config.uploadFrequency
            dict["auto_update_enabled"] = config.autoUpdateEnabled
            dict["record_interval"] = config.recordInterval
        case .scanRecord(let record):
            dict["scan_record"] = mapScanRecord(record)
        case .envRecord(let record):
            dict["env_record"] = mapEnvRecord(record)
        case .fetchResponse(let fetch):
            dict["data"] = fetch.data.map { mapDataEntry($0) }
        case .fullRecordResponse(let full):
            dict["full_record"] = mapFullRecord(full)
        case .recordBatches(let batches):
            dict["record_batches"] = mapRecordBatches(batches)
        case .heartbeatInit(let heartbeat):
            if !heartbeat.signatureB64.isEmpty { dict["signature"] = heartbeat.signatureB64 }
            if !heartbeat.csrPem.isEmpty { dict["csr"] = heartbeat.csrPem }
            if !heartbeat.attestationB64.isEmpty { dict["attestation"] = heartbeat.attestationB64 }
            dict["counter"] = heartbeat.counter
            dict["last_sync_bucket"] = heartbeat.lastSyncBucket
            dict["latest_timestamp"] = heartbeat.latestTimestamp
            dict["current_timestamp"] = heartbeat.currentTimestamp
            if !heartbeat.lastIntermediateSerial.isEmpty { dict["last_intermediate_serial"] = heartbeat.lastIntermediateSerial }
            if !heartbeat.lastSlacSerial.isEmpty { dict["last_slac_serial"] = heartbeat.lastSlacSerial }
            // The device key's registry name; present when signature signs "{device_id}:{public_key}:{alg}:{counter}:{firmware}".
            if !heartbeat.alg.isEmpty { dict["alg"] = heartbeat.alg }
        case .telemetry(let telemetry):
            dict["data"] = telemetry.rows.map { row in
                row.values.map { mapTelemetryValue($0) }
            }
            if telemetry.hasSignature {
                dict["signature"] = telemetry.signature.base64EncodedString()
            }
            if telemetry.hasCanonicalString {
                dict["canonical_string"] = telemetry.canonicalString
            }
            if telemetry.hasTelemetryChainVersion {
                dict["telemetry_chain_version"] = telemetry.telemetryChainVersion
            }
            if telemetry.hasTelemetryChainTail {
                dict["telemetry_chain_tail"] = telemetry.telemetryChainTail
            }
            if telemetry.hasRowCount {
                dict["row_count"] = telemetry.rowCount
            }
        case .statusResponse(let status):
            dict["id"] = status.id
            dict["name"] = status.name
            dict["public_key"] = status.publicKey
            dict["battery_health"] = status.batteryHealth
            dict["timestamp"] = status.timestamp
            dict["has_attestation"] = status.hasAttestation_p
            dict["has_heartbeat"] = status.hasHeartbeat_p
            dict["needs_sync"] = status.needsSync
            // Absent battery_percent means the device detected no battery.
            dict["battery_percent"] = status.hasBatteryPercent ? (status.batteryPercent as Any) : NSNull()
        case .certificateResponse(let cert):
            if !cert.der.isEmpty { dict["der"] = cert.der }
        case .chainResponse(let chain):
            if !chain.der.isEmpty { dict["der"] = chain.der }
        case .historicalExport(let export):
            dict["historical_export"] = mapHistoricalExportResponse(export)
        case .sealArchive(let seal):
            if !seal.alg.isEmpty { dict["alg"] = seal.alg }
            dict["created_at_utc"] = seal.createdAtUtc
            if !seal.deviceID.isEmpty { dict["device_id"] = seal.deviceID }
            if !seal.publicKey.isEmpty { dict["public_key"] = seal.publicKey.base64EncodedString() }
            if !seal.signature.isEmpty { dict["signature"] = seal.signature.base64EncodedString() }
        case .none:
            break
        }
        
        return dict
    }

    private func mapTelemetryValue(_ v: LukuIDTelemetryValue) -> Any? {
        switch v.kind {
        case .fval(let f): return f
        case .sval(let s): return s
        case .ival(let i): return i
        case .bval(let b): return b
        case .none: return nil
        }
    }

    private static func frame(_ payload: Data) -> Data {
        var data = Data()
        data.append(Data([0x4C, 0x55, 0x4B, 0x55, 0x49, 0x44, 0x01, 0x7E]))
        var length = UInt32(payload.count).littleEndian
        withUnsafeBytes(of: &length) { raw in
            data.append(contentsOf: raw)
        }
        data.append(payload)
        data.append(Data([0x4C, 0x55, 0x4B, 0x55, 0x49, 0x44, 0x01, 0x7E]))
        return data
    }

    private static func fetchWindow(_ value: String) -> LukuIDFetchWindow? {
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "none", "fetch_window_none":
            return LukuIDFetchWindow.none
        case "hourly", "fetch_window_hourly":
            return .hourly
        case "daily", "fetch_window_daily":
            return .daily
        case "weekly", "fetch_window_weekly":
            return .weekly
        case "monthly", "fetch_window_monthly":
            return .monthly
        default:
            return nil
        }
    }

    private func statusName(_ status: LukuIDStatus) -> String {
        switch status {
        case .unknown:
            return "STATUS_UNKNOWN"
        case .ok:
            return "STATUS_OK"
        case .error:
            return "STATUS_ERROR"
        case .ready:
            return "STATUS_READY"
        case .UNRECOGNIZED(let raw):
            return "STATUS_\(raw)"
        }
    }

    private func mapMetricValue(_ metric: LukuIDMetricValue) -> Any? {
        switch metric.kind {
        case .value(let value):
            return value
        case .stats(let stats):
            return [
                "avg": stats.avg,
                "min": stats.min,
                "max": stats.max,
                "variance": stats.variance,
                "count": stats.count
            ]
        default:
            return nil
        }
    }

    private func mapDataEntry(_ entry: LukuIDDataEntry) -> [String: Any] {
        switch entry.minRecord {
        case .scanMin(let scanMin):
            return [
                "view": "animalreader_list",
                "type": "scan_min",
                "record": [
                    "version": scanMin.version,
                    "record_id": scanMin.id,
                    "timestamp_utc": scanMin.timestampUtc,
                    "tag_id": scanMin.tagID
                ]
            ]
        case .environmentMin(let envMin):
            return [
                "view": "environment_list",
                "type": "environment_min",
                "record": [
                    "version": envMin.version,
                    "record_id": envMin.id,
                    "timestamp_utc": envMin.timestampUtc,
                    "lux": mapMetricValue(envMin.lux) as Any,
                    "temp_c": mapMetricValue(envMin.tempC) as Any,
                    "humidity_pct": mapMetricValue(envMin.humidityPct) as Any,
                    "voc_raw": mapMetricValue(envMin.vocRaw) as Any,
                    "voc_index": mapMetricValue(envMin.vocIndex) as Any,
                    "tamper": envMin.tamper,
                    "wake_event": envMin.wakeEvent,
                    "vbus_present": envMin.vbusPresent
                ]
            ]
        default:
            return ["type": "unknown"]
        }
    }

    private func mapRecordBatches(_ recordBatches: LukuIDRecordBatches) -> [String: Any] {
        return [
            "batches": recordBatches.batches.map { mapRecordBatch($0) }
        ]
    }

    private func mapRecordBatch(_ batch: LukuIDRecordBatch) -> [String: Any] {
        var dict: [String: Any] = [:]
        dict["attestation_dac_der"] = batch.attestationDacDer
        dict["attestation_manufacturer_der"] = batch.attestationManufacturerDer
        dict["attestation_intermediate_der"] = batch.attestationIntermediateDer
        dict["heartbeat_slac_der"] = batch.heartbeatSlacDer
        dict["heartbeat_der"] = batch.heartbeatDer
        dict["heartbeat_intermediate_der"] = batch.heartbeatIntermediateDer
        if batch.hasDevice {
            dict["device"] = mapDeviceInfo(batch.device)
        }
        dict["environment_records"] = batch.environmentRecords.map { mapEnvRecord($0) }
        dict["scan_records"] = batch.scanRecords.map { mapScanRecord($0) }
        if !batch.attachmentRecords.isEmpty {
            dict["attachment_records"] = batch.attachmentRecords.map { mapAttachmentRecord($0) }
        }
        if !batch.attestationRootFingerprint.isEmpty {
            dict["attestation_root_fingerprint"] = batch.attestationRootFingerprint
        }
        if !batch.heartbeatRootFingerprint.isEmpty {
            dict["heartbeat_root_fingerprint"] = batch.heartbeatRootFingerprint
        }
        return dict
    }

    private func mapAttachmentRecord(_ record: LukuIDAttachmentRecord) -> [String: Any] {
        var dict: [String: Any] = [
            "version": record.version,
            "id": record.id,
            "parent_record_id": record.parentID,
            "signature": record.signature,
            "parent_signature": record.parentSignature,
            "checksum": record.checksum,
            "timestamp_utc": record.timestampUtc,
            "mime": record.mime,
            "type": record.type,
            "title": record.title,
            "lat": record.lat,
            "lng": record.lng,
            "content": record.content,
            "merkle_root": record.merkleRoot,
            "alg": record.alg,
            "canonical_string": record.canonicalString
        ]
        if !record.firmware.isEmpty { dict["firmware"] = record.firmware }
        if record.hasExternalIdentity {
            dict["external_identity"] = mapExternalIdentity(record.externalIdentity)
        }
        // Custody-kind attachment records carry their event/status/context fields nested
        // under "payload", matching the JS/Rust SDK decoders' shape for this record type.
        if record.type == "custody" {
            dict["payload"] = [
                "event": record.event,
                "status": record.status,
                "context_ref": record.contextRef
            ]
        }
        return dict
    }

    private func mapHistoricalExportResponse(_ response: LukuIDHistoricalExportResponse) -> [String: Any] {
        return [
            "entries": response.entries.map { mapHistoricalExportEntry($0) },
            "has_more": response.hasMore_p
        ]
    }

    private func mapHistoricalExportEntry(_ entry: LukuIDHistoricalExportEntry) -> [String: Any] {
        var dict: [String: Any] = [
            "device_id": entry.deviceID,
            "public_key": entry.publicKey,
            "attestation_dac_ref": entry.attestationDacRef,
            "attestation_manufacturer_ref": entry.attestationManufacturerRef,
            "attestation_intermediate_ref": entry.attestationIntermediateRef,
            "heartbeat_slac_ref": entry.heartbeatSlacRef,
            "heartbeat_ref": entry.heartbeatRef,
            "heartbeat_intermediate_ref": entry.heartbeatIntermediateRef,
            "attestation_root_fingerprint": entry.attestationRootFingerprint,
            "heartbeat_root_fingerprint": entry.heartbeatRootFingerprint
        ]
        switch entry.record {
        case .env(let env):
            var record = mapEnvRecord(env)
            record["type"] = "environment"
            dict["record"] = record
        case .scan(let scan):
            var record = mapScanRecord(scan)
            record["type"] = "scan"
            dict["record"] = record
        default:
            break
        }
        return dict
    }

    private func mapFullRecord(_ full: LukuIDFullRecordResponse) -> [String: Any] {
        var dict: [String: Any] = ["record_id": full.id]
        switch full.fullRecord {
        case .scanFull(let scan):
            dict["view"] = "animalreader_detail"
            dict["scan_record"] = mapScanRecord(scan)
        case .environmentFull(let env):
            dict["view"] = "environment_detail"
            dict["env_record"] = mapEnvRecord(env)
        default:
            dict["view"] = "unknown"
        }
        return dict
    }

    private func mapScanRecord(_ record: LukuIDScanRecord) -> [String: Any] {
        var dict: [String: Any] = [:]
        dict["version"] = record.version
        dict["scan_id"] = record.id
        dict["signature"] = record.signature
        dict["previous_signature"] = record.previousSignature
        dict["canonical_string"] = record.canonicalString
        dict["alg"] = record.alg
        dict["payload"] = mapScanPayload(record.payload)
        dict["device"] = mapDeviceInfo(record.device)
        dict["manufacturer"] = mapManufacturerInfo(record.manufacturer)
        dict["attachments"] = record.attachments.map { mapAttachment($0) }
        dict["identity"] = mapIdentity(record.identity)
        return dict
    }

    private func mapScanPayload(_ payload: LukuIDScanPayload) -> [String: Any] {
        var dict: [String: Any] = [:]
        dict["ctr"] = payload.ctr
        dict["timestamp_utc"] = payload.timestampUtc
        dict["uptime_us"] = payload.uptimeUs
        dict["temperature_c"] = payload.temperatureC
        dict["nonce"] = payload.nonce
        dict["firmware"] = payload.firmware
        dict["tmp"] = payload.tmp
        dict["hum"] = payload.hum
        dict["rssi"] = payload.rssi
        dict["jit"] = payload.jit
        dict["lat"] = payload.lat
        dict["dur"] = payload.dur
        dict["v_sag"] = payload.vSag
        dict["v_avg"] = payload.vAvg
        dict["p_cnt"] = payload.pCnt
        dict["avg_dur"] = payload.avgDur
        dict["sc_sync"] = payload.scSync
        dict["up_time_m"] = payload.upTimeM
        dict["v_drop"] = payload.vDrop
        dict["rssi_std"] = payload.rssiStd
        dict["vbus"] = payload.vbus
        dict["clk_var"] = payload.clkVar
        dict["drift"] = payload.drift
        dict["hdx_histo_csv"] = payload.hdxHistoCsv
        dict["metrics_keys"] = payload.metricsKeys
        dict["scan_version"] = payload.scanVersion
        // LUKU.md "scan" record, profile "animal" (fields 2, 31, 36-38). The transponder ID
        // is `tag_id`, signed in the canonical string; no unsigned `id` copy.
        dict["tag_id"] = payload.id
        if !payload.genesisHash.isEmpty { dict["genesis_hash"] = payload.genesisHash }
        if !payload.profile.isEmpty { dict["profile"] = payload.profile }
        if !payload.protocol_p.isEmpty { dict["protocol"] = payload.protocol_p }
        if let metrics = LukuCodec.scanMetricsFromCsv(payload.metricsCsv) { dict["metrics"] = metrics }
        return dict
    }

    /// The device signs `metrics` as comma-separated 2-decimal values and sends that text
    /// (`metrics_csv`); LUKU.md carries it as a numeric array. Each value has at most two
    /// decimals, so formatting it again with two decimals gives back the signed text.
    /// Returns nil when the field is absent or any element is not a plain number.
    static func scanMetricsFromCsv(_ csv: String) -> [Double]? {
        if csv.isEmpty { return nil }
        var values: [Double] = []
        for part in csv.split(separator: ",", omittingEmptySubsequences: false) {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            guard trimmed.range(of: "^-?[0-9]+(\\.[0-9]+)?$", options: .regularExpression) != nil,
                  let value = Double(trimmed), value.isFinite else { return nil }
            values.append(value)
        }
        return values
    }

    private func mapDeviceInfo(_ info: LukuIDDeviceInfo) -> [String: Any] {
        return [
            "device_id": info.deviceID,
            "public_key": info.publicKey
        ]
    }

    private func mapManufacturerInfo(_ info: LukuIDManufacturerInfo) -> [String: Any] {
        return [
            "signature": info.signature,
            "public_key": info.publicKey
        ]
    }

    private func mapAttachment(_ attachment: LukuIDAttachment) -> [String: Any] {
        var dict: [String: Any] = [
            "signature": attachment.signature,
            "checksum": attachment.checksum,
            "timestamp_utc": attachment.timestampUtc,
            "mime": attachment.mime
        ]
        if attachment.hasExternalIdentity {
            dict["external_identity"] = mapExternalIdentity(attachment.externalIdentity)
        }
        return dict
    }

    private func mapExternalIdentity(_ identity: LukuIDExternalIdentity) -> [String: Any] {
        return [
            "endorser_id": identity.endorserID,
            "root_fingerprint": identity.rootFingerprint,
            "cert_chain_der": identity.certChainDer,
            "signature": identity.signature
        ]
    }

    private func mapIdentity(_ identity: LukuIDIdentity) -> [String: Any] {
        return [
            "identity_version": identity.identityVersion,
            "dac_serial": identity.dacSerial,
            "slac_serial": identity.slacSerial,
            "last_sync_utc": identity.lastSyncUtc,
            "dac_der": identity.dacDer,
            "attestation_manufacturer_der": identity.attestationManufacturerDer,
            "attestation_intermediate_der": identity.attestationIntermediateDer,
            "attestation_root_fingerprint": identity.attestationRootFingerprint,
            "heartbeat_der": identity.heartbeatDer,
            "heartbeat_intermediate_der": identity.heartbeatIntermediateDer,
            "heartbeat_root_fingerprint": identity.heartbeatRootFingerprint,
            "alg": identity.alg,
            "slac_der": identity.slacDer
        ]
    }

    private func mapEnvRecord(_ record: LukuIDEnvironmentRecord) -> [String: Any] {
        var dict: [String: Any] = [:]
        dict["version"] = record.version
        dict["event_id"] = record.id
        dict["signature"] = record.signature
        dict["previous_signature"] = record.previousSignature
        dict["canonical_string"] = record.canonicalString
        dict["alg"] = record.alg
        dict["payload"] = mapEnvPayload(record.payload)
        dict["device"] = mapDeviceInfo(record.device)
        dict["attachments"] = record.attachments.map { mapAttachment($0) }
        dict["identity"] = mapIdentity(record.identity)
        return dict
    }

    private func mapEnvPayload(_ payload: LukuIDEnvironmentPayload) -> [String: Any] {
        var dict: [String: Any] = [:]
        dict["ctr"] = payload.ctr
        dict["timestamp_utc"] = payload.timestampUtc
        dict["uptime_us"] = payload.uptimeUs
        dict["nonce"] = payload.nonce
        dict["firmware"] = payload.firmware
        dict["lux"] = payload.lux
        dict["temp_c"] = payload.tempC
        dict["humidity_pct"] = payload.humidityPct
        dict["pressure_hpa"] = payload.pressureHpa
        dict["voc_raw"] = payload.vocRaw
        dict["voc_index"] = payload.vocIndex
        dict["tamper"] = payload.tamper
        dict["wake_event"] = payload.wakeEvent
        dict["vbus_present"] = payload.vbusPresent
        dict["battery_percent"] = payload.batteryPercent
        dict["vbus"] = payload.vbus
        dict["clk_var"] = payload.clkVar
        dict["drift"] = payload.drift
        if payload.hasAccelG {
            dict["accel_g"] = [
                "x": payload.accelG.x,
                "y": payload.accelG.y,
                "z": payload.accelG.z
            ]
        }
        if payload.hasInitialTempC {
            dict["initial_temp_c"] = payload.initialTempC
        }
        if payload.hasGpsLat { dict["gps_lat"] = payload.gpsLat }
        if payload.hasGpsLng { dict["gps_lng"] = payload.gpsLng }
        if payload.hasGpsAccuracyM { dict["gps_accuracy_m"] = payload.gpsAccuracyM }
        if payload.hasGpsAltitudeM { dict["gps_altitude_m"] = payload.gpsAltitudeM }
        if payload.hasGpsSpeedMps { dict["gps_speed_mps"] = payload.gpsSpeedMps }
        if payload.hasGpsHeadingDeg { dict["gps_heading_deg"] = payload.gpsHeadingDeg }
        if payload.hasGpsSatellites { dict["gps_satellites"] = payload.gpsSatellites }
        if payload.hasGpsFixQuality { dict["gps_fix_quality"] = payload.gpsFixQuality }
        if payload.hasMobileNetwork { dict["mobile_network"] = payload.mobileNetwork }
        if payload.hasMobileRadio { dict["mobile_radio"] = payload.mobileRadio }
        if payload.hasMobileOperator { dict["mobile_operator"] = payload.mobileOperator }
        if payload.hasMobileMcc { dict["mobile_mcc"] = payload.mobileMcc }
        if payload.hasMobileMnc { dict["mobile_mnc"] = payload.mobileMnc }
        if payload.hasMobileLac { dict["mobile_lac"] = payload.mobileLac }
        if payload.hasMobileCellID { dict["mobile_cell_id"] = payload.mobileCellID }
        if payload.hasMobileRssiDbm { dict["mobile_rssi_dbm"] = payload.mobileRssiDbm }
        if payload.hasMobileRsrpDbm { dict["mobile_rsrp_dbm"] = payload.mobileRsrpDbm }
        if payload.hasMobileRsrqDb { dict["mobile_rsrq_db"] = payload.mobileRsrqDb }
        if payload.hasMobileSinrDb { dict["mobile_sinr_db"] = payload.mobileSinrDb }
        if payload.hasMobileRoaming { dict["mobile_roaming"] = payload.mobileRoaming }
        return dict
    }
}
