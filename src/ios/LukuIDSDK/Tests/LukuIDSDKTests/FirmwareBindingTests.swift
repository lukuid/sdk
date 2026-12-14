// SPDX-License-Identifier: Apache-2.0
import XCTest
@testable import LukuIDSDK

/// Every device-signed record binds the firmware that signed it (dotluku "Firmware Binding").
/// The committed test-PKI samples are legacy Ed25519 exports and are now rejected
/// (RECORD_ALG_UNSUPPORTED), so the binding rules run against freshly signed ML-DSA-65 records.
final class FirmwareBindingTests: XCTestCase {
    private let samples = ["firmware-bound-environment.luku", "firmware-bound-reader.luku"]
    /// Index of `firmware` in each type's canonical string, and whether it lives in `payload`
    /// (version 1.1 records: `alg` follows `public_key`, Algorithm Binding).
    private let slot: [String: (index: Int, inPayload: Bool)] = [
        "scan": (10, true),
        "environment": (8, true),
        "attachment": (8, false),
        "custody": (8, false),
        "location": (7, false),
    ]

    private func sampleURL(_ name: String) throws -> URL {
        var current = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while true {
            let candidate = current.appendingPathComponent("samples/dotluku/test/1.1.0/\(name)")
            if FileManager.default.fileExists(atPath: candidate.path) { return candidate }
            let parent = current.deletingLastPathComponent()
            if parent == current { throw XCTSkip("missing sample \(name)") }
            current = parent
        }
    }

    private let options = LukuVerifyOptions(allowUntrustedRoots: true, skipCertificateTemporalChecks: true, trustProfile: "dev")
    private let attachmentBytes = Data("firmware-binding".utf8)
    private var checksum: String { sha256Hex(attachmentBytes) }

    @discardableResult
    private func sign(_ key: TestMLDSAKey, _ record: inout [String: Any]) -> String {
        // Version 1.1 records sign their alg (Algorithm Binding).
        record["version"] = "1.1"
        record["alg"] = "ML-DSA-65"
        let canonical = LukuFile.recomputeSignedCanonicalString(record, deviceID: "FW-TEST", publicKey: key.publicKeyBase64)!
        let signature = key.sign(canonical)
        record["canonical_string"] = canonical
        record["signature"] = signature
        return signature
    }

    /// scan, attachment, custody, environment, location: all firmware-bound and ML-DSA-65 signed.
    private func build(withFirmware: Bool = true) throws -> Data {
        let key = TestMLDSAKey()
        let pk = key.publicKeyBase64
        func base(_ type: String) -> [String: Any] { ["type": type, "vendor": "LUKUID", "device_id": "FW-TEST", "public_key": pk] }
        var scanPayload: [String: Any] = ["ctr": 1, "timestamp_utc": 1000, "uptime_us": 5, "profile": "animal", "protocol": "FDX-B", "scan_version": "1.0", "tag_id": "999"]
        if withFirmware { scanPayload["firmware"] = "v1.0.0" }
        var scan = base("scan").merging(["id": "SCAN-1", "previous_signature": TestMLDSA.genesis(pk), "payload": scanPayload]) { $1 }
        let scanLink = TestMLDSA.link(sign(key, &scan))
        var attachment = base("attachment").merging(["id": "ATT-1", "parent_id": "SCAN-1", "parent_signature": scanLink, "timestamp_utc": 1001,
                                                     "checksum": checksum, "mime": "text/plain", "title": "Note"]) { $1 }
        var custody = base("custody").merging(["id": "CUS-1", "parent_id": "SCAN-1", "parent_signature": scanLink, "timestamp_utc": 1002,
                                               "payload": ["event": "handoff", "status": "received", "context_ref": "ref-1"]]) { $1 }
        var envPayload: [String: Any] = ["ctr": 2, "timestamp_utc": 1003, "uptime_us": 6, "temp_c": 20.0]
        if withFirmware { envPayload["firmware"] = "v1.0.0" }
        var environment = base("environment").merging(["id": "ENV-1", "previous_signature": scanLink, "payload": envPayload]) { $1 }
        var location = base("location").merging(["parent_id": "SCAN-1", "parent_signature": scanLink, "timestamp_utc": 1004, "lat": 60.1699, "lng": 24.9384]) { $1 }
        if withFirmware {
            attachment["firmware"] = "v1.0.0"; custody["firmware"] = "v1.0.0"; location["firmware"] = "v1.0.0"
        }
        sign(key, &attachment); sign(key, &custody); sign(key, &environment); sign(key, &location)
        let block = try LukuFile.buildBlockFromRecords(blockID: 0, timestampUTC: 1005, previousBlockHash: nil,
                                                       defaultDevice: LukuDeviceIdentity(deviceID: "FW-TEST", publicKey: pk, vendor: "LUKUID"),
                                                       batch: [scan, attachment, custody, environment, location], commonCerts: nil)
        return try LukuFile.exportBlocksWithManifest(blocks: [block], attachments: [checksum: attachmentBytes], description: "firmware binding",
                                                     manifestExtra: [:], signer: TestMLDSAKey().signer()).saveToData()
    }

    private lazy var bound: Data = try! build()

    private func open() throws -> LukuArchive { try LukuFile.open(data: bound) }

    private func criticalCodes(_ archive: LukuArchive) -> [String] {
        archive.verify(options: options).filter { $0.criticality == .critical }.map { $0.code }
    }

    private func firmware(_ record: [String: Any]) -> String? {
        let type = record["type"] as? String ?? ""
        let source = slot[type]?.inPayload == true ? record["payload"] as? [String: Any] ?? [:] : record
        return source["firmware"] as? String
    }

    private func setFirmware(_ record: inout [String: Any], _ value: String?) {
        let type = record["type"] as? String ?? ""
        if slot[type]?.inPayload == true {
            var payload = record["payload"] as? [String: Any] ?? [:]
            payload["firmware"] = value
            record["payload"] = payload
        } else {
            record["firmware"] = value
        }
    }

    private func setSlot(_ record: inout [String: Any], _ value: String?) {
        var parts = (record["canonical_string"] as? String ?? "").components(separatedBy: ":")
        let index = slot[record["type"] as? String ?? ""]!.index
        if let value { parts[index] = value } else { parts.remove(at: index) }
        record["canonical_string"] = parts.joined(separator: ":")
    }

    private func tampered(_ index: Int, _ edit: (inout [String: Any]) -> Void) throws -> [String] {
        let archive = try open()
        var record = archive.blocks[0].batch[index]
        edit(&record)
        archive.blocks[0].batch[index] = record
        return criticalCodes(archive)
    }

    func testLegacySampleArchivesAreRejected() throws {
        for name in samples {
            let issues = try LukuFile.open(data: Data(contentsOf: sampleURL(name)))
                .verify(options: LukuVerifyOptions(allowUntrustedRoots: false, skipCertificateTemporalChecks: true, trustProfile: "test"))
            XCTAssertTrue(issues.contains { $0.code == "RECORD_ALG_UNSUPPORTED" && $0.criticality == .critical }, name)
        }
    }

    func testFirmwareBoundSamplesVerify() throws {
        XCTAssertEqual(criticalCodes(try open()), [])
    }

    func testEveryRecordSignsItsFirmwareInThePrefix() throws {
        var seen: [String] = []
        for record in try open().blocks[0].batch {
            let type = record["type"] as? String ?? ""
            XCTAssertEqual(firmware(record), "v1.0.0", type)
            let parts = (record["canonical_string"] as? String ?? "").components(separatedBy: ":")
            XCTAssertEqual(parts[slot[type]!.index], "v1.0.0", type)
            seen.append(type)
        }
        XCTAssertEqual(seen.sorted(), ["attachment", "custody", "environment", "location", "scan"])
    }

    func testChangedOrRemovedFirmwareFieldIsACanonicalMismatch() throws {
        for index in 0..<5 {
            var codes = try tampered(index) { setFirmware(&$0, "v9.9.9") }
            XCTAssertTrue(codes.contains("RECORD_CANONICAL_MISMATCH"), "[\(index)] \(codes)")
            XCTAssertFalse(codes.contains("RECORD_SIGNATURE_INVALID"), "[\(index)] \(codes)")
            codes = try tampered(index) { setFirmware(&$0, nil) }
            XCTAssertTrue(codes.contains("RECORD_CANONICAL_MISMATCH"), "[\(index)] removed \(codes)")
        }
    }

    func testFirmwareChangedInTheSignedStringFailsTheSignature() throws {
        for index in 0..<5 {
            let codes = try tampered(index) { setFirmware(&$0, "v9.9.9"); setSlot(&$0, "v9.9.9") }
            XCTAssertTrue(codes.contains("RECORD_SIGNATURE_INVALID"), "[\(index)] \(codes)")
            XCTAssertFalse(codes.contains("RECORD_CANONICAL_MISMATCH"), "[\(index)] \(codes)")
        }
    }

    func testFirmwareBoundRecordCannotPassAsOneFromBeforeTheRule() throws {
        for index in 0..<5 {
            if try open().blocks[0].batch[index]["type"] as? String == "scan" { continue } // scan has always had the slot
            let codes = try tampered(index) { setFirmware(&$0, nil); setSlot(&$0, nil) }
            XCTAssertTrue(codes.contains("RECORD_SIGNATURE_INVALID"), "[\(index)] \(codes)")
            XCTAssertFalse(codes.contains("RECORD_CANONICAL_MISMATCH"), "[\(index)] \(codes)")
        }
    }

    func testRecordsFromBeforeFirmwareBindingVerifyWithAWarning() throws {
        let issues = try LukuFile.open(data: build(withFirmware: false)).verify(options: options)
        XCTAssertFalse(issues.contains { $0.criticality == .critical }, "\(issues)")
        let warned = issues.filter { $0.code == "RECORD_FIRMWARE_MISSING" }
        XCTAssertFalse(warned.isEmpty)
        XCTAssertTrue(warned.allSatisfy { $0.criticality == .warning })
        XCTAssertFalse(try open().verify(options: options).contains { $0.code == "RECORD_FIRMWARE_MISSING" })
    }
}
