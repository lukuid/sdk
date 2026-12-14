// SPDX-License-Identifier: Apache-2.0
// dotluku 1.2.0 "Algorithm Binding": every device-signed record of version 1.1 or later signs its
// `alg` right after the public key, collector attestations of such records end with their alg, and
// device protocol proofs sign the alg the device reports. Legacy forms (no alg) are accepted only
// for ML-DSA-65.
import Foundation
import Security
import XCTest
@testable import LukuIDSDK

final class AlgorithmBindingTests: XCTestCase {
    private struct Device {
        let alg: SignatureAlgorithm
        let pair: SignatureKeyPair
        var publicKey: String { pair.publicKey.base64EncodedString() }
        var deviceID: String { pair.publicKey.prefix(4).map { String(format: "%02X", $0) }.joined() }

        init(_ name: String) throws {
            alg = try XCTUnwrap(SignatureAlgorithms.named(name))
            pair = try alg.generateKeyPair()
        }

        func sign(_ message: String) throws -> String {
            try alg.sign(secretKey: pair.secretKey, message: Data(message.utf8)).base64EncodedString()
        }
    }

    private let options = LukuVerifyOptions(allowUntrustedRoots: true, skipCertificateTemporalChecks: true, trustProfile: "dev")
    private let responseBytes = Data("{\"status\":\"verified\"}".utf8)

    /// Sets `version` and `alg`, then signs the canonical string recomputed from the record's own fields.
    @discardableResult
    private func sign(_ device: Device, _ record: inout [String: Any], version: String?) throws -> String {
        if let version { record["version"] = version } else { record.removeValue(forKey: "version") }
        record["alg"] = device.alg.name
        let canonical = try XCTUnwrap(LukuFile.recomputeSignedCanonicalString(record, deviceID: device.deviceID, publicKey: device.publicKey))
        let signature = try device.sign(canonical)
        record["canonical_string"] = canonical
        record["signature"] = signature
        return signature
    }

    /// One record of every device-signed type plus a collector-attested verification record.
    private func records(_ device: Device, version: String?) throws -> [[String: Any]] {
        let pk = device.publicKey
        func base(_ type: String) -> [String: Any] { ["type": type, "vendor": "LUKUID", "device_id": device.deviceID, "public_key": pk] }
        let genesis = try XCTUnwrap(SignatureAlgorithms.genesisLink(pk))
        var scan = base("scan").merging(["id": "SCAN-1", "previous_signature": genesis, "payload": [
            "ctr": 1, "timestamp_utc": 1000, "uptime_us": 5, "profile": "animal", "firmware": "v1.0.0", "genesis_hash": genesis,
            "protocol": "FDX-B", "scan_version": "1.0", "tag_id": "999000000000001", "temperature_c": 38.5
        ] as [String: Any]]) { $1 }
        let scanLink = try XCTUnwrap(SignatureAlgorithms.digestLink(try sign(device, &scan, version: version)))
        var environment = base("environment").merging(["id": "ENV-1", "previous_signature": scanLink, "payload": [
            "ctr": 2, "timestamp_utc": 1001, "uptime_us": 6, "firmware": "v1.0.0", "temp_c": 20.0
        ] as [String: Any]]) { $1 }
        let environmentLink = try XCTUnwrap(SignatureAlgorithms.digestLink(try sign(device, &environment, version: version)))
        var biometric = base("biometric").merging(["id": "BIO-1", "previous_signature": environmentLink, "payload": [
            "ctr": 3, "timestamp_utc": 1002, "uptime_us": 7, "firmware": "v1.0.0", "checks": ["liveness_check"], "confidence": 0.98,
            "match": true, "metrics": [1.0, 2.5], "modality": "fingerprint", "template_id_hash": "abc123"
        ] as [String: Any]]) { $1 }
        try sign(device, &biometric, version: version)
        var attachment = base("attachment").merging(["id": "ATT-1", "parent_id": "SCAN-1", "parent_signature": scanLink, "timestamp_utc": 1003,
                                                     "firmware": "v1.0.0", "checksum": sha256Hex(responseBytes), "mime": "application/json", "title": "Note"] as [String: Any]) { $1 }
        try sign(device, &attachment, version: version)
        var location = base("location").merging(["parent_id": "SCAN-1", "parent_signature": scanLink, "timestamp_utc": 1004, "firmware": "v1.0.0",
                                                  "lat": 60.1699, "lng": 24.9384] as [String: Any]) { $1 }
        try sign(device, &location, version: version)
        var custody = base("custody").merging(["id": "CUS-1", "parent_id": "SCAN-1", "parent_signature": scanLink, "timestamp_utc": 1005, "firmware": "v1.0.0",
                                               "payload": ["event": "handoff", "status": "received", "context_ref": "ref-1"]] as [String: Any]) { $1 }
        try sign(device, &custody, version: version)
        return [scan, environment, biometric, attachment, location, custody, try verification(device, parentSignature: scanLink, version: version)]
    }

    private func verification(_ device: Device, parentSignature: String, version: String?) throws -> [String: Any] {
        var record: [String: Any] = [
            "type": "verification", "id": "VER-1", "parent_id": "SCAN-1", "parent_signature": parentSignature,
            "scheme": "registry", "provider": "example", "checked_at_utc": 1006, "status": "verified", "result_code": "OK",
            "subject": ["type": "animal", "identifier": "999000000000001"],
            "response": ["checksum": sha256Hex(responseBytes), "size_bytes": responseBytes.count, "mime": "application/json", "format": "json"] as [String: Any]
        ]
        if let version { record["version"] = version }
        var collector: [String: Any] = ["device_id": device.deviceID, "alg": device.alg.name, "attested_at_utc": 1007]
        record["collector_attestation"] = collector
        let canonical = try XCTUnwrap(LukuFile.recomputeSignedCanonicalString(record, deviceID: device.deviceID, publicKey: device.publicKey))
        let signature = try device.sign(canonical)
        collector["signature"] = signature
        record["collector_attestation"] = collector
        record["canonical_string"] = canonical
        record["signature"] = signature
        record["alg"] = device.alg.name
        return record
    }

    private func makeArchive(_ device: Device, _ batch: [[String: Any]]) throws -> LukuArchive {
        let block = try LukuFile.buildBlockFromRecords(blockID: 0, timestampUTC: 1010, previousBlockHash: nil,
                                                       defaultDevice: LukuDeviceIdentity(deviceID: device.deviceID, publicKey: device.publicKey, vendor: "LUKUID"),
                                                       batch: batch, commonCerts: nil)
        let exported = try LukuFile.exportBlocksWithManifest(blocks: [block], attachments: [sha256Hex(responseBytes): responseBytes],
                                                             description: "algorithm binding", manifestExtra: [:], signer: LukuSigner.generate())
        return try LukuFile.open(data: exported.saveToData())
    }

    private func critical(_ archive: LukuArchive) -> [String] {
        archive.verify(options: options).filter { $0.criticality == .critical }.map(\.code)
    }

    private func issues(_ archive: LukuArchive) -> String {
        archive.verify(options: options).map { "\($0.code): \($0.message)" }.joined(separator: "\n")
    }

    // MARK: - Record version rule

    func testRecordVersionBindsAlgorithmFromMajorMinor() {
        for version in ["1.1", "1.1.0", "1.2", "1.10", "2.0", "2.0.0"] {
            XCTAssertTrue(SignatureAlgorithms.recordVersionBindsAlgorithm(version), version)
        }
        let legacy: [Any?] = [nil, "", "1.0", "1.0.0", "0.9", "1", "1.1.0.0", "1.a", " 1.1", "1.1 ", "1..1", "v1.1", NSNumber(value: 1.1), NSNull()]
        for version in legacy {
            XCTAssertFalse(SignatureAlgorithms.recordVersionBindsAlgorithm(version), "\(String(describing: version))")
        }
    }

    // MARK: - Records

    func testNewFormRecordsOfEveryTypeVerifyAndSignTheirAlg() throws {
        for name in ["ML-DSA-65", "ML-DSA-87"] {
            let device = try Device(name)
            let archive = try makeArchive(device, try records(device, version: "1.1"))
            XCTAssertEqual(critical(archive), [], "\(name)\n\(issues(archive))")
            for record in archive.blocks[0].batch {
                let type = record["type"] as? String ?? ""
                let canonical = record["canonical_string"] as? String ?? ""
                if type == "verification" {
                    XCTAssertTrue(canonical.hasSuffix(":\(device.deviceID):\(name)"), "\(name) \(type)")
                } else {
                    XCTAssertTrue(canonical.contains("\(device.deviceID):\(device.publicKey):\(name):\(type):"), "\(name) \(type)")
                }
            }
        }
        // "M.m.p" is accepted as well as "M.m".
        let device = try Device("ML-DSA-87")
        XCTAssertEqual(critical(try makeArchive(device, try records(device, version: "1.1.0"))), [])
    }

    func testChangingTheAlgOfANewFormRecordIsACanonicalMismatch() throws {
        for (name, other) in [("ML-DSA-65", "ML-DSA-87"), ("ML-DSA-87", "ML-DSA-65"), ("ML-DSA-87", "ML-DSA-44")] {
            let device = try Device(name)
            for index in 0..<6 {
                let archive = try makeArchive(device, try records(device, version: "1.1"))
                archive.blocks[0].batch[index]["alg"] = other
                let codes = critical(archive)
                XCTAssertTrue(codes.contains("RECORD_CANONICAL_MISMATCH"), "\(name)->\(other) [\(index)] \(codes)")
            }
        }
    }

    func testFlippingTheVersionOfANewFormRecordIsACanonicalMismatch() throws {
        for name in ["ML-DSA-65", "ML-DSA-87"] {
            let device = try Device(name)
            for version in ["1.0", "1.0.0"] {
                for index in 0..<6 {
                    let archive = try makeArchive(device, try records(device, version: "1.1"))
                    archive.blocks[0].batch[index]["version"] = version
                    let codes = critical(archive)
                    XCTAssertTrue(codes.contains("RECORD_CANONICAL_MISMATCH"), "\(name) \(version) [\(index)] \(codes)")
                }
            }
            let archive = try makeArchive(device, try records(device, version: "1.1"))
            archive.blocks[0].batch[0].removeValue(forKey: "version")
            XCTAssertTrue(critical(archive).contains("RECORD_CANONICAL_MISMATCH"), name)
        }
    }

    func testLegacyFormRecordsVerifyOnlyForML_DSA_65() throws {
        let device65 = try Device("ML-DSA-65")
        for version in ["1.0", "1.0.0", nil] as [String?] {
            let archive = try makeArchive(device65, try records(device65, version: version))
            XCTAssertEqual(critical(archive), [], "\(String(describing: version))\n\(issues(archive))")
            let canonical = archive.blocks[0].batch[0]["canonical_string"] as? String ?? ""
            XCTAssertTrue(canonical.hasPrefix("\(device65.deviceID):\(device65.publicKey):scan:"))
        }

        let device87 = try Device("ML-DSA-87")
        for version in ["1.0", "1.0.0", nil] as [String?] {
            let archive = try makeArchive(device87, try records(device87, version: version))
            let all = archive.verify(options: options)
            for type in ["scan", "environment", "biometric", "attachment", "location", "custody"] {
                XCTAssertTrue(all.contains { $0.code == "RECORD_ALG_UNSUPPORTED" && $0.criticality == .critical && $0.message.contains("Record type \(type) ") },
                              "\(String(describing: version)) \(type)")
            }
            // The signature of a legacy ML-DSA-87 record is never checked, so it is not reported invalid.
            XCTAssertFalse(all.contains { $0.code == "RECORD_SIGNATURE_INVALID" })
        }
    }

    // MARK: - Collector attestation

    func testCollectorAttestationNewFormVerifiesAndLegacyFormIsML_DSA_65Only() throws {
        for name in ["ML-DSA-65", "ML-DSA-87"] {
            let device = try Device(name)
            let link = try XCTUnwrap(SignatureAlgorithms.digestLink(try device.sign("parent")))
            // Scan stays a valid parent; only the verification record changes form.
            let all = try records(device, version: "1.1")
            var batch = Array(all.prefix(1))
            batch.append(try verification(device, parentSignature: link, version: "1.1"))
            let current = try makeArchive(device, batch)
            XCTAssertEqual(critical(current), [], "\(name)\n\(issues(current))")
            let parsed = try LukuFile.parse(data: try current.saveToData(), options: options)
            XCTAssertEqual(parsed.items.last?.verification?.collectorAttestationVerified, true, name)

            // Relabelling the collector alg of a new-form record breaks the signed payload.
            let relabelled = try makeArchive(device, batch)
            var record = relabelled.blocks[0].batch[1]
            var collector = try XCTUnwrap(record["collector_attestation"] as? [String: Any])
            collector["alg"] = name == "ML-DSA-65" ? "ML-DSA-87" : "ML-DSA-65"
            record["collector_attestation"] = collector
            record["alg"] = collector["alg"]
            relabelled.blocks[0].batch[1] = record
            let relabelledCodes = critical(relabelled)
            XCTAssertTrue(relabelledCodes.contains("RECORD_CANONICAL_MISMATCH"), "\(name) \(relabelledCodes)")
            XCTAssertTrue(relabelledCodes.contains("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID"), "\(name) \(relabelledCodes)")

            var legacyBatch = Array(batch.prefix(1))
            legacyBatch.append(try verification(device, parentSignature: link, version: "1.0"))
            let legacy = try makeArchive(device, legacyBatch)
            XCTAssertFalse((legacy.blocks[0].batch[1]["canonical_string"] as? String ?? "").hasSuffix(":\(name)"))
            if name == "ML-DSA-65" {
                XCTAssertEqual(critical(legacy), [], "\(name)\n\(issues(legacy))")
            } else {
                let codes = critical(legacy)
                XCTAssertTrue(codes.contains("RECORD_ALG_UNSUPPORTED"), "\(codes)")
                XCTAssertTrue(codes.contains("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID"), "\(codes)")
            }
        }
    }

    // MARK: - Device info proof

    private static func certificate(serial: Data, subject: Data, issuer: Data, subjectKey: SignatureKeyPair, issuerKey: SignatureKeyPair) throws -> Data {
        let subjectAlg = try XCTUnwrap(SignatureAlgorithms.named(subjectKey.alg))
        let issuerAlg = try XCTUnwrap(SignatureAlgorithms.named(issuerKey.alg))
        let tbs = TestDER.sequence(
            TestDER.tlv(0xa0, TestDER.integer(Data([0x02]))),
            TestDER.integer(serial),
            issuerAlg.algorithmIdentifierDER,
            issuer,
            TestDER.sequence(TestDER.generalizedTime(Date(timeIntervalSinceNow: -86_400)), TestDER.generalizedTime(Date(timeIntervalSinceNow: 365 * 86_400))),
            subject,
            subjectAlg.subjectPublicKeyInfoDER(subjectKey.publicKey)
        )
        let signature = try issuerAlg.sign(secretKey: issuerKey.secretKey, message: tbs)
        return TestDER.sequence(tbs, issuerAlg.algorithmIdentifierDER, TestDER.bitString(signature))
    }

    /// Throwaway ML-DSA-65 root -> `lukuid-dev` intermediate -> DAC leaf of the device's algorithm.
    private func dacChain(_ device: Device) throws -> (pem: String, roots: [SecCertificate]) {
        let rootKey = try SignatureAlgorithms.defaultAlgorithm.generateKeyPair()
        let intermediateKey = try SignatureAlgorithms.defaultAlgorithm.generateKeyPair()
        let rootName = TestDER.name(cn: "Test ML-DSA Root", o: "LukuID")
        let intermediateName = TestDER.name(cn: "Test Intermediate", o: "LukuID", ou: "lukuid-dev")
        let root = try Self.certificate(serial: Data([0x01]), subject: rootName, issuer: rootName, subjectKey: rootKey, issuerKey: rootKey)
        let intermediate = try Self.certificate(serial: Data([0x02]), subject: intermediateName, issuer: rootName, subjectKey: intermediateKey, issuerKey: rootKey)
        let leaf = try Self.certificate(serial: Data([0x00, 0x80, 0xab, 0x12]), subject: TestDER.name(cn: "Device", o: "LUKUID"), issuer: intermediateName,
                                        subjectKey: device.pair, issuerKey: intermediateKey)
        return (TestDER.pem(leaf, intermediate), [try XCTUnwrap(SecCertificateCreateWithData(nil, root as CFData))])
    }

    private func infoProof(_ device: Device, chain: (pem: String, roots: [SecCertificate]), signed: String, reportedAlg: String?) -> Result<Void, DeviceTrustError> {
        let signature = (try? device.sign(signed)) ?? ""
        return verifyDeviceAttestation(
            DeviceAttestationInputs(id: device.deviceID, key: device.publicKey, attestationSig: signature, certificateChain: chain.pem,
                                    created: nil, attestationAlg: reportedAlg, attestationPayloadVersion: 1, trustProfile: "dev"),
            trustedRoots: chain.roots
        )
    }

    private func failureReason(_ result: Result<Void, DeviceTrustError>) -> String? {
        if case .failure(let error) = result { return error.reason }
        return nil
    }

    func testDeviceInfoProofSignsTheReportedAlgAndLegacyIsML_DSA_65Only() throws {
        for name in ["ML-DSA-65", "ML-DSA-87"] {
            let device = try Device(name)
            let chain = try dacChain(device)
            let bound = "\(device.deviceID):\(device.publicKey):\(name)"
            let legacy = "\(device.deviceID):\(device.publicKey)"
            XCTAssertNil(failureReason(infoProof(device, chain: chain, signed: bound, reportedAlg: name)), name)
            // The form follows the report alone: never both.
            XCTAssertNotNil(failureReason(infoProof(device, chain: chain, signed: legacy, reportedAlg: name)), name)
            XCTAssertNotNil(failureReason(infoProof(device, chain: chain, signed: bound, reportedAlg: nil)), name)
            XCTAssertNotNil(failureReason(infoProof(device, chain: chain, signed: bound, reportedAlg: "")), name)
            if name == "ML-DSA-65" {
                XCTAssertNil(failureReason(infoProof(device, chain: chain, signed: legacy, reportedAlg: nil)))
                XCTAssertNil(failureReason(infoProof(device, chain: chain, signed: legacy, reportedAlg: "")))
            } else {
                let reason = failureReason(infoProof(device, chain: chain, signed: legacy, reportedAlg: nil)) ?? ""
                XCTAssertTrue(reason.hasPrefix("RECORD_ALG_UNSUPPORTED"), reason)
            }
            // A reported alg that is not the DAC key's algorithm is rejected.
            let other = name == "ML-DSA-65" ? "ML-DSA-87" : "ML-DSA-65"
            XCTAssertNotNil(failureReason(infoProof(device, chain: chain, signed: "\(device.deviceID):\(device.publicKey):\(other)", reportedAlg: other)), name)
        }
    }

    // MARK: - Heartbeat request alg (HeartbeatInitResponse field 10)

    func testHeartbeatInitAlgRoundTripsOnTheWire() throws {
        var heartbeat = LukuIDHeartbeatInitResponse()
        heartbeat.signatureB64 = "c2ln"
        heartbeat.counter = 7
        heartbeat.alg = "ML-DSA-87"
        let wire = try heartbeat.serializedData()
        // Field 10, wire type 2: tag 0x52, then length 9 and the UTF-8 name.
        XCTAssertNotNil(wire.range(of: Data([0x52, 0x09]) + Data("ML-DSA-87".utf8)))
        XCTAssertEqual(try LukuIDHeartbeatInitResponse(serializedBytes: wire).alg, "ML-DSA-87")

        func decode(_ heartbeat: LukuIDHeartbeatInitResponse) throws -> [String: Any]? {
            var messages: [[String: Any]] = []
            let codec = LukuCodec(onMessage: { messages.append($0) }, onError: { XCTFail("codec error: \($0)") })
            var response = LukuIDCommandResponse()
            response.action = "generate_heartbeat"
            response.status = .ok
            response.success = true
            response.heartbeatInit = heartbeat
            let payload = try response.serializedData()
            let magic = Data([0x4C, 0x55, 0x4B, 0x55, 0x49, 0x44, 0x01, 0x7E])
            var length = UInt32(payload.count).littleEndian
            var frame = magic
            withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
            frame.append(payload)
            frame.append(magic)
            codec.feed(frame)
            return messages.first
        }
        XCTAssertEqual(try decode(heartbeat)?["alg"] as? String, "ML-DSA-87")
        heartbeat.alg = ""
        // Older firmware reports no alg: nothing is relayed.
        XCTAssertNil(try decode(heartbeat)?["alg"])
    }

    // MARK: - Capture

    func testCaptureChecksTheSignedAlgOfNewFormRecords() throws {
        let device = try Device("ML-DSA-87")
        let token = "app-capture-0123456789AB"
        func canonical(_ signedAlg: String?) -> String {
            let alg = signedAlg.map { "\($0):" } ?? ""
            return "AR-TEST-1:\(device.publicKey):\(alg)scan:LUKUID-1-2464-999000000000002:2464:1793769018:12000000:animal:\(token):v1.0.0:FDX-B:1.0:999000000000002:::prev:::"
        }
        func reply(version: String?, signedAlg: String?) throws -> [String: Any] {
            let text = canonical(signedAlg)
            let signature = try device.alg.sign(secretKey: device.pair.secretKey, message: Data(text.utf8))
            var record: [String: Any] = [
                "id": "LUKUID-1-2464-999000000000002", "alg": "ML-DSA-87",
                "signature": signature,
                "canonical_string": text, "payload": ["nonce": token]
            ]
            if let version { record["version"] = version }
            return ["full_record": ["scan_record": record]]
        }
        XCTAssertEqual(try Capture.verifyReply(try reply(version: "1.1", signedAlg: "ML-DSA-87"), publicKey: device.publicKey, token: token).nonce, token)
        XCTAssertThrowsError(try Capture.verifyReply(try reply(version: "1.0", signedAlg: nil), publicKey: device.publicKey, token: token)) {
            XCTAssertEqual(($0 as? CaptureError)?.code, "RECORD_ALG_UNSUPPORTED")
        }
        XCTAssertThrowsError(try Capture.verifyReply(try reply(version: nil, signedAlg: nil), publicKey: device.publicKey, token: token)) {
            XCTAssertEqual(($0 as? CaptureError)?.code, "RECORD_ALG_UNSUPPORTED")
        }
        XCTAssertThrowsError(try Capture.verifyReply(try reply(version: "1.1", signedAlg: "ML-DSA-65"), publicKey: device.publicKey, token: token)) {
            XCTAssertEqual(($0 as? CaptureError)?.code, "RECORD_CANONICAL_MISMATCH")
        }
    }

    // MARK: - Registry rule

    func testNoTwoRegistryAlgorithmsShareAKeyOrSignatureSize() {
        let all = SignatureAlgorithms.all
        XCTAssertEqual(Set(all.map(\.publicKeyBytes)).count, all.count, "public-key sizes must be unique")
        XCTAssertEqual(Set(all.map(\.signatureBytes)).count, all.count, "signature sizes must be unique")
        XCTAssertTrue(Set(all.map(\.publicKeyBytes)).isDisjoint(with: Set(all.map(\.signatureBytes))))
    }

    // MARK: - Shared sample samples/dotluku/mixed-alg

    private func mixedSampleDirectory() throws -> URL {
        var current = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while true {
            let candidate = current.appendingPathComponent("samples/dotluku/mixed-alg")
            if FileManager.default.fileExists(atPath: candidate.appendingPathComponent("expected.json").path) { return candidate }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { break }
            current = parent
        }
        throw NSError(domain: "lukuid-tests", code: -1, userInfo: [NSLocalizedDescriptionKey: "samples/dotluku/mixed-alg not found"])
    }

    func testSharedMixedAlgorithmSampleUsesTheNewFormAndRejectsLegacyML_DSA_87() throws {
        let directory = try mixedSampleDirectory()
        let expected = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: directory.appendingPathComponent("expected.json"))) as? [String: Any])
        let profile = try XCTUnwrap(expected["trust_profile"] as? String)
        let pem = try String(contentsOf: directory.appendingPathComponent(try XCTUnwrap(expected["trusted_root"] as? String)), encoding: .utf8)
        let root = try XCTUnwrap(Data(base64Encoded: pem.components(separatedBy: "\n").filter { !$0.hasPrefix("-----") }.joined()))
        let sampleOptions = LukuVerifyOptions(trustProfile: profile, trustedRoots: [root])

        let want = try XCTUnwrap(expected["mixed-algorithms.luku"] as? [String: Any])
        let recordVersion = try XCTUnwrap(want["record_version"] as? String)
        let mixed = try LukuFile.open(url: directory.appendingPathComponent("mixed-algorithms.luku"))
        for block in mixed.blocks {
            for record in block.batch {
                XCTAssertEqual(record["version"] as? String, recordVersion)
                let alg = try XCTUnwrap(record["alg"] as? String)
                XCTAssertTrue((record["canonical_string"] as? String ?? "").contains(":\(block.device.publicKey):\(alg):"))
            }
        }

        let legacy = try LukuFile.open(url: directory.appendingPathComponent("mixed-algorithms-legacy-87.luku"))
        let codes = legacy.verify(options: sampleOptions).filter { $0.criticality == .critical }.map(\.code)
        let required = try XCTUnwrap((expected["mixed-algorithms-legacy-87.luku"] as? [String: Any])?["critical_codes_include"] as? [String])
        for code in required { XCTAssertTrue(codes.contains(code), "\(code) in \(codes)") }
    }
}
