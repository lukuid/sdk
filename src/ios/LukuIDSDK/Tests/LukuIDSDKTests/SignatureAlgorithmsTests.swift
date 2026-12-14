// SPDX-License-Identifier: Apache-2.0
// dotluku "Signature Algorithms": the registry matches the shared samples/algorithms files, every
// shared vector behaves as expected, and one archive can carry several algorithms (devices,
// exporter key, seals, certificate levels), each checked with its own declared algorithm.
import CryptoKit
import Foundation
import Security
import XCTest
@testable import LukuIDSDK

final class SignatureAlgorithmsTests: XCTestCase {
    // MARK: - Shared samples

    private func samplesDirectory(_ relative: String, marker: String) throws -> URL {
        var current = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while true {
            let candidate = current.appendingPathComponent("samples/\(relative)")
            if FileManager.default.fileExists(atPath: candidate.appendingPathComponent(marker).path) { return candidate }
            let parent = current.deletingLastPathComponent()
            if parent.path == current.path { break }
            current = parent
        }
        throw NSError(domain: "lukuid-tests", code: -1, userInfo: [NSLocalizedDescriptionKey: "samples/\(relative) not found"])
    }

    private func json(_ url: URL) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func hexData(_ hex: String) -> Data {
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return Data(bytes)
    }

    func testRegistryMatchesSharedRegistryJSON() throws {
        let registry = try json(samplesDirectory("algorithms", marker: "registry.json").appendingPathComponent("registry.json"))
        XCTAssertEqual(SignatureAlgorithms.defaultAlgorithmName, registry["default"] as? String)
        let shared = try XCTUnwrap(registry["algorithms"] as? [[String: Any]])
        XCTAssertEqual(SignatureAlgorithms.all.map(\.name), shared.map { $0["name"] as? String ?? "" })
        for (alg, entry) in zip(SignatureAlgorithms.all, shared) {
            XCTAssertEqual(alg.oid, entry["oid"] as? String, alg.name)
            XCTAssertEqual(alg.publicKeyBytes, entry["public_key_bytes"] as? Int, alg.name)
            XCTAssertEqual(alg.signatureBytes, entry["signature_bytes"] as? Int, alg.name)
            // The compiled mldsa-native level has the registry sizes.
            XCTAssertEqual(alg.publicKeyBytes, alg.level.publicKeyBytes, alg.name)
            XCTAssertEqual(alg.secretKeyBytes, alg.level.secretKeyBytes, alg.name)
            XCTAssertEqual(alg.signatureBytes, alg.level.signatureBytes, alg.name)
            XCTAssertEqual(SignatureAlgorithms.named(alg.name), alg)
            XCTAssertEqual(SignatureAlgorithms.byOID(alg.oid), alg)
            XCTAssertEqual(SignatureAlgorithms.byAlgorithmIdentifierDER(alg.algorithmIdentifierDER), alg)
        }
        XCTAssertNil(SignatureAlgorithms.named("ml-dsa-65"))
        // The registry-built AlgorithmIdentifier is the RFC 9881 encoding the old constant had.
        XCTAssertEqual(SignatureAlgorithms.named("ML-DSA-65")?.algorithmIdentifierDER,
                       Data([0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]))
        XCTAssertEqual(SignatureAlgorithms.named("ML-DSA-87")?.algorithmIdentifierDER,
                       Data([0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]))
    }

    func testSharedSignatureVectors() throws {
        let vectors = try json(samplesDirectory("algorithms", marker: "vectors.json").appendingPathComponent("vectors.json"))
        let list = try XCTUnwrap(vectors["vectors"] as? [[String: Any]])
        XCTAssertFalse(list.isEmpty)
        for vector in list {
            let name = vector["name"] as? String ?? "?"
            let alg = SignatureAlgorithms.named(vector["alg"] as? String)
            let key = vector["public_key"] as? String
            let signature = vector["signature"] as? String
            let message = Data((vector["message"] as? String ?? "").utf8)
            switch vector["expect"] as? String {
            case "valid":
                let entry = try XCTUnwrap(alg, name)
                XCTAssertTrue(entry.verifyBase64(publicKeyBase64: key, signatureBase64: signature, message: message), name)
                if let seedHex = vector["seed_hex"] as? String {
                    let pair = try entry.generateKeyPair(seed: hexData(seedHex))
                    XCTAssertEqual(pair.publicKey.base64EncodedString(), key, name)
                }
            case "invalid":
                let entry = try XCTUnwrap(alg, name)
                XCTAssertNotNil(entry.decodePublicKey(key), name)
                XCTAssertNotNil(entry.decodeSignature(signature), name)
                XCTAssertFalse(entry.verifyBase64(publicKeyBase64: key, signatureBase64: signature, message: message), name)
            case "malformed":
                let entry = try XCTUnwrap(alg, name)
                XCTAssertTrue(entry.decodePublicKey(key) == nil || entry.decodeSignature(signature) == nil, name)
                XCTAssertFalse(entry.verifyBase64(publicKeyBase64: key, signatureBase64: signature, message: message), name)
            case "unsupported":
                XCTAssertNil(alg, name)
            default:
                XCTFail("unknown expectation for \(name)")
            }
        }
    }

    func testSelfTestKnownAnswersMatchSharedVectors() throws {
        let vectors = try json(samplesDirectory("algorithms", marker: "vectors.json").appendingPathComponent("vectors.json"))
        let shared = try XCTUnwrap(vectors["known_answers"] as? [[String: Any]])
        XCTAssertEqual(Set(SignatureAlgorithms.selfTestKnownAnswers.keys), Set(shared.compactMap { $0["alg"] as? String }))
        for entry in shared {
            let name = try XCTUnwrap(entry["alg"] as? String)
            let known = try XCTUnwrap(SignatureAlgorithms.selfTestKnownAnswers[name], name)
            XCTAssertEqual(known.publicKey, entry["public_key_sha256"] as? String, name)
            XCTAssertEqual(known.secretKey, entry["secret_key_sha256"] as? String, name)
            XCTAssertEqual(known.signature, entry["deterministic_signature_sha256"] as? String, name)
            let alg = try XCTUnwrap(SignatureAlgorithms.named(name))
            let pair = try alg.generateKeyPair(seed: hexData(try XCTUnwrap(entry["seed_hex"] as? String)))
            XCTAssertEqual(sha256Hex(pair.publicKey), known.publicKey, name)
            XCTAssertEqual(sha256Hex(pair.secretKey), known.secretKey, name)
            let signature = try alg.signDeterministic(secretKey: pair.secretKey, message: Data((entry["message"] as? String ?? "").utf8))
            XCTAssertEqual(sha256Hex(signature), known.signature, name)
        }
        let results = LukuIDClient.selfTest()
        for alg in SignatureAlgorithms.all {
            let tag = "LUKUID-KAT-" + alg.name.replacingOccurrences(of: "-", with: "")
            for suffix in ["KEYGEN-01", "SIGN-01", "VERIFY-01", "REJECT-MSG-01", "REJECT-SIG-01"] {
                let result = results.first { $0.id == "\(tag)-\(suffix)" }
                XCTAssertEqual(result?.passed, true, "\(tag)-\(suffix)")
            }
        }
    }

    func testHedgedSignAndVerifyForEveryAlgorithmAndCrossAlgorithmRejection() throws {
        for alg in SignatureAlgorithms.all {
            let pair = try alg.generateKeyPair()
            XCTAssertEqual(pair.alg, alg.name)
            let message = Data("hello \(alg.name)".utf8)
            let signature = try alg.sign(secretKey: pair.secretKey, message: message)
            XCTAssertEqual(signature.count, alg.signatureBytes)
            XCTAssertTrue(alg.verify(publicKey: pair.publicKey, signature: signature, message: message))
            XCTAssertTrue(MLDSANativeVerifier(level: alg.level).verify(signature: signature, message: message, publicKey: pair.publicKey))
            XCTAssertFalse(alg.verify(publicKey: pair.publicKey, signature: signature, message: Data("other".utf8)))
            for other in SignatureAlgorithms.all where other != alg {
                XCTAssertFalse(other.verify(publicKey: pair.publicKey, signature: signature, message: message))
            }
        }
    }

    // MARK: - Device info `alg` (DeviceInfoResponse field 33)

    func testDeviceInfoAlgFieldRoundTripsOnTheWire() throws {
        var info = LukuIDDeviceInfoResponse()
        info.id = "3DB502BD"
        info.alg = "ML-DSA-87"
        let wire = try info.serializedData()
        // Field 33, wire type 2: tag varint 0x8a 0x02, then length 9 and the UTF-8 name.
        XCTAssertNotNil(wire.range(of: Data([0x8a, 0x02, 0x09]) + Data("ML-DSA-87".utf8)))
        XCTAssertEqual(try LukuIDDeviceInfoResponse(serializedBytes: wire).alg, "ML-DSA-87")
        XCTAssertEqual(try LukuIDDeviceInfoResponse(serializedBytes: try LukuIDDeviceInfoResponse().serializedData()).alg, "")

        var messages: [[String: Any]] = []
        let codec = LukuCodec(onMessage: { messages.append($0) }, onError: { XCTFail("codec error: \($0)") })
        var response = LukuIDCommandResponse()
        response.action = "info"
        response.status = .ok
        response.success = true
        response.deviceInfo = info
        let payload = try response.serializedData()
        let magic = Data([0x4C, 0x55, 0x4B, 0x55, 0x49, 0x44, 0x01, 0x7E])
        var length = UInt32(payload.count).littleEndian
        var frame = magic
        withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
        frame.append(payload)
        frame.append(magic)
        codec.feed(frame)
        XCTAssertEqual(messages.first?["alg"] as? String, "ML-DSA-87")
    }

    func testCaptureUsesTheRecordAlgorithm() throws {
        let alg = try XCTUnwrap(SignatureAlgorithms.named("ML-DSA-87"))
        let pair = try alg.generateKeyPair()
        let token = "app-capture-0123456789AB"
        let canonical = "AR-TEST-1:\(pair.publicKey.base64EncodedString()):ML-DSA-87:scan:LUKUID-1-2464-999000000000002:2464:1793769018:12000000:animal:\(token):v1.0.0:FDX-B:1.0:999000000000002:::prev:::"
        func reply(_ declared: String?) throws -> [String: Any] {
            let signature = try alg.sign(secretKey: pair.secretKey, message: Data(canonical.utf8))
            var record: [String: Any] = [
                "id": "LUKUID-1-2464-999000000000002",
                "version": "1.1",
                "signature": signature,
                "canonical_string": canonical,
                "payload": ["nonce": token]
            ]
            if let declared { record["alg"] = declared }
            return ["full_record": ["scan_record": record]]
        }
        XCTAssertEqual(try Capture.verifyReply(try reply("ML-DSA-87"), publicKey: pair.publicKey.base64EncodedString(), token: token).nonce, token)
        // Absent alg means ML-DSA-65 (firmware that predates alg): an ML-DSA-87 signature does not verify.
        XCTAssertThrowsError(try Capture.verifyReply(try reply(nil), publicKey: pair.publicKey.base64EncodedString(), token: token)) {
            XCTAssertEqual(($0 as? CaptureError)?.code, "RECORD_SIGNATURE_INVALID")
        }
        XCTAssertThrowsError(try Capture.verifyReply(try reply("ML-DSA-44"), publicKey: pair.publicKey.base64EncodedString(), token: token)) {
            XCTAssertEqual(($0 as? CaptureError)?.code, "RECORD_ALG_UNSUPPORTED")
        }
    }

    // MARK: - Mixed-algorithm archives (throwaway PKI: root 65 -> intermediate 87 -> authorities 65)

    private struct MixedPKI {
        let root: Data
        let intermediate: Data
        let dacAuthority: Data
        let slacAuthority: Data
        let dacAuthorityKey: SignatureKeyPair
        let slacAuthorityKey: SignatureKeyPair
        let dacAuthorityName: Data
        let slacAuthorityName: Data
    }

    private struct MixedDevice {
        let key: SignatureKeyPair
        let deviceID: String
        let identity: [String: Any]
        let certs: [String: String]
    }

    private static func certificate(serial: Data, subject: Data, issuer: Data, subjectKey: SignatureKeyPair, issuerKey: SignatureKeyPair,
                                    notBefore: Date = Date(timeIntervalSinceNow: -365 * 86_400)) throws -> Data {
        let subjectAlg = try XCTUnwrap(SignatureAlgorithms.named(subjectKey.alg))
        let issuerAlg = try XCTUnwrap(SignatureAlgorithms.named(issuerKey.alg))
        let tbs = TestDER.sequence(
            TestDER.tlv(0xa0, TestDER.integer(Data([0x02]))),
            TestDER.integer(serial),
            issuerAlg.algorithmIdentifierDER,
            issuer,
            TestDER.sequence(TestDER.generalizedTime(notBefore), TestDER.generalizedTime(Date(timeIntervalSinceNow: 365 * 86_400))),
            subject,
            subjectAlg.subjectPublicKeyInfoDER(subjectKey.publicKey)
        )
        let signature = try issuerAlg.sign(secretKey: issuerKey.secretKey, message: tbs)
        return TestDER.sequence(tbs, issuerAlg.algorithmIdentifierDER, TestDER.bitString(signature))
    }

    private static let pki: MixedPKI = {
        let rootKey = try! SignatureAlgorithms.named("ML-DSA-65")!.generateKeyPair()
        let intermediateKey = try! SignatureAlgorithms.named("ML-DSA-87")!.generateKeyPair()
        let dacKey = try! SignatureAlgorithms.named("ML-DSA-65")!.generateKeyPair()
        let slacKey = try! SignatureAlgorithms.named("ML-DSA-65")!.generateKeyPair()
        let rootName = TestDER.name(cn: "Test ML-DSA Root", o: "LukuID")
        let intermediateName = TestDER.name(cn: "Test Intermediate 87", o: "LukuID", ou: "lukuid-dev")
        let dacName = TestDER.name(cn: "Test DAC Authority", o: "LukuID")
        let slacName = TestDER.name(cn: "Test SLAC Authority", o: "LukuID")
        return MixedPKI(
            root: try! certificate(serial: Data([0x01]), subject: rootName, issuer: rootName, subjectKey: rootKey, issuerKey: rootKey),
            intermediate: try! certificate(serial: Data([0x02]), subject: intermediateName, issuer: rootName, subjectKey: intermediateKey, issuerKey: rootKey),
            dacAuthority: try! certificate(serial: Data([0x03]), subject: dacName, issuer: intermediateName, subjectKey: dacKey, issuerKey: intermediateKey),
            slacAuthority: try! certificate(serial: Data([0x04]), subject: slacName, issuer: intermediateName, subjectKey: slacKey, issuerKey: intermediateKey),
            dacAuthorityKey: dacKey,
            slacAuthorityKey: slacKey,
            dacAuthorityName: dacName,
            slacAuthorityName: slacName
        )
    }()

    private func device(_ algName: String, serial: UInt8) throws -> MixedDevice {
        let pki = Self.pki
        let key = try XCTUnwrap(SignatureAlgorithms.named(algName)).generateKeyPair()
        let dacSerial = Data([0x10, serial])
        let slacSerial = Data([0x20, serial])
        let dac = try Self.certificate(serial: dacSerial, subject: TestDER.name(cn: "Device", o: "LUKUID"), issuer: pki.dacAuthorityName,
                                       subjectKey: key, issuerKey: pki.dacAuthorityKey, notBefore: Date(timeIntervalSinceNow: -86_400))
        let slac = try Self.certificate(serial: slacSerial, subject: TestDER.name(cn: "Device", o: "LUKUID"), issuer: pki.slacAuthorityName,
                                        subjectKey: key, issuerKey: pki.slacAuthorityKey, notBefore: Date(timeIntervalSinceNow: -86_400))
        let hex = { (data: Data) in data.map { String(format: "%02x", $0) }.joined() }
        return MixedDevice(
            key: key,
            deviceID: hex(key.publicKey.prefix(4)).uppercased(),
            identity: ["dac_serial": hex(dacSerial), "slac_serial": hex(slacSerial), "last_sync_utc": 900],
            certs: [
                "dac_der": dac.base64EncodedString(),
                "attestation_manufacturer_der": pki.dacAuthority.base64EncodedString(),
                "attestation_intermediate_der": pki.intermediate.base64EncodedString(),
                "slac_der": slac.base64EncodedString(),
                "heartbeat_der": pki.slacAuthority.base64EncodedString(),
                "heartbeat_intermediate_der": pki.intermediate.base64EncodedString()
            ]
        )
    }

    private func scans(_ device: MixedDevice, base: Int) throws -> [[String: Any]] {
        let alg = try XCTUnwrap(SignatureAlgorithms.named(device.key.alg))
        let publicKey = device.key.publicKey.base64EncodedString()
        var previous = try XCTUnwrap(SignatureAlgorithms.genesisLink(publicKey))
        var records: [[String: Any]] = []
        for index in 1...2 {
            var payload: [String: Any] = [
                "ctr": index, "timestamp_utc": 1000 + index, "uptime_us": 1000000, "profile": "animal", "firmware": "v1.0.0",
                "protocol": "FDX-B", "scan_version": "1.0", "tag_id": "999000000000001"
            ]
            if index == 1 { payload["genesis_hash"] = previous }
            var record: [String: Any] = [
                "type": "scan", "vendor": "LUKUID", "id": "S\(base + index)", "device_id": device.deviceID, "public_key": publicKey,
                "previous_signature": previous, "payload": payload, "identity": device.identity,
                // Algorithm Binding: version 1.1 records sign their alg right after the public key.
                "version": "1.1", "alg": alg.name
            ]
            let canonical = try XCTUnwrap(LukuFile.recomputeSignedCanonicalString(record, deviceID: device.deviceID, publicKey: publicKey))
            let signature = try alg.sign(secretKey: device.key.secretKey, message: Data(canonical.utf8)).base64EncodedString()
            record["canonical_string"] = canonical
            record["signature"] = signature
            records.append(record)
            previous = try XCTUnwrap(SignatureAlgorithms.digestLink(signature))
        }
        return records
    }

    private func mixedArchive(exporterAlg: String, devices: [MixedDevice]) throws -> LukuArchive {
        var blocks: [LukuBlock] = []
        var previous: String?
        for (index, device) in devices.enumerated() {
            let block = try LukuFile.buildBlockFromRecords(
                blockID: UInt32(index), timestampUTC: UInt64(1010 + index), previousBlockHash: previous,
                defaultDevice: LukuDeviceIdentity(deviceID: device.deviceID, publicKey: device.key.publicKey.base64EncodedString(), vendor: "LUKUID"),
                batch: try scans(device, base: index * 10), commonCerts: device.certs
            )
            previous = block.blockHash
            blocks.append(block)
        }
        let exported = try LukuFile.exportBlocksWithManifest(blocks: blocks, attachments: [:], description: "mixed algorithms",
                                                             manifestExtra: [:], signer: LukuSigner.generate(alg: exporterAlg))
        return try LukuFile.open(data: exported.saveToData())
    }

    private var mixedOptions: LukuVerifyOptions {
        LukuVerifyOptions(allowUntrustedRoots: false, skipCertificateTemporalChecks: true, trustProfile: "dev", trustedRoots: [Self.pki.root])
    }

    private func critical(_ issues: [VerificationIssue]) -> [String] {
        issues.filter { $0.criticality == .critical }.map(\.code)
    }

    func testMixedArchiveVerifiesWithAnML_DSA_87ExporterAndBothDeviceAlgorithms() throws {
        let archive = try mixedArchive(exporterAlg: "ML-DSA-87", devices: [device("ML-DSA-65", serial: 1), device("ML-DSA-87", serial: 2)])
        let issues = archive.verify(options: mixedOptions)
        XCTAssertEqual(critical(issues), [], "\(issues.map { "\($0.code): \($0.message)" })")
        XCTAssertEqual(archive.manifest.extra["exporter_alg"] as? String, "ML-DSA-87")
        XCTAssertEqual(Data(base64Encoded: archive.manifest.extra["exporter_public_key"] as? String ?? "")?.count, 2592)
        XCTAssertEqual(archive.blocks.map { $0.batch[0]["alg"] as? String }, ["ML-DSA-65", "ML-DSA-87"])
        // Without the throwaway root the chains do not reach the pinned LukuID root.
        let pinnedOnly = LukuVerifyOptions(allowUntrustedRoots: false, skipCertificateTemporalChecks: true, trustProfile: "dev")
        XCTAssertTrue(critical(archive.verify(options: pinnedOnly)).contains("ATTESTATION_FAILED"))
    }

    func testRecordAlgMustMatchTheDACKeyAlgorithm() throws {
        let archive87 = try mixedArchive(exporterAlg: "ML-DSA-65", devices: [device("ML-DSA-87", serial: 3)])
        archive87.blocks[0].batch[0]["alg"] = "ML-DSA-65"
        XCTAssertTrue(critical(archive87.verify(options: mixedOptions)).contains("RECORD_ALG_UNSUPPORTED"))

        let archive65 = try mixedArchive(exporterAlg: "ML-DSA-65", devices: [device("ML-DSA-65", serial: 4)])
        archive65.blocks[0].batch[0]["alg"] = "ML-DSA-87"
        XCTAssertTrue(critical(archive65.verify(options: mixedOptions)).contains("RECORD_ALG_UNSUPPORTED"))
    }

    func testExporterAlgIsRequiredAndMustBeInTheRegistry() throws {
        let missing = try mixedArchive(exporterAlg: "ML-DSA-87", devices: [device("ML-DSA-65", serial: 5)])
        missing.manifest.extra["exporter_alg"] = nil
        XCTAssertTrue(critical(missing.verify(options: mixedOptions)).contains("RECORD_ALG_UNSUPPORTED"))

        let unknown = try mixedArchive(exporterAlg: "ML-DSA-65", devices: [device("ML-DSA-65", serial: 6)])
        unknown.manifest.extra["exporter_alg"] = "ML-DSA-44"
        XCTAssertTrue(critical(unknown.verify(options: mixedOptions)).contains("RECORD_ALG_UNSUPPORTED"))

        XCTAssertThrowsError(try LukuSigner.generate(alg: "ML-DSA-44"))
        let signer = try LukuSigner.generate(alg: "ML-DSA-87")
        XCTAssertEqual(signer.alg, "ML-DSA-87")
        XCTAssertThrowsError(try LukuSigner(secretKey: signer.secretKey, publicKeyBase64: signer.publicKeyBase64))
        XCTAssertNoThrow(try LukuSigner(secretKey: signer.secretKey, publicKeyBase64: signer.publicKeyBase64, alg: "ML-DSA-87"))
    }

    func testSelfSealsMayMixAlgorithmsAndAnUnknownSealAlgIsInvalid() throws {
        let manifest = Data("{\"type\":\"LukuArchive\"}".utf8)
        XCTAssertTrue(ArchiveSeals.verify(raw: try ArchiveSeals.create(manifest: manifest, timestamp: 1_800_000_000, algs: ["ML-DSA-65", "ML-DSA-87"]), manifest: manifest).isEmpty)
        XCTAssertTrue(ArchiveSeals.verify(raw: try ArchiveSeals.create(manifest: manifest, timestamp: 1_800_000_000, algs: ["ML-DSA-87"]), manifest: manifest).isEmpty)
        XCTAssertThrowsError(try ArchiveSeals.create(manifest: manifest, timestamp: 1_800_000_000, algs: ["ML-DSA-44"]))

        let raw = try ArchiveSeals.create(manifest: manifest, timestamp: 1_800_000_000, algs: ["ML-DSA-87", "ML-DSA-65"])
        var root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any])
        var seals = try XCTUnwrap(root["seals"] as? [[String: Any]])
        seals[1]["alg"] = "ML-DSA-44"
        root["seals"] = seals
        let edited = String(decoding: try JSONSerialization.data(withJSONObject: root), as: UTF8.self)
        XCTAssertTrue(ArchiveSeals.verify(raw: edited, manifest: manifest).contains { $0.code == "ARCHIVE_SELF_SEAL_INVALID" })
    }

    // MARK: - Shared sample samples/dotluku/mixed-alg

    private func mixedSample() throws -> (directory: URL, expected: [String: Any], root: Data) {
        let directory = try samplesDirectory("dotluku/mixed-alg", marker: "expected.json")
        let expected = try json(directory.appendingPathComponent("expected.json"))
        let pem = try String(contentsOf: directory.appendingPathComponent(try XCTUnwrap(expected["trusted_root"] as? String)), encoding: .utf8)
        let body = pem.components(separatedBy: "\n").filter { !$0.hasPrefix("-----") }.joined()
        let root = try XCTUnwrap(Data(base64Encoded: body))
        return (directory, expected, root)
    }

    func testSharedMixedAlgorithmSample() throws {
        let sample = try mixedSample()
        let profile = try XCTUnwrap(sample.expected["trust_profile"] as? String)
        let want = try XCTUnwrap(sample.expected["mixed-algorithms.luku"] as? [String: Any])
        let archive = try LukuFile.open(url: sample.directory.appendingPathComponent("mixed-algorithms.luku"))

        let issues = archive.verify(options: LukuVerifyOptions(trustProfile: profile, trustedRoots: [sample.root]))
        XCTAssertEqual(critical(issues), want["critical_codes"] as? [String], "\(issues.map { "\($0.code): \($0.message)" })")
        XCTAssertEqual(archive.manifest.extra["exporter_alg"] as? String, want["exporter_alg"] as? String)
        let blocks = try XCTUnwrap(want["blocks"] as? [[String: Any]])
        XCTAssertEqual(archive.blocks.count, blocks.count)
        for (block, expected) in zip(archive.blocks, blocks) {
            XCTAssertEqual(block.device.deviceID, expected["device_id"] as? String)
            XCTAssertEqual(block.batch.first?["alg"] as? String, expected["alg"] as? String)
            XCTAssertEqual(Data(base64Encoded: block.device.publicKey)?.count, expected["public_key_bytes"] as? Int)
            XCTAssertEqual(block.batch.count, expected["records"] as? Int)
        }

        XCTAssertTrue(critical(archive.verify(options: LukuVerifyOptions(trustProfile: profile))).contains("ATTESTATION_FAILED"))

        let wrong = try LukuFile.open(url: sample.directory.appendingPathComponent("mixed-algorithms-wrong-alg.luku"))
        let wrongCodes = critical(wrong.verify(options: LukuVerifyOptions(trustProfile: profile, trustedRoots: [sample.root])))
        let required = try XCTUnwrap((sample.expected["mixed-algorithms-wrong-alg.luku"] as? [String: Any])?["critical_codes_include"] as? [String])
        for code in required { XCTAssertTrue(wrongCodes.contains(code), "\(code) in \(wrongCodes)") }
    }
}
