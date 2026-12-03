// SPDX-License-Identifier: Apache-2.0
import XCTest
@testable import LukuIDSDK

final class LukuIDEnvironmentParityTests: XCTestCase {

    private func getValidEnvelope() -> [String: Any] {
        let fileManager = FileManager.default
        var currentURL = URL(fileURLWithPath: #file)
        var sampleURL: URL?

        while currentURL.path != "/" {
            let candidate = currentURL.appendingPathComponent("samples/envelopes/dev/1.0.0/valid_envelope.json")
            if fileManager.fileExists(atPath: candidate.path) {
                sampleURL = candidate
                break
            }
            currentURL = currentURL.deletingLastPathComponent()
        }

        guard let url = sampleURL, let data = try? Data(contentsOf: url) else {
            fatalError("Could not locate valid_envelope.json")
        }

        return try! JSONSerialization.jsonObject(with: data, options: []) as! [String: Any]
    }

    private func verify(_ envelope: [String: Any]) -> [VerificationIssue] {
        LukuFile.verifyEnvelope(
            envelope: envelope,
            options: LukuVerifyOptions(
                allowUntrustedRoots: false,
                skipCertificateTemporalChecks: true,
                trustProfile: "dev"
            )
        )
    }

    func testMissingDacSerialBindingFails() {
        // ML-DSA-65 profile: the detached dac_signature is gone; a record that binds no DAC serial fails closed.
        let device = TestMLDSAKey()
        var envelope: [String: Any] = [
            "type": "environment", "id": "ENV-PARITY-1", "alg": "ML-DSA-65",
            "device": ["vendor": "LUKUID", "device_id": "ENV-PARITY", "public_key": device.publicKeyBase64],
            "previous_signature": TestMLDSA.genesis(device.publicKeyBase64),
            "payload": ["ctr": 3, "timestamp_utc": 1770823456, "uptime_us": 1000, "firmware": "v1.0.0"] as [String: Any]
        ]
        let canonical = LukuFile.recomputeSignedCanonicalString(envelope, deviceID: "ENV-PARITY", publicKey: device.publicKeyBase64)!
        envelope["canonical_string"] = canonical
        envelope["signature"] = device.sign(canonical)

        let issues = verify(envelope)
        XCTAssertTrue(issues.contains { $0.code == "ATTESTATION_FAILED" && $0.message.contains("identity.dac_serial") }, "\(issues)")
        XCTAssertFalse(issues.contains { $0.code == "RECORD_SIGNATURE_INVALID" || $0.code == "RECORD_CANONICAL_MISMATCH" }, "\(issues)")
    }

    func testLegacyHeartbeatSignatureSampleIsRejected() {
        // The committed sample still carries the removed detached heartbeat_signature (Ed25519 era).
        let issues = verify(getValidEnvelope())
        XCTAssertTrue(issues.contains { $0.code == "RECORD_ALG_UNSUPPORTED" && $0.message.contains("heartbeat_signature") }, "\(issues)")
    }

    func testLegacySampleWithoutTrustedHeartbeatTimestampFailsClosed() {
        var envelope = getValidEnvelope()
        var identity = envelope["identity"] as? [String: Any] ?? [:]
        identity.removeValue(forKey: "last_sync_utc")
        envelope["identity"] = identity
        envelope.removeValue(forKey: "last_sync_utc")
        let issues = verify(envelope)
        XCTAssertTrue(issues.contains { $0.code == "RECORD_ALG_UNSUPPORTED" }, "\(issues)")
        XCTAssertTrue(issues.contains { $0.code == "HEARTBEAT_VERIFICATION_FAILED" }, "\(issues)")
    }

    func testLegacySampleWithLastSyncAfterRecordFailsClosed() {
        var envelope = getValidEnvelope()
        var identity = envelope["identity"] as? [String: Any] ?? [:]
        identity["last_sync_utc"] = 1781119207
        envelope["identity"] = identity
        let issues = verify(envelope)
        XCTAssertTrue(issues.contains { $0.code == "RECORD_ALG_UNSUPPORTED" }, "\(issues)")
        XCTAssertTrue(issues.contains { $0.criticality == .critical && ["HEARTBEAT_VERIFICATION_FAILED", "LAST_SYNC_AFTER_RECORD", "RECORD_CANONICAL_MISMATCH"].contains($0.code) }, "\(issues)")
    }
}
