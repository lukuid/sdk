// SPDX-License-Identifier: Apache-2.0
import XCTest
@testable import LukuIDSDK

final class AttestationTests: XCTestCase {

    private func getValidEnvelope() -> [String: Any] {
        let fileManager = FileManager.default
        var currentURL = URL(fileURLWithPath: #file)
        while currentURL.path != "/" {
            let candidate = currentURL.appendingPathComponent("samples/envelopes/dev/1.0.0/valid_envelope.json")
            if fileManager.fileExists(atPath: candidate.path),
               let data = try? Data(contentsOf: candidate),
               let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                return object
            }
            currentURL = currentURL.deletingLastPathComponent()
        }
        fatalError("Could not locate valid_envelope.json")
    }

    private func pemFromDerBase64(_ value: String) -> String {
        let chunks = stride(from: 0, to: value.count, by: 64).map { offset -> String in
            let start = value.index(value.startIndex, offsetBy: offset)
            let end = value.index(start, offsetBy: min(64, value.distance(from: start, to: value.endIndex)))
            return String(value[start..<end])
        }
        return "-----BEGIN CERTIFICATE-----\n\(chunks.joined(separator: "\n"))\n-----END CERTIFICATE-----\n"
    }

    func testMissingSignature() {
        let inputInvalid = DeviceAttestationInputs(
            id: "u1",
            key: "pk1",
            attestationSig: "!!!",
            certificateChain: nil,
            created: nil,
            attestationAlg: "Ed25519",
            attestationPayloadVersion: 1
        )
        
        let result = verifyDeviceAttestation(inputInvalid)
        switch result {
        case .success:
            XCTFail("Should fail")
        case .failure(let error):
            XCTAssertEqual(error.reason, "attestationSig is not valid base64")
        }
    }

    func testWrongLength() {
        let sig = Data([0, 1, 2]).base64EncodedString()
        let input = DeviceAttestationInputs(
            id: "u1",
            key: "pk1",
            attestationSig: sig,
            certificateChain: nil,
            created: nil,
            attestationAlg: "ML-DSA-65",
            attestationPayloadVersion: 1
        )

        let result = verifyDeviceAttestation(input)
        switch result {
        case .success:
            XCTFail("Should fail")
        case .failure(let error):
            XCTAssertEqual(error.reason, "attestationSig is not a 3309-byte ML-DSA-65 signature")
        }
    }

    func testRejectsLegacyEd25519AttestationAlgorithm() {
        let input = DeviceAttestationInputs(
            id: "u1",
            key: "pk1",
            attestationSig: Data(count: 64).base64EncodedString(),
            certificateChain: nil,
            created: nil,
            attestationAlg: "Ed25519",
            attestationPayloadVersion: 1
        )
        guard case .failure(let error) = verifyDeviceAttestation(input) else { return XCTFail("Should fail") }
        XCTAssertTrue(error.reason.contains("only ML-DSA-65"))
    }

    func testVerificationFailure() {
        // A well-formed ML-DSA-65 signature from another key, with no DAC chain: no root fallback.
        let device = TestMLDSAKey()
        let input = DeviceAttestationInputs(
            id: "u1",
            key: device.publicKeyBase64,
            attestationSig: TestMLDSAKey().sign("u1:\(device.publicKeyBase64)"),
            certificateChain: nil,
            created: nil,
            attestationAlg: "ML-DSA-65",
            attestationPayloadVersion: 1
        )

        let result = verifyDeviceAttestation(input)
        switch result {
        case .success:
            XCTFail("Should fail")
        case .failure(let error):
            XCTAssertEqual(error.reason, "DAC certificate chain missing")
        }
    }

    func testInfoAttestationVerifiesWithAnMLDSAChain() {
        let device = TestMLDSAKey()
        let chain = TestMLDSAChain(device: device)
        let ok = verifyDeviceAttestation(
            DeviceAttestationInputs(id: "AB12CD34", key: device.publicKeyBase64, attestationSig: device.sign("AB12CD34:\(device.publicKeyBase64)"),
                                    certificateChain: chain.pemChain, created: nil, attestationAlg: nil, attestationPayloadVersion: nil, trustProfile: "dev"),
            trustedRoots: chain.roots
        )
        if case .failure(let error) = ok { XCTFail(error.reason) }

        let other = TestMLDSAKey()
        let mismatch = verifyDeviceAttestation(
            DeviceAttestationInputs(id: "AB12CD34", key: other.publicKeyBase64, attestationSig: other.sign("AB12CD34:\(other.publicKeyBase64)"),
                                    certificateChain: chain.pemChain, created: nil, attestationAlg: nil, attestationPayloadVersion: nil, trustProfile: "dev"),
            trustedRoots: chain.roots
        )
        if case .success = mismatch { XCTFail("DAC leaf for another key must not attest") }
        // Without the test root the chain does not reach the pinned LukuID root.
        if case .success = verifyDeviceAttestation(
            DeviceAttestationInputs(id: "AB12CD34", key: device.publicKeyBase64, attestationSig: device.sign("AB12CD34:\(device.publicKeyBase64)"),
                                    certificateChain: chain.pemChain, created: nil, attestationAlg: nil, attestationPayloadVersion: nil, trustProfile: "dev")
        ) { XCTFail("Unpinned root must not attest") }
    }

    func testDACAndSLACBindingRequireMatchingKeyAndSerial() {
        let device = TestMLDSAKey()
        let chain = TestMLDSAChain(device: device)
        XCTAssertEqual(chain.serialHex, "0080ab12")
        if case .failure(let error) = verifyDACBinding(publicKeyBase64: device.publicKeyBase64, dacSerial: chain.serialHex, certificateChain: chain.pemChain, vendor: "LUKUID", trustProfile: "dev", trustedRoots: chain.roots) {
            XCTFail(error.reason)
        }
        if case .failure(let error) = verifySLACBinding(publicKeyBase64: device.publicKeyBase64, slacSerial: chain.serialHex, certificateChain: chain.pemChain, created: nil, trustProfile: "dev", trustedRoots: chain.roots) {
            XCTFail(error.reason)
        }
        let other = TestMLDSAKey()
        guard case .failure(let keyError) = verifyDACBinding(publicKeyBase64: other.publicKeyBase64, dacSerial: chain.serialHex, certificateChain: chain.pemChain, vendor: "LUKUID", trustProfile: "dev", trustedRoots: chain.roots) else {
            return XCTFail("DAC key mismatch must fail")
        }
        XCTAssertTrue(keyError.reason.contains("does not match the record public_key"))
        guard case .failure(let serialError) = verifyDACBinding(publicKeyBase64: device.publicKeyBase64, dacSerial: "01", certificateChain: chain.pemChain, vendor: "LUKUID", trustProfile: "dev", trustedRoots: chain.roots) else {
            return XCTFail("DAC serial mismatch must fail")
        }
        XCTAssertTrue(serialError.reason.contains("dac_serial"))
        if case .success = verifySLACBinding(publicKeyBase64: device.publicKeyBase64, slacSerial: "01", certificateChain: chain.pemChain, created: nil, trustProfile: "dev", trustedRoots: chain.roots) {
            XCTFail("SLAC serial mismatch must fail")
        }
        if case .success = verifyDACBinding(publicKeyBase64: device.publicKeyBase64, dacSerial: chain.serialHex, certificateChain: chain.pemChain, vendor: "LUKUID", trustProfile: "test", trustedRoots: chain.roots) {
            XCTFail("Wrong trust profile must fail")
        }
    }

    func testExpiredDACStillAttestsAtItsAnchor() {
        let device = TestMLDSAKey()
        let chain = TestMLDSAChain(device: device, leafNotBefore: Date(timeIntervalSinceNow: -20 * 86_400), leafNotAfter: Date(timeIntervalSinceNow: -10 * 86_400))
        let input = DeviceAttestationInputs(id: "u1", key: device.publicKeyBase64, attestationSig: device.sign("u1:\(device.publicKeyBase64)"),
                                            certificateChain: chain.pemChain, created: 4_102_444_800, attestationAlg: nil, attestationPayloadVersion: nil, trustProfile: "dev")
        if case .failure(let error) = verifyDeviceAttestation(input, trustedRoots: chain.roots) {
            XCTFail("unexpected attestation failure: \(error.reason)")
        }
    }

    func testRejectsTheLegacyEd25519SampleDACAttestation() {
        let envelope = getValidEnvelope()
        let identity = envelope["identity"] as! [String: Any]
        let device = envelope["device"] as! [String: Any]
        let chain = [
            envelope["attestation_dac_der"] as? String,
            envelope["attestation_manufacturer_der"] as? String,
            envelope["attestation_intermediate_der"] as? String
        ].compactMap { $0 }.map(pemFromDerBase64).joined()

        let payload = envelope["payload"] as! [String: Any]
        let input = DeviceAttestationInputs(
            id: device["device_id"] as! String,
            key: device["public_key"] as! String,
            attestationSig: (identity["dac_signature"] as? String) ?? (identity["signature"] as? String) ?? "",
            ctr: payload["ctr"] as? UInt64,
            vendor: device["vendor"] as? String,
            recordID: envelope["id"] as? String,
            certificateChain: chain,
            created: 4_102_444_800,
            attestationAlg: nil,
            attestationPayloadVersion: nil,
            trustProfile: "dev"
        )

        if case .success = verifyDeviceAttestation(input) {
            XCTFail("legacy Ed25519 evidence must not attest")
        }
    }
}
