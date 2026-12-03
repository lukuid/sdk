// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import XCTest
@testable import LukuIDSDK

// Genesis record rule (ML-DSA-65 profile): a native record is genesis iff its previous_signature
// equals base64(SHA-256(raw 1952-byte public key)); genesis_hash, if present, must match it.
// Genesis is identified by equality, never by length. Independent of the (reissuable) DAC.
final class GenesisRecordTests: XCTestCase {
    private func randomData(_ count: Int) -> Data {
        Data((0..<count).map { _ in UInt8.random(in: 0...255) })
    }

    private lazy var publicKey = TestMLDSAKey().publicKey
    private lazy var publicKeyB64 = publicKey.base64EncodedString()
    private lazy var keyHash = Data(SHA256.hash(data: publicKey)).base64EncodedString()

    func testAcceptsGenesisAnchoredToPublicKeyWithGenesisHash() {
        XCTAssertNil(genesisRecordIssue(previousSignature: keyHash, genesisHash: keyHash, publicKeyBase64: publicKeyB64, deviceID: "LUK-GENESIS"))
    }

    func testAcceptsGenesisAnchoredToPublicKeyWithoutGenesisHash() {
        XCTAssertNil(genesisRecordIssue(previousSignature: keyHash, genesisHash: "", publicKeyBase64: publicKeyB64, deviceID: "LUK-GENESIS"))
    }

    func testRejects32BytePreviousSignatureNotMatchingPublicKey() {
        // Every Signature Digest Link is 32 bytes, so a non-matching 32-byte value is a floating
        // anchor (a chained or sliced record), not a malformed genesis record.
        XCTAssertNil(genesisRecordIssue(previousSignature: randomData(32).base64EncodedString(), genesisHash: "", publicKeyBase64: publicKeyB64, deviceID: "LUK-GENESIS"))
    }

    func testLegacyEd25519KeyCannotAnchorTheFirstRecord() {
        let legacy = randomData(32)
        let legacyHash = Data(SHA256.hash(data: legacy)).base64EncodedString()
        let issue = genesisRecordIssue(previousSignature: legacyHash, genesisHash: legacyHash, publicKeyBase64: legacy.base64EncodedString(), deviceID: "LUK-GENESIS")
        XCTAssertEqual(issue?.code, "GENESIS_HASH_MISMATCH")
    }

    func testInvalidKeyIsOnlyAGenesisFailureOnTheFirstRecord() {
        XCTAssertNil(genesisRecordIssue(previousSignature: keyHash, genesisHash: "", publicKeyBase64: randomData(31).base64EncodedString(), deviceID: "LUK-GENESIS", firstForDevice: false))
    }

    func testRejectsGenesisWithoutValidPublicKey() {
        let issue = genesisRecordIssue(previousSignature: keyHash, genesisHash: keyHash, publicKeyBase64: randomData(31).base64EncodedString(), deviceID: "LUK-GENESIS")
        XCTAssertTrue(issue?.message.contains("public key missing or invalid") ?? false)
    }

    func testRejectsGenesisHashDifferingFromPreviousSignature() {
        let issue = genesisRecordIssue(previousSignature: keyHash, genesisHash: randomData(32).base64EncodedString(), publicKeyBase64: publicKeyB64, deviceID: "LUK-GENESIS")
        XCTAssertTrue(issue?.message.contains("genesis_hash that does not match previous_signature") ?? false)
    }

    func testSixtyFourBytePreviousSignatureIsNotGenesis() {
        XCTAssertNil(genesisRecordIssue(previousSignature: randomData(64).base64EncodedString(), genesisHash: "genesis_fake", publicKeyBase64: publicKeyB64, deviceID: "LUK-GENESIS"))
    }
}
