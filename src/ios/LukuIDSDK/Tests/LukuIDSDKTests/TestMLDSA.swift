// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Security
@testable import LukuIDSDK

/// Test-only ML-DSA-65 keys and a throwaway ML-DSA-65 PKI (never the pinned LukuID root).
struct TestMLDSAKey {
    let publicKey: Data
    let secretKey: Data
    var publicKeyBase64: String { publicKey.base64EncodedString() }

    init() {
        let pair = try! LukuMLDSA.generateKeyPair()
        publicKey = pair.publicKey
        secretKey = pair.secretKey
    }

    func sign(_ message: String) -> String {
        try! LukuMLDSA.sign(secretKey: secretKey, message: Data(message.utf8)).base64EncodedString()
    }

    func signer() -> LukuSigner {
        try! LukuSigner(secretKey: secretKey, publicKeyBase64: publicKeyBase64)
    }
}

enum TestMLDSA {
    /// dotluku "Signature Digest Link" of a base64 signature.
    static func link(_ signatureBase64: String) -> String { LukuMLDSA.digestLink(signatureBase64)! }
    /// Genesis anchor for a base64 raw public key.
    static func genesis(_ publicKeyBase64: String) -> String { LukuMLDSA.genesisLink(publicKeyBase64)! }
}

/// Minimal DER encoder for building ML-DSA-65 test certificates.
enum TestDER {
    static func tlv(_ tag: UInt8, _ content: Data) -> Data {
        var out = Data([tag])
        let length = content.count
        if length < 0x80 {
            out.append(UInt8(length))
        } else {
            var bytes: [UInt8] = []
            var value = length
            while value > 0 { bytes.insert(UInt8(value & 0xff), at: 0); value >>= 8 }
            out.append(0x80 | UInt8(bytes.count))
            out.append(contentsOf: bytes)
        }
        out.append(content)
        return out
    }
    static func sequence(_ items: Data...) -> Data { tlv(0x30, items.reduce(Data(), +)) }
    static func set(_ items: Data...) -> Data { tlv(0x31, items.reduce(Data(), +)) }
    static func integer(_ contentOctets: Data) -> Data { tlv(0x02, contentOctets) }
    static func utf8(_ value: String) -> Data { tlv(0x0c, Data(value.utf8)) }
    static func bitString(_ content: Data) -> Data { tlv(0x03, Data([0x00]) + content) }
    static func generalizedTime(_ date: Date) -> Data {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "yyyyMMddHHmmss'Z'"
        return tlv(0x18, Data(formatter.string(from: date).utf8))
    }
    /// Name with CN / O / OU attributes (OIDs 2.5.4.3 / 2.5.4.10 / 2.5.4.11).
    static func name(cn: String, o: String, ou: String? = nil) -> Data {
        func attribute(_ oid: UInt8, _ value: String) -> Data {
            set(sequence(tlv(0x06, Data([0x55, 0x04, oid])), utf8(value)))
        }
        var content = attribute(0x03, cn) + attribute(0x0a, o)
        if let ou { content += attribute(0x0b, ou) }
        return tlv(0x30, content)
    }

    /// An ML-DSA-65 certificate for [subjectKey], signed by [issuerKey] (both raw ML-DSA-65).
    static func certificate(serial: Data, subject: Data, issuer: Data, subjectKey: Data, issuerKey: TestMLDSAKey,
                            notBefore: Date = Date(timeIntervalSinceNow: -365 * 86_400),
                            notAfter: Date = Date(timeIntervalSinceNow: 365 * 86_400)) -> Data {
        let alg = LukuMLDSA.algorithmIdentifierDER
        let tbs = sequence(
            tlv(0xa0, integer(Data([0x02]))),
            integer(serial),
            alg,
            issuer,
            sequence(generalizedTime(notBefore), generalizedTime(notAfter)),
            subject,
            sequence(alg, bitString(subjectKey))
        )
        let signature = try! LukuMLDSA.sign(secretKey: issuerKey.secretKey, message: tbs)
        return sequence(tbs, alg, bitString(signature))
    }

    static func pem(_ certificates: Data...) -> String {
        certificates.map { "-----BEGIN CERTIFICATE-----\n\($0.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed]))\n-----END CERTIFICATE-----\n" }.joined()
    }
}

/// A throwaway root, a `lukuid-dev` intermediate and a DAC/SLAC-style leaf for [device].
struct TestMLDSAChain {
    let rootKey: TestMLDSAKey
    let intermediateKey: TestMLDSAKey
    let root: Data
    let intermediate: Data
    let leaf: Data
    let serialHex: String

    init(device: TestMLDSAKey, serial: Data = Data([0x00, 0x80, 0xab, 0x12]), leafNotBefore: Date? = nil, leafNotAfter: Date? = nil) {
        let rootKey = TestMLDSAKey()
        let intermediateKey = TestMLDSAKey()
        self.rootKey = rootKey
        self.intermediateKey = intermediateKey
        let rootName = TestDER.name(cn: "Test ML-DSA Root", o: "LukuID")
        let intermediateName = TestDER.name(cn: "Test Intermediate", o: "LukuID", ou: "lukuid-dev")
        root = TestDER.certificate(serial: Data([0x01]), subject: rootName, issuer: rootName, subjectKey: rootKey.publicKey, issuerKey: rootKey)
        intermediate = TestDER.certificate(serial: Data([0x02]), subject: intermediateName, issuer: rootName, subjectKey: intermediateKey.publicKey, issuerKey: rootKey)
        leaf = TestDER.certificate(serial: serial, subject: TestDER.name(cn: "Device", o: "LUKUID"), issuer: intermediateName,
                                   subjectKey: device.publicKey, issuerKey: intermediateKey,
                                   notBefore: leafNotBefore ?? Date(timeIntervalSinceNow: -86_400),
                                   notAfter: leafNotAfter ?? Date(timeIntervalSinceNow: 365 * 86_400))
        serialHex = serial.map { String(format: "%02x", $0) }.joined()
    }

    var roots: [SecCertificate] { [SecCertificateCreateWithData(nil, root as CFData)!] }
    var pemChain: String { TestDER.pem(leaf, intermediate) }
}
