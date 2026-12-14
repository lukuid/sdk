// SPDX-License-Identifier: Apache-2.0
// The LukuID Signature Algorithm Registry (dotluku "Signature Algorithms").
//
// Every LukuID signature names its algorithm (record `alg`, `exporter_alg`, seal `alg`,
// `collector_attestation.alg`, device info `alg`, certificate OIDs) and is checked with that
// algorithm, looked up here. Nothing else in this package knows which algorithms exist.
//
// To add an algorithm: add an entry to `SignatureAlgorithms.all` and its known answer to
// `SignatureAlgorithms.selfTestKnownAnswers` (and to samples/algorithms/registry.json and
// vectors.json; the tests compare them). To change the algorithm new keys use: change
// `SignatureAlgorithms.defaultAlgorithmName`.
import CryptoKit
import Foundation
import Security

/// A key pair of a registry algorithm (raw keys in the algorithm's standard encoding).
public struct SignatureKeyPair: Sendable {
    /// Registry name, e.g. `ML-DSA-65`.
    public let alg: String
    public let publicKey: Data
    public let secretKey: Data
}

/// One registry entry: FIPS 204 ML-DSA, pure mode, empty context, hedged signing.
public struct SignatureAlgorithm: Equatable, Sendable {
    /// The `alg` value written into evidence (exact, case-sensitive).
    public let name: String
    /// Dotted OID used for both SubjectPublicKeyInfo and signatureAlgorithm (absent parameters).
    public let oid: String
    public let publicKeyBytes: Int
    public let secretKeyBytes: Int
    public let signatureBytes: Int
    let level: MLDSALevel

    /// A key pair from a 32-byte seed (deterministic), or a fresh random one.
    public func generateKeyPair(seed: Data? = nil) throws -> SignatureKeyPair {
        var seedBytes: [UInt8]
        if let seed {
            guard seed.count == mldsaSeedBytes else { throw signatureAlgorithmError("\(name) seed must be \(mldsaSeedBytes) bytes") }
            seedBytes = [UInt8](seed)
        } else {
            seedBytes = [UInt8](repeating: 0, count: mldsaSeedBytes)
            let status = seedBytes.withUnsafeMutableBytes { bytes in
                SecRandomCopyBytes(kSecRandomDefault, bytes.count, bytes.baseAddress!)
            }
            guard status == errSecSuccess else { throw signatureAlgorithmError("Secure randomness unavailable for \(name) key generation") }
        }
        var publicKey = [UInt8](repeating: 0, count: publicKeyBytes)
        var secretKey = [UInt8](repeating: 0, count: secretKeyBytes)
        defer {
            for index in seedBytes.indices { seedBytes[index] = 0 }
            for index in secretKey.indices { secretKey[index] = 0 }
        }
        guard mldsaKeypairInternal(level, publicKey: &publicKey, secretKey: &secretKey, seed: &seedBytes) == 0 else {
            throw signatureAlgorithmError("\(name) key generation failed")
        }
        return SignatureKeyPair(alg: name, publicKey: Data(publicKey), secretKey: Data(secretKey))
    }

    /// Hedged (randomized) signature over the exact message bytes.
    public func sign(secretKey: Data, message: Data) throws -> Data {
        try sign(secretKey: secretKey, message: message, deterministic: false)
    }

    /// Deterministic signature (no randomness), for known-answer self-tests only.
    func signDeterministic(secretKey: Data, message: Data) throws -> Data {
        try sign(secretKey: secretKey, message: message, deterministic: true)
    }

    private func sign(secretKey: Data, message: Data, deterministic: Bool) throws -> Data {
        guard secretKey.count == secretKeyBytes else { throw signatureAlgorithmError("\(name) secret key must be \(secretKeyBytes) bytes") }
        var key = [UInt8](secretKey)
        defer { for index in key.indices { key[index] = 0 } }
        var signature = [UInt8](repeating: 0, count: signatureBytes)
        var signatureLength = 0
        let status = deterministic
            ? mldsaSignatureDeterministic(level, signature: &signature, signatureLength: &signatureLength, message: [UInt8](message), secretKey: &key)
            : mldsaSignature(level, signature: &signature, signatureLength: &signatureLength, message: [UInt8](message), secretKey: &key)
        guard status == 0, signatureLength == signatureBytes else { throw signatureAlgorithmError("\(name) signing failed") }
        return Data(signature)
    }

    /// False (never a throw) for a wrong signature or a key/signature of another size.
    public func verify(publicKey: Data, signature: Data, message: Data) -> Bool {
        guard publicKey.count == publicKeyBytes, signature.count == signatureBytes else { return false }
        return platformMLDSAVerifier(level).verify(signature: Data(signature), message: Data(message), publicKey: Data(publicKey))
    }

    /// The raw public key in strict base64 [value], or nil (wrong encoding or size).
    public func decodePublicKey(_ value: String?) -> Data? {
        guard let raw = SignatureAlgorithms.decodeBase64Strict(value), raw.count == publicKeyBytes else { return nil }
        return raw
    }

    /// The raw signature in strict base64 [value], or nil (wrong encoding or size).
    public func decodeSignature(_ value: String?) -> Data? {
        guard let raw = SignatureAlgorithms.decodeBase64Strict(value), raw.count == signatureBytes else { return nil }
        return raw
    }

    /// Verifies a base64 signature over [message] with a base64 raw public key.
    public func verifyBase64(publicKeyBase64: String?, signatureBase64: String?, message: Data) -> Bool {
        guard let key = decodePublicKey(publicKeyBase64), let signature = decodeSignature(signatureBase64) else { return false }
        return verify(publicKey: key, signature: signature, message: message)
    }

    /// DER AlgorithmIdentifier { oid } with absent parameters (RFC 9881).
    var algorithmIdentifierDER: Data {
        derTLV(0x30, derTLV(0x06, oidContentBytes(oid)))
    }

    /// DER SubjectPublicKeyInfo carrying a raw public key of this algorithm.
    func subjectPublicKeyInfoDER(_ publicKey: Data) -> Data {
        derTLV(0x30, algorithmIdentifierDER + derTLV(0x03, Data([0x00]) + publicKey))
    }
}

public enum SignatureAlgorithms {
    /// The registry. Order does not matter; names, OIDs and sizes are unique.
    public static let all: [SignatureAlgorithm] = [
        SignatureAlgorithm(name: "ML-DSA-65", oid: "2.16.840.1.101.3.4.3.18",
                           publicKeyBytes: 1952, secretKeyBytes: 4032, signatureBytes: 3309, level: .mldsa65),
        SignatureAlgorithm(name: "ML-DSA-87", oid: "2.16.840.1.101.3.4.3.19",
                           publicKeyBytes: 2592, secretKeyBytes: 4896, signatureBytes: 4627, level: .mldsa87)
    ]

    /// The algorithm new keys use (devices, exporters, seals, app keys). Existing keys keep theirs.
    public static let defaultAlgorithmName = "ML-DSA-65"

    /// The algorithm of a key whose evidence or storage does not name one: device info from
    /// firmware that predates the `alg` field, and keys stored before algorithms were named.
    /// Every such key is ML-DSA-65. Records always name their `alg`.
    public static let legacyUndeclaredAlgorithmName = "ML-DSA-65"

    /// dotluku "Algorithm Binding": the only algorithm that may use the legacy forms whose signed
    /// payload does not contain `alg` (records before version 1.1, collector attestations of such
    /// records, device protocol payloads from firmware that reports no `alg`). It was the only
    /// algorithm when those forms were signed; any other algorithm in a legacy form is
    /// RECORD_ALG_UNSUPPORTED.
    public static let legacyUnboundAlgorithmName = "ML-DSA-65"

    /// dotluku "Algorithm Binding": true when a record `version` ("M.m" or "M.m.p", a string of
    /// decimal components) is 1.1 or later, so its canonical string carries `alg` right after the
    /// public key. Absent, earlier, non-string or unparseable versions use the legacy form.
    public static func recordVersionBindsAlgorithm(_ version: Any?) -> Bool {
        guard let version = version as? String else { return false }
        let parts = version.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 2 || parts.count == 3,
              parts.allSatisfy({ part in !part.isEmpty && part.allSatisfy { $0.isASCII && $0.isNumber } }),
              let major = Int(parts[0]), let minor = Int(parts[1]) else { return false }
        return major > 1 || (major == 1 && minor >= 1)
    }

    /// The default algorithm's registry entry.
    public static var defaultAlgorithm: SignatureAlgorithm {
        guard let alg = named(defaultAlgorithmName) else {
            preconditionFailure("defaultAlgorithmName \(defaultAlgorithmName) is not in the registry")
        }
        return alg
    }

    /// The entry for an exact `alg` name, or nil when it is not in the registry.
    public static func named(_ name: String?) -> SignatureAlgorithm? {
        guard let name else { return nil }
        return all.first { $0.name == name }
    }

    /// The entry for a dotted certificate OID, or nil.
    public static func byOID(_ oid: String?) -> SignatureAlgorithm? {
        guard let oid else { return nil }
        return all.first { $0.oid == oid }
    }

    /// The entry whose AlgorithmIdentifier (OID, absent parameters) is exactly [der], or nil.
    static func byAlgorithmIdentifierDER(_ der: Data) -> SignatureAlgorithm? {
        all.first { $0.algorithmIdentifierDER == der }
    }

    /// "ML-DSA-65, ML-DSA-87" for messages.
    static var namesDescription: String { all.map(\.name).joined(separator: ", ") }

    /// Strict standard base64: canonical padding, no whitespace, no URL alphabet.
    static func decodeBase64Strict(_ value: String?) -> Data? {
        guard let value, !value.isEmpty, let decoded = Data(base64Encoded: value),
              decoded.base64EncodedString() == value else { return nil }
        return decoded
    }

    /// dotluku "Signature Digest Link": base64(SHA-256(raw signature)) for a signature of any
    /// registry size; nil otherwise (such a record can never be a valid link target).
    static func digestLink(_ signatureBase64: String?) -> String? {
        guard let raw = decodeBase64Strict(signatureBase64), all.contains(where: { $0.signatureBytes == raw.count }) else { return nil }
        return Data(SHA256.hash(data: raw)).base64EncodedString()
    }

    /// dotluku "Genesis Anchoring": base64(SHA-256(raw public key)) for a key of any registry
    /// size (of [alg]'s size when given); nil for an invalid key.
    static func genesisLink(_ publicKeyBase64: String?, alg: SignatureAlgorithm? = nil) -> String? {
        guard let raw = decodeBase64Strict(publicKeyBase64),
              alg.map({ $0.publicKeyBytes == raw.count }) ?? all.contains(where: { $0.publicKeyBytes == raw.count }) else { return nil }
        return Data(SHA256.hash(data: raw)).base64EncodedString()
    }

    /// True when base64 [value] is a raw public key of [alg] (or of any registry algorithm without one).
    static func isRegistryPublicKey(_ value: String?, alg: SignatureAlgorithm?) -> Bool {
        if let alg { return alg.decodePublicKey(value) != nil }
        guard let raw = decodeBase64Strict(value) else { return false }
        return all.contains { $0.publicKeyBytes == raw.count }
    }

    /// Self-test known answers per registry algorithm: SHA-256 (lowercase hex) of the key pair
    /// from seed 0x00..0x1f and of the deterministic signature of `LUKUID-KAT-<alg>`. Same values
    /// as samples/algorithms/vectors.json `known_answers`; add one when adding an algorithm.
    static let selfTestKnownAnswers: [String: (publicKey: String, secretKey: String, signature: String)] = [
        "ML-DSA-65": (
            publicKey: "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
            secretKey: "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063",
            signature: "dd5fdf658eb483bc82157c47cdafa0bc4ef69f75dd9e7b385c134bc08629f298"
        ),
        "ML-DSA-87": (
            publicKey: "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
            secretKey: "764d3e223ed90c07bc91a0ab6ecd170e5c66ffe39f7039298596039a36005435",
            signature: "1ee7e21bf31712465d91f6b81a2b5cdfe16b35c3add50fc620b2fb5975a3c18b"
        )
    ]

    /// Known-answer self-test of every registry algorithm: key generation from seed 0x00..0x1f and
    /// deterministic signing must reproduce the known answer, the signature must verify, and a
    /// changed message or a flipped signature bit must be rejected. An algorithm without a known
    /// answer fails. Ids: `LUKUID-KAT-<ALG without dashes>-KEYGEN-01`, `-SIGN-01`, `-VERIFY-01`,
    /// `-REJECT-MSG-01`, `-REJECT-SIG-01`.
    static func selfTestResults() -> [SelfTestResult] {
        var results: [SelfTestResult] = []
        func hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
        for alg in all {
            let tag = "LUKUID-KAT-" + alg.name.replacingOccurrences(of: "-", with: "")
            let ids = (keygen: "\(tag)-KEYGEN-01", sign: "\(tag)-SIGN-01", verify: "\(tag)-VERIFY-01",
                       rejectMessage: "\(tag)-REJECT-MSG-01", rejectSignature: "\(tag)-REJECT-SIG-01")
            do {
                guard let known = selfTestKnownAnswers[alg.name] else { throw signatureAlgorithmError("No known answer for \(alg.name)") }
                let seed = Data((0..<32).map { UInt8($0) })
                let message = Data("LUKUID-KAT-\(alg.name)".utf8)
                let pair = try alg.generateKeyPair(seed: seed)
                results.append(SelfTestResult(alg: alg.name, operation: "KEYGEN",
                                              passed: hex(pair.publicKey) == known.publicKey && hex(pair.secretKey) == known.secretKey, id: ids.keygen))
                let signature = try alg.signDeterministic(secretKey: pair.secretKey, message: message)
                results.append(SelfTestResult(alg: alg.name, operation: "SIGN",
                                              passed: signature.count == alg.signatureBytes && hex(signature) == known.signature, id: ids.sign))
                results.append(SelfTestResult(alg: alg.name, operation: "VERIFY",
                                              passed: alg.verify(publicKey: pair.publicKey, signature: signature, message: message), id: ids.verify))
                results.append(SelfTestResult(alg: alg.name, operation: "REJECT",
                                              passed: !alg.verify(publicKey: pair.publicKey, signature: signature, message: Data("LUKUID-KAT-\(alg.name)!".utf8)), id: ids.rejectMessage))
                var tampered = [UInt8](signature)
                tampered[100] ^= 0x01
                results.append(SelfTestResult(alg: alg.name, operation: "REJECT",
                                              passed: !alg.verify(publicKey: pair.publicKey, signature: Data(tampered), message: message), id: ids.rejectSignature))
            } catch {
                results.append(SelfTestResult(alg: alg.name, operation: "KEYGEN", passed: false, id: ids.keygen))
                results.append(SelfTestResult(alg: alg.name, operation: "SIGN", passed: false, id: ids.sign))
                results.append(SelfTestResult(alg: alg.name, operation: "VERIFY", passed: false, id: ids.verify))
                results.append(SelfTestResult(alg: alg.name, operation: "REJECT", passed: false, id: ids.rejectMessage))
                results.append(SelfTestResult(alg: alg.name, operation: "REJECT", passed: false, id: ids.rejectSignature))
            }
        }
        return results
    }
}

/// A certificate whose own key and signature algorithm are registry algorithms with absent
/// parameters and whose inner and outer signature algorithms agree. The two may differ: the
/// signature algorithm is the issuer key's.
struct RegistryCertificate {
    let keyAlgorithm: SignatureAlgorithm
    let publicKey: Data
    let signatureAlgorithm: SignatureAlgorithm
}

func registryCertificate(_ certificate: SecCertificate) -> RegistryCertificate? {
    guard let data = SecCertificateCopyData(certificate) as Data?,
          let fields = try? ASN1Parser.extractCertificateAlgorithms(data),
          fields.tbsSignatureAlgorithm == fields.signatureAlgorithm,
          let signatureAlgorithm = SignatureAlgorithms.byAlgorithmIdentifierDER(fields.signatureAlgorithm),
          let keyAlgorithm = SignatureAlgorithms.byAlgorithmIdentifierDER(fields.publicKeyAlgorithm),
          fields.publicKeyUnusedBits == 0,
          fields.publicKey.count == keyAlgorithm.publicKeyBytes else {
        return nil
    }
    return RegistryCertificate(keyAlgorithm: keyAlgorithm, publicKey: Data(fields.publicKey), signatureAlgorithm: signatureAlgorithm)
}

private func signatureAlgorithmError(_ message: String) -> NSError {
    NSError(domain: "lukuid", code: -95, userInfo: [NSLocalizedDescriptionKey: message])
}

private func oidContentBytes(_ oid: String) -> Data {
    let parts = oid.split(separator: ".").compactMap { UInt64($0) }
    guard parts.count >= 2 else { return Data() }
    var out: [UInt8] = [UInt8(40 * parts[0] + parts[1])]
    for part in parts.dropFirst(2) {
        var chunk: [UInt8] = [UInt8(part & 0x7f)]
        var value = part >> 7
        while value > 0 {
            chunk.insert(UInt8(value & 0x7f) | 0x80, at: 0)
            value >>= 7
        }
        out.append(contentsOf: chunk)
    }
    return Data(out)
}

private func derTLV(_ tag: UInt8, _ content: Data) -> Data {
    var out = Data([tag])
    if content.count < 0x80 {
        out.append(UInt8(content.count))
    } else {
        var bytes: [UInt8] = []
        var value = content.count
        while value > 0 {
            bytes.insert(UInt8(value & 0xff), at: 0)
            value >>= 8
        }
        out.append(0x80 | UInt8(bytes.count))
        out.append(contentsOf: bytes)
    }
    out.append(content)
    return out
}
