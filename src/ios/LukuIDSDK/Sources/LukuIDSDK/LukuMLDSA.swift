// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Security

/// dotluku "Signature Algorithm Profile (ML-DSA-65)": FIPS 204 ML-DSA-65, pure mode, empty context
/// string. Raw 1952-byte public keys, raw 3309-byte signatures, standard padded base64 without
/// whitespace. This is the only signature algorithm accepted for LukuID evidence and trust chains;
/// every helper here fails closed on any other key, signature or encoding.
enum LukuMLDSA {
    static let alg = "ML-DSA-65"
    static let publicKeyBytes = mldsa65PublicKeyBytes
    static let signatureBytes = mldsa65Bytes
    static let oid = "2.16.840.1.101.3.4.3.18"
    /// DER AlgorithmIdentifier { id-ml-dsa-65 } with absent parameters (RFC 9881).
    static let algorithmIdentifierDER = Data([0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12])

    private static let verifier: MLDSAVerifier = {
#if canImport(CryptoKit) && compiler(>=6.2)
        if #available(iOS 26.0, macOS 26.0, *) {
            return CryptoKitMLDSAVerifier()
        }
#endif
        return MLDSANativeVerifier()
    }()

    /// Strict standard base64: canonical padding, no whitespace, no URL alphabet.
    static func decodeBase64Strict(_ value: String?) -> Data? {
        guard let value, !value.isEmpty, let decoded = Data(base64Encoded: value),
              decoded.base64EncodedString() == value else { return nil }
        return decoded
    }

    static func decodePublicKey(_ base64: String?) -> Data? {
        guard let raw = decodeBase64Strict(base64), raw.count == publicKeyBytes else { return nil }
        return raw
    }

    static func decodeSignature(_ base64: String?) -> Data? {
        guard let raw = decodeBase64Strict(base64), raw.count == signatureBytes else { return nil }
        return raw
    }

    /// Verifies a raw ML-DSA-65 signature. Any other key or signature size fails.
    static func verify(publicKey: Data, message: Data, signature: Data) -> Bool {
        guard publicKey.count == publicKeyBytes, signature.count == signatureBytes else { return false }
        return verifier.verify(signature: Data(signature), message: Data(message), publicKey: Data(publicKey))
    }

    static func verifyBase64(publicKeyBase64: String?, message: Data, signatureBase64: String?) -> Bool {
        guard let key = decodePublicKey(publicKeyBase64), let signature = decodeSignature(signatureBase64) else { return false }
        return verify(publicKey: key, message: message, signature: signature)
    }

    /// A fresh ML-DSA-65 key pair from the vendored mldsa-native (raw public key, raw secret key).
    static func generateKeyPair() throws -> (publicKey: Data, secretKey: Data) {
        var seed = [UInt8](repeating: 0, count: mldsaSeedBytes)
        var publicKey = [UInt8](repeating: 0, count: mldsa65PublicKeyBytes)
        var secretKey = [UInt8](repeating: 0, count: mldsa65SecretKeyBytes)
        defer {
            for index in seed.indices { seed[index] = 0 }
            for index in secretKey.indices { secretKey[index] = 0 }
        }
        let status = seed.withUnsafeMutableBytes { bytes in
            SecRandomCopyBytes(kSecRandomDefault, bytes.count, bytes.baseAddress!)
        }
        guard status == errSecSuccess else { throw mldsaError("Secure randomness unavailable for ML-DSA-65 key generation") }
        guard mldsa65KeypairInternal(publicKey: &publicKey, secretKey: &secretKey, seed: &seed) == 0 else {
            throw mldsaError("ML-DSA-65 key generation failed")
        }
        return (Data(publicKey), Data(secretKey))
    }

    /// Signs [message] (pure, empty context) with a raw ML-DSA-65 secret key.
    static func sign(secretKey: Data, message: Data) throws -> Data {
        guard secretKey.count == mldsa65SecretKeyBytes else { throw mldsaError("ML-DSA-65 secret key must be \(mldsa65SecretKeyBytes) bytes") }
        var key = [UInt8](secretKey)
        defer { for index in key.indices { key[index] = 0 } }
        var signature = [UInt8](repeating: 0, count: mldsa65Bytes)
        var signatureLength = 0
        guard mldsa65Signature(signature: &signature, signatureLength: &signatureLength, message: [UInt8](message), secretKey: &key) == 0,
              signatureLength == mldsa65Bytes else {
            throw mldsaError("ML-DSA-65 signing failed")
        }
        return Data(signature)
    }

    /// dotluku "Signature Digest Link": base64(SHA-256(raw decoded signature)), nil when not base64.
    static func digestLink(_ signatureBase64: String?) -> String? {
        guard let raw = decodeBase64Strict(signatureBase64) else { return nil }
        return Data(SHA256.hash(data: raw)).base64EncodedString()
    }

    /// Genesis anchor: base64(SHA-256(raw 1952-byte public key)), nil for an invalid key.
    static func genesisLink(_ publicKeyBase64: String?) -> String? {
        guard let raw = decodePublicKey(publicKeyBase64) else { return nil }
        return Data(SHA256.hash(data: raw)).base64EncodedString()
    }

    private static func mldsaError(_ message: String) -> NSError {
        NSError(domain: "lukuid", code: -95, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
