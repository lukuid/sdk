// SPDX-License-Identifier: Apache-2.0
import Foundation

/// ML-DSA-65 helpers kept for compatibility. They delegate to the Signature Algorithm Registry
/// (SignatureAlgorithms.swift); new code looks the algorithm up by name or OID there.
enum LukuMLDSA {
    private static let mldsa65: SignatureAlgorithm = {
        guard let alg = SignatureAlgorithms.named("ML-DSA-65") else { preconditionFailure("ML-DSA-65 is not in the registry") }
        return alg
    }()

    static let alg = mldsa65.name
    static let publicKeyBytes = mldsa65.publicKeyBytes
    static let signatureBytes = mldsa65.signatureBytes
    static let oid = mldsa65.oid
    /// DER AlgorithmIdentifier { id-ml-dsa-65 } with absent parameters (RFC 9881).
    static let algorithmIdentifierDER = mldsa65.algorithmIdentifierDER

    /// Strict standard base64: canonical padding, no whitespace, no URL alphabet.
    static func decodeBase64Strict(_ value: String?) -> Data? {
        SignatureAlgorithms.decodeBase64Strict(value)
    }

    static func decodePublicKey(_ base64: String?) -> Data? {
        mldsa65.decodePublicKey(base64)
    }

    static func decodeSignature(_ base64: String?) -> Data? {
        mldsa65.decodeSignature(base64)
    }

    /// Verifies a raw ML-DSA-65 signature. Any other key or signature size fails.
    static func verify(publicKey: Data, message: Data, signature: Data) -> Bool {
        mldsa65.verify(publicKey: publicKey, signature: signature, message: message)
    }

    static func verifyBase64(publicKeyBase64: String?, message: Data, signatureBase64: String?) -> Bool {
        mldsa65.verifyBase64(publicKeyBase64: publicKeyBase64, signatureBase64: signatureBase64, message: message)
    }

    /// A fresh ML-DSA-65 key pair (raw public key, raw secret key).
    static func generateKeyPair() throws -> (publicKey: Data, secretKey: Data) {
        let pair = try mldsa65.generateKeyPair()
        return (pair.publicKey, pair.secretKey)
    }

    /// Signs [message] (pure, empty context) with a raw ML-DSA-65 secret key.
    static func sign(secretKey: Data, message: Data) throws -> Data {
        try mldsa65.sign(secretKey: secretKey, message: message)
    }

    /// dotluku "Signature Digest Link" (any registry signature size).
    static func digestLink(_ signatureBase64: String?) -> String? {
        SignatureAlgorithms.digestLink(signatureBase64)
    }

    /// Genesis anchor for a raw key of any registry size.
    static func genesisLink(_ publicKeyBase64: String?) -> String? {
        SignatureAlgorithms.genesisLink(publicKeyBase64)
    }
}
