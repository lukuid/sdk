// SPDX-License-Identifier: Apache-2.0
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

protocol MLDSAVerifier {
    func verify(signature: Data, message: Data, publicKey: Data) -> Bool
}

/// CryptoKit on iOS/macOS 26+, else the vendored mldsa-native.
func platformMLDSAVerifier(_ level: MLDSALevel) -> MLDSAVerifier {
#if canImport(CryptoKit) && compiler(>=6.2)
    if #available(iOS 26.0, macOS 26.0, *) {
        return CryptoKitMLDSAVerifier(level: level)
    }
#endif
    return MLDSANativeVerifier(level: level)
}

class MLDSANativeVerifier: MLDSAVerifier {
    let level: MLDSALevel

    init(level: MLDSALevel = .mldsa65) {
        self.level = level
    }

    func verify(signature: Data, message: Data, publicKey: Data) -> Bool {
        // Raw keys and signatures of exactly the level's sizes; anything else (including an SPKI
        // wrapper) is rejected, never trimmed.
        guard signature.count == level.signatureBytes, publicKey.count == level.publicKeyBytes else {
            return false
        }
        return mldsaVerify(level, signature: [UInt8](signature), message: [UInt8](message), publicKey: [UInt8](publicKey)) == 0
    }
}

#if canImport(CryptoKit) && compiler(>=6.2)
@available(iOS 26.0, macOS 26.0, *)
class CryptoKitMLDSAVerifier: MLDSAVerifier {
    let level: MLDSALevel

    init(level: MLDSALevel = .mldsa65) {
        self.level = level
    }

    func verify(signature: Data, message: Data, publicKey: Data) -> Bool {
        guard signature.count == level.signatureBytes, publicKey.count == level.publicKeyBytes else {
            return false
        }
        do {
            switch level {
            case .mldsa65:
                return try MLDSA65.PublicKey(rawRepresentation: publicKey).isValidSignature(signature, for: message)
            case .mldsa87:
                return try MLDSA87.PublicKey(rawRepresentation: publicKey).isValidSignature(signature, for: message)
            }
        } catch {
            return false
        }
    }
}
#endif
