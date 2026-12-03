// SPDX-License-Identifier: Apache-2.0
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

protocol MLDSAVerifier {
    func verify(signature: Data, message: Data, publicKey: Data) -> Bool
}

class MLDSANativeVerifier: MLDSAVerifier {
    func verify(signature: Data, message: Data, publicKey: Data) -> Bool {
        // ML-DSA-65 signatures are exactly 3309 bytes and raw public keys exactly 1952 bytes;
        // anything else (including an SPKI wrapper) is rejected, never trimmed.
        guard signature.count == mldsa65Bytes, publicKey.count == mldsa65PublicKeyBytes else {
            return false
        }
        let pubKeyRaw = publicKey

        let result = mldsa65Verify(
            signature: [UInt8](signature),
            message: [UInt8](message),
            publicKey: [UInt8](pubKeyRaw)
        )
        return result == 0
    }
}

#if canImport(CryptoKit) && compiler(>=6.2)
@available(iOS 26.0, macOS 26.0, *)
class CryptoKitMLDSAVerifier: MLDSAVerifier {
    func verify(signature: Data, message: Data, publicKey: Data) -> Bool {
        guard signature.count == mldsa65Bytes, publicKey.count == mldsa65PublicKeyBytes else {
            return false
        }
        let pubKeyRaw = publicKey
        
        do {
            let mldsaPublicKey = try MLDSA65.PublicKey(rawRepresentation: pubKeyRaw)
            return mldsaPublicKey.isValidSignature(signature, for: message)
        } catch {
            return false
        }
    }
}
#endif
