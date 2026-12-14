// SPDX-License-Identifier: Apache-2.0
import Foundation

// Bindings to the vendored mldsa-native multi-level build (Sources/MLDSANative,
// mldsa_native_multilevel.c): one symbol set per parameter set. Which algorithms LukuID
// accepts is decided only by the registry in SignatureAlgorithms.swift.

let mldsaSeedBytes = 32
let mldsa65Bytes = 3309
let mldsa65PublicKeyBytes = 1952
let mldsa65SecretKeyBytes = 4032

/// An mldsa-native parameter set compiled into this package, with its C buffer sizes.
enum MLDSALevel: Sendable {
    case mldsa65
    case mldsa87

    var publicKeyBytes: Int {
        switch self {
        case .mldsa65: return 1952
        case .mldsa87: return 2592
        }
    }

    var secretKeyBytes: Int {
        switch self {
        case .mldsa65: return 4032
        case .mldsa87: return 4896
        }
    }

    var signatureBytes: Int {
        switch self {
        case .mldsa65: return 3309
        case .mldsa87: return 4627
        }
    }
}

@_silgen_name("PQCP_MLDSA_NATIVE_MLDSA65_keypair_internal")
private func pqcpMLDSA65KeypairInternal(
    _ publicKey: UnsafeMutablePointer<UInt8>?,
    _ secretKey: UnsafeMutablePointer<UInt8>?,
    _ seed: UnsafePointer<UInt8>?
) -> Int32

@_silgen_name("PQCP_MLDSA_NATIVE_MLDSA65_signature")
private func pqcpMLDSA65Signature(
    _ signature: UnsafeMutablePointer<UInt8>?,
    _ signatureLength: UnsafeMutablePointer<Int>?,
    _ message: UnsafePointer<UInt8>?,
    _ messageLength: Int,
    _ context: UnsafePointer<UInt8>?,
    _ contextLength: Int,
    _ secretKey: UnsafePointer<UInt8>?
) -> Int32

@_silgen_name("PQCP_MLDSA_NATIVE_MLDSA65_signature_internal")
private func pqcpMLDSA65SignatureInternal(
    _ signature: UnsafeMutablePointer<UInt8>?,
    _ signatureLength: UnsafeMutablePointer<Int>?,
    _ message: UnsafePointer<UInt8>?,
    _ messageLength: Int,
    _ prefix: UnsafePointer<UInt8>?,
    _ prefixLength: Int,
    _ randomness: UnsafePointer<UInt8>?,
    _ secretKey: UnsafePointer<UInt8>?,
    _ externalMu: Int32
) -> Int32

@_silgen_name("PQCP_MLDSA_NATIVE_MLDSA65_verify")
private func pqcpMLDSA65Verify(
    _ signature: UnsafePointer<UInt8>?,
    _ signatureLength: Int,
    _ message: UnsafePointer<UInt8>?,
    _ messageLength: Int,
    _ context: UnsafePointer<UInt8>?,
    _ contextLength: Int,
    _ publicKey: UnsafePointer<UInt8>?
) -> Int32

@_silgen_name("PQCP_MLDSA_NATIVE_MLDSA87_keypair_internal")
private func pqcpMLDSA87KeypairInternal(
    _ publicKey: UnsafeMutablePointer<UInt8>?,
    _ secretKey: UnsafeMutablePointer<UInt8>?,
    _ seed: UnsafePointer<UInt8>?
) -> Int32

@_silgen_name("PQCP_MLDSA_NATIVE_MLDSA87_signature")
private func pqcpMLDSA87Signature(
    _ signature: UnsafeMutablePointer<UInt8>?,
    _ signatureLength: UnsafeMutablePointer<Int>?,
    _ message: UnsafePointer<UInt8>?,
    _ messageLength: Int,
    _ context: UnsafePointer<UInt8>?,
    _ contextLength: Int,
    _ secretKey: UnsafePointer<UInt8>?
) -> Int32

@_silgen_name("PQCP_MLDSA_NATIVE_MLDSA87_signature_internal")
private func pqcpMLDSA87SignatureInternal(
    _ signature: UnsafeMutablePointer<UInt8>?,
    _ signatureLength: UnsafeMutablePointer<Int>?,
    _ message: UnsafePointer<UInt8>?,
    _ messageLength: Int,
    _ prefix: UnsafePointer<UInt8>?,
    _ prefixLength: Int,
    _ randomness: UnsafePointer<UInt8>?,
    _ secretKey: UnsafePointer<UInt8>?,
    _ externalMu: Int32
) -> Int32

@_silgen_name("PQCP_MLDSA_NATIVE_MLDSA87_verify")
private func pqcpMLDSA87Verify(
    _ signature: UnsafePointer<UInt8>?,
    _ signatureLength: Int,
    _ message: UnsafePointer<UInt8>?,
    _ messageLength: Int,
    _ context: UnsafePointer<UInt8>?,
    _ contextLength: Int,
    _ publicKey: UnsafePointer<UInt8>?
) -> Int32

/// Key pair from a 32-byte seed. The buffers must have the level's sizes.
func mldsaKeypairInternal(_ level: MLDSALevel, publicKey: inout [UInt8], secretKey: inout [UInt8], seed: inout [UInt8]) -> Int32 {
    guard publicKey.count == level.publicKeyBytes, secretKey.count == level.secretKeyBytes, seed.count == mldsaSeedBytes else { return -1 }
    switch level {
    case .mldsa65: return pqcpMLDSA65KeypairInternal(&publicKey, &secretKey, &seed)
    case .mldsa87: return pqcpMLDSA87KeypairInternal(&publicKey, &secretKey, &seed)
    }
}

/// Hedged signature (pure mode, empty context).
func mldsaSignature(_ level: MLDSALevel, signature: inout [UInt8], signatureLength: inout Int, message: [UInt8], secretKey: inout [UInt8]) -> Int32 {
    guard signature.count == level.signatureBytes, secretKey.count == level.secretKeyBytes else { return -1 }
    return message.withUnsafeBufferPointer { messagePtr -> Int32 in
        switch level {
        case .mldsa65:
            return pqcpMLDSA65Signature(&signature, &signatureLength, messagePtr.baseAddress, message.count, nil, 0, &secretKey)
        case .mldsa87:
            return pqcpMLDSA87Signature(&signature, &signatureLength, messagePtr.baseAddress, message.count, nil, 0, &secretKey)
        }
    }
}

/// Deterministic signature (pure mode, empty context, all-zero randomness): known-answer self-tests only.
func mldsaSignatureDeterministic(_ level: MLDSALevel, signature: inout [UInt8], signatureLength: inout Int, message: [UInt8], secretKey: inout [UInt8]) -> Int32 {
    guard signature.count == level.signatureBytes, secretKey.count == level.secretKeyBytes else { return -1 }
    // FIPS 204 pure-mode prefix for an empty context: 0x00 (pure), 0x00 (context length).
    let prefix: [UInt8] = [0, 0]
    let randomness = [UInt8](repeating: 0, count: 32)
    return message.withUnsafeBufferPointer { messagePtr -> Int32 in
        switch level {
        case .mldsa65:
            return pqcpMLDSA65SignatureInternal(&signature, &signatureLength, messagePtr.baseAddress, message.count, prefix, prefix.count, randomness, &secretKey, 0)
        case .mldsa87:
            return pqcpMLDSA87SignatureInternal(&signature, &signatureLength, messagePtr.baseAddress, message.count, prefix, prefix.count, randomness, &secretKey, 0)
        }
    }
}

/// 0 when the signature verifies (pure mode, empty context).
func mldsaVerify(_ level: MLDSALevel, signature: [UInt8], message: [UInt8], publicKey: [UInt8]) -> Int32 {
    guard signature.count == level.signatureBytes, publicKey.count == level.publicKeyBytes else { return -1 }
    return signature.withUnsafeBufferPointer { signaturePtr -> Int32 in
        message.withUnsafeBufferPointer { messagePtr -> Int32 in
            publicKey.withUnsafeBufferPointer { publicKeyPtr -> Int32 in
                switch level {
                case .mldsa65:
                    return pqcpMLDSA65Verify(signaturePtr.baseAddress, signature.count, messagePtr.baseAddress, message.count, nil, 0, publicKeyPtr.baseAddress)
                case .mldsa87:
                    return pqcpMLDSA87Verify(signaturePtr.baseAddress, signature.count, messagePtr.baseAddress, message.count, nil, 0, publicKeyPtr.baseAddress)
                }
            }
        }
    }
}

// ML-DSA-65 wrappers kept for compatibility.

func mldsa65KeypairInternal(publicKey: inout [UInt8], secretKey: inout [UInt8], seed: inout [UInt8]) -> Int32 {
    mldsaKeypairInternal(.mldsa65, publicKey: &publicKey, secretKey: &secretKey, seed: &seed)
}

func mldsa65Signature(signature: inout [UInt8], signatureLength: inout Int, message: [UInt8], secretKey: inout [UInt8]) -> Int32 {
    mldsaSignature(.mldsa65, signature: &signature, signatureLength: &signatureLength, message: message, secretKey: &secretKey)
}

func mldsa65Verify(signature: [UInt8], message: [UInt8], publicKey: [UInt8]) -> Int32 {
    mldsaVerify(.mldsa65, signature: signature, message: message, publicKey: publicKey)
}
