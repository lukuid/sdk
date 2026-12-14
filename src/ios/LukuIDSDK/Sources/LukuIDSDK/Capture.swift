// SPDX-License-Identifier: Apache-2.0
// `capture`: the device makes one signed record now, stores it, and returns it. A challenge
// token becomes the record's signed nonce, which proves the record was made after the token
// was issued.
import Foundation

/// The stored record returned by `capture`.
public struct CaptureResult: @unchecked Sendable {
    /// The stored record's ID (as `get` would return it).
    public let id: String
    /// `scan` or `environment`.
    public let type: String
    /// The record as decoded from the device.
    public let record: [String: Any]
    /// The record's signed nonce ("" when none).
    public let nonce: String
}

/// A capture that failed (`code`: INVALID_ARG, RECORD_SIGNATURE_INVALID, NONCE_MISMATCH, …).
public struct CaptureError: Error, LocalizedError {
    public let code: String
    public let message: String
    public var errorDescription: String? { message }

    public init(code: String, message: String) {
        self.code = code
        self.message = message
    }
}

public enum Capture {
    /// How long the Animal Reader waits for a tag.
    public static let windowSeconds: TimeInterval = 60

    /// 16–31 characters from `A–Z a–z 0–9 - _ . ~ + / =` (never `:`).
    public static func isValidToken(_ token: String) -> Bool {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~+/=")
        return (16...31).contains(token.count) && token.allSatisfy { allowed.contains($0) }
    }

    /// A fresh random 24-character URL-safe token (144 bits).
    public static func createToken() -> String {
        let bytes = (0..<18).map { _ in UInt8.random(in: 0...255) }
        return Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
    }

    /// Checks a `capture` reply: the record's signature over its canonical string must verify with
    /// the device key, using the record's registry `alg` (absent: ML-DSA-65, firmware that predates
    /// `alg`; not in the registry: RECORD_ALG_UNSUPPORTED; a record before version 1.1 whose canonical
    /// string does not sign its alg: ML-DSA-65 only; from 1.1 the signed alg must equal `alg`), and with a token the signed canonical string and the payload
    /// must both carry it as the nonce. Field-by-field canonical recomputation and certificate
    /// chains are checked when the record is exported or verified as evidence.
    public static func verifyReply(_ reply: Any, publicKey: String, token: String?) throws -> CaptureResult {
        guard let full = (reply as? [String: Any])?["full_record"] as? [String: Any] else {
            throw CaptureError(code: "CAPTURE_INVALID_REPLY", message: "The device reply holds no record")
        }
        let scan = full["scan_record"] as? [String: Any]
        guard let record = scan ?? (full["env_record"] as? [String: Any]) else {
            throw CaptureError(code: "CAPTURE_INVALID_REPLY", message: "The device reply holds no record")
        }
        let type = scan != nil ? "scan" : "environment"
        let canonical = record["canonical_string"] as? String ?? ""
        let signature: Data? = (record["signature"] as? Data) ?? (record["signature"] as? String).flatMap { Data(base64Encoded: $0) }
        let algName = (record["alg"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? SignatureAlgorithms.legacyUndeclaredAlgorithmName
        guard let alg = SignatureAlgorithms.named(algName) else {
            throw CaptureError(code: "RECORD_ALG_UNSUPPORTED", message: "The captured record uses algorithm \(algName), which is not in the signature algorithm registry")
        }
        // Algorithm Binding: a record of version 1.1 or later signs its alg right after the public key;
        // an earlier (or unversioned) record does not, which is accepted only for ML-DSA-65.
        let bindsAlg = SignatureAlgorithms.recordVersionBindsAlgorithm(record["version"])
        guard bindsAlg || alg.name == SignatureAlgorithms.legacyUnboundAlgorithmName else {
            throw CaptureError(code: "RECORD_ALG_UNSUPPORTED", message: "The captured record uses \(alg.name) in the legacy canonical form without alg (record version before 1.1)")
        }
        guard !canonical.isEmpty, let signature,
              let keyData = alg.decodePublicKey(publicKey),
              alg.verify(publicKey: keyData, signature: signature, message: Data(canonical.utf8)) else {
            throw CaptureError(code: "RECORD_SIGNATURE_INVALID", message: "The captured record signature does not verify with the device key")
        }
        let fields = canonical.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        if bindsAlg {
            // device_id:public_key:alg:… — the signed alg must be the record's alg.
            guard fields.count > 2, fields[2] == alg.name else {
                throw CaptureError(code: "RECORD_CANONICAL_MISMATCH", message: "The captured record's signed alg does not match its alg \(alg.name)")
            }
        }
        let nonce = ((record["payload"] as? [String: Any])?["nonce"] as? String) ?? ""
        if let token {
            // Scan: nonce is the 9th canonical field (10th with the signed alg); environment: an
            // alphabetical content field.
            let nonceIndex = bindsAlg ? 9 : 8
            let signed = type == "scan" ? (fields.count > nonceIndex && fields[nonceIndex] == token) : fields.contains(token)
            guard nonce == token, signed else {
                throw CaptureError(code: "NONCE_MISMATCH", message: "The captured record does not carry the challenge token")
            }
        }
        let id = (record["id"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? (full["record_id"] as? String ?? "")
        return CaptureResult(id: id, type: type, record: record, nonce: nonce)
    }
}

public extension LukuDevice {
    /// Asks the device for one signed record now and returns it once stored and checked
    /// (`Capture.verifyReply`). The Animal Reader waits up to 60 s for a tag (keepalive frames
    /// hold the inactivity timeout open); the Environment card records at once. Another capture
    /// running on the device fails with `capture_in_progress`.
    func capture(token: String? = nil, timeout: TimeInterval = 30) async throws -> CaptureResult {
        if let token, !Capture.isValidToken(token) {
            throw CaptureError(code: "INVALID_ARG", message: "invalid_token")
        }
        let opts: [String: Any] = token.map { ["token": $0] } ?? [:]
        let reply = try await call(key: "capture", opts: opts, timeout: timeout)
        return try Capture.verifyReply(reply, publicKey: info.key, token: token)
    }
}
