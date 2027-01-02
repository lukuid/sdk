// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Security

public enum SealStrength: String, Sendable, Codable {
    case hardwareOriginAttested = "hardware_origin_attested"
    case hardwareWitnessAttested = "hardware_witness_attested"
    case platformAttested = "platform_attested"
    case selfSealed = "self_sealed"
    case invalid = "invalid"
}

public enum DeviceOriginMatch: String, Sendable, Codable {
    case allBlocks = "all_blocks"
    case partialBlocks = "partial_blocks"
    case witnessVerified = "witness_verified"
    case unattested = "unattested"
}

public struct DeviceArchiveSeal: Sendable, Equatable {
    public let alg: String
    public let createdAtUTC: Int64
    public let deviceID: String
    public let publicKey: String
    public let signature: String
    public let attestationDacDer: String?
    public let attestationManufacturerDer: String?
    public let attestationIntermediateDer: String?
    public let attestationRootFingerprint: String?

    public init(
        alg: String,
        createdAtUTC: Int64,
        deviceID: String,
        publicKey: String,
        signature: String,
        attestationDacDer: String? = nil,
        attestationManufacturerDer: String? = nil,
        attestationIntermediateDer: String? = nil,
        attestationRootFingerprint: String? = nil
    ) {
        self.alg = alg
        self.createdAtUTC = createdAtUTC
        self.deviceID = deviceID
        self.publicKey = publicKey
        self.signature = signature
        self.attestationDacDer = attestationDacDer
        self.attestationManufacturerDer = attestationManufacturerDer
        self.attestationIntermediateDer = attestationIntermediateDer
        self.attestationRootFingerprint = attestationRootFingerprint
    }
}

public struct VerifiedSeal: Sendable, Equatable {
    public let sealType: String
    public let alg: String
    public let family: String
    public let postQuantum: Bool
    public let verified: Bool
    public let createdAtUTC: Int64
    public let keyFingerprint: String?
    public let deviceID: String?
    public let originMatch: DeviceOriginMatch?
    public let matchedBlockCount: Int?
    public let totalBlockCount: Int?
    public let platform: String?
    public let securityLevel: String?
    public let error: String?
}

public struct ArchiveSealReport: Sendable, Equatable {
    public let strength: SealStrength
    public let manifestHash: String
    public let createdAtUTC: Int64?
    public let selfSealVerified: Bool
    public let selfSealAlgs: [String]
    public let deviceSealVerified: Bool
    public let originDeviceMatchedAll: Bool
    public let originDeviceMatchedAny: Bool
    public let witnessDeviceCount: Int
    public let androidHardwareLevel: String?
    public let platformSealUnsupported: Bool
    public let seals: [VerifiedSeal]

    public var originatingDeviceIDs: [String] {
        var seen: [String] = []
        for seal in seals where seal.sealType == "device" && seal.verified
            && (seal.originMatch == .allBlocks || seal.originMatch == .partialBlocks) {
            if let id = seal.deviceID, !seen.contains(id) { seen.append(id) }
        }
        return seen
    }

    public var witnessDeviceIDs: [String] {
        var seen: [String] = []
        for seal in seals where seal.sealType == "device" && seal.verified && seal.originMatch == .witnessVerified {
            if let id = seal.deviceID, !seen.contains(id) { seen.append(id) }
        }
        return seen
    }
}

struct VerifiedBlockIdentity {
    let deviceID: String
    let publicKey: String
    let alg: String?
    let dacVerified: Bool
}

enum ArchiveSeals {
    static let defaultSelfSealAlgorithms: [String] = [
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHAKE-128f",
        "ES384"
    ]

    struct SealAlgMeta {
        let name: String
        let oid: String
        let family: String
        let postQuantum: Bool
        let publicKeyBytes: Int
        let signatureBytes: Int
    }

    static func algMeta(_ name: String?) -> SealAlgMeta? {
        guard let name else { return nil }
        if let primary = SignatureAlgorithms.named(name) {
            return SealAlgMeta(
                name: primary.name, oid: primary.oid, family: "FIPS 204 Lattice PQC",
                postQuantum: true, publicKeyBytes: primary.publicKeyBytes, signatureBytes: primary.signatureBytes
            )
        }
        switch name {
        case "SLH-DSA-SHA2-192f":
            return SealAlgMeta(name: name, oid: "2.16.840.1.101.3.4.3.23", family: "FIPS 205 Hash PQC (SHA-2)",
                               postQuantum: true, publicKeyBytes: 48, signatureBytes: 35664)
        case "SLH-DSA-SHAKE-128f":
            return SealAlgMeta(name: name, oid: "2.16.840.1.101.3.4.3.27", family: "FIPS 205 Hash PQC (SHAKE256)",
                               postQuantum: true, publicKeyBytes: 32, signatureBytes: 17088)
        case "ES384":
            return SealAlgMeta(name: name, oid: "1.2.840.10045.4.3.3", family: "FIPS 186-5 Classical EC (P-384)",
                               postQuantum: false, publicKeyBytes: 97, signatureBytes: 96)
        default:
            return nil
        }
    }

    static func hash(_ manifest: Data) -> String {
        SHA256.hash(data: manifest).map { String(format: "%02x", $0) }.joined()
    }

    static func payload(_ manifestHash: String, _ timestamp: Int64) -> Data {
        Data("LUKUID-ARCHIVE-SEAL-V1\nmanifest_hash_alg=SHA-256\nmanifest_hash=\(manifestHash)\ncreated_at_utc=\(timestamp)".utf8)
    }

    static func deviceIDForPublicKey(_ rawPublicKey: Data) -> String? {
        guard rawPublicKey.count >= 4 else { return nil }
        return rawPublicKey.prefix(4).map { String(format: "%02X", $0) }.joined()
    }

    private static func keyFingerprint(_ pkBase64: String?) -> String? {
        guard let raw = SignatureAlgorithms.decodeBase64Strict(pkBase64), !raw.isEmpty else { return nil }
        return String(SHA256.hash(data: raw).map { String(format: "%02x", $0) }.joined().prefix(16))
    }

    static func verifySealSignature(algName: String, publicKeyBase64: String?, signatureBase64: String?, message: Data) -> Bool {
        if let primary = SignatureAlgorithms.named(algName) {
            return primary.verifyBase64(publicKeyBase64: publicKeyBase64, signatureBase64: signatureBase64, message: message)
        }
        guard let pk = SignatureAlgorithms.decodeBase64Strict(publicKeyBase64),
              let sig = SignatureAlgorithms.decodeBase64Strict(signatureBase64) else {
            return false
        }
        switch algName {
        case "SLH-DSA-SHA2-192f":
            return SLHDSA.verify(.sha2_192f, publicKey: pk, signature: sig, message: message)
        case "SLH-DSA-SHAKE-128f":
            return SLHDSA.verify(.shake_128f, publicKey: pk, signature: sig, message: message)
        case "ES384":
            guard pk.count == 97, pk.first == 0x04, sig.count == 96,
                  let pub = try? P384.Signing.PublicKey(x963Representation: pk),
                  let ecdsaSig = try? P384.Signing.ECDSASignature(rawRepresentation: sig) else {
                return false
            }
            return pub.isValidSignature(ecdsaSig, for: message)
        default:
            return false
        }
    }

    static func create(
        manifest: Data,
        timestamp: Int64,
        algs: [String]? = nil,
        deviceSeals: [DeviceArchiveSeal] = []
    ) throws -> String {
        let sharedTimestamp = deviceSeals.first?.createdAtUTC ?? timestamp
        guard sharedTimestamp >= 0 else { throw error("Archive seal timestamp is negative") }
        let chosen = algs ?? defaultSelfSealAlgorithms
        guard !chosen.isEmpty else { throw error("At least one self seal algorithm is required") }

        var metas: [SealAlgMeta] = []
        var seenAlgs: Set<String> = []
        for name in chosen {
            guard let meta = algMeta(name) else {
                throw error("Self seal algorithm \(name) is not supported")
            }
            if seenAlgs.insert(meta.name).inserted {
                metas.append(meta)
            }
        }
        guard metas.contains(where: { $0.postQuantum }) else {
            throw error("At least one post-quantum self seal algorithm is required")
        }

        let manifestHash = hash(manifest)
        let message = payload(manifestHash, sharedTimestamp)
        var seals: [[String: Any]] = []

        for meta in metas {
            let pkData: Data
            let sigData: Data
            if let primary = SignatureAlgorithms.named(meta.name) {
                let pair = try primary.generateKeyPair()
                pkData = pair.publicKey
                sigData = try primary.sign(secretKey: pair.secretKey, message: message)
            } else if meta.name == "SLH-DSA-SHA2-192f" {
                let pair = try SLHDSA.generateKeyPair(.sha2_192f)
                pkData = pair.publicKey
                sigData = try SLHDSA.sign(.sha2_192f, secretKey: pair.secretKey, message: message)
            } else if meta.name == "SLH-DSA-SHAKE-128f" {
                let pair = try SLHDSA.generateKeyPair(.shake_128f)
                pkData = pair.publicKey
                sigData = try SLHDSA.sign(.shake_128f, secretKey: pair.secretKey, message: message)
            } else if meta.name == "ES384" {
                let priv = P384.Signing.PrivateKey()
                pkData = priv.publicKey.x963Representation
                sigData = try priv.signature(for: message).rawRepresentation
                guard pkData.count == 97, pkData.first == 0x04, sigData.count == 96 else {
                    throw error("Nonconforming ES384 key or signature size")
                }
            } else {
                throw error("Unsupported self seal algorithm \(meta.name)")
            }
            let pkB64 = pkData.base64EncodedString()
            let sigB64 = sigData.base64EncodedString()
            guard verifySealSignature(algName: meta.name, publicKeyBase64: pkB64, signatureBase64: sigB64, message: message) else {
                throw error("Self seal \(meta.name) failed self-verification")
            }
            seals.append([
                "type": "self",
                "alg": meta.name,
                "created_at_utc": sharedTimestamp,
                "public_key": pkB64,
                "signature": sigB64
            ])
        }

        var seenDevices: Set<String> = []
        for ds in deviceSeals {
            guard ds.createdAtUTC == sharedTimestamp else {
                throw error("Device seals do not share one canonical payload timestamp")
            }
            guard let alg = SignatureAlgorithms.named(ds.alg) else {
                throw error("Device seal algorithm \(ds.alg) is not in the primary signature algorithm registry")
            }
            guard let rawPk = alg.decodePublicKey(ds.publicKey),
                  let derivedID = deviceIDForPublicKey(rawPk),
                  derivedID == ds.deviceID else {
                throw error("Device seal device_id \(ds.deviceID) does not match public key")
            }
            guard alg.verifyBase64(publicKeyBase64: ds.publicKey, signatureBase64: ds.signature, message: message) else {
                throw error("Device seal from \(ds.deviceID) failed cryptographic verification")
            }
            guard seenDevices.insert(derivedID).inserted else { continue }
            var entry: [String: Any] = [
                "type": "device",
                "alg": alg.name,
                "created_at_utc": sharedTimestamp,
                "device_id": derivedID,
                "public_key": ds.publicKey,
                "signature": ds.signature
            ]
            if let v = ds.attestationDacDer, !v.isEmpty { entry["attestation_dac_der"] = v }
            if let v = ds.attestationManufacturerDer, !v.isEmpty { entry["attestation_manufacturer_der"] = v }
            if let v = ds.attestationIntermediateDer, !v.isEmpty { entry["attestation_intermediate_der"] = v }
            if let v = ds.attestationRootFingerprint, !v.isEmpty { entry["attestation_root_fingerprint"] = v }
            seals.append(entry)
        }

        let object: [String: Any] = [
            "version": 1,
            "manifest_hash": ["alg": "SHA-256", "value": manifestHash],
            "seals": seals
        ]
        let encoded = try JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
        return String(decoding: encoded, as: UTF8.self)
    }

    static func selfSealAlgorithms(raw: String?) -> [String] {
        guard let raw,
              let root = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any],
              let seals = root["seals"] as? [[String: Any]] else { return [] }
        var names: [String] = []
        for seal in seals where seal["type"] as? String == "self" {
            if let meta = algMeta(seal["alg"] as? String), !names.contains(meta.name) {
                names.append(meta.name)
            }
        }
        return names
    }

    static func verify(raw: String?, manifest: Data) -> [VerificationIssue] {
        verifyWithContext(raw: raw, manifest: manifest, blocks: [], options: nil).issues
    }

    static func verifyWithContext(
        raw: String?,
        manifest: Data,
        blocks: [VerifiedBlockIdentity],
        options: LukuVerifyOptions?
    ) -> (issues: [VerificationIssue], report: ArchiveSealReport) {
        func critical(_ code: String, _ message: String) -> VerificationIssue {
            VerificationIssue(code: code, message: message, criticality: .critical)
        }
        let expectedHash = hash(manifest)
        func invalidReport() -> ArchiveSealReport {
            ArchiveSealReport(
                strength: .invalid, manifestHash: expectedHash, createdAtUTC: nil,
                selfSealVerified: false, selfSealAlgs: [], deviceSealVerified: false,
                originDeviceMatchedAll: false, originDeviceMatchedAny: false, witnessDeviceCount: 0,
                androidHardwareLevel: nil, platformSealUnsupported: false, seals: []
            )
        }

        guard let raw else {
            return ([critical("ARCHIVE_SEALS_MISSING", "The required seals.json file is missing.")], invalidReport())
        }
        guard let root = (try? JSONSerialization.jsonObject(with: Data(raw.utf8))) as? [String: Any],
              let versionNumber = root["version"] as? NSNumber,
              !["d", "f", "c", "B"].contains(String(cString: versionNumber.objCType)),
              versionNumber.intValue == 1,
              let manifestHash = root["manifest_hash"] as? [String: Any],
              manifestHash["alg"] as? String == "SHA-256",
              let seals = root["seals"] as? [[String: Any]], !seals.isEmpty else {
            return ([critical("ARCHIVE_SEALS_MALFORMED", "seals.json has invalid required fields.")], invalidReport())
        }
        guard manifestHash["value"] as? String == expectedHash else {
            return ([critical("ARCHIVE_SEALS_MANIFEST_HASH_MISMATCH", "seals.json does not commit to the exact manifest.json bytes.")], invalidReport())
        }

        var issues: [VerificationIssue] = []
        var entries: [VerifiedSeal] = []
        var validSelfAlgs: [String] = []
        var validPqSelf = false
        var selfSealFailed = false
        var deviceSealFailed = false
        var originMatchedAll = false
        var originMatchedAny = false
        var witnessCount = 0
        var platformUnsupported = false
        var sharedTimestamp: Int64?

        for seal in seals {
            guard let type = seal["type"] as? String,
                  let timestampNumber = seal["created_at_utc"] as? NSNumber,
                  !["d", "f", "c", "B"].contains(String(cString: timestampNumber.objCType)),
                  let timestamp = seal["created_at_utc"] as? Int64, timestamp >= 0 else {
                issues.append(critical("ARCHIVE_SEALS_MALFORMED", "A seal has invalid required fields."))
                continue
            }
            if let sharedTimestamp, timestamp != sharedTimestamp {
                issues.append(critical("ARCHIVE_SEALS_MALFORMED", "Seals do not share one canonical payload timestamp."))
                continue
            }
            sharedTimestamp = timestamp
            let canonicalPayload = payload(expectedHash, timestamp)

            switch type {
            case "self":
                let declared = (seal["alg"] as? String) ?? "(missing)"
                let pk = seal["public_key"] as? String
                let sig = seal["signature"] as? String
                guard let meta = algMeta(seal["alg"] as? String) else {
                    selfSealFailed = true
                    let msg = "A self seal uses algorithm \(declared), which is not supported for archive seals."
                    issues.append(critical("ARCHIVE_SELF_SEAL_INVALID", msg))
                    entries.append(VerifiedSeal(
                        sealType: "self", alg: declared, family: "Unknown", postQuantum: false,
                        verified: false, createdAtUTC: timestamp, keyFingerprint: keyFingerprint(pk),
                        deviceID: nil, originMatch: nil, matchedBlockCount: nil, totalBlockCount: nil,
                        platform: nil, securityLevel: nil, error: msg
                    ))
                    continue
                }
                if verifySealSignature(algName: meta.name, publicKeyBase64: pk, signatureBase64: sig, message: canonicalPayload) {
                    if meta.postQuantum { validPqSelf = true }
                    if !validSelfAlgs.contains(meta.name) { validSelfAlgs.append(meta.name) }
                    entries.append(VerifiedSeal(
                        sealType: "self", alg: meta.name, family: meta.family, postQuantum: meta.postQuantum,
                        verified: true, createdAtUTC: timestamp, keyFingerprint: keyFingerprint(pk),
                        deviceID: nil, originMatch: nil, matchedBlockCount: nil, totalBlockCount: nil,
                        platform: nil, securityLevel: nil, error: nil
                    ))
                } else {
                    selfSealFailed = true
                    let msg = "A required \(meta.name) self seal failed cryptographic verification."
                    issues.append(critical("ARCHIVE_SELF_SEAL_INVALID", msg))
                    entries.append(VerifiedSeal(
                        sealType: "self", alg: meta.name, family: meta.family, postQuantum: meta.postQuantum,
                        verified: false, createdAtUTC: timestamp, keyFingerprint: keyFingerprint(pk),
                        deviceID: nil, originMatch: nil, matchedBlockCount: nil, totalBlockCount: nil,
                        platform: nil, securityLevel: nil, error: msg
                    ))
                }

            case "device":
                let declared = (seal["alg"] as? String) ?? ""
                let devID = (seal["device_id"] as? String) ?? ""
                let pk = (seal["public_key"] as? String) ?? ""
                let sig = (seal["signature"] as? String) ?? ""
                guard let alg = SignatureAlgorithms.named(declared) else {
                    deviceSealFailed = true
                    let msg = "Device seal uses algorithm \(declared), which is not in the primary signature algorithm registry."
                    issues.append(critical("ARCHIVE_DEVICE_SEAL_INVALID", msg))
                    entries.append(VerifiedSeal(
                        sealType: "device", alg: declared, family: "Unknown", postQuantum: false,
                        verified: false, createdAtUTC: timestamp, keyFingerprint: keyFingerprint(pk),
                        deviceID: devID.isEmpty ? nil : devID, originMatch: nil, matchedBlockCount: nil,
                        totalBlockCount: blocks.count, platform: nil, securityLevel: nil, error: msg
                    ))
                    continue
                }
                guard let rawPk = alg.decodePublicKey(pk),
                      let derivedID = deviceIDForPublicKey(rawPk),
                      !devID.isEmpty, derivedID == devID,
                      alg.verifyBase64(publicKeyBase64: pk, signatureBase64: sig, message: canonicalPayload) else {
                    deviceSealFailed = true
                    let msg = "Hardware device seal (\(devID), \(alg.name)) failed cryptographic or device_id verification."
                    issues.append(critical("ARCHIVE_DEVICE_SEAL_INVALID", msg))
                    entries.append(VerifiedSeal(
                        sealType: "device", alg: alg.name, family: "FIPS 204 Lattice PQC · Hardware", postQuantum: true,
                        verified: false, createdAtUTC: timestamp, keyFingerprint: keyFingerprint(pk),
                        deviceID: devID.isEmpty ? nil : devID, originMatch: nil, matchedBlockCount: nil,
                        totalBlockCount: blocks.count, platform: nil, securityLevel: nil, error: msg
                    ))
                    continue
                }

                let matchedBlocks = blocks.filter { b in
                    b.dacVerified && b.deviceID == devID && b.publicKey == pk && (b.alg == nil || b.alg == alg.name)
                }.count

                var originMatch: DeviceOriginMatch
                if !blocks.isEmpty && matchedBlocks == blocks.count {
                    originMatch = .allBlocks
                } else if matchedBlocks > 0 {
                    originMatch = .partialBlocks
                } else {
                    originMatch = .unattested
                }

                if originMatch == .unattested,
                   let dacDer = seal["attestation_dac_der"] as? String, !dacDer.isEmpty,
                   let options {
                    if options.allowUntrustedRoots {
                        originMatch = .witnessVerified
                    } else {
                        let chainPEM = [
                            pemFromDerBase64(dacDer),
                            pemFromDerBase64(seal["attestation_manufacturer_der"] as? String),
                            pemFromDerBase64(seal["attestation_intermediate_der"] as? String)
                        ].compactMap { $0 }.joined()
                        let chainRes = validateCertificateChain(
                            chainPEM,
                            created: nil,
                            trustProfile: options.trustProfile,
                            revocationManager: options.revocationManager,
                            validityAnchor: .dacNotBeforePlusGrace,
                            trustedRoots: options.rootCertificates
                        )
                        var leafMatches = false
                        if chainRes.ok, let leaf = chainRes.certificates.first {
                            let der = SecCertificateCopyData(leaf) as Data
                            if let parsed = try? parseRegistryCertificate(der),
                               parsed.keyAlgorithm == alg,
                               parsed.publicKey == rawPk {
                                leafMatches = true
                            }
                        }
                        if leafMatches {
                            originMatch = .witnessVerified
                        } else {
                            deviceSealFailed = true
                            let reason = chainRes.ok ? "DAC leaf public key does not match seal public key" : (chainRes.reason ?? "invalid chain")
                            let msg = "Co-witness device seal (\(devID)) failed DAC certificate verification: \(reason)"
                            issues.append(critical("ARCHIVE_DEVICE_SEAL_INVALID", msg))
                            entries.append(VerifiedSeal(
                                sealType: "device", alg: alg.name, family: "FIPS 204 Lattice PQC · Hardware", postQuantum: true,
                                verified: false, createdAtUTC: timestamp, keyFingerprint: keyFingerprint(pk),
                                deviceID: devID, originMatch: .unattested, matchedBlockCount: 0,
                                totalBlockCount: blocks.count, platform: nil, securityLevel: nil, error: msg
                            ))
                            continue
                        }
                    }
                }

                if originMatch == .unattested && options != nil {
                    issues.append(VerificationIssue(
                        code: "ARCHIVE_DEVICE_SEAL_UNATTESTED",
                        message: "Device seal (\(devID)) signature is valid, but no verified DAC chain links it to a trusted LukuID device.",
                        criticality: .warning
                    ))
                }

                switch originMatch {
                case .allBlocks:
                    originMatchedAll = true
                    originMatchedAny = true
                case .partialBlocks:
                    originMatchedAny = true
                case .witnessVerified:
                    witnessCount += 1
                case .unattested:
                    break
                }

                entries.append(VerifiedSeal(
                    sealType: "device", alg: alg.name, family: "FIPS 204 Lattice PQC · Hardware", postQuantum: true,
                    verified: true, createdAtUTC: timestamp, keyFingerprint: keyFingerprint(pk),
                    deviceID: devID, originMatch: originMatch, matchedBlockCount: matchedBlocks,
                    totalBlockCount: blocks.count, platform: nil, securityLevel: nil, error: nil
                ))

            case "platform":
                if ["platform", "alg", "public_key", "signature"].contains(where: { (seal[$0] as? String)?.isEmpty != false }) {
                    issues.append(critical("ARCHIVE_SEALS_MALFORMED", "A platform seal has invalid required fields."))
                } else if seal["platform"] as? String == "android" && seal["alg"] as? String == "ES256",
                          ((seal["key_id"] as? String)?.range(of: "^[0-9a-f]{64}$", options: .regularExpression) == nil
                           || Data(base64Encoded: seal["public_key"] as? String ?? "") == nil
                           || Data(base64Encoded: seal["signature"] as? String ?? "")?.count != 64
                           || ((seal["certificate_chain"] as? [String])?.count ?? 0) < 2
                           || ((seal["certificate_chain"] as? [String])?.count ?? 0) > 12
                           || !((seal["certificate_chain"] as? [String]) ?? []).allSatisfy({ Data(base64Encoded: $0) != nil })
                           || !["strongbox", "tee"].contains((seal["metadata"] as? [String: Any])?["security_level"] as? String ?? "")) {
                    issues.append(critical("ARCHIVE_SEALS_MALFORMED", "An Android platform seal has malformed verification material."))
                } else {
                    platformUnsupported = true
                    issues.append(VerificationIssue(code: "ARCHIVE_PLATFORM_SEAL_UNSUPPORTED", message: "This SDK cannot independently validate this platform seal.", criticality: .warning))
                    entries.append(VerifiedSeal(
                        sealType: "platform", alg: (seal["alg"] as? String) ?? "", family: "Platform Seal", postQuantum: false,
                        verified: false, createdAtUTC: timestamp, keyFingerprint: keyFingerprint(seal["public_key"] as? String),
                        deviceID: nil, originMatch: nil, matchedBlockCount: nil, totalBlockCount: nil,
                        platform: seal["platform"] as? String, securityLevel: (seal["metadata"] as? [String: Any])?["security_level"] as? String,
                        error: "Unsupported platform seal"
                    ))
                }

            case "authority":
                if ["alg", "key_id", "root_fingerprint", "signature"].contains(where: { (seal[$0] as? String)?.isEmpty != false })
                    || SignatureAlgorithms.named(seal["alg"] as? String) == nil
                    || !(seal["certificate_chain"] is [String]) {
                    issues.append(critical("ARCHIVE_SEALS_MALFORMED", "An authority seal has invalid required fields."))
                } else {
                    issues.append(VerificationIssue(code: "ARCHIVE_AUTHORITY_SEAL_UNSUPPORTED", message: "Authority seals are reserved and are not trusted by this SDK.", criticality: .warning))
                }

            default:
                issues.append(critical("ARCHIVE_SEALS_MALFORMED", "Unknown seal type."))
            }
        }

        if !validPqSelf {
            issues.append(critical("ARCHIVE_SELF_SEAL_MISSING", "The archive has no valid post-quantum self seal."))
        }

        let hasCritical = issues.contains { $0.criticality == .critical }
        let selfOk = validPqSelf && !selfSealFailed && !hasCritical
        let deviceOk = !deviceSealFailed && (originMatchedAny || witnessCount > 0)
        let strength: SealStrength
        if hasCritical || !validPqSelf {
            strength = .invalid
        } else if originMatchedAny {
            strength = .hardwareOriginAttested
        } else if witnessCount > 0 {
            strength = .hardwareWitnessAttested
        } else {
            strength = .selfSealed
        }

        let report = ArchiveSealReport(
            strength: strength,
            manifestHash: expectedHash,
            createdAtUTC: sharedTimestamp,
            selfSealVerified: selfOk,
            selfSealAlgs: validSelfAlgs,
            deviceSealVerified: deviceOk,
            originDeviceMatchedAll: originMatchedAll,
            originDeviceMatchedAny: originMatchedAny,
            witnessDeviceCount: witnessCount,
            androidHardwareLevel: nil,
            platformSealUnsupported: platformUnsupported,
            seals: entries
        )
        return (issues, report)
    }

    private static func pemFromDerBase64(_ value: String?) -> String? {
        guard let value, !value.isEmpty, let raw = Data(base64Encoded: value.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return nil
        }
        let b64 = raw.base64EncodedString()
        var lines = ["-----BEGIN CERTIFICATE-----"]
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let end = b64.index(idx, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<end]))
            idx = end
        }
        lines.append("-----END CERTIFICATE-----\n")
        return lines.joined(separator: "\n")
    }

    private static func error(_ message: String) -> NSError {
        NSError(domain: "lukuid.archive.seal", code: -1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
