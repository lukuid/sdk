// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import Security
#if canImport(CoreGraphics)
import CoreGraphics
#endif
import ZIPFoundation

public let LUKUMimetype = "application/vnd.lukuid.package+zip"
private let supportedArchiveVersions: Set<String> = ["1.0.0", "1.0"]

public struct LukuParseResult: Sendable {
    public let verified: Bool
    public let items: [LukuItemResult]
    public let issues: [VerificationIssue]
    /// Registry/seal algorithms named by the archive's self seals, in order, without duplicates.
    public let sealAlgorithms: [String]
    /// Structured verification report across all archive seals (originating device, co-witnesses,
    /// multi-algorithm NIST self seals, platform seals).
    public let sealReport: ArchiveSealReport?

    public init(verified: Bool, items: [LukuItemResult], issues: [VerificationIssue], sealAlgorithms: [String], sealReport: ArchiveSealReport? = nil) {
        self.verified = verified
        self.items = items
        self.issues = issues
        self.sealAlgorithms = sealAlgorithms
        self.sealReport = sealReport
    }
}

public struct LukuItemResult: Sendable {
    public let type: String
    public let verified: Bool
    public let payload: [String: AnySendable]
    public let errors: [String]?
    public let verification: VerificationRecordResult?
}

public struct VerificationRecordResult: Sendable {
    public let responseDisclosureState: String
    public let assuranceLevel: String
    public let collectorAttestationVerified: Bool?
    public let externalIdentityVerified: Bool?
}

public struct AnySendable: @unchecked Sendable {
    public let value: Any
    public init(_ value: Any) { self.value = value }
}

public struct LukuManifest {
    public let type: String
    public let version: String
    public var createdAtUTC: UInt64
    public let description: String
    public var blocksHash: String
    public var nativeContinuityGapSeconds: UInt64?
    public var extra: [String: Any]

    public init(type: String,
                version: String,
                createdAtUTC: UInt64,
                description: String,
                blocksHash: String,
                nativeContinuityGapSeconds: UInt64? = nil,
                extra: [String: Any] = [:]) {
        self.type = type
        self.version = version
        self.createdAtUTC = createdAtUTC
        self.description = description
        self.blocksHash = blocksHash
        self.nativeContinuityGapSeconds = nativeContinuityGapSeconds
        self.extra = extra
    }

    fileprivate init(json: [String: Any]) {
        var extra = json
        extra.removeValue(forKey: "type")
        extra.removeValue(forKey: "version")
        extra.removeValue(forKey: "created_at_utc")
        extra.removeValue(forKey: "description")
        extra.removeValue(forKey: "blocks_hash")
        extra.removeValue(forKey: "native_continuity_gap_seconds")
        self.init(
            type: json["type"] as? String ?? "",
            version: json["version"] as? String ?? "",
            createdAtUTC: uint64(json["created_at_utc"]) ?? 0,
            description: json["description"] as? String ?? "",
            blocksHash: json["blocks_hash"] as? String ?? "",
            nativeContinuityGapSeconds: uint64(json["native_continuity_gap_seconds"]),
            extra: extra
        )
    }

    fileprivate func jsonObject() -> [String: Any] {
        var json = extra
        json["type"] = type
        json["version"] = version
        json["created_at_utc"] = createdAtUTC
        json["description"] = description
        json["blocks_hash"] = blocksHash
        if let nativeContinuityGapSeconds {
            json["native_continuity_gap_seconds"] = nativeContinuityGapSeconds
        }
        return json
    }
}

public struct LukuDeviceIdentity {
    public let deviceID: String
    public let publicKey: String
    public let vendor: String?

    public init(deviceID: String, publicKey: String, vendor: String? = nil) {
        self.deviceID = deviceID
        self.publicKey = publicKey
        self.vendor = vendor
    }

    fileprivate init(json: [String: Any]) {
        self.init(
            deviceID: json["device_id"] as? String ?? "",
            publicKey: json["public_key"] as? String ?? "",
            vendor: json["vendor"] as? String
        )
    }

    fileprivate func jsonObject() -> [String: Any] {
        var dict: [String: Any] = [
            "device_id": deviceID,
            "public_key": publicKey
        ]
        if let v = vendor {
            dict["vendor"] = v
        }
        return dict
    }
}

public struct LukuBlock {
    public var blockID: UInt32
    public var timestampUTC: UInt64
    public var previousBlockHash: String?
    public var device: LukuDeviceIdentity
    public var attestationDacDer: String?
    public var attestationManufacturerDer: String?
    public var attestationIntermediateDer: String?
    public var attestationRootFingerprint: String?
    public var heartbeatSlacDer: String?
    public var heartbeatDer: String?
    public var heartbeatIntermediateDer: String?
    public var heartbeatRootFingerprint: String?
    public var attestationDacSignature: String?
    public var heartbeatSignature: String?
    public var batch: [[String: Any]]
    public var batchHash: String
    public var blockCanonicalString: String
    public var blockHash: String

    public init(blockID: UInt32,
                timestampUTC: UInt64,
                previousBlockHash: String?,
                device: LukuDeviceIdentity,
                attestationDacDer: String? = nil,
                attestationManufacturerDer: String? = nil,
                attestationIntermediateDer: String? = nil,
                attestationRootFingerprint: String? = nil,
                heartbeatSlacDer: String? = nil,
                heartbeatDer: String? = nil,
                heartbeatIntermediateDer: String? = nil,
                heartbeatRootFingerprint: String? = nil,
                attestationDacSignature: String? = nil,
                heartbeatSignature: String? = nil,
                batch: [[String: Any]],
                batchHash: String = "",
                blockCanonicalString: String = "",
                blockHash: String = "") {
        self.blockID = blockID
        self.timestampUTC = timestampUTC
        self.previousBlockHash = previousBlockHash
        self.device = device
        self.attestationDacDer = attestationDacDer
        self.attestationManufacturerDer = attestationManufacturerDer
        self.attestationIntermediateDer = attestationIntermediateDer
        self.attestationRootFingerprint = attestationRootFingerprint
        self.heartbeatSlacDer = heartbeatSlacDer
        self.heartbeatDer = heartbeatDer
        self.heartbeatIntermediateDer = heartbeatIntermediateDer
        self.heartbeatRootFingerprint = heartbeatRootFingerprint
        self.attestationDacSignature = attestationDacSignature
        self.heartbeatSignature = heartbeatSignature
        self.batch = batch
        self.batchHash = batchHash
        self.blockCanonicalString = blockCanonicalString
        self.blockHash = blockHash
    }

    fileprivate init(json: [String: Any]) {
        self.init(
            blockID: json["block_id"] as? UInt32 ?? json["block_id"] as? NSNumber as? UInt32 ?? 0,
            timestampUTC: json["timestamp_utc"] as? UInt64 ?? json["timestamp_utc"] as? NSNumber as? UInt64 ?? 0,
            previousBlockHash: json["previous_block_hash"] as? String,
            device: LukuDeviceIdentity(json: json["device"] as? [String: Any] ?? [:]),
            attestationDacDer: json["attestation_dac_der"] as? String,
            attestationManufacturerDer: json["attestation_manufacturer_der"] as? String,
            attestationIntermediateDer: json["attestation_intermediate_der"] as? String,
            attestationRootFingerprint: json["attestation_root_fingerprint"] as? String,
            heartbeatSlacDer: json["heartbeat_slac_der"] as? String,
            heartbeatDer: json["heartbeat_der"] as? String,
            heartbeatIntermediateDer: json["heartbeat_intermediate_der"] as? String,
            heartbeatRootFingerprint: json["heartbeat_root_fingerprint"] as? String,
            attestationDacSignature: json["attestation_dac_signature"] as? String,
            heartbeatSignature: json["heartbeat_signature"] as? String,
            batch: json["batch"] as? [[String: Any]] ?? [],
            batchHash: json["batch_hash"] as? String ?? "",
            blockCanonicalString: json["block_canonical_string"] as? String ?? "",
            blockHash: json["block_hash"] as? String ?? ""
        )
    }

    fileprivate func jsonObject() -> [String: Any] {
        var json: [String: Any] = [
            "block_id": blockID,
            "timestamp_utc": timestampUTC,
            "device": device.jsonObject(),
            "batch": batch,
            "batch_hash": batchHash,
            "block_canonical_string": blockCanonicalString,
            "block_hash": blockHash
        ]
        if let previousBlockHash {
            json["previous_block_hash"] = previousBlockHash
        }
        if let attestationDacDer { json["attestation_dac_der"] = attestationDacDer }
        if let attestationManufacturerDer { json["attestation_manufacturer_der"] = attestationManufacturerDer }
        if let attestationIntermediateDer { json["attestation_intermediate_der"] = attestationIntermediateDer }
        if let attestationRootFingerprint { json["attestation_root_fingerprint"] = attestationRootFingerprint }
        if let heartbeatSlacDer { json["heartbeat_slac_der"] = heartbeatSlacDer }
        if let heartbeatDer { json["heartbeat_der"] = heartbeatDer }
        if let heartbeatIntermediateDer { json["heartbeat_intermediate_der"] = heartbeatIntermediateDer }
        if let heartbeatRootFingerprint { json["heartbeat_root_fingerprint"] = heartbeatRootFingerprint }
        if let attestationDacSignature { json["attestation_dac_signature"] = attestationDacSignature }
        if let heartbeatSignature { json["heartbeat_signature"] = heartbeatSignature }
        return json
    }
}

public enum Criticality: String, Codable, Sendable {
    case info
    case warning
    case critical
}

public struct VerificationIssue: Sendable {
    public let code: String
    public let message: String
    public let criticality: Criticality
}

public struct LukuVerifyOptions: Sendable {
    public let allowUntrustedRoots: Bool
    public let skipCertificateTemporalChecks: Bool
    public let trustedExternalFingerprints: [String]
    public let trustProfile: String
    public let policy: LukuPolicy?
    public let requireContinuity: Bool
    public let attachments: [String: Data]?
    public let revocationManager: RevocationManager?
    /// TEST ONLY: DER root certificates trusted in addition to the pinned LukuID roots (e.g. the
    /// throwaway root of samples/dotluku/mixed-alg). Never set this from untrusted input.
    public let trustedRoots: [Data]

    public init(allowUntrustedRoots: Bool = false,
                skipCertificateTemporalChecks: Bool = false,
                trustedExternalFingerprints: [String] = [],
                trustProfile: String = ProcessInfo.processInfo.environment["LUKUID_TRUST_PROFILE"] ?? "prod",
                policy: LukuPolicy? = nil,
                requireContinuity: Bool = false,
                attachments: [String: Data]? = nil,
                revocationManager: RevocationManager? = nil,
                trustedRoots: [Data] = []) {
        self.allowUntrustedRoots = allowUntrustedRoots
        self.skipCertificateTemporalChecks = skipCertificateTemporalChecks
        self.trustedExternalFingerprints = trustedExternalFingerprints
        self.trustProfile = trustProfile
        self.policy = policy
        self.requireContinuity = requireContinuity
        self.attachments = attachments
        self.revocationManager = revocationManager
        self.trustedRoots = trustedRoots
    }

    /// The pinned LukuID roots plus [trustedRoots].
    var rootCertificates: [SecCertificate] {
        pinnedRootCertificates + trustedRoots.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
    }
}

public struct LukuPolicy: Sendable {
    public let name: String
    public let nativeContinuityGapSeconds: UInt64?

    public init(name: String, nativeContinuityGapSeconds: UInt64? = nil) {
        self.name = name
        self.nativeContinuityGapSeconds = nativeContinuityGapSeconds
    }
}

public struct LukuExportOptions: Sendable {
    public let policy: LukuPolicy?
    public let deviceSeals: [DeviceArchiveSeal]
    public let selfSealAlgs: [String]?

    public init(policy: LukuPolicy? = nil, deviceSeals: [DeviceArchiveSeal] = [], selfSealAlgs: [String]? = nil) {
        self.policy = policy
        self.deviceSeals = deviceSeals
        self.selfSealAlgs = selfSealAlgs
    }
}

/// The exporter key that signs `manifest.sig` (dotluku "manifest.sig"): its registry algorithm
/// `alg`, its raw secret key (mldsa-native encoding) and the standard base64 of its raw public key.
/// Exports publish `exporter_alg` = `alg` and `exporter_public_key`.
public struct LukuSigner {
    public let alg: String
    public let secretKey: Data
    public let publicKeyBase64: String

    /// [alg] defaults to ML-DSA-65, the algorithm of exporter keys created before `alg` existed.
    public init(secretKey: Data, publicKeyBase64: String, alg: String = SignatureAlgorithms.legacyUndeclaredAlgorithmName) throws {
        guard let entry = SignatureAlgorithms.named(alg) else {
            throw NSError(domain: "lukuid", code: -96, userInfo: [NSLocalizedDescriptionKey: "exporter algorithm \(alg) is not in the signature algorithm registry"])
        }
        guard secretKey.count == entry.secretKeyBytes, entry.decodePublicKey(publicKeyBase64) != nil else {
            throw NSError(domain: "lukuid", code: -96, userInfo: [NSLocalizedDescriptionKey: "exporter key must be an \(entry.name) key pair (\(entry.secretKeyBytes)-byte secret key, base64 raw \(entry.publicKeyBytes)-byte public key)"])
        }
        self.alg = entry.name
        self.secretKey = secretKey
        self.publicKeyBase64 = publicKeyBase64
    }

    /// A fresh exporter key of [alg] (default: the registry default).
    public static func generate(alg: String = SignatureAlgorithms.defaultAlgorithmName) throws -> LukuSigner {
        guard let entry = SignatureAlgorithms.named(alg) else {
            throw NSError(domain: "lukuid", code: -96, userInfo: [NSLocalizedDescriptionKey: "exporter algorithm \(alg) is not in the signature algorithm registry"])
        }
        let pair = try entry.generateKeyPair()
        return try LukuSigner(secretKey: pair.secretKey, publicKeyBase64: pair.publicKey.base64EncodedString(), alg: entry.name)
    }

    /// Signs [payload] with this key's algorithm; base64 of the raw signature.
    func signBase64(_ payload: Data) throws -> String {
        guard let entry = SignatureAlgorithms.named(alg) else {
            throw NSError(domain: "lukuid", code: -96, userInfo: [NSLocalizedDescriptionKey: "exporter algorithm \(alg) is not in the signature algorithm registry"])
        }
        return try entry.sign(secretKey: secretKey, message: payload).base64EncodedString()
    }
}

public final class LukuArchive {
    public var manifest: LukuManifest
    public var manifestSig: String
    public var sealsRaw: String?
    public var blocks: [LukuBlock]
    public var attachments: [String: Data]

    private var manifestRaw: String
    private var blocksRaw: String

    public init(manifest: LukuManifest,
                manifestSig: String,
                sealsRaw: String? = nil,
                blocks: [LukuBlock],
                attachments: [String: Data],
                manifestRaw: String,
                blocksRaw: String) {
        self.manifest = manifest
        self.manifestSig = manifestSig
        self.sealsRaw = sealsRaw
        self.blocks = blocks
        self.attachments = attachments
        self.manifestRaw = manifestRaw
        self.blocksRaw = blocksRaw
    }

    public func addAttachment(_ content: Data) -> String {
        let hash = sha256Hex(content)
        attachments[hash] = content
        return hash
    }

    public func saveToData() throws -> Data {
        guard let sealsRaw, !ArchiveSeals.verify(raw: sealsRaw, manifest: Data(manifestRaw.utf8))
            .contains(where: { $0.criticality == .critical }) else {
            throw NSError(domain: "lukuid", code: -81, userInfo: [NSLocalizedDescriptionKey: "seals.json does not contain a valid archive self seal"])
        }
        let currentBlocksRaw = try serializedBlocks()
        let archive = try Archive(data: Data(), accessMode: .create)

        try addEntry("mimetype", data: Data(LUKUMimetype.utf8), compression: .none, archive: archive)
        try addEntry("blocks.jsonl", data: Data(currentBlocksRaw.utf8), compression: .deflate, archive: archive)
        try addEntry("manifest.json", data: Data(manifestRaw.utf8), compression: .deflate, archive: archive)
        try addEntry("manifest.sig", data: Data(manifestSig.utf8), compression: .deflate, archive: archive)
        try addEntry("seals.json", data: Data(sealsRaw.utf8), compression: .deflate, archive: archive)

        for (hash, content) in attachments {
            let dir1 = String(hash.prefix(2)).isEmpty ? "00" : String(hash.prefix(2))
            let dir2 = hash.count >= 4 ? String(hash.dropFirst(2).prefix(2)) : "00"
            try addEntry("attachments/\(dir1)/\(dir2)/\(hash)", data: content, compression: .deflate, archive: archive)
        }

        guard let data = archive.data else {
            throw NSError(domain: "lukuid", code: -80, userInfo: [NSLocalizedDescriptionKey: "Failed to serialize .luku archive"])
        }
        return data
    }

    public func append(records: [[String: Any]],
                       device: LukuDeviceIdentity,
                       signer: LukuSigner) throws {
        let timestamp = UInt64(Date().timeIntervalSince1970)
        let newBlock = try LukuFile.buildBlockFromRecords(
            blockID: UInt32(blocks.count),
            timestampUTC: timestamp,
            previousBlockHash: blocks.last?.blockHash,
            defaultDevice: device,
            batch: records,
            commonCerts: nil
        )
        blocks.append(newBlock)
        try refreshManifestSignature(signer: signer)
    }

    public func appendVerificationRecord(record input: [String: Any],
                                         responseBytes: Data?,
                                         device: LukuDeviceIdentity,
                                         signer: LukuSigner) throws {
        guard input["type"] as? String == "verification",
              var response = input["response"] as? [String: Any],
              let checksum = response["checksum"] as? String,
              checksum.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              let size = uint64(response["size_bytes"]) else {
            throw NSError(domain: "lukuid", code: -90, userInfo: [NSLocalizedDescriptionKey: "verification record requires type, response.checksum, and response.size_bytes"])
        }
        var record = input
        if let responseBytes {
            guard sha256Hex(responseBytes) == checksum, UInt64(responseBytes.count) == size else {
                throw NSError(domain: "lukuid", code: -91, userInfo: [NSLocalizedDescriptionKey: "exact response bytes do not match response.checksum/size_bytes"])
            }
            attachments[checksum] = responseBytes
            response["attachment_path"] = "attachments/\(checksum.prefix(2))/\(checksum.dropFirst(2).prefix(2))/\(checksum)"
        } else if response["data"] != nil {
            throw NSError(domain: "lukuid", code: -92, userInfo: [NSLocalizedDescriptionKey: "response.data requires disclosed original response bytes"])
        }
        record["response"] = response
        try append(records: [record], device: device, signer: signer)
    }

    public func merge(_ other: LukuArchive, signer: LukuSigner) throws {
        for incoming in other.blocks {
            var normalized = incoming
            normalized.blockID = UInt32(blocks.count)
            normalized.previousBlockHash = blocks.last?.blockHash
            let fields = try recomputeBlockFields(normalized)
            normalized.batchHash = fields.batchHash
            normalized.blockCanonicalString = fields.blockCanonicalString
            normalized.blockHash = fields.blockHash
            blocks.append(normalized)
        }
        for (hash, content) in other.attachments {
            attachments[hash] = content
        }
        try refreshManifestSignature(signer: signer)
    }

    public func verifyFile(options: LukuVerifyOptions = LukuVerifyOptions()) -> [VerificationIssue] {
        return verify(options: options)
    }

    public func verify(options: LukuVerifyOptions = LukuVerifyOptions()) -> [VerificationIssue] {
        verifyWithSealReport(options: options).issues
    }

    public func verifyWithSealReport(options: LukuVerifyOptions = LukuVerifyOptions()) -> (issues: [VerificationIssue], report: ArchiveSealReport) {
        var issues: [VerificationIssue] = []
        var blockDacOK = Array(repeating: false, count: blocks.count)
        var blockDacFailed = Array(repeating: false, count: blocks.count)
        var blockAlgs: [String?] = Array(repeating: nil, count: blocks.count)

        let exporterPublicKey = manifest.extra["exporter_public_key"] as? String
        let exporterAlg = manifest.extra["exporter_alg"] as? String
        if manifestSig.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            issues.append(issue("MANIFEST_SIGNATURE_MISSING", "The manifest.sig file is empty or missing.", .critical))
        } else if manifest.extra["exporter_alg"] != nil && SignatureAlgorithms.named(exporterAlg) == nil {
            issues.append(issue("RECORD_ALG_UNSUPPORTED", "manifest.json exporter_alg \(exporterAlg ?? "(not a string)") is not in the signature algorithm registry; manifest.sig cannot be verified.", .critical))
        } else if exporterPublicKey == nil || exporterPublicKey?.isEmpty == true {
            issues.append(issue("EXPORTER_KEY_MISSING", "Archive does not publish an exporter_public_key; manifest/block signatures cannot be checked offline.", .warning))
        } else if exporterAlg == nil {
            issues.append(issue("RECORD_ALG_UNSUPPORTED", "manifest.json publishes exporter_public_key without exporter_alg; manifest.sig cannot be verified.", .critical))
        } else if SignatureAlgorithms.named(exporterAlg)?.decodePublicKey(exporterPublicKey) == nil {
            issues.append(issue("RECORD_ALG_UNSUPPORTED", "manifest.json exporter_public_key is not a raw \(exporterAlg ?? "") public key; manifest.sig cannot be verified.", .critical))
        } else if !verifyDetachedSignature(alg: exporterAlg, publicKeyBase64: exporterPublicKey ?? "", payload: Data(manifestRaw.utf8), signatureBase64: manifestSig) {
            issues.append(issue("MANIFEST_SIGNATURE_INVALID", "The manifest signature does not verify against the exporter key.", .critical))
        }

        if sha256Hex(Data(blocksRaw.utf8)) != manifest.blocksHash {
            issues.append(issue("BLOCKS_HASH_MISMATCH", "The blocks.jsonl file hash does not match the manifest.", .critical))
        }
        if !supportedArchiveVersions.contains(manifest.version) {
            issues.append(issue("MANIFEST_VERSION_UNSUPPORTED", "Archive manifest version \(manifest.version) is not supported.", .critical))
        }

        var previousBlockHash: String?
        for (index, block) in blocks.enumerated() {
            if block.blockID != UInt32(index) {
                issues.append(issue("BLOCK_ID_MISMATCH", "Block \(index) has incorrect block_id \(block.blockID).", .critical))
            }
            if block.previousBlockHash != previousBlockHash {
                issues.append(issue("BLOCK_CHAIN_BROKEN", "Block \(index) previous hash link is broken.", .critical))
            }
            if let fields = try? recomputeBlockFields(block) {
                if block.batchHash != fields.batchHash {
                    issues.append(issue("BLOCK_BATCH_HASH_INVALID", "Block \(index) batch_hash does not match ordered record signatures.", .critical))
                }
                if block.blockCanonicalString != fields.blockCanonicalString {
                    issues.append(issue("BLOCK_CANONICAL_MISMATCH", "Block \(index) canonical string does not match recomputed content.", .critical))
                }
                if block.blockHash.isEmpty {
                    issues.append(issue("BLOCK_HASH_MISSING", "Block \(index) is missing block_hash.", .critical))
                } else if block.blockHash != fields.blockHash {
                    issues.append(issue("BLOCK_HASH_INVALID", "Block \(index) block_hash does not match canonical content.", .critical))
                }
            }
            previousBlockHash = block.blockHash
        }

        var recordIDs = Set<String>()
        for block in blocks {
            for record in block.batch {
                for key in ["id"] {
                    if let value = record[key] as? String, !value.isEmpty {
                        recordIDs.insert(value)
                    }
                }
            }
        }

        var lastCounters: [String: UInt64] = [:]
        var lastTimes: [String: UInt64] = [:]
        var lastContinuityTimes: [String: [String: UInt64]] = [:]
        var seenDevices = Set<String>()

        let policy = options.policy ?? manifestPolicy(manifest)
        let continuityTypes = Set(["environment"])
        let roots = options.rootCertificates

        for (blockIndex, block) in blocks.enumerated() {
            // Device -> Signature Digest Link of its last native record.
            var lastSignatures: [String: String?] = [:]
            if block.attestationDacSignature != nil || block.heartbeatSignature != nil {
                issues.append(issue("RECORD_ALG_UNSUPPORTED", "Block \(block.blockID) carries the removed detached attestation_dac_signature/heartbeat_signature fields.", .critical))
            }
            let blockDACChain = [
                pemFromDerString(block.attestationDacDer),
                pemFromDerString(block.attestationManufacturerDer),
                pemFromDerString(block.attestationIntermediateDer)
            ].compactMap { $0 }.joined()

            for record in block.batch {
                let recordType = record["type"] as? String ?? "unknown"
                let isAuxRecord = ["attachment", "location", "custody"].contains(recordType)
                let isVerificationRecord = recordType == "verification"
                let isNonChainAdvancing = isAuxRecord || isVerificationRecord
                let skipsDeviceSignature = isVerificationRecord && record["collector_attestation"] == nil
                let isCompatAttachment = record["_compat_nested_attachment"] as? Bool ?? false
                let payload = record["payload"] as? [String: Any]
                let deviceID = (record["device_id"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? block.device.deviceID
                let publicKey = (record["public_key"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? block.device.publicKey
                let vendor = (record["vendor"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? block.device.vendor
                let signature = record["signature"] as? String ?? ""
                let previousSignature = record["previous_signature"] as? String ?? ""
                let canonicalString = record["canonical_string"] as? String ?? ""
                let timestamp = uint64(payload?["timestamp_utc"]) ?? uint64(record["timestamp_utc"])
                let counter = uint64(payload?["ctr"])
                let genesisHash = payload?["genesis_hash"] as? String ?? ""
                let identity = record["identity"] as? [String: Any]

                if let firmwareIssue = firmwareMissingIssue(record, recordType: recordType, location: " on device \(deviceID)") {
                    issues.append(firmwareIssue)
                }
                if !canonicalString.isEmpty {
                    if let recomputed = recomputeSignedCanonicalString(record, deviceID: deviceID, publicKey: publicKey) {
                        if recomputed != canonicalString {
                            issues.append(issue("RECORD_CANONICAL_MISMATCH", "Record type \(recordType) on device \(deviceID) has a canonical_string that does not match its independently recomputed alphabetical field order.", .critical))
                        }
                    } else {
                        issues.append(issue("RECORD_SCHEMA_UNRECOGNIZED", "Record type \(recordType) on device \(deviceID) has an unrecognized type or scan profile; its canonical_string cannot be independently verified.", .critical))
                    }
                }

                if (vendor == nil || vendor?.isEmpty == true) && !isVerificationRecord {
                    issues.append(issue("DEVICE_VENDOR_MISSING", "Device vendor is missing for device \(deviceID).", .critical))
                }

                var firstForDevice = false
                if !isNonChainAdvancing && !seenDevices.contains(deviceID) {
                    seenDevices.insert(deviceID)
                    firstForDevice = true
                    if counter == 0, !genesisHash.isEmpty, previousSignature != genesisHash {
                        issues.append(issue("GENESIS_HASH_MISMATCH", "Genesis record (ctr=0) for device \(deviceID) has previous_signature that does not match genesis_hash.", .critical))
                    }
                }

                if !isNonChainAdvancing {
                    if let genesisIssue = genesisRecordIssue(previousSignature: previousSignature, genesisHash: genesisHash, publicKeyBase64: publicKey, deviceID: deviceID, firstForDevice: firstForDevice) {
                        issues.append(genesisIssue)
                    }
                }

                if !isNonChainAdvancing {
                    // Signature Digest Link: previous_signature is base64 SHA-256 of the previous record's raw signature.
                    if let expectedLink = lastSignatures[deviceID], expectedLink == nil || previousSignature != expectedLink! {
                        issues.append(issue("RECORD_CHAIN_BROKEN", "Record chain broken for device \(deviceID) at record type \(recordType).", .critical))
                    }
                    if let lastCounter = lastCounters[deviceID], let counter, counter <= lastCounter {
                        issues.append(issue("COUNTER_REGRESSION", "Counter regression detected for device \(deviceID) (\(lastCounter) -> \(counter)).", .critical))
                    }
                    if let lastTime = lastTimes[deviceID], let timestamp, timestamp < lastTime {
                        issues.append(issue("TIME_REGRESSION", "Time travel detected for device \(deviceID) (\(lastTime) -> \(timestamp)).", .critical))
                    }
                }

                if options.requireContinuity, continuityTypes.contains(recordType), let threshold = policy?.nativeContinuityGapSeconds {
                    var deviceContinuity = lastContinuityTimes[deviceID] ?? [:]
                    if let lastEnvTime = deviceContinuity[recordType], let timestamp {
                        let gap = timestamp - lastEnvTime
                        if gap > threshold {
                            issues.append(issue("CONTINUITY_GAP_EXCEEDED", "Continuity gap of \(gap)s exceeded for device \(deviceID) type \(recordType) (threshold \(threshold)s).", .critical))
                        }
                    }
                    if let timestamp {
                        deviceContinuity[recordType] = timestamp
                        lastContinuityTimes[deviceID] = deviceContinuity
                    }
                }

                // dotluku "Signature Algorithms": the record's `alg` must be a registry algorithm matching its
                // key and signature. Legacy Ed25519/ECDSA records and records carrying the removed detached
                // DAC/heartbeat signatures are rejected, not verified.
                let recordAlg = record["alg"] as? String
                var algUnsupported = false
                if !skipsDeviceSignature, let algIssue = recordAlgorithmIssue(record, identity: identity, publicKey: publicKey, signature: signature, recordType: recordType, location: " on device \(deviceID)") {
                    issues.append(algIssue)
                    algUnsupported = true
                }
                if let legacyIssue = legacyDetachedSignatureIssue(identity, recordType: recordType, location: " on device \(deviceID)") {
                    issues.append(legacyIssue)
                }

                if !options.allowUntrustedRoots {
                    var attestationChain = blockDACChain
                    if let identity,
                       let dacDer = identity["dac_der"] as? String,
                       !dacDer.isEmpty {
                        attestationChain = [
                            pemFromDerString(dacDer),
                            pemFromDerString(identity["attestation_manufacturer_der"] as? String),
                            pemFromDerString(identity["attestation_intermediate_der"] as? String)
                        ].compactMap { $0 }.joined()
                    }

                    // Identity Binding Suffix: the record signature covers identity.dac_serial, so the DAC
                    // chain, leaf key and leaf serial are checked against it (no detached dac_signature).
                    let dacSerial = identity?["dac_serial"] as? String ?? ""
                    let requiresDeviceAttestation = !isAuxRecord && !isVerificationRecord
                    if attestationChain.isEmpty {
                        blockDacFailed[blockIndex] = true
                        issues.append(issue("ATTESTATION_CHAIN_MISSING", "Missing DAC attestation chain for device \(deviceID).", .warning))
                        if requiresDeviceAttestation && dacSerial.isEmpty {
                            issues.append(issue("ATTESTATION_FAILED", "Device \(deviceID) failed DAC attestation: record does not bind a DAC serial (identity.dac_serial)", .critical))
                        }
                    } else if requiresDeviceAttestation || !dacSerial.isEmpty {
                        if blockAlgs[blockIndex] == nil, let algName = recordAlg, SignatureAlgorithms.named(algName) != nil {
                            blockAlgs[blockIndex] = algName
                        }
                        if case .failure(let error) = verifyDACBinding(publicKeyBase64: publicKey, alg: recordAlg, dacSerial: dacSerial, certificateChain: attestationChain, vendor: vendor, trustProfile: options.trustProfile, revocationManager: options.revocationManager, trustedRoots: roots) {
                            blockDacFailed[blockIndex] = true
                            if error.reason.hasPrefix("RECORD_ALG_UNSUPPORTED") {
                                issues.append(issue("RECORD_ALG_UNSUPPORTED", "Device \(deviceID) DAC chain does not match the registry or the record alg: \(error.reason)", .critical))
                            }
                            issues.append(issue("ATTESTATION_FAILED", "Device \(deviceID) failed DAC attestation: \(error.reason)", .critical))
                        } else {
                            blockDacOK[blockIndex] = true
                        }
                    }

                    // Heartbeat (SLAC) Verification: the record signature covers identity.slac_serial and
                    // identity.last_sync_utc (no detached heartbeat_signature).
                    let heartbeatChain = [
                        pemFromDerString((identity?["slac_der"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? block.heartbeatSlacDer),
                        pemFromDerString((identity?["heartbeat_der"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? block.heartbeatDer),
                        pemFromDerString((identity?["heartbeat_intermediate_der"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? block.heartbeatIntermediateDer)
                    ].compactMap { $0 }.joined()
                    let slacSerial = identity?["slac_serial"] as? String ?? ""
                    let lastSyncUtc = (identity?["last_sync_utc"] as? NSNumber)?.int64Value
                    let recordTime = recordTimestamp(from: record).map { Int64($0) }

                    if !heartbeatChain.isEmpty && !slacSerial.isEmpty {
                        if case .failure(let error) = verifySLACBinding(publicKeyBase64: publicKey, alg: recordAlg, slacSerial: slacSerial, certificateChain: heartbeatChain, created: nil, trustProfile: options.trustProfile, revocationManager: options.revocationManager, trustedRoots: roots) {
                            if error.reason.hasPrefix("RECORD_ALG_UNSUPPORTED") {
                                issues.append(issue("RECORD_ALG_UNSUPPORTED", "Device \(deviceID) SLAC chain does not match the registry or the record alg: \(error.reason)", .critical))
                            }
                            issues.append(issue("HEARTBEAT_VERIFICATION_FAILED", "Device \(deviceID) failed SLAC heartbeat verification: \(error.reason)", .critical))
                        } else if lastSyncUtc == nil || lastSyncUtc! <= 0 {
                            issues.append(issue("HEARTBEAT_VERIFICATION_FAILED", "Device \(deviceID) failed SLAC heartbeat verification: Missing trusted heartbeat timestamp", .critical))
                        } else if let recordTime, lastSyncUtc! > recordTime {
                            issues.append(issue("LAST_SYNC_AFTER_RECORD", "Device \(deviceID) reports last_sync_utc \(lastSyncUtc!) after record timestamp \(recordTime).", .critical))
                        }
                    } else if !slacSerial.isEmpty {
                        issues.append(issue("HEARTBEAT_CHAIN_MISSING", "Missing SLAC heartbeat chain for device \(deviceID).", .warning))
                    } else if !heartbeatChain.isEmpty && requiresDeviceAttestation {
                        issues.append(issue("HEARTBEAT_VERIFICATION_FAILED", "Device \(deviceID) failed SLAC heartbeat verification: record does not bind a SLAC serial (identity.slac_serial)", .critical))
                    }
                }

                if skipsDeviceSignature {
                    // No collector attestation: a verification record is not required to be device-signed.
                } else if canonicalString.isEmpty {
                    issues.append(issue("RECORD_CANONICAL_MISSING", "Record type \(recordType) on device \(deviceID) does not include a canonical_string.", isCompatAttachment ? .warning : .critical))
                } else if signature.isEmpty {
                    issues.append(issue("RECORD_SIGNATURE_MISSING", "Record type \(recordType) on device \(deviceID) is missing a signature.", isCompatAttachment ? .warning : .critical))
                } else if algUnsupported {
                    // Already rejected as RECORD_ALG_UNSUPPORTED: a signature of an unknown or mismatched algorithm is never checked.
                } else if !verifyDetachedSignature(alg: recordAlg, publicKeyBase64: publicKey, payload: Data(canonicalString.utf8), signatureBase64: signature) {
                    issues.append(issue("RECORD_SIGNATURE_INVALID", "Invalid signature for record type \(recordType) on device \(deviceID).", .critical))
                }

                if !isNonChainAdvancing, !signature.isEmpty {
                    // A signature that is not base64 cannot be linked to (nil): any successor is a broken link.
                    lastSignatures[deviceID] = .some(SignatureAlgorithms.digestLink(signature))
                }
                if !isNonChainAdvancing, let counter {
                    lastCounters[deviceID] = counter
                }
                if !isNonChainAdvancing, let timestamp {
                    lastTimes[deviceID] = timestamp
                }

                if isNonChainAdvancing,
                   let parentRecordID = (record["parent_id"] as? String) ?? (record["parent_record_id"] as? String),
                   !parentRecordID.isEmpty,
                   !recordIDs.contains(parentRecordID) {
                    issues.append(issue("PARENT_RECORD_MISSING", "Record type \(recordType) references missing parent \(parentRecordID).", .critical))
                }

                if recordType == "attachment",
                   let checksum = record["checksum"] as? String,
                   !checksum.isEmpty {
                    guard let content = attachments[checksum] else {
                        issues.append(issue("ATTACHMENT_MISSING", "Attachment with hash \(checksum) is missing from archive.", .critical))
                        continue
                    }
                    let actualHash = sha256Hex(content)
                    if actualHash != checksum {
                        issues.append(issue("ATTACHMENT_CORRUPT", "Attachment with hash \(checksum) is corrupt (actual hash \(actualHash)).", .critical))
                    }
                }

                let externalIdentity = record["external_identity"] as? [String: Any]
                if externalIdentity != nil && !isAuxRecord && !isVerificationRecord {
                    issues.append(issue("EXTERNAL_IDENTITY_UNSUPPORTED_RECORD_TYPE", "Record type \(recordType) must not carry external_identity.", .critical))
                }

                if isAuxRecord,
                   let externalIdentity,
                   let expectedPayload = expectedExternalIdentityPayload(record: record, recordType: recordType),
                   let endorserID = externalIdentity["endorser_id"] as? String,
                   !endorserID.isEmpty,
                   let rootFingerprint = externalIdentity["root_fingerprint"] as? String,
                   !rootFingerprint.isEmpty,
                   let externalSignature = externalIdentity["signature"] as? String,
                   !externalSignature.isEmpty,
                   let certChainDer = externalIdentity["cert_chain_der"] as? [String],
                   !certChainDer.isEmpty {
                    let result = verifyExternalIdentity(
                        ExternalIdentityInputs(
                            endorserID: endorserID,
                            rootFingerprint: rootFingerprint,
                            certChainDer: certChainDer,
                            signature: externalSignature,
                            expectedPayload: expectedPayload,
                            trustedFingerprints: options.trustedExternalFingerprints
                        )
                    )
                    if case .failure(let error) = result {
                        issues.append(issue("EXTERNAL_IDENTITY_VERIFICATION_FAILED", "External identity verification failed: \(error.reason)", .critical))
                    }
                }
                if isVerificationRecord {
                    issues.append(contentsOf: evaluateVerificationRecord(
                        record, attachments: attachments, blockDeviceID: block.device.deviceID,
                        blockPublicKey: block.device.publicKey,
                        trustedExternalFingerprints: options.trustedExternalFingerprints
                    ).issues)
                }
            }
        }

        if let expectedPolicy = options.policy {
            let actualPolicy = manifestPolicy(manifest)
            if actualPolicy == nil {
                issues.append(issue("POLICY_MISSING", "Archive does not declare the expected continuity policy '\(expectedPolicy.name)'.", .warning))
            } else {
                if !expectedPolicy.name.isEmpty, let actualName = actualPolicy?.name, !actualName.isEmpty, actualName != expectedPolicy.name {
                    issues.append(issue("POLICY_NAME_MISMATCH", "Archive policy name '\(actualName)' does not match expected policy '\(expectedPolicy.name)'.", .warning))
                }
                if actualPolicy?.nativeContinuityGapSeconds != expectedPolicy.nativeContinuityGapSeconds {
                    issues.append(issue("POLICY_THRESHOLD_MISMATCH", "Archive continuity threshold \(actualPolicy?.nativeContinuityGapSeconds ?? 0) does not match expected threshold \(expectedPolicy.nativeContinuityGapSeconds ?? 0).", .warning))
                }
            }

            if let threshold = expectedPolicy.nativeContinuityGapSeconds {
                for (blockIndex, block) in blocks.enumerated() {
                    var lastNativeTimestamp: UInt64?
                    for record in block.batch {
                        let recordType = record["type"] as? String ?? "unknown"
                        if ["attachment", "location", "custody"].contains(recordType) {
                            continue
                        }
                        guard let timestamp = recordTimestamp(from: record) else { continue }
                        if let lastNativeTimestamp, timestamp > lastNativeTimestamp, (timestamp - lastNativeTimestamp) > threshold {
                            issues.append(issue("POLICY_NATIVE_TIME_GAP_UNSPLIT", "Native time gap of \(timestamp - lastNativeTimestamp) seconds exceeds expected policy threshold \(threshold) within block \(blockIndex).", .warning))
                        }
                        lastNativeTimestamp = timestamp
                    }
                }
            }
        }

        let verifiedBlocks = blocks.enumerated().map { idx, block in
            VerifiedBlockIdentity(
                deviceID: block.device.deviceID,
                publicKey: block.device.publicKey,
                alg: blockAlgs[idx],
                dacVerified: !options.allowUntrustedRoots && blockDacOK[idx] && !blockDacFailed[idx]
            )
        }
        let sealOutcome = ArchiveSeals.verifyWithContext(
            raw: sealsRaw,
            manifest: Data(manifestRaw.utf8),
            blocks: verifiedBlocks,
            options: options
        )
        return (sealOutcome.issues + issues, sealOutcome.report)
    }

    private func refreshManifestSignature(signer: LukuSigner) throws {
        let timestamp = UInt64(Date().timeIntervalSince1970)
        let currentBlocksRaw = try serializedBlocks()
        manifest.blocksHash = sha256Hex(Data(currentBlocksRaw.utf8))
        manifest.createdAtUTC = timestamp
        // The manifest is re-signed by this exporter, so it publishes this exporter's key.
        manifest.extra["exporter_public_key"] = signer.publicKeyBase64
        manifest.extra["exporter_alg"] = signer.alg
        manifestRaw = try serializeJSONObject(manifest.jsonObject(), pretty: true)
        blocksRaw = currentBlocksRaw
        manifestSig = try signer.signBase64(Data(manifestRaw.utf8))
        sealsRaw = try ArchiveSeals.create(manifest: Data(manifestRaw.utf8), timestamp: Int64(timestamp))
    }

    private func serializedBlocks() throws -> String {
        let lines = try blocks.map { try serializeJSONObject($0.jsonObject(), pretty: false) }
        return lines.joined(separator: "\n") + "\n"
    }
}

public enum LukuFile {
    public static func open(url: URL) throws -> LukuArchive {
        try open(data: Data(contentsOf: url))
    }

    public static func open(data: Data) throws -> LukuArchive {
        var archiveData = data
        if data.count > 5, data.prefix(5) == Data("%PDF-".utf8) {
            if let extracted = extractPDFEvidence(from: data) {
                archiveData = extracted
            } else {
                throw NSError(domain: "lukuid", code: -50, userInfo: [NSLocalizedDescriptionKey: "PDF does not contain an embedded 'evidence.luku' file"])
            }
        }

        let archive: Archive
        do {
            archive = try Archive(data: archiveData, accessMode: .read)
        } catch {
            throw NSError(domain: "lukuid", code: -50, userInfo: [NSLocalizedDescriptionKey: "Failed to open .luku archive: \(error.localizedDescription)"])
        }

        var seenNames = Set<String>()
        for entry in archive {
            guard isSafeZipEntryName(entry.path) else {
                throw NSError(domain: "lukuid", code: -50, userInfo: [NSLocalizedDescriptionKey: "Archive contains unsafe ZIP entry path: \(entry.path)"])
            }
            guard seenNames.insert(entry.path).inserted else {
                throw NSError(domain: "lukuid", code: -50, userInfo: [NSLocalizedDescriptionKey: "Archive contains duplicate ZIP entry: \(entry.path)"])
            }
        }

        guard let mimetypeEntry = archive["mimetype"] else {
            throw NSError(domain: "lukuid", code: -50, userInfo: [NSLocalizedDescriptionKey: "mimetype file missing"])
        }
        let mimetype = try extractString(mimetypeEntry, from: archive)
        guard mimetype.trimmingCharacters(in: .whitespacesAndNewlines) == LUKUMimetype else {
            throw NSError(domain: "lukuid", code: -50, userInfo: [NSLocalizedDescriptionKey: "Invalid mimetype: expected \(LUKUMimetype)"])
        }

        guard let manifestEntry = archive["manifest.json"] else {
            throw NSError(domain: "lukuid", code: -51, userInfo: [NSLocalizedDescriptionKey: "manifest.json missing from archive"])
        }
        let manifestRaw = try extractString(manifestEntry, from: archive)
        let manifestJSON = try jsonObject(from: Data(manifestRaw.utf8))
        try validateManifestJSON(manifestJSON)
        let manifest = LukuManifest(json: manifestJSON)

        guard let blocksEntry = archive["blocks.jsonl"] else {
            throw NSError(domain: "lukuid", code: -52, userInfo: [NSLocalizedDescriptionKey: "blocks.jsonl missing from archive"])
        }
        let blocksRaw = try extractString(blocksEntry, from: archive)
        let blocks = try blocksRaw
            .split(separator: "\n")
            .filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            .map { line -> LukuBlock in
                let data = Data(line.utf8)
                return LukuBlock(json: try jsonObject(from: data))
            }

        let manifestSig: String
        if let manifestSigEntry = archive["manifest.sig"] {
            manifestSig = try extractString(manifestSigEntry, from: archive)
        } else {
            manifestSig = ""
        }
        let sealsRaw = try archive["seals.json"].map { try extractString($0, from: archive) }

        var attachments: [String: Data] = [:]
        for entry in archive where entry.path.hasPrefix("attachments/") {
            attachments[(entry.path as NSString).lastPathComponent] = try extractData(entry, from: archive)
        }

        return LukuArchive(
            manifest: manifest,
            manifestSig: manifestSig,
            sealsRaw: sealsRaw,
            blocks: blocks,
            attachments: attachments,
            manifestRaw: manifestRaw,
            blocksRaw: blocksRaw
        )
    }

    public static func verifyFile(url: URL, options: LukuVerifyOptions = LukuVerifyOptions()) throws -> [VerificationIssue] {
        return try open(url: url).verify(options: options)
    }

    public static func verifyFile(data: Data, options: LukuVerifyOptions = LukuVerifyOptions()) throws -> [VerificationIssue] {
        return try open(data: data).verify(options: options)
    }

    public static func recomputeRecordCanonicalString(_ record: [String: Any], deviceID: String, publicKey: String) -> String? {
        LukuIDSDK.recomputeRecordCanonicalString(record, deviceID: deviceID, publicKey: publicKey)
    }

    /// The canonical string a device signs: the structural string plus the Identity Binding Suffix.
    public static func recomputeSignedCanonicalString(_ record: [String: Any], deviceID: String, publicKey: String) -> String? {
        LukuIDSDK.recomputeSignedCanonicalString(record, deviceID: deviceID, publicKey: publicKey)
    }

    public static func verifyEnvelope(envelope: [String: Any], options: LukuVerifyOptions = LukuVerifyOptions()) -> [VerificationIssue] {
        var issues: [VerificationIssue] = []

        let recordType = envelope["type"] as? String ?? "unknown"
        if recordType == "verification" {
            return evaluateVerificationRecord(
                envelope, attachments: options.attachments ?? [:],
                blockDeviceID: envelope["device_id"] as? String ?? "",
                blockPublicKey: envelope["public_key"] as? String ?? "",
                trustedExternalFingerprints: options.trustedExternalFingerprints
            ).issues
        }
        let isAuxRecord = recordType == "attachment" || recordType == "location" || recordType == "custody"
        let payload = envelope["payload"] as? [String: Any] ?? [:]
        
        let device = envelope["device"] as? [String: Any]
        let deviceId = (envelope["device_id"] as? String) ?? (device?["device_id"] as? String) ?? ""
        let publicKey = (envelope["public_key"] as? String) ?? (device?["public_key"] as? String) ?? ""
        let vendor = (envelope["vendor"] as? String) ?? (device?["vendor"] as? String)
        
        let signature = envelope["signature"] as? String ?? ""
        let canonicalStringValue = envelope["canonical_string"] as? String ?? ""
        
        let timestamp = (payload["timestamp_utc"] as? NSNumber)?.uint64Value 
            ?? (envelope["timestamp_utc"] as? NSNumber)?.uint64Value
        let counter = (payload["ctr"] as? NSNumber)?.uint64Value
        let genesisHash = payload["genesis_hash"] as? String ?? ""
        let previousSignature = envelope["previous_signature"] as? String ?? ""

        if let firmwareIssue = firmwareMissingIssue(envelope, recordType: recordType, location: "") {
            issues.append(firmwareIssue)
        }
        if !canonicalStringValue.isEmpty {
            if let recomputed = recomputeSignedCanonicalString(envelope, deviceID: deviceId, publicKey: publicKey) {
                if recomputed != canonicalStringValue {
                    issues.append(VerificationIssue(code: "RECORD_CANONICAL_MISMATCH", message: "Record type \(recordType) has a canonical_string that does not match its independently recomputed alphabetical field order.", criticality: .critical))
                }
            } else {
                issues.append(VerificationIssue(code: "RECORD_SCHEMA_UNRECOGNIZED", message: "Record type \(recordType) has an unrecognized type or scan profile; its canonical_string cannot be independently verified.", criticality: .critical))
            }
        }

        if deviceId.isEmpty || publicKey.isEmpty {
            issues.append(VerificationIssue(code: "DEVICE_IDENTITY_MISSING", message: "Envelope is missing device_id or public_key.", criticality: .critical))
        }

        if vendor == nil || vendor?.isEmpty == true {
            issues.append(VerificationIssue(code: "DEVICE_VENDOR_MISSING", message: "Device vendor is missing for device \(deviceId).", criticality: .critical))
        }

        if !isAuxRecord {
            if let ctr = counter, ctr == 0, !genesisHash.isEmpty, !previousSignature.isEmpty, previousSignature != genesisHash {
                issues.append(VerificationIssue(code: "GENESIS_HASH_MISMATCH", message: "Genesis record (ctr=0) for device \(deviceId) has previous_signature that does not match genesis_hash.", criticality: .critical))
            }
        }

        if !isAuxRecord {
            if let genesisIssue = genesisRecordIssue(previousSignature: previousSignature, genesisHash: genesisHash, publicKeyBase64: publicKey, deviceID: deviceId) {
                issues.append(genesisIssue)
            }
        }

        let identity = envelope["identity"] as? [String: Any]
        // dotluku "Signature Algorithms": the envelope's `alg` must be a registry algorithm matching its
        // key and signature; the detached DAC/heartbeat signatures were removed (the record signature
        // binds the identity serials instead).
        let recordAlg = envelope["alg"] as? String
        let roots = options.rootCertificates
        var algUnsupported = false
        if let algIssue = recordAlgorithmIssue(envelope, identity: identity, publicKey: publicKey, signature: signature, recordType: recordType, location: "") {
            issues.append(algIssue)
            algUnsupported = true
        }
        let legacyEnvelopeFields = ["attestation_dac_signature", "heartbeat_signature"].filter { !((envelope[$0] as? String) ?? "").isEmpty }
        if !legacyEnvelopeFields.isEmpty {
            issues.append(VerificationIssue(code: "RECORD_ALG_UNSUPPORTED", message: "Envelope carries the removed detached \(legacyEnvelopeFields.joined(separator: ", ")) field(s).", criticality: .critical))
        }
        if let legacyIssue = legacyDetachedSignatureIssue(identity, recordType: recordType, location: "") {
            issues.append(legacyIssue)
        }

        if !options.allowUntrustedRoots {
            let dacDer = (envelope["attestation_dac_der"] as? String)
                ?? (identity?["dac_der"] as? String)
                ?? (identity?["attestation_dac_der"] as? String)
            let manDer = (envelope["attestation_manufacturer_der"] as? String)
                ?? (identity?["attestation_manufacturer_der"] as? String)
            let intDer = (envelope["attestation_intermediate_der"] as? String)
                ?? (identity?["attestation_intermediate_der"] as? String)

            let attestationChain = [
                pemFromDerString(dacDer),
                pemFromDerString(manDer),
                pemFromDerString(intDer)
            ].compactMap { $0 }.joined()

            // Identity Binding Suffix: DAC chain valid, DAC leaf key == public_key, DAC serial == identity.dac_serial.
            let dacSerial = (identity?["dac_serial"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            if attestationChain.isEmpty {
                issues.append(VerificationIssue(code: "ATTESTATION_CHAIN_MISSING", message: "Missing DAC attestation chain for device \(deviceId).", criticality: .warning))
                if dacSerial == nil {
                    issues.append(VerificationIssue(code: "ATTESTATION_FAILED", message: "Device \(deviceId) failed DAC attestation: record does not bind a DAC serial (identity.dac_serial)", criticality: .critical))
                }
            } else if case .failure(let error) = verifyDACBinding(publicKeyBase64: publicKey, alg: recordAlg, dacSerial: dacSerial, certificateChain: attestationChain, vendor: vendor, trustProfile: options.trustProfile, revocationManager: options.revocationManager, trustedRoots: roots) {
                if error.reason.hasPrefix("RECORD_ALG_UNSUPPORTED") {
                    issues.append(VerificationIssue(code: "RECORD_ALG_UNSUPPORTED", message: "Device \(deviceId) DAC chain does not match the registry or the record alg: \(error.reason)", criticality: .critical))
                }
                issues.append(VerificationIssue(code: "ATTESTATION_FAILED", message: "Device \(deviceId) failed DAC attestation: \(error.reason)", criticality: .critical))
            }

            // Check Heartbeat (SLAC): chain valid, SLAC leaf key == public_key, SLAC serial ==
            // identity.slac_serial, plus the trusted heartbeat time rules.
            let slac = (envelope["heartbeat_slac_der"] as? String)
                ?? (identity?["hb_slac_der"] as? String)
                ?? (identity?["heartbeat_slac_der"] as? String)
                ?? (identity?["slac_der"] as? String)
            let hbMan = (envelope["heartbeat_der"] as? String)
                ?? (identity?["hb_der"] as? String)
                ?? (identity?["heartbeat_der"] as? String)
            let hbInt = (envelope["heartbeat_intermediate_der"] as? String)
                ?? (identity?["hb_intermediate_der"] as? String)
                ?? (identity?["heartbeat_intermediate_der"] as? String)
            let slacSerial = (identity?["slac_serial"] as? String).flatMap { $0.isEmpty ? nil : $0 }

            if let slac, !slac.isEmpty {
                let slacChain = [
                    pemFromDerString(slac),
                    pemFromDerString(hbMan),
                    pemFromDerString(hbInt)
                ].compactMap { $0 }.joined()
                let lastSyncUtc = (identity?["last_sync_utc"] as? NSNumber)?.int64Value ?? (envelope["last_sync_utc"] as? NSNumber)?.int64Value
                let result = verifySLACBinding(
                    publicKeyBase64: publicKey,
                    alg: recordAlg,
                    slacSerial: slacSerial,
                    certificateChain: slacChain,
                    created: options.skipCertificateTemporalChecks ? nil : timestamp.map(Int64.init),
                    trustProfile: options.trustProfile,
                    revocationManager: options.revocationManager,
                    trustedRoots: roots
                )
                if case .failure(let error) = result {
                    if error.reason.hasPrefix("RECORD_ALG_UNSUPPORTED") {
                        issues.append(VerificationIssue(code: "RECORD_ALG_UNSUPPORTED", message: "Device \(deviceId) SLAC chain does not match the registry or the record alg: \(error.reason)", criticality: .critical))
                    }
                    issues.append(VerificationIssue(code: "HEARTBEAT_VERIFICATION_FAILED", message: "Device \(deviceId) failed SLAC (heartbeat) verification: \(error.reason)", criticality: .critical))
                } else if lastSyncUtc == nil || lastSyncUtc! <= 0 {
                    issues.append(VerificationIssue(code: "HEARTBEAT_VERIFICATION_FAILED", message: "Device \(deviceId) failed SLAC (heartbeat) verification: Missing trusted heartbeat timestamp", criticality: .critical))
                } else if let recordTimestamp = timestamp.map(Int64.init), lastSyncUtc! > recordTimestamp {
                    issues.append(VerificationIssue(code: "LAST_SYNC_AFTER_RECORD", message: "Device \(deviceId) reports last_sync_utc \(lastSyncUtc!) after record timestamp \(recordTimestamp).", criticality: .critical))
                }
            } else if slacSerial != nil {
                issues.append(VerificationIssue(code: "HEARTBEAT_CHAIN_MISSING", message: "Missing SLAC heartbeat chain for device \(deviceId).", criticality: .warning))
            }
        }

        if canonicalStringValue.isEmpty {
            issues.append(VerificationIssue(code: "RECORD_CANONICAL_MISSING", message: "Record type \(recordType) does not include a canonical_string.", criticality: .critical))
        } else if signature.isEmpty {
            issues.append(VerificationIssue(code: "RECORD_SIGNATURE_MISSING", message: "Record type \(recordType) is missing a signature.", criticality: .critical))
        } else if !publicKey.isEmpty && !algUnsupported {
            if let data = canonicalStringValue.data(using: .utf8) {
                let isSigValid = verifyDetachedSignature(alg: recordAlg, publicKeyBase64: publicKey, payload: data, signatureBase64: signature)
                if !isSigValid {
                    issues.append(VerificationIssue(code: "RECORD_SIGNATURE_INVALID", message: "Invalid signature for record type \(recordType).", criticality: .critical))
                }
            } else {
                issues.append(VerificationIssue(code: "RECORD_SIGNATURE_INVALID", message: "Invalid signature for record type \(recordType).", criticality: .critical))
            }
        }

        if recordType == "attachment" {
            if let checksum = envelope["checksum"] as? String, !checksum.isEmpty {
                if let attachments = options.attachments {
                    if let content = attachments[checksum] {
                        let actualHash = sha256Hex(content)
                        if actualHash != checksum {
                            issues.append(VerificationIssue(code: "ATTACHMENT_CORRUPT", message: "Attachment with hash \(checksum) is corrupt (actual hash \(actualHash)).", criticality: .critical))
                        }
                    } else {
                        issues.append(VerificationIssue(code: "ATTACHMENT_MISSING", message: "Attachment with hash \(checksum) is missing from provided attachments.", criticality: .critical))
                    }
                }
            }
        }

        if let externalIdentity = envelope["external_identity"] as? [String: Any], isAuxRecord {
            let expectedPayload = expectedExternalIdentityPayload(record: envelope, recordType: recordType)
            let endorserId = externalIdentity["endorser_id"] as? String
            let rootFingerprint = externalIdentity["root_fingerprint"] as? String
            let extSignature = externalIdentity["signature"] as? String
            let certChainDer = externalIdentity["cert_chain_der"] as? [String]

            if let expected = expectedPayload, let endorser = endorserId, let rootFp = rootFingerprint, let sig = extSignature, let chain = certChainDer, !chain.isEmpty {
                let inputs = ExternalIdentityInputs(
                    endorserID: endorser,
                    rootFingerprint: rootFp,
                    certChainDer: chain,
                    signature: sig,
                    expectedPayload: expected,
                    trustedFingerprints: options.trustedExternalFingerprints
                )
                if case .failure(let error) = verifyExternalIdentity(inputs) {
                    issues.append(VerificationIssue(code: "EXTERNAL_IDENTITY_VERIFICATION_FAILED", message: "External identity verification failed: \(error.reason)", criticality: .critical))
                }
            }
        }

        return issues
    }

    public static func parse(url: URL, options: LukuVerifyOptions = LukuVerifyOptions()) throws -> LukuParseResult {
        try parse(data: Data(contentsOf: url), options: options)
    }

    public static func parse(data: Data, options: LukuVerifyOptions = LukuVerifyOptions()) throws -> LukuParseResult {
        let archive = try open(data: data)
        let (issues, sealReport) = archive.verifyWithSealReport(options: options)
        let verified = !issues.contains { $0.criticality == .critical }
        let items = archive.blocks.flatMap { block in
            block.batch.map { record in
                LukuItemResult(
                    type: record["type"] as? String ?? "unknown",
                    verified: verified,
                    payload: record.mapValues { AnySendable($0) },
                    errors: nil,
                    verification: record["type"] as? String == "verification"
                        ? evaluateVerificationRecord(record, attachments: archive.attachments, blockDeviceID: block.device.deviceID, blockPublicKey: block.device.publicKey, trustedExternalFingerprints: []).result
                        : nil
                )
            }
        }
        let algs = sealReport.selfSealAlgs.isEmpty ? ArchiveSeals.selfSealAlgorithms(raw: archive.sealsRaw) : sealReport.selfSealAlgs
        return LukuParseResult(verified: verified, items: items, issues: issues,
                               sealAlgorithms: algs, sealReport: sealReport)
    }

    public static func export(records: [[String: Any]],
                              device: LukuDeviceIdentity,
                              attachments: [String: Data],
                              signer: LukuSigner,
                              options: LukuExportOptions = LukuExportOptions()) throws -> LukuArchive {
        try exportWithIdentity(records: records, device: device, attachments: attachments, signer: signer, options: options)
    }

    public static func exportWithIdentity(records: [[String: Any]],
                                          device: LukuDeviceIdentity,
                                          attachments: [String: Data],
                                          signer: LukuSigner,
                                          options: LukuExportOptions = LukuExportOptions()) throws -> LukuArchive {
        var blocks: [LukuBlock] = []
        var previousBlockHash: String?
        let nativeGapThreshold = options.policy?.nativeContinuityGapSeconds
        var currentBatch: [[String: Any]] = []
        var lastSignatureLink: String?
        var lastNativeTimestamp: UInt64?

        func flushCurrentBatch() throws {
            if currentBatch.isEmpty { return }
            let timestamp = currentBatch.lazy.compactMap { recordTimestamp(from: $0) }.first ?? 0
            let block = try buildBlockFromRecords(
                blockID: UInt32(blocks.count),
                timestampUTC: timestamp,
                previousBlockHash: previousBlockHash,
                defaultDevice: device,
                batch: currentBatch,
                commonCerts: nil
            )
            previousBlockHash = block.blockHash
            blocks.append(block)
            currentBatch = []
            lastSignatureLink = nil
            lastNativeTimestamp = nil
        }

        for record in records {
            let recordType = record["type"] as? String ?? "unknown"
            let isAux = ["attachment", "location", "custody"].contains(recordType)
            let isNonChainAdvancing = isAux || recordType == "verification"
            let signature = record["signature"] as? String ?? ""
            let previousSignature = record["previous_signature"] as? String ?? ""
            let timestamp = recordTimestamp(from: record)

            var shouldSplit = false
            if !isNonChainAdvancing {
                if let lastLink = lastSignatureLink, !lastLink.isEmpty, !previousSignature.isEmpty, previousSignature != lastLink {
                    shouldSplit = true
                }
                if !shouldSplit, let threshold = nativeGapThreshold, let lastTimestamp = lastNativeTimestamp, let timestamp, timestamp > lastTimestamp, (timestamp - lastTimestamp) > threshold {
                    shouldSplit = true
                }
            }

            if shouldSplit {
                try flushCurrentBatch()
            }

            currentBatch.append(record)
            if !isNonChainAdvancing {
                if !signature.isEmpty {
                    lastSignatureLink = SignatureAlgorithms.digestLink(signature)
                }
                if let timestamp {
                    lastNativeTimestamp = timestamp
                }
            }
        }
        try flushCurrentBatch()

        return try exportBlocksWithManifest(
            blocks: blocks,
            attachments: attachments,
            description: "Exported \(records.count) records",
            manifestExtra: [:],
            signer: signer,
            options: options
        )
    }

    public static func exportBlocksWithManifest(blocks: [LukuBlock],
                                                attachments: [String: Data],
                                                description: String,
                                                manifestExtra: [String: Any],
                                                signer: LukuSigner,
                                                options: LukuExportOptions = LukuExportOptions()) throws -> LukuArchive {
        let timestamp = UInt64(Date().timeIntervalSince1970)
        var normalizedBlocks: [LukuBlock] = []
        var previousBlockHash: String?

        for (index, var block) in blocks.enumerated() {
            block.blockID = UInt32(index)
            block.previousBlockHash = previousBlockHash
            if block.timestampUTC == 0 {
                block.timestampUTC = timestamp
            }
            let fields = try recomputeBlockFields(block)
            block.batchHash = fields.batchHash
            block.blockCanonicalString = fields.blockCanonicalString
            block.blockHash = fields.blockHash
            previousBlockHash = block.blockHash
            normalizedBlocks.append(block)
        }

        let blocksRaw = try normalizedBlocks.map { try serializeJSONObject($0.jsonObject(), pretty: false) }.joined(separator: "\n") + "\n"
        var extra = manifestExtra
        // manifest.sig is produced by this exporter key, so the manifest publishes exactly that key.
        extra["exporter_public_key"] = signer.publicKeyBase64
        extra["exporter_alg"] = signer.alg

        if let policy = options.policy {
            var policyJson: [String: Any] = ["name": policy.name]
            if let gap = policy.nativeContinuityGapSeconds {
                policyJson["native_continuity_gap_seconds"] = gap
                extra["native_continuity_gap_seconds"] = gap
            }
            extra["policy"] = policyJson
        }

        let manifest = LukuManifest(
            type: "LukuArchive",
            version: "1.0.0",
            createdAtUTC: timestamp,
            description: description,
            blocksHash: sha256Hex(Data(blocksRaw.utf8)),
            nativeContinuityGapSeconds: options.policy?.nativeContinuityGapSeconds,
            extra: extra
        )
        let manifestRaw = try serializeJSONObject(manifest.jsonObject(), pretty: true)
        let manifestSig = try signer.signBase64(Data(manifestRaw.utf8))
        let sealsRaw = try ArchiveSeals.create(
            manifest: Data(manifestRaw.utf8),
            timestamp: Int64(timestamp),
            algs: options.selfSealAlgs,
            deviceSeals: options.deviceSeals
        )

        return LukuArchive(
            manifest: manifest,
            manifestSig: manifestSig,
            sealsRaw: sealsRaw,
            blocks: normalizedBlocks,
            attachments: attachments,
            manifestRaw: manifestRaw,
            blocksRaw: blocksRaw
        )
    }

    public static func buildBlockFromRecords(blockID: UInt32,
                                             timestampUTC: UInt64,
                                             previousBlockHash: String?,
                                             defaultDevice: LukuDeviceIdentity,
                                             batch: [[String: Any]],
                                             commonCerts: [String: String]?) throws -> LukuBlock {
        let normalizedBatch = batch.map { mutableCopy($0) }
        let recordDevice = normalizedBatch.lazy
            .compactMap { $0["device"] as? [String: Any] }
            .first

        let device = LukuDeviceIdentity(
            deviceID: recordDevice?["device_id"] as? String ?? defaultDevice.deviceID,
            publicKey: recordDevice?["public_key"] as? String ?? defaultDevice.publicKey,
            vendor: recordDevice?["vendor"] as? String ?? defaultDevice.vendor
        )

        func commonIdentityValue(_ key: String) -> String? {
            let values = normalizedBatch.compactMap { ($0["identity"] as? [String: Any])?[key] as? String }
            guard let first = values.first else { return nil }
            return values.allSatisfy({ $0 == first }) ? first : nil
        }

        var block = LukuBlock(
            blockID: blockID,
            timestampUTC: timestampUTC,
            previousBlockHash: previousBlockHash,
            device: device,
            attestationDacDer: commonIdentityValue("dac_der") ?? commonCerts?["dac_der"],
            attestationManufacturerDer: commonIdentityValue("attestation_manufacturer_der") ?? commonCerts?["attestation_manufacturer_der"],
            attestationIntermediateDer: commonIdentityValue("attestation_intermediate_der") ?? commonCerts?["attestation_intermediate_der"],
            attestationRootFingerprint: commonIdentityValue("attestation_root_fingerprint") ?? commonCerts?["attestation_root_fingerprint"],
            heartbeatSlacDer: commonIdentityValue("slac_der") ?? commonCerts?["slac_der"],
            heartbeatDer: commonIdentityValue("heartbeat_der") ?? commonCerts?["heartbeat_der"],
            heartbeatIntermediateDer: commonIdentityValue("heartbeat_intermediate_der") ?? commonCerts?["heartbeat_intermediate_der"],
            heartbeatRootFingerprint: commonIdentityValue("heartbeat_root_fingerprint") ?? commonCerts?["heartbeat_root_fingerprint"],
            batch: normalizedBatch
        )
        let fields = try recomputeBlockFields(block)
        block.batchHash = fields.batchHash
        block.blockCanonicalString = fields.blockCanonicalString
        block.blockHash = fields.blockHash
        return block
    }
}

private func isSafeZipEntryName(_ name: String) -> Bool {
    guard !name.isEmpty, !name.hasPrefix("/"), !name.hasPrefix("\\"), !name.contains("\\") else {
        return false
    }
    return name.split(separator: "/").allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
}

private func validateManifestJSON(_ json: [String: Any]) throws {
    guard json["type"] as? String == "LukuArchive" else {
        throw NSError(domain: "lukuid", code: -51, userInfo: [NSLocalizedDescriptionKey: "manifest.json field type must be \"LukuArchive\""])
    }
    guard let version = json["version"] as? String, !version.isEmpty else {
        throw NSError(domain: "lukuid", code: -51, userInfo: [NSLocalizedDescriptionKey: "manifest.json field version must be a non-empty string"])
    }
    guard uint64(json["created_at_utc"]) != nil else {
        throw NSError(domain: "lukuid", code: -51, userInfo: [NSLocalizedDescriptionKey: "manifest.json field created_at_utc must be a number"])
    }
    guard json["description"] is String else {
        throw NSError(domain: "lukuid", code: -51, userInfo: [NSLocalizedDescriptionKey: "manifest.json field description must be a string"])
    }
    guard let blocksHash = json["blocks_hash"] as? String, !blocksHash.isEmpty else {
        throw NSError(domain: "lukuid", code: -51, userInfo: [NSLocalizedDescriptionKey: "manifest.json field blocks_hash must be a non-empty string"])
    }
}

private struct BlockFields {
    let batchHash: String
    let blockCanonicalString: String
    let blockHash: String
}

private func recomputeBlockFields(_ block: LukuBlock) throws -> BlockFields {
    let batchHash = sha256Hex(Data(block.batch.map { record in
        if let signature = record["signature"] as? String, !signature.isEmpty { return signature }
        if record["type"] as? String == "verification",
           let response = record["response"] as? [String: Any] { return response["checksum"] as? String ?? "" }
        return ""
    }.joined(separator: ":").utf8))
    let canonical = [
        String(block.blockID),
        String(block.timestampUTC),
        block.previousBlockHash ?? "",
        block.device.deviceID,
        block.device.publicKey,
        block.attestationRootFingerprint ?? "",
        block.heartbeatRootFingerprint ?? "",
        batchHash
    ].joined(separator: ":")
    return BlockFields(
        batchHash: batchHash,
        blockCanonicalString: canonical,
        blockHash: sha256Hex(Data(canonical.utf8))
    )
}

private func issue(_ code: String, _ message: String, _ criticality: Criticality) -> VerificationIssue {
    VerificationIssue(code: code, message: message, criticality: criticality)
}

private func extractData(_ entry: Entry, from archive: Archive) throws -> Data {
    var data = Data()
    _ = try archive.extract(entry) { data.append($0) }
    return data
}

private func extractString(_ entry: Entry, from archive: Archive) throws -> String {
    guard let string = String(data: try extractData(entry, from: archive), encoding: .utf8) else {
        throw NSError(domain: "lukuid.archive", code: -82,
                      userInfo: [NSLocalizedDescriptionKey: "Archive text entry is not valid UTF-8"])
    }
    return string
}

private func addEntry(_ path: String, data: Data, compression: CompressionMethod, archive: Archive) throws {
    try archive.addEntry(with: path,
                         type: .file,
                         uncompressedSize: Int64(data.count),
                         compressionMethod: compression,
                         provider: { position, size in
        let lower = Int(position)
        let upper = min(lower + size, data.count)
        return lower < upper ? data.subdata(in: lower..<upper) : Data()
    })
}

private func jsonObject(from data: Data) throws -> [String: Any] {
    guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        throw NSError(domain: "lukuid", code: -60, userInfo: [NSLocalizedDescriptionKey: "Expected JSON object"])
    }
    return json
}

private func serializeJSONObject(_ json: [String: Any], pretty: Bool) throws -> String {
    let options: JSONSerialization.WritingOptions = pretty ? [.prettyPrinted, .sortedKeys] : [.sortedKeys]
    let data = try JSONSerialization.data(withJSONObject: json, options: options)
    return String(decoding: data, as: UTF8.self)
}



/// A signature over [payload] with the declared registry algorithm [alg]; an unknown algorithm or a
/// key/signature of another size fails.
private func verifyDetachedSignature(alg: String?, publicKeyBase64: String, payload: Data, signatureBase64: String) -> Bool {
    guard let entry = SignatureAlgorithms.named(alg) else { return false }
    return entry.verifyBase64(publicKeyBase64: publicKeyBase64, signatureBase64: signatureBase64, message: payload)
}

private let deviceSignedRecordTypes: Set<String> = ["scan", "environment", "biometric", "attachment", "location", "custody"]

/// dotluku "Identity Binding Suffix": `:{dac_serial}:{slac_serial}:{last_sync_utc}` from the record's
/// own `identity` object; an absent value is an empty component.
func identityBindingSuffix(_ identity: [String: Any]?) -> String {
    func component(_ key: String) -> String {
        guard let value = identity?[key], !(value is NSNull) else { return "" }
        if let string = value as? String { return string }
        if let number = value as? NSNumber { return String(number.int64Value) }
        return "\(value)"
    }
    // last_sync_utc 0 means "never synced" (protobuf default) and is an empty component.
    let lastSync = component("last_sync_utc") == "0" ? "" : component("last_sync_utc")
    return ":" + component("dac_serial") + ":" + component("slac_serial") + ":" + lastSync
}

/// The full canonical string a device signs: the structural canonical string followed, for every
/// device-signed record type, by the Identity Binding Suffix. nil for an unrecognized type/profile.
func recomputeSignedCanonicalString(_ record: [String: Any], deviceID: String, publicKey: String) -> String? {
    guard let structural = recomputeRecordCanonicalString(record, deviceID: deviceID, publicKey: publicKey) else { return nil }
    let type = record["type"] as? String ?? ""
    return deviceSignedRecordTypes.contains(type) ? structural + identityBindingSuffix(record["identity"] as? [String: Any]) : structural
}

/// RECORD_ALG_UNSUPPORTED when a device-signed record's `alg` is missing or not in the Signature
/// Algorithm Registry, an `identity.alg` (when present) differs from it, or its public key or
/// signature does not have that algorithm's size.
func recordAlgorithmIssue(_ record: [String: Any], identity: [String: Any]?, publicKey: String, signature: String, recordType: String, location: String) -> VerificationIssue? {
    let recordAlg = record["alg"] as? String ?? ""
    let reason: String
    if recordAlg.isEmpty {
        reason = "does not declare alg"
    } else if let identityAlg = identity?["alg"], !(identityAlg is NSNull), (identityAlg as? String).map({ !$0.isEmpty && $0 != recordAlg }) ?? true {
        // An empty identity.alg (protobuf default from firmware) makes no claim.
        reason = "declares identity alg \(identityAlg) that differs from the record alg \(recordAlg)"
    } else if let alg = SignatureAlgorithms.named(recordAlg) {
        if deviceSignedRecordTypes.contains(record["type"] as? String ?? ""),
           !SignatureAlgorithms.recordVersionBindsAlgorithm(record["version"]),
           alg.name != SignatureAlgorithms.legacyUnboundAlgorithmName {
            // Algorithm Binding: before record version 1.1 the canonical string did not contain alg.
            let version = record["version"] as? String ?? ""
            reason = "declares alg \(alg.name) in the legacy canonical form without alg (record version '\(version)' is before 1.1); only \(SignatureAlgorithms.legacyUnboundAlgorithmName) may use that form"
        } else if alg.decodePublicKey(publicKey) == nil {
            reason = "has a public key that is not a raw \(alg.publicKeyBytes)-byte \(alg.name) key"
        } else if let raw = SignatureAlgorithms.decodeBase64Strict(signature), raw.count != alg.signatureBytes {
            reason = "has a \(raw.count)-byte signature, not a \(alg.signatureBytes)-byte \(alg.name) signature"
        } else {
            return nil
        }
    } else {
        reason = "declares alg \(recordAlg), which is not in the signature algorithm registry"
    }
    return VerificationIssue(code: "RECORD_ALG_UNSUPPORTED", message: "Record type \(recordType)\(location) \(reason); accepted algorithms: \(SignatureAlgorithms.namesDescription).", criticality: .critical)
}

/// RECORD_ALG_UNSUPPORTED when a record still carries the removed detached DAC/heartbeat signatures.
func legacyDetachedSignatureIssue(_ identity: [String: Any]?, recordType: String, location: String) -> VerificationIssue? {
    let present = ["dac_signature", "heartbeat_signature"].filter { key in
        if let string = identity?[key] as? String { return !string.isEmpty }
        if let data = identity?[key] as? Data { return !data.isEmpty }
        return false
    }
    guard !present.isEmpty else { return nil }
    return VerificationIssue(code: "RECORD_ALG_UNSUPPORTED", message: "Record type \(recordType)\(location) carries the removed detached \(present.joined(separator: ", ")) field(s); the record signature binds the DAC and heartbeat identity instead.", criticality: .critical)
}

private func pemFromDerString(_ value: String?) -> String? {
    guard let value, !value.isEmpty, let data = Data(base64Encoded: value) else {
        return nil
    }
    let base64 = data.base64EncodedString()
    let body = stride(from: 0, to: base64.count, by: 64).map { index in
        let start = base64.index(base64.startIndex, offsetBy: index)
        let end = base64.index(start, offsetBy: min(64, base64.distance(from: start, to: base64.endIndex)), limitedBy: base64.endIndex) ?? base64.endIndex
        return String(base64[start..<end])
    }.joined(separator: "\n")
    return "-----BEGIN CERTIFICATE-----\n\(body)\n-----END CERTIFICATE-----\n"
}

private func uint64(_ value: Any?) -> UInt64? {
    switch value {
    case let value as UInt64:
        return value
    case let value as Int:
        return value >= 0 ? UInt64(value) : nil
    case let value as Int64:
        return value >= 0 ? UInt64(value) : nil
    case let value as NSNumber:
        return value.uint64Value
    case let value as Double:
        return value.rounded() == value && value >= 0 ? UInt64(value) : nil
    default:
        return nil
    }
}

// LUKU.md "Firmware Binding": a device-signed record without a signed firmware version was
// made by firmware from before the rule. It still verifies; this warning says so.
func firmwareMissingIssue(_ record: [String: Any], recordType: String, location: String) -> VerificationIssue? {
    let source: [String: Any]
    switch recordType {
    case "scan", "environment", "biometric": source = record["payload"] as? [String: Any] ?? [:]
    case "attachment", "location", "custody": source = record
    default: return nil
    }
    if let firmware = source["firmware"] as? String, !firmware.isEmpty { return nil }
    return VerificationIssue(code: "RECORD_FIRMWARE_MISSING", message: "Record type \(recordType)\(location) does not carry a signed firmware version.", criticality: .warning)
}

// Rebuild record canonical strings from structured values. Content field names are
// sorted at runtime: JSON member order and declaration order are never trusted.
private func recomputeRecordCanonicalString(_ record: [String: Any], deviceID: String, publicKey: String) -> String? {
    let type = record["type"] as? String ?? ""
    let payload = record["payload"] as? [String: Any] ?? [:]
    func string(_ source: [String: Any], _ name: String) -> String { source[name] as? String ?? "" }
    // `environment`, `attachment`, `location` and `custody` carry `firmware` as the last
    // structural-prefix field (LUKU.md). Records made before devices signed it have no
    // `firmware` and keep the older layout without the slot (`RECORD_FIRMWARE_MISSING` warning);
    // the signature covers the stored string, so the slot cannot be stripped from a record that
    // was signed with it.
    func firmwareSlot(_ source: [String: Any]) -> [String] {
        let firmware = string(source, "firmware")
        return firmware.isEmpty ? [] : [firmware]
    }
    func number(_ value: Any?, decimals: Int? = nil) -> String {
        guard let value, !(value is NSNull) else { return "" }
        guard let n = value as? NSNumber else { return "" }
        if let decimals { return String(format: "%.*f", locale: Locale(identifier: "en_US_POSIX"), decimals, n.doubleValue) }
        return String(n.int64Value)
    }
    func bool(_ value: Any?) -> String {
        guard let value = value as? Bool else { return "" }
        return value ? "true" : "false"
    }
    func array(_ value: Any?, numeric: Bool) -> String {
        guard let values = value as? [Any] else { return "" }
        return values.map { numeric ? number($0, decimals: 2) : ($0 as? String ?? "") }.joined(separator: ",")
    }
    func content(_ fields: [String], _ value: (String) -> String) -> [String] { fields.sorted().map(value) }
    let previous = string(record, "previous_signature")
    let external = (record["external_identity"] as? [String: Any]).flatMap { $0["signature"] as? String } ?? ""
    // Algorithm Binding: a record of version 1.1 or later signs its `alg` right after the public
    // key; an earlier (or unversioned) record keeps the legacy layout without it.
    let algSlot: [String] = SignatureAlgorithms.recordVersionBindsAlgorithm(record["version"]) ? [string(record, "alg")] : []
    let keyPrefix: [String] = [deviceID, publicKey] + algSlot
    switch type {
    case "scan":
        let profile = string(payload, "profile")
        let fields: [String]
        switch profile {
        case "animal": fields = ["protocol", "scan_version", "tag_id", "temperature_c"]
        case "access": fields = ["asset_id", "credential_id", "credential_type", "protocol", "result"]
        default: return nil
        }
        let values = content(fields) { name in
            if name == "temperature_c" { return number(payload[name], decimals: 2) }
            return string(payload, name)
        }
        return (keyPrefix + ["scan", string(record, "id"), number(payload["ctr"]), number(payload["timestamp_utc"]), number(payload["uptime_us"]), profile, string(payload, "nonce"), string(payload, "firmware")] + values + [array(payload["metrics"], numeric: true), previous]).joined(separator: ":")
    case "environment":
        var fields = ["accel_g_x", "accel_g_y", "accel_g_z", "battery_percent", "gps_accuracy_m", "gps_altitude_m", "gps_fix_quality", "gps_heading_deg", "gps_lat", "gps_lng", "gps_satellites", "gps_speed_mps", "humidity_pct", "lux", "mobile_cell_id", "mobile_lac", "mobile_mcc", "mobile_mnc", "mobile_network", "mobile_operator", "mobile_radio", "mobile_roaming", "mobile_rsrp_dbm", "mobile_rsrq_db", "mobile_rssi_dbm", "mobile_sinr_db", "pressure_hpa", "tamper", "temp_c", "vbus_present", "voc_index", "voc_raw"]
        if payload["initial_temp_c"] != nil { fields.append("initial_temp_c") }
        // A host challenge token is a content field only when the record carries one.
        if let nonce = payload["nonce"] as? String, !nonce.isEmpty { fields.append("nonce") }
        let accel = payload["accel_g"] as? [String: Any] ?? [:]
        let values = content(fields) { name in
            if name == "nonce" { return string(payload, name) }
            if name.hasPrefix("accel_g_") { return number(accel[String(name.dropFirst("accel_g_".count))], decimals: 2) }
            if ["battery_percent", "gps_fix_quality", "gps_satellites", "mobile_rsrp_dbm", "mobile_rssi_dbm", "voc_index", "voc_raw"].contains(name) { return number(payload[name]) }
            if ["gps_lat", "gps_lng"].contains(name) { return number(payload[name], decimals: 6) }
            if ["mobile_roaming", "tamper", "vbus_present"].contains(name) { return bool(payload[name]) }
            if name.hasPrefix("mobile_") { return string(payload, name) }
            return number(payload[name], decimals: 2)
        }
        return (keyPrefix + ["environment", string(record, "id"), number(payload["ctr"]), number(payload["timestamp_utc"]), number(payload["uptime_us"])] + firmwareSlot(payload) + values + [previous]).joined(separator: ":")
    case "biometric":
        let values = content(["checks", "confidence", "match", "metrics", "modality", "template_id_hash"]) { name in
            switch name { case "checks": return array(payload[name], numeric: false); case "confidence": return number(payload[name], decimals: 2); case "match": return bool(payload[name]); case "metrics": return array(payload[name], numeric: true); default: return string(payload, name) }
        }
        let eventID = string(record, "id").isEmpty ? string(payload, "event_id") : string(record, "id")
        return (keyPrefix + ["biometric", eventID, number(payload["ctr"]), number(payload["timestamp_utc"]), number(payload["uptime_us"]), string(payload, "firmware")] + values + [previous]).joined(separator: ":")
    case "attachment":
        let values = content(["checksum", "merkle_root", "mime", "title"]) { string(record, $0) }
        return ([string(record, "parent_signature")] + keyPrefix + ["attachment", string(record, "id"), string(record, "parent_id"), number(record["timestamp_utc"])] + firmwareSlot(record) + values + [external]).joined(separator: ":")
    case "location":
        let values = content(["lat", "lng"]) { number(record[$0], decimals: 6) }
        return ([string(record, "parent_signature")] + keyPrefix + ["location", string(record, "parent_id"), number(record["timestamp_utc"])] + firmwareSlot(record) + values + [external]).joined(separator: ":")
    case "custody":
        let values = content(["context_ref", "event", "status"]) { string(payload, $0) }
        return ([string(record, "parent_signature")] + keyPrefix + ["custody", string(record, "id"), string(record, "parent_id"), number(record["timestamp_utc"])] + firmwareSlot(record) + values + [external]).joined(separator: ":")
    case "verification":
        let collector = record["collector_attestation"] as? [String: Any]
        let externalIdentity = record["external_identity"] as? [String: Any]
        let signer = collector?["device_id"] as? String ?? externalIdentity?["endorser_id"] as? String ?? ""
        let signedPayload = verificationSignaturePayload(record, signerID: signer)
        // Algorithm Binding: a collector payload of a version 1.1+ record ends with collector_attestation.alg.
        return collector == nil ? signedPayload : signedPayload + collectorAlgorithmSuffix(record)
    default: return nil
    }
}

private func recordTimestamp(from record: [String: Any]) -> UInt64? {
    if let payload = record["payload"] as? [String: Any], let timestamp = uint64(payload["timestamp_utc"]) {
        return timestamp
    }
    return uint64(record["timestamp_utc"])
}

private func manifestPolicy(_ manifest: LukuManifest) -> LukuPolicy? {
    if let policyJson = manifest.extra["policy"] as? [String: Any] {
        return LukuPolicy(
            name: policyJson["name"] as? String ?? "",
            nativeContinuityGapSeconds: uint64(policyJson["native_continuity_gap_seconds"])
        )
    }

    if let manifestThreshold = manifest.nativeContinuityGapSeconds {
        return LukuPolicy(name: "", nativeContinuityGapSeconds: manifestThreshold)
    }

    if let legacyThreshold = uint64(manifest.extra["native_continuity_gap_seconds"]) {
        return LukuPolicy(name: "", nativeContinuityGapSeconds: legacyThreshold)
    }

    return nil
}

private func expectedExternalIdentityPayload(record: [String: Any], recordType: String) -> String? {
    guard let externalIdentity = record["external_identity"] as? [String: Any],
          let endorserID = externalIdentity["endorser_id"] as? String,
          !endorserID.isEmpty else {
        return nil
    }

    switch recordType {
    case "attachment":
        let checksum = record["checksum"] as? String ?? ""
        let merkleRoot = record["merkle_root"] as? String ?? ""
        return "\(checksum):\(merkleRoot):\(endorserID)"
    case "location":
        let lat = (record["lat"] as? NSNumber)?.doubleValue ?? 0
        let lng = (record["lng"] as? NSNumber)?.doubleValue ?? 0
        return "\(lat):\(lng):\(endorserID)"
    case "custody":
        let payload = record["payload"] as? [String: Any]
        let event = payload?["event"] as? String ?? ""
        let status = payload?["status"] as? String ?? ""
        let contextRef = payload?["context_ref"] as? String ?? ""
        return "\(contextRef):\(event):\(status):\(endorserID)"
    case "verification":
        return verificationSignaturePayload(record, signerID: endorserID)
    default:
        return nil
    }
}

/// Algorithm Binding for `collector_attestation`: `:{collector_attestation.alg}` when the verification
/// record's `version` is 1.1 or later, otherwise "" (legacy payload, ML-DSA-65 only).
private func collectorAlgorithmSuffix(_ record: [String: Any]) -> String {
    guard SignatureAlgorithms.recordVersionBindsAlgorithm(record["version"]) else { return "" }
    let collector = record["collector_attestation"] as? [String: Any]
    return ":" + (collector?["alg"] as? String ?? "")
}

private func verificationSignaturePayload(_ record: [String: Any], signerID: String) -> String {
    let response = record["response"] as? [String: Any] ?? [:]
    let subject = record["subject"] as? [String: Any] ?? [:]
    func integer(_ name: String) -> String {
        guard let value = record[name] as? NSNumber, CFGetTypeID(value) != CFBooleanGetTypeID(), value.int64Value >= 0 else { return "" }
        return String(value.int64Value)
    }
    return [
        response["checksum"] as? String ?? "", record["scheme"] as? String ?? "",
        record["provider"] as? String ?? "", integer("checked_at_utc"),
        record["status"] as? String ?? "", record["result_code"] as? String ?? "",
        subject["type"] as? String ?? "", subject["identifier"] as? String ?? "",
        subject["commitment"] as? String ?? "", integer("valid_from_utc"), integer("valid_until_utc"), signerID
    ].joined(separator: ":")
}

private func evaluateVerificationRecord(
    _ record: [String: Any],
    attachments: [String: Data],
    blockDeviceID: String,
    blockPublicKey: String,
    trustedExternalFingerprints: [String]
) -> (result: VerificationRecordResult, issues: [VerificationIssue]) {
    var issues: [VerificationIssue] = []
    let response = record["response"] as? [String: Any] ?? [:]
    let checksum = response["checksum"] as? String ?? ""
    let size = uint64(response["size_bytes"])
    let mime = response["mime"] as? String ?? ""
    let format = (response["format"] as? String ?? "").lowercased()
    let id = record["id"] as? String ?? "unknown"
    let statuses = Set(["verified", "not_verified", "not_found", "mismatch", "expired", "revoked", "unavailable", "unsupported", "indeterminate"])
    if !statuses.contains(record["status"] as? String ?? "") {
        issues.append(issue("RECORD_VERIFICATION_STATUS_INVALID", "verification record \(id) has an unrecognized status.", .critical))
    }
    let checksumValid = checksum.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
    if !checksumValid { issues.append(issue("RECORD_VERIFICATION_RESPONSE_CHECKSUM_MISSING", "verification record \(id) has an invalid response.checksum.", .critical)) }
    if size == nil || mime.isEmpty { issues.append(issue("RECORD_VERIFICATION_RESPONSE_METADATA_MISSING", "verification record \(id) is missing response.size_bytes or response.mime.", .critical)) }
    var disclosure = "undisclosed"
    if checksumValid, let bytes = attachments[checksum] {
        if sha256Hex(bytes) != checksum {
            disclosure = "disclosed_mismatch"
            issues.append(issue("RECORD_VERIFICATION_RESPONSE_DISCLOSED_MISMATCH", "verification record \(id) disclosed bytes do not match response.checksum.", .critical))
        } else {
            disclosure = "disclosed"
            if size != UInt64(bytes.count) { issues.append(issue("RECORD_VERIFICATION_RESPONSE_SIZE_MISMATCH", "verification record \(id) disclosed length does not match response.size_bytes.", .critical)) }
        }
    }
    if disclosure != "disclosed", response["data"] != nil, !(response["data"] is NSNull) {
        issues.append(issue("RECORD_VERIFICATION_RESPONSE_DATA_WITHOUT_DISCLOSURE", "verification record \(id) has response.data without disclosed original bytes.", .critical))
    }
    let signedFormats = Set(["jwt", "jws", "sd-jwt", "cose", "cose_sign1", "cbor", "mdoc", "xml", "xmldsig", "cms", "pkcs7", "protobuf", "opaque", "eudi_wallet"])
    let unsupported = signedFormats.contains(format)
    if unsupported { issues.append(issue("RECORD_VERIFICATION_PROVIDER_FORMAT_UNSUPPORTED", "verification record \(id) uses provider format \(format) without a native verifier.", .warning)) }

    var externalVerified: Bool?
    if !unsupported, let external = record["external_identity"] as? [String: Any] {
        let endorserID = external["endorser_id"] as? String ?? ""
        let inputs = ExternalIdentityInputs(
            endorserID: endorserID,
            rootFingerprint: external["root_fingerprint"] as? String ?? "",
            certChainDer: external["cert_chain_der"] as? [String] ?? [],
            signature: external["signature"] as? String ?? "",
            expectedPayload: verificationSignaturePayload(record, signerID: endorserID),
            trustedFingerprints: trustedExternalFingerprints
        )
        if case .success = verifyExternalIdentity(inputs) {
            externalVerified = true
        } else if case .failure(let error) = verifyExternalIdentity(inputs) {
            externalVerified = false
            issues.append(issue("EXTERNAL_IDENTITY_VERIFICATION_FAILED", "External identity verification failed for verification record \(id): \(error.reason)", .critical))
        }
    }
    var collectorVerified: Bool?
    if let collector = record["collector_attestation"] as? [String: Any] {
        let signature = collector["signature"] as? String ?? ""
        let algorithm = collector["alg"] as? String ?? ""
        let signerID = collector["device_id"] as? String ?? ""
        let registered = SignatureAlgorithms.named(algorithm) != nil
        if !registered {
            issues.append(issue("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_ALG_UNSUPPORTED", "verification record \(id) collector_attestation uses unsupported alg '\(algorithm.isEmpty ? "missing" : algorithm)'.", .critical))
        }
        // Algorithm Binding: a record before version 1.1 signed the collector payload without its alg,
        // which is accepted only for ML-DSA-65.
        let legacyUnbound = registered && !SignatureAlgorithms.recordVersionBindsAlgorithm(record["version"]) && algorithm != SignatureAlgorithms.legacyUnboundAlgorithmName
        if legacyUnbound {
            issues.append(issue("RECORD_ALG_UNSUPPORTED", "verification record \(id) collector_attestation uses \(algorithm) in the legacy payload without its alg (record version before 1.1); only \(SignatureAlgorithms.legacyUnboundAlgorithmName) may use that form.", .critical))
        }
        let supported = registered && !legacyUnbound
        let valid = supported && signature == (record["signature"] as? String ?? "") && algorithm == (record["alg"] as? String ?? "") && signerID == blockDeviceID &&
            verifyDetachedSignature(alg: algorithm, publicKeyBase64: blockPublicKey, payload: Data((verificationSignaturePayload(record, signerID: signerID) + collectorAlgorithmSuffix(record)).utf8), signatureBase64: signature)
        collectorVerified = valid
        if !valid { issues.append(issue("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID", "verification record \(id) collector signature could not be authenticated.", .critical)) }
    } else if record["signature"] != nil || record["alg"] != nil {
        issues.append(issue("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_SIGNATURE_MISMATCH", "verification record \(id) has signature fields without collector_attestation.", .critical))
    }
    let assurance: String
    if !checksumValid { assurance = "unverifiable" }
    else if externalVerified == true && collectorVerified == true { assurance = "authority_verified_and_collector_attested" }
    else if externalVerified == true { assurance = "authority_verified" }
    else if unsupported { assurance = "unsupported" }
    else { assurance = "recorded" }
    return (VerificationRecordResult(responseDisclosureState: disclosure, assuranceLevel: assurance, collectorAttestationVerified: collectorVerified, externalIdentityVerified: externalVerified), issues)
}

private func mutableCopy(_ value: [String: Any]) -> [String: Any] {
    guard JSONSerialization.isValidJSONObject(value),
          let data = try? JSONSerialization.data(withJSONObject: value),
          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        return value
    }
    return json
}

private extension Array {
    func chunked(into size: Int) -> [[Element]] {
        stride(from: 0, to: count, by: size).map {
            Array(self[$0..<Swift.min($0 + size, count)])
        }
    }
}

#if canImport(CoreGraphics)
private func extractPDFEvidence(from pdfData: Data) -> Data? {
    guard let provider = CGDataProvider(data: pdfData as CFData),
          let doc = CGPDFDocument(provider),
          let catalog = doc.catalog else { return nil }

    var namesDict: CGPDFDictionaryRef? = nil
    guard CGPDFDictionaryGetDictionary(catalog, "Names", &namesDict), let names = namesDict else { return nil }

    var embeddedFilesDict: CGPDFDictionaryRef? = nil
    guard CGPDFDictionaryGetDictionary(names, "EmbeddedFiles", &embeddedFilesDict), let embeddedFiles = embeddedFilesDict else { return nil }

    func searchNode(_ node: CGPDFDictionaryRef) -> Data? {
        var namesArray: CGPDFArrayRef? = nil
        if CGPDFDictionaryGetArray(node, "Names", &namesArray), let array = namesArray {
            let count = CGPDFArrayGetCount(array)
            for i in stride(from: 0, to: count, by: 2) {
                var nameStr: CGPDFStringRef? = nil
                if CGPDFArrayGetString(array, i, &nameStr), let str = nameStr, let ptr = CGPDFStringGetBytePtr(str) {
                    let name = String(cString: ptr)
                    if name == "evidence.luku" {
                        var specDict: CGPDFDictionaryRef? = nil
                        if CGPDFArrayGetDictionary(array, i + 1, &specDict), let spec = specDict {
                            var efDict: CGPDFDictionaryRef? = nil
                            if CGPDFDictionaryGetDictionary(spec, "EF", &efDict), let ef = efDict {
                                var stream: CGPDFStreamRef? = nil
                                if CGPDFDictionaryGetStream(ef, "F", &stream), let s = stream {
                                    var format: CGPDFDataFormat = .raw
                                    if let data = CGPDFStreamCopyData(s, &format) {
                                        return data as Data
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        var kidsArray: CGPDFArrayRef? = nil
        if CGPDFDictionaryGetArray(node, "Kids", &kidsArray), let kids = kidsArray {
            let count = CGPDFArrayGetCount(kids)
            for i in 0..<count {
                var kidDict: CGPDFDictionaryRef? = nil
                if CGPDFArrayGetDictionary(kids, i, &kidDict), let kid = kidDict {
                    if let result = searchNode(kid) {
                        return result
                    }
                }
            }
        }
        return nil
    }

    return searchNode(embeddedFiles)
}
#else
private func extractPDFEvidence(from pdfData: Data) -> Data? {
    return nil
}
#endif
