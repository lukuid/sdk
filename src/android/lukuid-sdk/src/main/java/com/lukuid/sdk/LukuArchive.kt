// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import com.lukuid.sdk.internal.ExternalIdentityInput
import com.lukuid.sdk.internal.pinnedRootsWith
import com.lukuid.sdk.internal.verifyDacBinding
import com.lukuid.sdk.internal.verifyExternalIdentity
import com.lukuid.sdk.internal.verifySlacBinding
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.nio.charset.StandardCharsets
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.LinkedHashMap
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import com.tom_roush.pdfbox.pdmodel.PDDocument

const val LUKU_MIMETYPE: String = "application/vnd.lukuid.package+zip"
private val SUPPORTED_ARCHIVE_VERSIONS = setOf("1.0.0", "1.0")

data class LukuManifest(
    val type: String,
    val version: String,
    val createdAtUtc: Long,
    val description: String,
    var blocksHash: String,
    val nativeContinuityGapSeconds: Long? = null,
    val extra: MutableMap<String, Any?> = linkedMapOf()
) {
    fun toJson(): JSONObject {
        val json = JSONObject()
        json.put("type", type)
        json.put("version", version)
        json.put("created_at_utc", createdAtUtc)
        json.put("description", description)
        json.put("blocks_hash", blocksHash)
        if (nativeContinuityGapSeconds != null) {
            json.put("native_continuity_gap_seconds", nativeContinuityGapSeconds)
        }
        for ((key, value) in extra) {
            json.put(key, value ?: JSONObject.NULL)
        }
        return json
    }

    companion object {
        fun fromJson(json: JSONObject): LukuManifest {
            val extra = linkedMapOf<String, Any?>()
            val keys = json.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                if (key !in setOf("type", "version", "created_at_utc", "description", "blocks_hash", "native_continuity_gap_seconds")) {
                    extra[key] = json.opt(key).takeUnless { it == JSONObject.NULL }
                }
            }
            return LukuManifest(
                type = json.optString("type"),
                version = json.optString("version"),
                createdAtUtc = json.optLong("created_at_utc"),
                description = json.optString("description"),
                blocksHash = json.optString("blocks_hash"),
                nativeContinuityGapSeconds = if (json.has("native_continuity_gap_seconds")) json.optLong("native_continuity_gap_seconds") else null,
                extra = extra
            )
        }
    }
}

data class LukuDeviceIdentity(
    val deviceId: String,
    val publicKey: String,
    val vendor: String? = null
) {
    fun toJson(): JSONObject {
        val json = JSONObject()
            .put("device_id", deviceId)
            .put("public_key", publicKey)
        if (vendor != null) {
            json.put("vendor", vendor)
        }
        return json
    }

    companion object {
        fun fromJson(json: JSONObject): LukuDeviceIdentity = LukuDeviceIdentity(
            deviceId = json.optString("device_id"),
            publicKey = json.optString("public_key"),
            vendor = json.optString("vendor").ifBlank { null }
        )
    }
}

data class LukuBlock(
    var blockId: Int,
    var timestampUtc: Long,
    var previousBlockHash: String?,
    val device: LukuDeviceIdentity,
    var attestationDacDer: String? = null,
    var attestationManufacturerDer: String? = null,
    var attestationIntermediateDer: String? = null,
    var attestationRootFingerprint: String? = null,
    var heartbeatSlacDer: String? = null,
    var heartbeatDer: String? = null,
    var heartbeatIntermediateDer: String? = null,
    var heartbeatRootFingerprint: String? = null,
    var attestationDacSignature: String? = null,
    var heartbeatSignature: String? = null,
    val batch: MutableList<JSONObject>,
    var batchHash: String = "",
    var blockCanonicalString: String = "",
    var blockHash: String = ""
) {
    fun toJson(): JSONObject {
        val json = JSONObject()
        json.put("block_id", blockId)
        json.put("timestamp_utc", timestampUtc)
        if (previousBlockHash != null) {
            json.put("previous_block_hash", previousBlockHash)
        }
        json.put("device", device.toJson())
        if (attestationDacDer != null) json.put("attestation_dac_der", attestationDacDer)
        if (attestationManufacturerDer != null) json.put("attestation_manufacturer_der", attestationManufacturerDer)
        if (attestationIntermediateDer != null) json.put("attestation_intermediate_der", attestationIntermediateDer)
        if (attestationRootFingerprint != null) json.put("attestation_root_fingerprint", attestationRootFingerprint)
        if (heartbeatSlacDer != null) json.put("heartbeat_slac_der", heartbeatSlacDer)
        if (heartbeatDer != null) json.put("heartbeat_der", heartbeatDer)
        if (heartbeatIntermediateDer != null) json.put("heartbeat_intermediate_der", heartbeatIntermediateDer)
        if (heartbeatRootFingerprint != null) json.put("heartbeat_root_fingerprint", heartbeatRootFingerprint)
        if (attestationDacSignature != null) json.put("attestation_dac_signature", attestationDacSignature)
        if (heartbeatSignature != null) json.put("heartbeat_signature", heartbeatSignature)
        json.put("batch", JSONArray().apply { batch.forEach { put(JSONObject(it.toString())) } })
        json.put("batch_hash", batchHash)
        json.put("block_canonical_string", blockCanonicalString)
        json.put("block_hash", blockHash)
        return json
    }

    companion object {
        fun fromJson(json: JSONObject): LukuBlock {
            val batchArray = json.optJSONArray("batch") ?: JSONArray()
            val batch = mutableListOf<JSONObject>()
            for (index in 0 until batchArray.length()) {
                batch += JSONObject(batchArray.getJSONObject(index).toString())
            }
            return LukuBlock(
                blockId = json.optInt("block_id"),
                timestampUtc = json.optLong("timestamp_utc"),
                previousBlockHash = json.optString("previous_block_hash").ifBlank { null },
                device = LukuDeviceIdentity.fromJson(json.optJSONObject("device") ?: JSONObject()),
                attestationDacDer = json.optString("attestation_dac_der").ifBlank { null },
                attestationManufacturerDer = json.optString("attestation_manufacturer_der").ifBlank { null },
                attestationIntermediateDer = json.optString("attestation_intermediate_der").ifBlank { null },
                attestationRootFingerprint = json.optString("attestation_root_fingerprint").ifBlank { null },
                heartbeatSlacDer = json.optString("heartbeat_slac_der").ifBlank { null },
                heartbeatDer = json.optString("heartbeat_der").ifBlank { null },
                heartbeatIntermediateDer = json.optString("heartbeat_intermediate_der").ifBlank { null },
                heartbeatRootFingerprint = json.optString("heartbeat_root_fingerprint").ifBlank { null },
                attestationDacSignature = json.optString("attestation_dac_signature").ifBlank { null },
                heartbeatSignature = json.optString("heartbeat_signature").ifBlank { null },
                batch = batch,
                batchHash = json.optString("batch_hash"),
                blockCanonicalString = json.optString("block_canonical_string"),
                blockHash = json.optString("block_hash")
            )
        }
    }
}

enum class Criticality {
    INFO,
    WARNING,
    CRITICAL
}

data class VerificationIssue(
    val code: String,
    val message: String,
    val criticality: Criticality
)

data class LukuVerifyOptions(
    val allowUntrustedRoots: Boolean = false,
    val skipCertificateTemporalChecks: Boolean = false,
    val trustedExternalFingerprints: List<String> = emptyList(),
    val trustProfile: String = System.getenv("LUKUID_TRUST_PROFILE") ?: "prod",
    val policy: LukuPolicy? = null,
    val requireContinuity: Boolean = false,
    val attachments: Map<String, ByteArray>? = null,
    val revocationManager: com.lukuid.sdk.internal.RevocationManager? = null,
    /**
     * TEST ONLY: roots trusted in addition to the pinned LukuID root for DAC/SLAC chains (e.g. the
     * throwaway root of samples/dotluku/mixed-alg). Production code leaves this empty.
     */
    val trustedRoots: List<X509Certificate> = emptyList()
)

data class LukuPolicy(
    val name: String,
    val nativeContinuityGapSeconds: Long? = null
)

data class LukuExportOptions(
    val policy: LukuPolicy? = null,
    val deviceSeals: List<DeviceArchiveSeal> = emptyList(),
    val selfSealAlgs: List<String>? = null
)

/**
 * The exporter key that signs `manifest.sig`: a private key of the registry algorithm [alg] and
 * the standard base64 of its raw public key (dotluku "manifest.sig"). The archive publishes them
 * as `exporter_alg` / `exporter_public_key`. [alg] defaults to the private key's own algorithm.
 */
data class LukuSigner @JvmOverloads constructor(
    val privateKey: PrivateKey,
    val publicKeyBase64: String,
    val alg: String = SignatureAlgorithms.ofPrivateKey(privateKey)?.name ?: SignatureAlgorithms.DEFAULT_ALG
) {
    companion object {
        /** A fresh exporter key of [alg] (default: the registry default). */
        @JvmOverloads
        fun generate(alg: String = SignatureAlgorithms.DEFAULT_ALG): LukuSigner {
            val algorithm = requireNotNull(SignatureAlgorithms.byName(alg)) { "Exporter algorithm $alg is not in the signature algorithm registry" }
            val keyPair = algorithm.generateKeyPair()
            val publicKey = requireNotNull(algorithm.rawPublicKey(keyPair.public)) { "Generated $alg key has no raw public key" }
            return LukuSigner(keyPair.private, SignatureAlgorithms.encodeBase64(publicKey), algorithm.name)
        }
    }
}

class LukuArchive private constructor(
    var manifest: LukuManifest,
    var manifestSig: String,
    val blocks: MutableList<LukuBlock>,
    val attachments: MutableMap<String, ByteArray>,
    private var manifestRaw: String,
    private var blocksRaw: String,
    var sealsRaw: String? = null
) {
    fun addAttachment(content: ByteArray): String {
        val hash = sha256Hex(content)
        attachments[hash] = content
        return hash
    }

    fun appendVerificationRecord(
        record: JSONObject,
        device: LukuDeviceIdentity,
        signer: LukuSigner,
        responseBytes: ByteArray? = null
    ) {
        require(record.optString("type") == "verification") { "record.type must be 'verification'" }
        val response = requireNotNull(record.optJSONObject("response")) { "verification record response must be an object" }
        val checksum = response.optString("checksum")
        val sizeBytes = response.opt("size_bytes") as? Number
        require(checksum.matches(Regex("[0-9a-f]{64}"))) { "response.checksum must be lowercase SHA-256 hex" }
        require(sizeBytes != null && sizeBytes.toLong() >= 0 && sizeBytes.toDouble() == sizeBytes.toLong().toDouble()) { "response.size_bytes must be a nonnegative integer" }
        if (responseBytes == null) {
            require(!response.has("data") || response.isNull("data")) { "response.data requires disclosed original response bytes" }
        } else {
            require(sha256Hex(responseBytes) == checksum && responseBytes.size.toLong() == sizeBytes!!.toLong()) {
                "exact response bytes do not match response.checksum/size_bytes"
            }
            attachments[checksum] = responseBytes
            response.put("attachment_path", "attachments/${checksum.take(2)}/${checksum.drop(2).take(2)}/$checksum")
        }
        val now = Instant.now().epochSecond
        blocks += Companion.buildBlockFromRecords(
            blocks.size, now, blocks.lastOrNull()?.blockHash, device, listOf(record), null
        )
        val newBlocksRaw = blocks.joinToString("\n") { it.toJson().toString() } + "\n"
        manifest = manifest.copy(createdAtUtc = now, blocksHash = sha256Hex(newBlocksRaw.toByteArray(StandardCharsets.UTF_8)))
        // The manifest is re-signed by this exporter, so it publishes this exporter's key and algorithm.
        val exporterAlgorithm = Companion.requireExporterKey(signer)
        manifest.extra["exporter_public_key"] = signer.publicKeyBase64
        manifest.extra["exporter_alg"] = exporterAlgorithm.name
        manifestRaw = manifest.toJson().toString(2)
        blocksRaw = newBlocksRaw
        manifestSig = Companion.signDetached(exporterAlgorithm, signer.privateKey, manifestRaw.toByteArray(StandardCharsets.UTF_8))
        sealsRaw = ArchiveSeals.create(manifestRaw.toByteArray(StandardCharsets.UTF_8), now)
    }

    fun saveToBytes(): ByteArray {
        val seals = requireNotNull(sealsRaw) { "seals.json missing: archive has not been sealed" }
        require(ArchiveSeals.verify(seals, manifestRaw.toByteArray(StandardCharsets.UTF_8))
            .none { it.criticality == Criticality.CRITICAL }) { "seals.json does not contain a valid archive self seal" }
        val blocksContent = blocks.joinToString("\n") { it.toJson().toString() } + "\n"
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            zip.putNextEntry(ZipEntry("mimetype").apply { method = ZipEntry.STORED; size = LUKU_MIMETYPE.toByteArray().size.toLong(); compressedSize = size; crc = crc32(LUKU_MIMETYPE.toByteArray()) })
            zip.write(LUKU_MIMETYPE.toByteArray(StandardCharsets.UTF_8))
            zip.closeEntry()

            zip.putNextEntry(ZipEntry("blocks.jsonl"))
            zip.write(blocksContent.toByteArray(StandardCharsets.UTF_8))
            zip.closeEntry()

            zip.putNextEntry(ZipEntry("manifest.json"))
            zip.write(manifestRaw.toByteArray(StandardCharsets.UTF_8))
            zip.closeEntry()

            zip.putNextEntry(ZipEntry("manifest.sig"))
            zip.write(manifestSig.toByteArray(StandardCharsets.UTF_8))
            zip.closeEntry()

            zip.putNextEntry(ZipEntry("seals.json"))
            zip.write(seals.toByteArray(StandardCharsets.UTF_8))
            zip.closeEntry()

            for ((hash, bytes) in attachments) {
                val dir1 = hash.take(2).ifBlank { "00" }
                val dir2 = hash.drop(2).take(2).ifBlank { "00" }
                zip.putNextEntry(ZipEntry("attachments/$dir1/$dir2/$hash"))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return out.toByteArray()
    }

    fun verifyFile(options: LukuVerifyOptions = LukuVerifyOptions()): List<VerificationIssue> {
        return verify(options)
    }

    fun verify(options: LukuVerifyOptions = LukuVerifyOptions()): List<VerificationIssue> =
        verifyWithSealReport(options).first

    fun verifyWithSealReport(options: LukuVerifyOptions = LukuVerifyOptions()): Pair<List<VerificationIssue>, ArchiveSealReport> {
        val issues = mutableListOf<VerificationIssue>()
        val blockDacOk = BooleanArray(blocks.size)
        val blockDacFailed = BooleanArray(blocks.size)
        val blockAlgs = arrayOfNulls<String>(blocks.size)
        val exporterPublicKey = manifest.extra["exporter_public_key"] as? String
        val exporterAlg = manifest.extra["exporter_alg"] as? String
        val exporterAlgorithm = SignatureAlgorithms.byName(exporterAlg)
        if (manifestSig.isBlank()) {
            issues += VerificationIssue("MANIFEST_SIGNATURE_MISSING", "The manifest.sig file is empty or missing.", Criticality.CRITICAL)
        } else if (exporterPublicKey.isNullOrBlank()) {
            issues += VerificationIssue("EXPORTER_KEY_MISSING", "Archive does not publish an exporter_public_key; manifest/block signatures cannot be checked offline.", Criticality.WARNING)
        } else if (exporterAlg.isNullOrEmpty()) {
            issues += VerificationIssue("RECORD_ALG_UNSUPPORTED", "manifest.json publishes exporter_public_key without exporter_alg; manifest.sig cannot be verified.", Criticality.CRITICAL)
        } else if (exporterAlgorithm == null) {
            issues += VerificationIssue("RECORD_ALG_UNSUPPORTED", "manifest.json exporter_alg $exporterAlg is not in the signature algorithm registry; manifest.sig cannot be verified.", Criticality.CRITICAL)
        } else if (exporterAlgorithm.decodePublicKey(exporterPublicKey) == null) {
            issues += VerificationIssue("RECORD_ALG_UNSUPPORTED", "manifest.json exporter_public_key is not a raw ${exporterAlgorithm.publicKeyBytes}-byte ${exporterAlgorithm.name} key; manifest.sig cannot be verified.", Criticality.CRITICAL)
        } else if (!exporterAlgorithm.verifyBase64(exporterPublicKey, manifestRaw.toByteArray(StandardCharsets.UTF_8), manifestSig)) {
            issues += VerificationIssue("MANIFEST_SIGNATURE_INVALID", "The manifest signature does not verify against the exporter key.", Criticality.CRITICAL)
        }

        if (sha256Hex(blocksRaw.toByteArray(StandardCharsets.UTF_8)) != manifest.blocksHash) {
            issues += VerificationIssue("BLOCKS_HASH_MISMATCH", "The blocks.jsonl file hash does not match the manifest.", Criticality.CRITICAL)
        }
        if (manifest.version !in SUPPORTED_ARCHIVE_VERSIONS) {
            issues += VerificationIssue("MANIFEST_VERSION_UNSUPPORTED", "Archive manifest version ${manifest.version} is not supported.", Criticality.CRITICAL)
        }

        var previousBlockHash: String? = null
        for ((index, block) in blocks.withIndex()) {
            if (block.blockId != index) {
                issues += VerificationIssue("BLOCK_ID_MISMATCH", "Block $index has incorrect block_id ${block.blockId}.", Criticality.CRITICAL)
            }
            if (block.previousBlockHash != previousBlockHash) {
                issues += VerificationIssue("BLOCK_CHAIN_BROKEN", "Block $index previous hash link is broken.", Criticality.CRITICAL)
            }
            val recomputed = recomputeBlockFields(block)
            if (block.batchHash != recomputed.first) {
                issues += VerificationIssue("BLOCK_BATCH_HASH_INVALID", "Block $index batch_hash does not match ordered record signatures.", Criticality.CRITICAL)
            }
            if (block.blockCanonicalString != recomputed.second) {
                issues += VerificationIssue("BLOCK_CANONICAL_MISMATCH", "Block $index canonical string does not match recomputed content.", Criticality.CRITICAL)
            }
            if (block.blockHash.isBlank()) {
                issues += VerificationIssue("BLOCK_HASH_MISSING", "Block $index is missing block_hash.", Criticality.CRITICAL)
            } else if (block.blockHash != recomputed.third) {
                issues += VerificationIssue("BLOCK_HASH_INVALID", "Block $index block_hash does not match canonical content.", Criticality.CRITICAL)
            }
            previousBlockHash = block.blockHash
        }

        val recordIds = mutableSetOf<String>()
        for (block in blocks) {
            for (record in block.batch) {
                for (key in listOf("id")) {
                    record.optString(key).takeIf { it.isNotBlank() }?.let(recordIds::add)
                }
            }
        }

        val lastCounters = mutableMapOf<String, Long>()
        val lastTimes = mutableMapOf<String, Long>()
        val lastContinuityTimes = mutableMapOf<String, MutableMap<String, Long>>()
        val seenDevices = mutableSetOf<String>()

        val policy = options.policy ?: manifestPolicy(manifest)
        val continuityTypes = setOf("environment")
        val trustedRoots = pinnedRootsWith(options.trustedRoots)

        for (block in blocks) {
            // Device -> Signature Digest Link of its last native record (null when that signature was not base64).
            val lastSignatures = mutableMapOf<String, String?>()
            if (block.attestationDacSignature != null || block.heartbeatSignature != null) {
                issues += VerificationIssue("RECORD_ALG_UNSUPPORTED", "Block ${block.blockId} carries the removed detached attestation_dac_signature/heartbeat_signature fields.", Criticality.CRITICAL)
            }
            val blockDacChain = listOf(
                pemFromDerString(block.attestationDacDer),
                pemFromDerString(block.attestationManufacturerDer),
                pemFromDerString(block.attestationIntermediateDer)
            ).filterNotNull().joinToString("")

            for (record in block.batch) {
                val recordType = record.optString("type", "unknown")
                val isAux = recordType in setOf("attachment", "location", "custody")
                val isVerification = recordType == "verification"
                val isNonChainAdvancing = isAux || isVerification
                val skipsDeviceSignature = isVerification && !record.has("collector_attestation")
                val isCompatAttachment = record.optBoolean("_compat_nested_attachment", false)
                val payload = record.optJSONObject("payload")
                val deviceId = record.optString("device_id").ifBlank { block.device.deviceId }
                val publicKey = record.optString("public_key").ifBlank { block.device.publicKey }
                val vendor = record.optString("vendor").ifBlank { block.device.vendor ?: "" }.ifBlank { null }
                
                if (vendor == null) {
                    issues.add(VerificationIssue("DEVICE_VENDOR_MISSING", "Device vendor is missing for device $deviceId at block ${block.blockId}.", Criticality.CRITICAL))
                }
                
                val signature = record.optString("signature")
                val previousSignature = record.optString("previous_signature")
                val canonicalString = record.optString("canonical_string")
                val timestamp = payload?.optLong("timestamp_utc") ?: record.optLong("timestamp_utc").takeIf { record.has("timestamp_utc") }
                val counter = payload?.optLong("ctr")?.takeIf { payload.has("ctr") }
                val genesisHash = payload?.optString("genesis_hash").orEmpty()
                val identity = record.optJSONObject("identity")
                val firstForDevice = !isNonChainAdvancing && seenDevices.add(deviceId)

                if (firstForDevice && counter == 0L && genesisHash.isNotBlank() && previousSignature != genesisHash) {
                    issues += VerificationIssue("GENESIS_HASH_MISMATCH", "Genesis record (ctr=0) for device $deviceId has previous_signature that does not match genesis_hash.", Criticality.CRITICAL)
                }

                if (!isNonChainAdvancing) {
                    genesisRecordIssue(previousSignature, genesisHash, publicKey, deviceId, firstForDevice)?.let { issues += it }
                }

                if (!isNonChainAdvancing) {
                    // Signature Digest Link: previous_signature is base64 SHA-256 of the previous record's raw signature.
                    if (lastSignatures.containsKey(deviceId)) {
                        val expectedLink = lastSignatures[deviceId]
                        if (expectedLink == null || previousSignature != expectedLink) {
                            issues += VerificationIssue("RECORD_CHAIN_BROKEN", "Record chain broken for device $deviceId at record type $recordType.", Criticality.CRITICAL)
                        }
                    }
                    lastCounters[deviceId]?.let { lastCtr ->
                        if (counter != null && counter <= lastCtr) {
                            issues += VerificationIssue("COUNTER_REGRESSION", "Counter regression detected for device $deviceId ($lastCtr -> $counter).", Criticality.CRITICAL)
                        }
                    }
                    lastTimes[deviceId]?.let { lastTime ->
                        if (timestamp != null && timestamp < lastTime) {
                            issues += VerificationIssue("TIME_REGRESSION", "Time travel detected for device $deviceId ($lastTime -> $timestamp).", Criticality.CRITICAL)
                        }
                    }
                }

                if (options.requireContinuity && recordType in continuityTypes && policy?.nativeContinuityGapSeconds != null) {
                    val deviceContinuity = lastContinuityTimes.getOrPut(deviceId) { mutableMapOf() }
                    val lastEnvTime = deviceContinuity[recordType]
                    if (lastEnvTime != null && timestamp != null) {
                        val gap = timestamp - lastEnvTime
                        if (gap > policy.nativeContinuityGapSeconds) {
                            issues += VerificationIssue("CONTINUITY_GAP_EXCEEDED", "Continuity gap of ${gap}s exceeded for device $deviceId type $recordType (threshold ${policy.nativeContinuityGapSeconds}s).", Criticality.CRITICAL)
                        }
                    }
                    if (timestamp != null) {
                        deviceContinuity[recordType] = timestamp
                    }
                }

                // dotluku "Signature Algorithms": the record's alg must be in the registry and match its key
                // and signature. Legacy Ed25519/ECDSA records and records carrying the removed detached
                // DAC/heartbeat signatures are rejected, not verified.
                val recordAlgorithm = SignatureAlgorithms.byName(record.optString("alg"))
                val algUnsupported = !skipsDeviceSignature && recordAlgorithmIssue(record, identity, publicKey, recordType, " on device $deviceId")
                    ?.also { issues += it } != null
                legacyDetachedSignatureIssue(identity, recordType, " on device $deviceId")?.let { issues += it }

                if (!options.allowUntrustedRoots) {
                    var attestationChain = blockDacChain
                    identity?.optString("dac_der")?.takeIf { it.isNotBlank() }?.let {
                        attestationChain = listOf(
                            pemFromDerString(it),
                            pemFromDerString(identity.optString("attestation_manufacturer_der").ifBlank { null }),
                            pemFromDerString(identity.optString("attestation_intermediate_der").ifBlank { null })
                        ).filterNotNull().joinToString("")
                    }

                    // Identity Binding Suffix: the record signature covers identity.dac_serial, so the DAC
                    // chain, leaf key and leaf serial are checked against it (no detached dac_signature).
                    val dacSerial = identity?.optString("dac_serial").orEmpty()
                    val requiresDeviceAttestation = !isAux && !isVerification
                    if (attestationChain.isBlank()) {
                        blockDacFailed[index] = true
                        issues += VerificationIssue("ATTESTATION_CHAIN_MISSING", "Missing DAC attestation chain for device $deviceId.", Criticality.WARNING)
                        if (requiresDeviceAttestation && dacSerial.isBlank()) {
                            issues += VerificationIssue("ATTESTATION_FAILED", "Device $deviceId failed DAC attestation: record does not bind a DAC serial (identity.dac_serial)", Criticality.CRITICAL)
                        }
                    } else if (requiresDeviceAttestation || dacSerial.isNotBlank()) {
                        if (blockAlgs[index] == null && recordAlgorithm != null) {
                            blockAlgs[index] = recordAlgorithm.name
                        }
                        // An alg outside the registry is already RECORD_ALG_UNSUPPORTED; the chain is then
                        // checked with its own leaf algorithm.
                        val result = verifyDacBinding(publicKey, dacSerial, attestationChain, vendor, options.trustProfile, options.revocationManager,
                            trustedRoots = trustedRoots, alg = recordAlgorithm?.name)
                        if (result.ok) {
                            blockDacOk[index] = true
                        } else {
                            blockDacFailed[index] = true
                            if (result.algUnsupported) {
                                issues += VerificationIssue("RECORD_ALG_UNSUPPORTED", "Device $deviceId DAC chain does not match the registry or the record alg: ${result.reason ?: "unknown"}", Criticality.CRITICAL)
                            }
                            issues += VerificationIssue("ATTESTATION_FAILED", "Device $deviceId failed DAC attestation: ${result.reason ?: "unknown"}", Criticality.CRITICAL)
                        }
                    }

                    // Heartbeat (SLAC) Verification: the record signature covers identity.slac_serial and
                    // identity.last_sync_utc (no detached heartbeat_signature).
                    val heartbeatChain = listOf(
                        pemFromDerString(identity?.optString("slac_der")?.takeIf { it.isNotBlank() } ?: block.heartbeatSlacDer),
                        pemFromDerString(identity?.optString("heartbeat_der")?.takeIf { it.isNotBlank() } ?: block.heartbeatDer),
                        pemFromDerString(identity?.optString("heartbeat_intermediate_der")?.takeIf { it.isNotBlank() } ?: block.heartbeatIntermediateDer)
                    ).filterNotNull().joinToString("")
                    val slacSerial = identity?.optString("slac_serial").orEmpty()
                    val lastSyncUtc = identity?.takeIf { it.has("last_sync_utc") && !it.isNull("last_sync_utc") }?.optLong("last_sync_utc")
                    val recordTime = recordTimestamp(record)

                    if (heartbeatChain.isNotBlank() && slacSerial.isNotBlank()) {
                        val hbResult = verifySlacBinding(publicKey, slacSerial, heartbeatChain, null, options.trustProfile, options.revocationManager,
                            trustedRoots = trustedRoots, alg = recordAlgorithm?.name)
                        if (!hbResult.ok) {
                            if (hbResult.algUnsupported) {
                                issues += VerificationIssue("RECORD_ALG_UNSUPPORTED", "Device $deviceId SLAC chain does not match the registry or the record alg: ${hbResult.reason ?: "unknown"}", Criticality.CRITICAL)
                            }
                            issues += VerificationIssue("HEARTBEAT_VERIFICATION_FAILED", "Device $deviceId failed SLAC heartbeat verification: ${hbResult.reason ?: "unknown"}", Criticality.CRITICAL)
                        } else if (lastSyncUtc == null || lastSyncUtc <= 0L) {
                            issues += VerificationIssue("HEARTBEAT_VERIFICATION_FAILED", "Device $deviceId failed SLAC heartbeat verification: Missing trusted heartbeat timestamp", Criticality.CRITICAL)
                        } else if (recordTime != null && lastSyncUtc > recordTime) {
                            issues += VerificationIssue("LAST_SYNC_AFTER_RECORD", "Device $deviceId reports last_sync_utc $lastSyncUtc after record timestamp $recordTime.", Criticality.CRITICAL)
                        }
                    } else if (slacSerial.isNotBlank()) {
                        issues += VerificationIssue("HEARTBEAT_CHAIN_MISSING", "Missing SLAC heartbeat chain for device $deviceId.", Criticality.WARNING)
                    } else if (heartbeatChain.isNotBlank() && requiresDeviceAttestation) {
                        issues += VerificationIssue("HEARTBEAT_VERIFICATION_FAILED", "Device $deviceId failed SLAC heartbeat verification: record does not bind a SLAC serial (identity.slac_serial)", Criticality.CRITICAL)
                    }
                }

                firmwareMissingIssue(record, payload, recordType, " on device $deviceId")?.let { issues += it }
                if (canonicalString.isNotBlank()) {
                    val recomputedCanonical = recomputeSignedCanonicalString(record, payload, deviceId, publicKey, previousSignature)
                    if (recomputedCanonical == null) {
                        issues += VerificationIssue("RECORD_SCHEMA_UNRECOGNIZED", "Record type $recordType on device $deviceId has an unrecognized type or scan profile; its canonical_string cannot be independently verified.", Criticality.CRITICAL)
                    } else if (recomputedCanonical != canonicalString) {
                        issues += VerificationIssue("RECORD_CANONICAL_MISMATCH", "Record type $recordType on device $deviceId has a canonical_string that does not match its own fields (recomputed independently, not trusted as given).", Criticality.CRITICAL)
                    }
                }

                if (skipsDeviceSignature) {
                    // External verification records need no device signature unless collector_attestation is present.
                } else if (canonicalString.isBlank()) {
                    issues += VerificationIssue("RECORD_CANONICAL_MISSING", "Record type $recordType on device $deviceId does not include a canonical_string.", if (isCompatAttachment) Criticality.WARNING else Criticality.CRITICAL)
                } else if (signature.isBlank()) {
                    issues += VerificationIssue("RECORD_SIGNATURE_MISSING", "Record type $recordType on device $deviceId is missing a signature.", if (isCompatAttachment) Criticality.WARNING else Criticality.CRITICAL)
                } else if (algUnsupported || recordAlgorithm == null) {
                    // Already rejected as RECORD_ALG_UNSUPPORTED: a signature outside the registry is never checked.
                } else if (!recordAlgorithm.verifyBase64(publicKey, canonicalString.toByteArray(StandardCharsets.UTF_8), signature)) {
                    issues += VerificationIssue("RECORD_SIGNATURE_INVALID", "Invalid signature for record type $recordType on device $deviceId.", Criticality.CRITICAL)
                }

                if (!isNonChainAdvancing && signature.isNotBlank()) lastSignatures[deviceId] = SignatureAlgorithms.digestLink(signature)
                if (!isNonChainAdvancing && counter != null) lastCounters[deviceId] = counter
                if (!isNonChainAdvancing && timestamp != null) lastTimes[deviceId] = timestamp

                if (isNonChainAdvancing) {
                    val parentId = record.optString("parent_id").ifBlank { null } ?: record.optString("parent_record_id").ifBlank { null }
                    if (parentId != null && parentId !in recordIds) {
                        issues += VerificationIssue("PARENT_RECORD_MISSING", "Record type $recordType references missing parent $parentId.", Criticality.CRITICAL)
                    }
                }

                if (recordType == "attachment") {
                    val checksum = record.optString("checksum")
                    if (checksum.isNotBlank()) {
                        val attachment = attachments[checksum]
                        if (attachment == null) {
                            issues += VerificationIssue("ATTACHMENT_MISSING", "Attachment with hash $checksum is missing from archive.", Criticality.CRITICAL)
                        } else {
                            val actualHash = sha256Hex(attachment)
                            if (actualHash != checksum) {
                                issues += VerificationIssue("ATTACHMENT_CORRUPT", "Attachment with hash $checksum is corrupt (actual hash $actualHash).", Criticality.CRITICAL)
                            }
                        }
                    }
                }

                val externalIdentity = record.optJSONObject("external_identity")
                if (externalIdentity != null && !isAux && !isVerification) {
                    issues += VerificationIssue("EXTERNAL_IDENTITY_UNSUPPORTED_RECORD_TYPE", "Record type $recordType must not carry external_identity.", Criticality.CRITICAL)
                }

                if (isAux) {
                    val expectedPayload = expectedExternalIdentityPayload(record, recordType)
                    val endorserId = externalIdentity?.optString("endorser_id").orEmpty()
                    val rootFingerprint = externalIdentity?.optString("root_fingerprint").orEmpty()
                    val externalSignature = externalIdentity?.optString("signature").orEmpty()
                    val certChainDer = mutableListOf<String>()
                    val certChain = externalIdentity?.optJSONArray("cert_chain_der")
                    if (certChain != null) {
                        for (index in 0 until certChain.length()) {
                            certChain.optString(index).takeIf { it.isNotBlank() }?.let(certChainDer::add)
                        }
                    }
                    if (externalIdentity != null
                        && expectedPayload != null
                        && endorserId.isNotBlank()
                        && rootFingerprint.isNotBlank()
                        && externalSignature.isNotBlank()
                        && certChainDer.isNotEmpty()) {
                        val result = verifyExternalIdentity(
                            ExternalIdentityInput(
                                endorserId = endorserId,
                                rootFingerprint = rootFingerprint,
                                certChainDer = certChainDer,
                                signature = externalSignature,
                                expectedPayload = expectedPayload,
                                trustedFingerprints = options.trustedExternalFingerprints
                            )
                        )
                        if (!result.ok) {
                            issues += VerificationIssue(
                                "EXTERNAL_IDENTITY_VERIFICATION_FAILED",
                                "External identity verification failed: ${result.reason ?: "unknown"}",
                                Criticality.CRITICAL
                            )
                        }
                    }
                }
                if (isVerification) {
                    issues += evaluateVerificationRecord(record, attachments, block.device.deviceId, block.device.publicKey, options).second
                }
            }
        }

        options.policy?.let { expectedPolicy ->
            val actualPolicy = manifestPolicy(manifest)
            if (actualPolicy == null) {
                issues += VerificationIssue("POLICY_MISSING", "Archive does not declare the expected continuity policy '${expectedPolicy.name}'.", Criticality.WARNING)
            } else {
                if (expectedPolicy.name.isNotBlank() && actualPolicy.name.isNotBlank() && actualPolicy.name != expectedPolicy.name) {
                    issues += VerificationIssue("POLICY_NAME_MISMATCH", "Archive policy name '${actualPolicy.name}' does not match expected policy '${expectedPolicy.name}'.", Criticality.WARNING)
                }
                if (actualPolicy.nativeContinuityGapSeconds != expectedPolicy.nativeContinuityGapSeconds) {
                    issues += VerificationIssue("POLICY_THRESHOLD_MISMATCH", "Archive continuity threshold ${actualPolicy.nativeContinuityGapSeconds} does not match expected threshold ${expectedPolicy.nativeContinuityGapSeconds}.", Criticality.WARNING)
                }
            }

            expectedPolicy.nativeContinuityGapSeconds?.let { threshold ->
                for ((blockIndex, block) in blocks.withIndex()) {
                    var lastNativeTimestamp: Long? = null
                    for (record in block.batch) {
                        val recordType = record.optString("type", "unknown")
                        if (isAuxRecordType(recordType) || recordType == "verification") {
                            continue
                        }
                        val timestamp = recordTimestamp(record) ?: continue
                        if (lastNativeTimestamp != null && timestamp > lastNativeTimestamp && (timestamp - lastNativeTimestamp) > threshold) {
                            issues += VerificationIssue("POLICY_NATIVE_TIME_GAP_UNSPLIT", "Native time gap of ${timestamp - lastNativeTimestamp} seconds exceeds expected policy threshold $threshold within block $blockIndex.", Criticality.WARNING)
                        }
                        lastNativeTimestamp = timestamp
                    }
                }
            }
        }
        val verifiedBlocks = blocks.mapIndexed { idx, block ->
            VerifiedBlockIdentity(
                deviceId = block.device.deviceId,
                publicKey = block.device.publicKey,
                alg = blockAlgs[idx],
                dacVerified = !options.allowUntrustedRoots && blockDacOk[idx] && !blockDacFailed[idx]
            )
        }
        val (sealIssues, sealReport) = ArchiveSeals.verifyWithContext(
            sealsRaw,
            manifestRaw.toByteArray(StandardCharsets.UTF_8),
            verifiedBlocks,
            options
        )
        return (sealIssues + issues) to sealReport
    }

    companion object {
        fun open(file: File): LukuArchive = open(FileInputStream(file).use { it.readBytes() })

        fun open(data: ByteArray): LukuArchive {
            var archiveData = data
            if (data.size > 5 && data.copyOfRange(0, 5).contentEquals("%PDF-".toByteArray(StandardCharsets.US_ASCII))) {
                var extracted: ByteArray? = null
                try {
                    PDDocument.load(data).use { doc ->
                        val embeddedFiles = doc.documentCatalog?.names?.embeddedFiles
                        if (embeddedFiles != null) {
                            val namesMap = embeddedFiles.names
                            if (namesMap != null) {
                                for ((name, fileSpec) in namesMap) {
                                    if (name == "evidence.luku") {
                                        val stream = fileSpec.embeddedFile
                                        if (stream != null) {
                                            extracted = stream.toByteArray()
                                            break
                                        }
                                    }
                                }
                            }
                        }
                    }
                } catch (e: Exception) {
                    throw IllegalArgumentException("Failed to inspect PDF for embedded 'evidence.luku' file: ${e.message}", e)
                }
                archiveData = extracted
                    ?: throw IllegalArgumentException("PDF does not contain an embedded 'evidence.luku' file")
            }

            val files = linkedMapOf<String, ByteArray>()
            val seenNames = linkedSetOf<String>()
            ZipInputStream(ByteArrayInputStream(archiveData)).use { zip ->
                var entry = zip.nextEntry
                while (entry != null) {
                    validateZipEntryName(entry.name)
                    check(seenNames.add(entry.name)) { "Archive contains duplicate ZIP entry: ${entry.name}" }
                    files[entry.name] = zip.readBytes()
                    zip.closeEntry()
                    entry = zip.nextEntry
                }
            }

            val mimetype = files["mimetype"]?.toString(StandardCharsets.UTF_8)
                ?: error("mimetype file missing")
            if (mimetype.trim() != LUKU_MIMETYPE) {
                error("Invalid mimetype: expected $LUKU_MIMETYPE")
            }
            fun strictUtf8(bytes: ByteArray): String = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes)).toString()
            val manifestRaw = files["manifest.json"]?.let(::strictUtf8)
                ?: error("manifest.json missing")
            val blocksRaw = files["blocks.jsonl"]?.let(::strictUtf8)
                ?: error("blocks.jsonl missing")

            val manifestJson = JSONObject(manifestRaw)
            validateManifestJson(manifestJson)
            val manifest = LukuManifest.fromJson(manifestJson)
            val blocks = blocksRaw
                .lineSequence()
                .filter { it.isNotBlank() }
                .map { LukuBlock.fromJson(JSONObject(it)) }
                .toMutableList()

            val attachments = mutableMapOf<String, ByteArray>()
            for ((name, bytes) in files) {
                if (name.startsWith("attachments/")) {
                    attachments[name.substringAfterLast('/')] = bytes
                }
            }

            return LukuArchive(
                manifest = manifest,
                manifestSig = files["manifest.sig"]?.toString(StandardCharsets.UTF_8).orEmpty(),
                blocks = blocks,
                attachments = attachments,
                manifestRaw = manifestRaw,
                blocksRaw = blocksRaw,
                sealsRaw = files["seals.json"]?.let(::strictUtf8)
            )
        }

        fun export(
            records: List<JSONObject>,
            device: LukuDeviceIdentity,
            attachments: Map<String, ByteArray>,
            signer: LukuSigner,
            options: LukuExportOptions = LukuExportOptions()
        ): LukuArchive = exportWithIdentity(records, device, attachments, signer, options)

        fun exportWithIdentity(
            records: List<JSONObject>,
            device: LukuDeviceIdentity,
            attachments: Map<String, ByteArray>,
            signer: LukuSigner,
            options: LukuExportOptions = LukuExportOptions()
        ): LukuArchive {
            val blocks = mutableListOf<LukuBlock>()
            var previousBlockHash: String? = null
            val nativeGapThreshold = options.policy?.nativeContinuityGapSeconds
            var currentBatch = mutableListOf<JSONObject>()
            var lastSignatureLink: String? = null
            var lastNativeTimestamp: Long? = null

            fun flushCurrentBatch() {
                if (currentBatch.isEmpty()) {
                    return
                }
                val timestamp = currentBatch.firstNotNullOfOrNull { recordTimestamp(it) } ?: 0L
                val block = buildBlockFromRecords(blocks.size, timestamp, previousBlockHash, device, currentBatch, null)
                previousBlockHash = block.blockHash
                blocks += block
                currentBatch = mutableListOf()
                lastSignatureLink = null
                lastNativeTimestamp = null
            }

            records.forEach { record ->
                val recordType = record.optString("type", "unknown")
                val isAux = isAuxRecordType(recordType)
                val isNonChainAdvancing = isAux || recordType == "verification"
                val signature = record.optString("signature")
                val previousSignature = record.optString("previous_signature")
                val timestamp = recordTimestamp(record)

                var shouldSplit = false
                if (!isNonChainAdvancing) {
                    if (!lastSignatureLink.isNullOrBlank() && previousSignature.isNotBlank() && previousSignature != lastSignatureLink) {
                        shouldSplit = true
                    }
                    if (!shouldSplit && nativeGapThreshold != null && lastNativeTimestamp != null && timestamp != null && timestamp > lastNativeTimestamp!! && (timestamp - lastNativeTimestamp!!) > nativeGapThreshold) {
                        shouldSplit = true
                    }
                }

                if (shouldSplit) {
                    flushCurrentBatch()
                }

                currentBatch += JSONObject(record.toString())
                if (!isNonChainAdvancing) {
                    if (signature.isNotBlank()) {
                        lastSignatureLink = SignatureAlgorithms.digestLink(signature)
                    }
                    if (timestamp != null) {
                        lastNativeTimestamp = timestamp
                    }
                }
            }
            flushCurrentBatch()

            return exportBlocksWithManifest(blocks, attachments, "Exported ${records.size} records", linkedMapOf(), signer, options)
        }

        fun exportBlocksWithManifest(
            blocks: List<LukuBlock>,
            attachments: Map<String, ByteArray>,
            description: String,
            manifestExtra: MutableMap<String, Any?>,
            signer: LukuSigner,
            options: LukuExportOptions = LukuExportOptions()
        ): LukuArchive {
            val now = Instant.now().epochSecond
            val normalizedBlocks = mutableListOf<LukuBlock>()
            var previousBlockHash: String? = null
            blocks.forEachIndexed { index, block ->
                val normalized = block.copy(
                    blockId = index,
                    timestampUtc = if (block.timestampUtc == 0L) now else block.timestampUtc,
                    previousBlockHash = previousBlockHash,
                    batch = block.batch.map { JSONObject(it.toString()) }.toMutableList()
                )
                val recomputed = recomputeBlockFields(normalized)
                normalized.batchHash = recomputed.first
                normalized.blockCanonicalString = recomputed.second
                normalized.blockHash = recomputed.third
                previousBlockHash = normalized.blockHash
                normalizedBlocks += normalized
            }

            val blocksRaw = normalizedBlocks.joinToString("\n") { it.toJson().toString() } + "\n"
            applyExportOptions(manifestExtra, options)
            // manifest.sig is produced by this exporter key, so the manifest publishes exactly that key
            // and its algorithm (always overwritten, never taken from the caller's manifestExtra).
            val exporterAlgorithm = requireExporterKey(signer)
            manifestExtra["exporter_public_key"] = signer.publicKeyBase64
            manifestExtra["exporter_alg"] = exporterAlgorithm.name

            val manifest = LukuManifest(
                type = "LukuArchive",
                version = "1.0.0",
                createdAtUtc = now,
                description = description,
                blocksHash = sha256Hex(blocksRaw.toByteArray(StandardCharsets.UTF_8)),
                extra = manifestExtra
            )
            val manifestRaw = manifest.toJson().toString(2)
            val manifestSig = signDetached(exporterAlgorithm, signer.privateKey, manifestRaw.toByteArray(StandardCharsets.UTF_8))
            val archive = LukuArchive(manifest, manifestSig, normalizedBlocks, attachments.toMutableMap(), manifestRaw, blocksRaw)
            archive.sealsRaw = ArchiveSeals.create(
                manifestRaw.toByteArray(StandardCharsets.UTF_8),
                now,
                algs = options.selfSealAlgs,
                deviceSeals = options.deviceSeals
            )
            return archive
        }

        fun buildBlockFromRecords(
            blockId: Int,
            timestampUtc: Long,
            previousBlockHash: String?,
            defaultDevice: LukuDeviceIdentity,
            batch: List<JSONObject>,
            commonCerts: Map<String, String>?
        ): LukuBlock {
            val normalizedBatch = batch.map { JSONObject(it.toString()) }.toMutableList()
            val deviceJson = normalizedBatch.asSequence()
                .mapNotNull { it.optJSONObject("device") }
                .firstOrNull()
            val device = if (deviceJson != null) {
                LukuDeviceIdentity(
                    deviceId = deviceJson.optString("device_id", defaultDevice.deviceId),
                    publicKey = deviceJson.optString("public_key", defaultDevice.publicKey),
                    vendor = deviceJson.optString("vendor").takeIf { it.isNotBlank() } ?: defaultDevice.vendor
                )
            } else {
                defaultDevice
            }

            fun commonValue(path1: String, path2: String): String? {
                val values = normalizedBatch.mapNotNull { it.optJSONObject(path1)?.optString(path2)?.takeIf { value -> value.isNotBlank() } }
                return values.firstOrNull()?.takeIf { first -> values.all { it == first } }
            }

            val block = LukuBlock(
                blockId = blockId,
                timestampUtc = timestampUtc,
                previousBlockHash = previousBlockHash,
                device = device,
                attestationDacDer = commonValue("identity", "dac_der") ?: commonCerts?.get("dac_der"),
                attestationManufacturerDer = commonValue("identity", "attestation_manufacturer_der") ?: commonCerts?.get("attestation_manufacturer_der"),
                attestationIntermediateDer = commonValue("identity", "attestation_intermediate_der") ?: commonCerts?.get("attestation_intermediate_der"),
                attestationRootFingerprint = commonValue("identity", "attestation_root_fingerprint") ?: commonCerts?.get("attestation_root_fingerprint"),
                heartbeatSlacDer = commonValue("identity", "slac_der") ?: commonCerts?.get("slac_der"),
                heartbeatDer = commonValue("identity", "heartbeat_der") ?: commonCerts?.get("heartbeat_der"),
                heartbeatIntermediateDer = commonValue("identity", "heartbeat_intermediate_der") ?: commonCerts?.get("heartbeat_intermediate_der"),
                heartbeatRootFingerprint = commonValue("identity", "heartbeat_root_fingerprint") ?: commonCerts?.get("heartbeat_root_fingerprint"),
                batch = normalizedBatch
            )
            val recomputed = recomputeBlockFields(block)
            block.batchHash = recomputed.first
            block.blockCanonicalString = recomputed.second
            block.blockHash = recomputed.third
            return block
        }

        private fun recordTimestamp(record: JSONObject): Long? {
            return record.optJSONObject("payload")?.takeIf { it.has("timestamp_utc") }?.optLong("timestamp_utc")
                ?: record.takeIf { it.has("timestamp_utc") }?.optLong("timestamp_utc")
                ?: record.takeIf { it.has("timestamp") }?.optLong("timestamp")
        }

        private fun isAuxRecordType(recordType: String): Boolean {
            return recordType in setOf("attachment", "location", "custody")
        }

        private fun expectedExternalIdentityPayload(record: JSONObject, recordType: String): String? {
            val externalIdentity = record.optJSONObject("external_identity") ?: return null
            val endorserId = externalIdentity.optString("endorser_id")
            if (endorserId.isBlank()) {
                return null
            }

            return when (recordType) {
                "attachment" -> {
                    val checksum = record.optString("checksum")
                    val merkleRoot = record.optString("merkle_root")
                    "$checksum:$merkleRoot:$endorserId"
                }
                "location" -> {
                    val lat = if (record.has("lat")) record.optDouble("lat") else 0.0
                    val lng = if (record.has("lng")) record.optDouble("lng") else 0.0
                    "$lat:$lng:$endorserId"
                }
                "custody" -> {
                    val payload = record.optJSONObject("payload")
                    val event = payload?.optString("event").orEmpty()
                    val status = payload?.optString("status").orEmpty()
                    val contextRef = payload?.optString("context_ref").orEmpty()
                    "$contextRef:$event:$status:$endorserId"
                }
                "verification" -> verificationPayload(record, endorserId)
                else -> null
            }
        }

        private fun verificationPayload(record: JSONObject, signerId: String): String {
            val response = record.optJSONObject("response")
            val subject = record.optJSONObject("subject")
            fun uint(name: String): String = (record.opt(name) as? Number)?.toLong()?.takeIf { it >= 0 }?.toString().orEmpty()
            return listOf(
                response?.optString("checksum").orEmpty(), record.optString("scheme"), record.optString("provider"),
                uint("checked_at_utc"), record.optString("status"), record.optString("result_code"),
                subject?.optString("type").orEmpty(), subject?.optString("identifier").orEmpty(),
                subject?.optString("commitment").orEmpty(), uint("valid_from_utc"), uint("valid_until_utc"), signerId
            ).joinToString(":")
        }

        internal fun evaluateVerificationRecord(
            record: JSONObject,
            attachments: Map<String, ByteArray>,
            blockDeviceId: String,
            blockPublicKey: String,
            options: LukuVerifyOptions
        ): Pair<VerificationRecordResult, List<VerificationIssue>> {
            val issues = mutableListOf<VerificationIssue>()
            val response = record.optJSONObject("response") ?: JSONObject()
            val checksum = response.optString("checksum")
            val size = response.opt("size_bytes") as? Number
            val mime = response.optString("mime")
            val format = response.optString("format").lowercase()
            val id = record.optString("id", "unknown")
            val validChecksum = checksum.matches(Regex("[0-9a-f]{64}"))
            if (record.optString("status") !in setOf("verified", "not_verified", "not_found", "mismatch", "expired", "revoked", "unavailable", "unsupported", "indeterminate")) {
                issues += VerificationIssue("RECORD_VERIFICATION_STATUS_INVALID", "verification record $id has an unrecognized status.", Criticality.CRITICAL)
            }
            if (!validChecksum) issues += VerificationIssue("RECORD_VERIFICATION_RESPONSE_CHECKSUM_MISSING", "verification record $id has an invalid response.checksum.", Criticality.CRITICAL)
            if (size == null || size.toDouble() != size.toLong().toDouble() || size.toLong() < 0 || mime.isBlank()) {
                issues += VerificationIssue("RECORD_VERIFICATION_RESPONSE_METADATA_MISSING", "verification record $id is missing valid response.size_bytes or response.mime.", Criticality.CRITICAL)
            }
            var disclosure = "undisclosed"
            val bytes = if (validChecksum) attachments[checksum] else null
            if (bytes != null) {
                if (sha256Hex(bytes) != checksum) {
                    disclosure = "disclosed_mismatch"
                    issues += VerificationIssue("RECORD_VERIFICATION_RESPONSE_DISCLOSED_MISMATCH", "verification record $id disclosed bytes do not match response.checksum.", Criticality.CRITICAL)
                } else {
                    disclosure = "disclosed"
                    if (size?.toLong() != bytes.size.toLong()) issues += VerificationIssue("RECORD_VERIFICATION_RESPONSE_SIZE_MISMATCH", "verification record $id disclosed byte length differs from response.size_bytes.", Criticality.CRITICAL)
                }
            }
            if (disclosure != "disclosed" && response.has("data") && !response.isNull("data")) {
                issues += VerificationIssue("RECORD_VERIFICATION_RESPONSE_DATA_WITHOUT_DISCLOSURE", "verification record $id has response.data without disclosed original bytes.", Criticality.CRITICAL)
            }
            val signedFormats = setOf("jwt", "jws", "sd-jwt", "cose", "cose_sign1", "cbor", "mdoc", "xml", "xmldsig", "cms", "pkcs7", "protobuf", "opaque", "eudi_wallet")
            val unsupported = format in signedFormats
            if (unsupported) issues += VerificationIssue("RECORD_VERIFICATION_PROVIDER_FORMAT_UNSUPPORTED", "verification record $id uses provider format $format without a native verifier.", Criticality.WARNING)

            var externalVerified: Boolean? = null
            val external = record.optJSONObject("external_identity")
            if (external != null && !unsupported) {
                val chain = mutableListOf<String>()
                external.optJSONArray("cert_chain_der")?.let { for (i in 0 until it.length()) it.optString(i).takeIf(String::isNotBlank)?.let(chain::add) }
                val endorser = external.optString("endorser_id")
                val result = verifyExternalIdentity(ExternalIdentityInput(
                    endorserId = endorser,
                    rootFingerprint = external.optString("root_fingerprint"),
                    certChainDer = chain,
                    signature = external.optString("signature"),
                    expectedPayload = verificationPayload(record, endorser),
                    trustedFingerprints = options.trustedExternalFingerprints
                ))
                externalVerified = result.ok
                if (!result.ok) issues += VerificationIssue("EXTERNAL_IDENTITY_VERIFICATION_FAILED", "External identity verification failed for verification record $id: ${result.reason ?: "unknown"}", Criticality.CRITICAL)
            }
            val collector = record.optJSONObject("collector_attestation")
            var collectorVerified: Boolean? = null
            if (collector != null) {
                val signerId = collector.optString("device_id")
                val signature = collector.optString("signature")
                val algorithm = collector.optString("alg")
                // Algorithm Binding: a legacy (before 1.1) collector payload does not sign its alg and is
                // accepted only for ML-DSA-65.
                val legacyAlgRejected = !recordBindsAlg(record) && SignatureAlgorithms.byName(algorithm) != null &&
                    algorithm != SignatureAlgorithms.LEGACY_UNDECLARED_DEVICE_ALG
                if (legacyAlgRejected) {
                    issues += VerificationIssue("RECORD_ALG_UNSUPPORTED", "verification record $id is a legacy record (before version 1.1) whose collector payload does not sign its alg; only ${SignatureAlgorithms.LEGACY_UNDECLARED_DEVICE_ALG} may use that form, not $algorithm.", Criticality.CRITICAL)
                }
                // Verified with collector_attestation.alg, which must be a registry algorithm.
                val valid = !legacyAlgRejected && signature == record.optString("signature") && algorithm == record.optString("alg") && signerId == blockDeviceId &&
                    SignatureAlgorithms.verify(algorithm, blockPublicKey, collectorPayload(record, collector).toByteArray(StandardCharsets.UTF_8), signature)
                collectorVerified = valid
                if (!valid) issues += VerificationIssue("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID", "verification record $id collector signature could not be authenticated.", Criticality.CRITICAL)
            } else if (record.has("signature") || record.has("alg")) {
                issues += VerificationIssue("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_SIGNATURE_MISMATCH", "verification record $id has signature fields without collector_attestation.", Criticality.CRITICAL)
            }
            val assurance = when {
                !validChecksum -> "unverifiable"
                externalVerified == true && collectorVerified == true -> "authority_verified_and_collector_attested"
                externalVerified == true -> "authority_verified"
                unsupported -> "unsupported"
                else -> "recorded"
            }
            return VerificationRecordResult(disclosure, assurance, collectorVerified, externalVerified) to issues
        }

        private fun manifestPolicy(manifest: LukuManifest): LukuPolicy? {
            val policy = manifest.extra["policy"] as? JSONObject
            if (policy != null) {
                val threshold = if (policy.has("native_continuity_gap_seconds")) policy.optLong("native_continuity_gap_seconds") else null
                return LukuPolicy(
                    name = policy.optString("name"),
                    nativeContinuityGapSeconds = threshold
                )
            }

            if (manifest.nativeContinuityGapSeconds != null) {
                return LukuPolicy(name = "", nativeContinuityGapSeconds = manifest.nativeContinuityGapSeconds)
            }

            val legacyThreshold = when (val value = manifest.extra["native_continuity_gap_seconds"]) {
                is Number -> value.toLong()
                else -> null
            }
            return legacyThreshold?.let { LukuPolicy(name = "", nativeContinuityGapSeconds = it) }
        }

        private fun applyExportOptions(manifestExtra: MutableMap<String, Any?>, options: LukuExportOptions) {
            options.policy?.let { policy ->
                val policyJson = JSONObject()
                    .put("name", policy.name)
                if (policy.nativeContinuityGapSeconds != null) {
                    policyJson.put("native_continuity_gap_seconds", policy.nativeContinuityGapSeconds)
                    manifestExtra["native_continuity_gap_seconds"] = policy.nativeContinuityGapSeconds
                }
                manifestExtra["policy"] = policyJson
            }
        }

        private fun validateZipEntryName(name: String) {
            require(name.isNotBlank() && !name.startsWith("/") && !name.startsWith("\\") && !name.contains("\\")) {
                "Archive contains unsafe ZIP entry path: $name"
            }
            val parts = name.split('/')
            require(parts.all { it.isNotBlank() && it != "." && it != ".." }) {
                "Archive contains unsafe ZIP entry path: $name"
            }
        }

        private fun validateManifestJson(json: JSONObject) {
            require(json.optString("type") == "LukuArchive") {
                "manifest.json field type must be \"LukuArchive\""
            }
            require(json.has("version") && json.opt("version") is String && json.optString("version").isNotBlank()) {
                "manifest.json field version must be a non-empty string"
            }
            require(json.has("created_at_utc") && json.opt("created_at_utc") is Number) {
                "manifest.json field created_at_utc must be a number"
            }
            require(json.has("description") && json.opt("description") is String) {
                "manifest.json field description must be a string"
            }
            require(json.has("blocks_hash") && json.opt("blocks_hash") is String && json.optString("blocks_hash").isNotBlank()) {
                "manifest.json field blocks_hash must be a non-empty string"
            }
        }

        private fun recomputeBlockFields(block: LukuBlock): Triple<String, String, String> {
            val batchHash = sha256Hex(block.batch.joinToString(":") {
                it.optString("signature").ifEmpty {
                    if (it.optString("type") == "verification") it.optJSONObject("response")?.optString("checksum").orEmpty() else ""
                }
            }.toByteArray(StandardCharsets.UTF_8))
            val canonical = listOf(
                block.blockId.toString(),
                block.timestampUtc.toString(),
                block.previousBlockHash.orEmpty(),
                block.device.deviceId,
                block.device.publicKey,
                block.attestationRootFingerprint.orEmpty(),
                block.heartbeatRootFingerprint.orEmpty(),
                batchHash
            ).joinToString(":")
            val blockHash = sha256Hex(canonical.toByteArray(StandardCharsets.UTF_8))
            return Triple(batchHash, canonical, blockHash)
        }

        // --- Record-level canonical_string recomputation (LUKU.md "Field Order" rule) ---
        //
        // A verifier MUST NOT simply trust the stored `canonical_string` on a record: it must
        // independently rebuild it from the record's own structured fields and compare. Content
        // fields are always re-sorted alphabetically by name AT RUNTIME below (`.sorted()`), never
        // assumed to already be in order — this holds regardless of how the source JSON ordered its
        // keys, or how these Kotlin literals happen to be listed.

        private fun canonicalFloat(value: Double): String = CanonicalNumber.fixed(value, 2)

        private fun canonicalArray(array: JSONArray?): String {
            if (array == null) return ""
            val items = mutableListOf<String>()
            for (i in 0 until array.length()) {
                when (val v = array.get(i)) {
                    is Number -> items.add(canonicalFloat(v.toDouble()))
                    else -> items.add(v.toString())
                }
            }
            return items.joinToString(",")
        }

        private val FLOAT_FIELDS = setOf(
            "temperature_c", "confidence", "accel_g_x", "accel_g_y", "accel_g_z", "gps_accuracy_m",
            "gps_altitude_m", "gps_heading_deg", "gps_speed_mps", "humidity_pct", "initial_temp_c", "lux",
            "mobile_rsrq_db", "mobile_sinr_db", "pressure_hpa", "temp_c"
        )
        private val GEO_FIELDS = setOf("gps_lat", "gps_lng", "lat", "lng")

        /**
         * LUKU.md "Firmware Binding": a device-signed record without a signed firmware version was
         * made by firmware from before the rule. It still verifies; this warning says so.
         */
        internal fun firmwareMissingIssue(record: JSONObject, payload: JSONObject?, recordType: String, location: String): VerificationIssue? {
            val source = when (recordType) {
                "scan", "environment", "biometric" -> payload
                "attachment", "location", "custody" -> record
                else -> return null
            }
            val firmware = source?.opt("firmware") as? String
            if (!firmware.isNullOrEmpty()) return null
            return VerificationIssue("RECORD_FIRMWARE_MISSING", "Record type $recordType$location does not carry a signed firmware version.", Criticality.WARNING)
        }

        // `environment`, `attachment`, `location` and `custody` carry `firmware` as the last
        // structural-prefix field (LUKU.md). Records made before devices signed it have no
        // `firmware` and keep the older layout without the slot (`RECORD_FIRMWARE_MISSING` warning);
        // the signature covers the stored string, so the slot cannot be stripped from a record that
        // was signed with it.
        private fun firmwareSlot(source: JSONObject?): List<String> {
            val firmware = source?.opt("firmware") as? String
            return if (firmware.isNullOrEmpty()) emptyList() else listOf(firmware)
        }

        private fun canonicalScalar(source: JSONObject?, key: String): String {
            if (source == null || !source.has(key) || source.isNull(key)) return ""
            return when (val v = source.get(key)) {
                is Boolean -> if (v) "true" else "false"
                is Number -> when {
                    key in GEO_FIELDS -> CanonicalNumber.fixed(v.toDouble(), 6)
                    key in FLOAT_FIELDS -> canonicalFloat(v.toDouble())
                    else -> v.toLong().toString()
                }
                is JSONArray -> canonicalArray(v)
                else -> v.toString()
            }
        }

        private val SCAN_ANIMAL_FIELDS = listOf("protocol", "scan_version", "tag_id", "temperature_c")
        private val SCAN_ACCESS_FIELDS = listOf("asset_id", "credential_id", "credential_type", "protocol", "result")
        private val ENV_BASE_FIELDS = listOf(
            "battery_percent", "vbus_present", "lux", "temp_c", "humidity_pct", "pressure_hpa", "voc_raw", "voc_index",
            "tamper", "accel_g_x", "accel_g_y", "accel_g_z", "gps_lat", "gps_lng", "gps_accuracy_m", "gps_altitude_m",
            "gps_speed_mps", "gps_heading_deg", "gps_satellites", "gps_fix_quality", "mobile_network", "mobile_radio",
            "mobile_operator", "mobile_mcc", "mobile_mnc", "mobile_lac", "mobile_cell_id", "mobile_rssi_dbm",
            "mobile_rsrp_dbm", "mobile_rsrq_db", "mobile_sinr_db", "mobile_roaming"
        )
        private val BIOMETRIC_FIELDS = listOf("modality", "match", "confidence", "checks", "template_id_hash", "metrics")
        private val ATTACHMENT_FIELDS = listOf("mime", "title", "checksum", "merkle_root")
        private val LOCATION_FIELDS = listOf("lat", "lng")
        private val CUSTODY_FIELDS = listOf("event", "status", "context_ref")

        private fun envScalar(payload: JSONObject?, name: String): String = when (name) {
            "accel_g_x", "accel_g_y", "accel_g_z" -> {
                val axis = name.substringAfterLast('_')
                val accel = payload?.optJSONObject("accel_g")
                if (accel == null || !accel.has(axis) || accel.isNull(axis)) "" else canonicalFloat(accel.getDouble(axis))
            }
            else -> canonicalScalar(payload, name)
        }

        /**
         * Recomputes a record's canonical_string from its own fields per the LUKU.md Field Order
         * rule. Returns null when the record type (or, for `scan`, the `profile`) is not recognized
         * by this verifier version — callers MUST treat that as "cannot verify", not as a mismatch.
         */
        fun recomputeRecordCanonicalString(
            record: JSONObject,
            payload: JSONObject?,
            deviceId: String,
            publicKey: String,
            previousSignature: String
        ): String? {
            val recordType = record.optString("type", "unknown")
            return when (recordType) {
                "scan" -> {
                    val profile = payload?.optString("profile").orEmpty()
                    val contentFields = when (profile) {
                        "animal" -> SCAN_ANIMAL_FIELDS
                        "access" -> SCAN_ACCESS_FIELDS
                        else -> return null
                    }
                    val prefix = listOf(deviceId, publicKey) + algSlot(record) + listOf(
                        "scan",
                        record.optString("id"),
                        canonicalScalar(payload, "ctr"),
                        canonicalScalar(payload, "timestamp_utc"),
                        canonicalScalar(payload, "uptime_us"),
                        profile,
                        canonicalScalar(payload, "nonce"),
                        canonicalScalar(payload, "firmware")
                    )
                    val content = contentFields.sorted().map { canonicalScalar(payload, it) }
                    val suffix = listOf(canonicalScalar(payload, "metrics"), previousSignature)
                    (prefix + content + suffix).joinToString(":")
                }
                "environment" -> {
                    // Optional content fields take their alphabetical slot only when present.
                    val optional = buildList {
                        if (payload != null && payload.has("initial_temp_c")) add("initial_temp_c")
                        if ((payload?.opt("nonce") as? String).orEmpty().isNotEmpty()) add("nonce")
                    }
                    val prefix = listOf(deviceId, publicKey) + algSlot(record) + listOf(
                        "environment",
                        record.optString("id"),
                        canonicalScalar(payload, "ctr"),
                        canonicalScalar(payload, "timestamp_utc"),
                        canonicalScalar(payload, "uptime_us")
                    ) + firmwareSlot(payload)
                    val content = (ENV_BASE_FIELDS + optional).sorted().map { envScalar(payload, it) }
                    (prefix + content + listOf(previousSignature)).joinToString(":")
                }
                "biometric" -> {
                    val eventId = record.optString("id").ifBlank { record.optString("event_id") }
                    val prefix = listOf(deviceId, publicKey) + algSlot(record) + listOf(
                        "biometric",
                        eventId,
                        canonicalScalar(payload, "ctr"),
                        canonicalScalar(payload, "timestamp_utc"),
                        canonicalScalar(payload, "uptime_us"),
                        canonicalScalar(payload, "firmware")
                    )
                    val content = BIOMETRIC_FIELDS.sorted().map { canonicalScalar(payload, it) }
                    (prefix + content + listOf(previousSignature)).joinToString(":")
                }
                "attachment" -> {
                    val parentSignature = record.optString("parent_signature")
                    val parentId = record.optString("parent_id").ifBlank { record.optString("parent_record_id") }
                    val prefix = listOf(parentSignature, deviceId, publicKey) + algSlot(record) + listOf(
                        "attachment",
                        record.optString("id"), parentId,
                        canonicalScalar(record, "timestamp_utc")
                    ) + firmwareSlot(record)
                    val content = ATTACHMENT_FIELDS.sorted().map { canonicalScalar(record, it) }
                    val externalSignature = record.optJSONObject("external_identity")?.optString("signature").orEmpty()
                    (prefix + content + listOf(externalSignature)).joinToString(":")
                }
                "location" -> {
                    val parentSignature = record.optString("parent_signature")
                    val parentId = record.optString("parent_id").ifBlank { record.optString("parent_record_id") }
                    val prefix = listOf(parentSignature, deviceId, publicKey) + algSlot(record) + listOf(
                        "location",
                        parentId,
                        canonicalScalar(record, "timestamp_utc")
                    ) + firmwareSlot(record)
                    val content = LOCATION_FIELDS.sorted().map { canonicalScalar(record, it) }
                    val externalSignature = record.optJSONObject("external_identity")?.optString("signature").orEmpty()
                    (prefix + content + listOf(externalSignature)).joinToString(":")
                }
                "custody" -> {
                    val parentSignature = record.optString("parent_signature")
                    val parentId = record.optString("parent_id").ifBlank { record.optString("parent_record_id") }
                    val prefix = listOf(parentSignature, deviceId, publicKey) + algSlot(record) + listOf(
                        "custody",
                        record.optString("id"), parentId,
                        canonicalScalar(record, "timestamp_utc")
                    ) + firmwareSlot(record)
                    val content = CUSTODY_FIELDS.sorted().map { canonicalScalar(payload, it) }
                    val externalSignature = record.optJSONObject("external_identity")?.optString("signature").orEmpty()
                    (prefix + content + listOf(externalSignature)).joinToString(":")
                }
                "verification" -> {
                    val collector = record.optJSONObject("collector_attestation")
                    if (collector != null) collectorPayload(record, collector)
                    else verificationPayload(record, record.optJSONObject("external_identity")?.optString("endorser_id").orEmpty())
                }
                else -> null
            }
        }

        /**
         * dotluku "Algorithm Binding": a record whose `version` is 1.1 or later ("M.m" or "M.m.p",
         * strings only, major.minor compared numerically) signs its `alg` right after `public_key`.
         * An earlier, absent or unparseable version is the legacy form, valid only for ML-DSA-65.
         */
        fun recordBindsAlg(record: JSONObject): Boolean = versionBindsAlg(record.opt("version"))

        /** [recordBindsAlg] for a raw record `version` value (only a string can bind). */
        fun versionBindsAlg(value: Any?): Boolean {
            val version = value as? String ?: return false
            val match = RECORD_VERSION.matchEntire(version) ?: return false
            val major = match.groupValues[1].toBigInteger()
            val minor = match.groupValues[2].toBigInteger()
            return major > java.math.BigInteger.ONE || (major == java.math.BigInteger.ONE && minor >= java.math.BigInteger.ONE)
        }

        private val RECORD_VERSION = Regex("^(\\d+)\\.(\\d+)(?:\\.\\d+)?$")

        /** The `alg` canonical component of a new-form record; empty for a legacy record. */
        private fun algSlot(record: JSONObject): List<String> =
            if (recordBindsAlg(record)) listOf((record.opt("alg") as? String).orEmpty()) else emptyList()

        /**
         * The collector_attestation payload: the fixed verification payload signed by
         * `collector_attestation.device_id`, ending with `collector_attestation.alg` for a version 1.1+
         * verification record (Algorithm Binding).
         */
        private fun collectorPayload(record: JSONObject, collector: JSONObject): String {
            val payload = verificationPayload(record, collector.optString("device_id"))
            return if (recordBindsAlg(record)) payload + ":" + (collector.opt("alg") as? String).orEmpty() else payload
        }

        private val DEVICE_SIGNED_TYPES = setOf("scan", "environment", "biometric", "attachment", "location", "custody")

        /**
         * dotluku "Identity Binding Suffix": `:{dac_serial}:{slac_serial}:{last_sync_utc}` from the
         * record's own `identity` object; an absent value is an empty component.
         */
        fun identityBindingSuffix(identity: JSONObject?): String {
            fun component(key: String): String {
                if (identity == null || !identity.has(key) || identity.isNull(key)) return ""
                return when (val value = identity.get(key)) {
                    is Number -> value.toLong().toString()
                    else -> value.toString()
                }
            }
            // last_sync_utc 0 means "never synced" (protobuf default) and is an empty component.
            val lastSync = component("last_sync_utc").let { if (it == "0") "" else it }
            return ":" + component("dac_serial") + ":" + component("slac_serial") + ":" + lastSync
        }

        /**
         * The full canonical string a device signs: the structural canonical string
         * ([recomputeRecordCanonicalString]) followed, for every device-signed record type, by the
         * Identity Binding Suffix. Returns null for an unrecognized type or scan profile.
         */
        fun recomputeSignedCanonicalString(
            record: JSONObject,
            payload: JSONObject?,
            deviceId: String,
            publicKey: String,
            previousSignature: String
        ): String? {
            val structural = recomputeRecordCanonicalString(record, payload, deviceId, publicKey, previousSignature) ?: return null
            val recordType = record.optString("type", "unknown")
            return if (recordType in DEVICE_SIGNED_TYPES) structural + identityBindingSuffix(record.optJSONObject("identity")) else structural
        }

        /**
         * dotluku "Signature Algorithms": RECORD_ALG_UNSUPPORTED when a device-signed record's `alg` is
         * missing or not in the registry, an `identity.alg` differs from it, or its public key or
         * signature does not have that algorithm's length.
         */
        internal fun recordAlgorithmIssue(record: JSONObject, identity: JSONObject?, publicKey: String, recordType: String, location: String): VerificationIssue? {
            val recordAlg = record.optString("alg")
            val identityAlg = identity?.optString("alg").orEmpty()
            val algorithm = SignatureAlgorithms.byName(recordAlg)
            val reasons = mutableListOf<String>()
            if (algorithm == null) {
                reasons += if (recordAlg.isEmpty()) "does not declare alg" else "declares alg $recordAlg, which is not in the signature algorithm registry"
            } else if (recordType in DEVICE_SIGNED_TYPES && !recordBindsAlg(record) && algorithm.name != SignatureAlgorithms.LEGACY_UNDECLARED_DEVICE_ALG) {
                // Algorithm Binding: only ML-DSA-65 existed before alg was signed.
                reasons += "is a legacy record (version ${record.opt("version") ?: "absent"}, before 1.1) that does not sign its alg and is valid only as ${SignatureAlgorithms.LEGACY_UNDECLARED_DEVICE_ALG}, not ${algorithm.name}"
            }
            if (identityAlg.isNotEmpty() && identityAlg != recordAlg) {
                reasons += "declares identity alg $identityAlg, which differs from the record alg"
            }
            if (algorithm != null) {
                if (algorithm.decodePublicKey(publicKey) == null) {
                    reasons += "has a public key that is not a raw ${algorithm.publicKeyBytes}-byte ${algorithm.name} key"
                }
                val signatureLength = SignatureAlgorithms.decodeBase64Strict(record.optString("signature"))?.size
                if (signatureLength != null && signatureLength != algorithm.signatureBytes) {
                    reasons += "has a signature that is not a ${algorithm.signatureBytes}-byte ${algorithm.name} signature"
                }
            }
            if (reasons.isEmpty()) return null
            return VerificationIssue(
                "RECORD_ALG_UNSUPPORTED",
                "Record type $recordType$location ${reasons.joinToString("; ")}; only registry signature algorithms (${SignatureAlgorithms.names.joinToString(", ")}) are accepted.",
                Criticality.CRITICAL
            )
        }

        /** RECORD_ALG_UNSUPPORTED when a record still carries the removed detached DAC/heartbeat signatures. */
        internal fun legacyDetachedSignatureIssue(identity: JSONObject?, recordType: String, location: String): VerificationIssue? {
            val present = listOf("dac_signature", "heartbeat_signature").filter { identity?.optString(it).orEmpty().isNotEmpty() }
            if (present.isEmpty()) return null
            return VerificationIssue("RECORD_ALG_UNSUPPORTED", "Record type $recordType$location carries the removed detached ${present.joinToString(", ")} field(s); the record signature binds the DAC and heartbeat identity instead.", Criticality.CRITICAL)
        }

        /** The exporter key's registry algorithm; throws unless [signer] is a well-formed key of it. */
        internal fun requireExporterKey(signer: LukuSigner): SignatureAlgorithm {
            val algorithm = requireNotNull(SignatureAlgorithms.byName(signer.alg)) { "Exporter algorithm ${signer.alg} is not in the signature algorithm registry" }
            require(algorithm.decodePublicKey(signer.publicKeyBase64) != null) {
                "exporter public key must be the standard base64 of a raw ${algorithm.publicKeyBytes}-byte ${algorithm.name} key"
            }
            require(SignatureAlgorithms.ofPrivateKey(signer.privateKey) === algorithm) { "exporter private key is not an ${algorithm.name} key" }
            return algorithm
        }

        private fun signDetached(algorithm: SignatureAlgorithm, privateKey: PrivateKey, payload: ByteArray): String =
            SignatureAlgorithms.encodeBase64(algorithm.sign(privateKey, payload))

        /** ML-DSA-65 (pure, empty context) over [payload]; any other key or signature fails. Kept for compatibility. */
        fun verifyDetachedSignature(publicKeyBase64: String, payload: ByteArray, signatureBase64: String): Boolean =
            verifyDetachedSignature(SignatureAlgorithms.LEGACY_UNDECLARED_DEVICE_ALG, publicKeyBase64, payload, signatureBase64)

        /** A detached signature of the registry algorithm [alg] over [payload]; false for an unknown alg or any malformed input. */
        fun verifyDetachedSignature(alg: String, publicKeyBase64: String, payload: ByteArray, signatureBase64: String): Boolean =
            SignatureAlgorithms.verify(alg, publicKeyBase64, payload, signatureBase64)

        private fun sha256Hex(input: ByteArray): String {
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(input)
            return digest.joinToString("") { "%02x".format(it) }
        }

        private fun pemFromDerString(value: String?): String? {
            if (value.isNullOrBlank()) return null
            val decoded = runCatching { Base64.getDecoder().decode(value) }.getOrNull() ?: return null
            val body = Base64.getEncoder().encodeToString(decoded).chunked(64).joinToString("\n")
            return "-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----\n"
        }

        private fun crc32(bytes: ByteArray): Long {
            val crc = java.util.zip.CRC32()
            crc.update(bytes)
            return crc.value
        }
    }
}
