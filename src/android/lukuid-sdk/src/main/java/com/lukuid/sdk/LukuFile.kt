// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import com.lukuid.sdk.internal.JsonUtils
import com.lukuid.sdk.internal.pinnedRootsWith
import com.lukuid.sdk.internal.verifyDacBinding
import com.lukuid.sdk.internal.verifySlacBinding
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.zip.ZipInputStream

data class LukuParseResult(
    val verified: Boolean,
    val items: List<LukuItemResult>,
    val archiveSeals: List<String> = emptyList(),
    /** Registry algorithms the archive declares (records, exporter key, self seals), in first-seen order. */
    val signatureAlgorithms: List<String> = emptyList()
)

data class LukuItemResult(
    val type: String,
    val verified: Boolean,
    val payload: Map<String, Any?>,
    val errors: List<String>? = null,
    val verification: VerificationRecordResult? = null
)

data class VerificationRecordResult(
    val responseDisclosureState: String,
    val assuranceLevel: String,
    val collectorAttestationVerified: Boolean? = null,
    val externalIdentityVerified: Boolean? = null
)

object LukuFile {
    fun open(file: File): LukuArchive = LukuArchive.open(file)

    fun open(data: ByteArray): LukuArchive = LukuArchive.open(data)

    fun parse(file: File, options: LukuVerifyOptions = LukuVerifyOptions()): LukuParseResult {
        return parse(FileInputStream(file), options)
    }

    fun parse(data: ByteArray, options: LukuVerifyOptions = LukuVerifyOptions()): LukuParseResult {
        return parse(ByteArrayInputStream(data), options)
    }

    fun parse(inputStream: InputStream, options: LukuVerifyOptions = LukuVerifyOptions()): LukuParseResult {
        val archive = LukuArchive.open(inputStream.readBytes())
        val issues = archive.verify(options)
        val verified = issues.none { it.criticality == Criticality.CRITICAL }
        val items = archive.blocks.flatMap { block ->
            block.batch.map { record ->
                LukuItemResult(
                    type = record.optString("type", "unknown"),
                    verified = verified,
                    payload = JsonUtils.fromJson(record),
                    errors = null,
                    verification = if (record.optString("type") == "verification") {
                        LukuArchive.evaluateVerificationRecord(record, archive.attachments, block.device.deviceId, block.device.publicKey, LukuVerifyOptions()).first
                    } else null
                )
            }
        }
        val sealFailure = issues.any { it.criticality == Criticality.CRITICAL && it.code.startsWith("ARCHIVE_") && it.code.contains("SEAL") }
        val sealLabels = mutableListOf<String>()
        val algorithms = linkedSetOf<String>()
        archive.blocks.forEach { block -> block.batch.forEach { record -> record.optString("alg").takeIf { SignatureAlgorithms.byName(it) != null }?.let(algorithms::add) } }
        (archive.manifest.extra["exporter_alg"] as? String)?.takeIf { SignatureAlgorithms.byName(it) != null }?.let(algorithms::add)
        if (archive.sealsRaw != null && !sealFailure) {
            val seals = JSONObject(archive.sealsRaw!!).getJSONArray("seals")
            // Without a seal failure every self seal verified; label each algorithm actually used.
            val selfSealAlgs = linkedSetOf<String>()
            for (index in 0 until seals.length()) {
                val seal = seals.optJSONObject(index) ?: continue
                if (seal.optString("type") == "self") seal.optString("alg").takeIf { SignatureAlgorithms.byName(it) != null }?.let(selfSealAlgs::add)
            }
            selfSealAlgs.forEach { sealLabels += "Post-quantum self seal · $it" }
            algorithms += selfSealAlgs
            for (index in 0 until seals.length()) {
                val seal = seals.optJSONObject(index) ?: continue
                if (seal.optString("type") == "platform" && seal.optString("platform") == "android" && seal.optString("alg") == "ES256") {
                    val level = seal.optJSONObject("metadata")?.optString("security_level")
                    sealLabels += "Android hardware seal · ${if (level == "strongbox") "StrongBox-backed" else "TEE-backed"}"
                }
            }
        }
        return LukuParseResult(verified, items, sealLabels, algorithms.toList())
    }

    fun verifyFile(file: File, options: LukuVerifyOptions = LukuVerifyOptions()): List<VerificationIssue> {
        return open(file).verify(options)
    }

    fun verifyFile(data: ByteArray, options: LukuVerifyOptions = LukuVerifyOptions()): List<VerificationIssue> {
        return open(data).verify(options)
    }

    private fun pemFromDerBase64(value: String): String {
        return try {
            val bytes = java.util.Base64.getDecoder().decode(value)
            val b64 = java.util.Base64.getEncoder().encodeToString(bytes)
            val pem = java.lang.StringBuilder("-----BEGIN CERTIFICATE-----\n")
            var i = 0
            while (i < b64.length) {
                val end = java.lang.Math.min(i + 64, b64.length)
                pem.append(b64.substring(i, end)).append("\n")
                i += 64
            }
            pem.append("-----END CERTIFICATE-----\n").toString()
        } catch (e: Exception) {
            ""
        }
    }

    private fun sha256Hex(data: ByteArray): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(data)
        return hash.joinToString("") { "%02x".format(it) }
    }

    private fun expectedExternalIdentityPayload(record: JSONObject, recordType: String): String? {
        return when (recordType) {
            "attachment" -> {
                val checksum = record.optString("checksum", "")
                val merkleRoot = record.optString("merkle_root", "")
                val endorserId = record.optJSONObject("external_identity")?.optString("endorser_id", "") ?: ""
                "$checksum:$merkleRoot:$endorserId"
            }
            "location" -> {
                val lat = record.optDouble("lat", 0.0)
                val lng = record.optDouble("lng", 0.0)
                val endorserId = record.optJSONObject("external_identity")?.optString("endorser_id", "") ?: ""
                "$lat:$lng:$endorserId"
            }
            "custody" -> {
                val payload = record.optJSONObject("payload")
                val event = payload?.optString("event", "") ?: ""
                val status = payload?.optString("status", "") ?: ""
                val contextRef = payload?.optString("context_ref", "") ?: ""
                val endorserId = record.optJSONObject("external_identity")?.optString("endorser_id", "") ?: ""
                "$event:$status:$contextRef:$endorserId"
            }
            else -> null
        }
    }

    fun verifyEnvelope(envelopeMap: Map<String, Any?>, options: LukuVerifyOptions = LukuVerifyOptions()): List<VerificationIssue> {
        val envelope = JSONObject(envelopeMap)
        return verifyEnvelope(envelope, options)
    }

    fun verifyEnvelope(envelope: JSONObject, options: LukuVerifyOptions = LukuVerifyOptions()): List<VerificationIssue> {
        val issues = mutableListOf<VerificationIssue>()
        val recordType = envelope.optString("type", "unknown")
        if (recordType == "verification") {
            return LukuArchive.evaluateVerificationRecord(
                envelope, options.attachments.orEmpty(), envelope.optString("device_id"),
                envelope.optString("public_key"), options
            ).second
        }
        val isAuxRecord = recordType == "attachment" || recordType == "location" || recordType == "custody"
        val payload = envelope.optJSONObject("payload") ?: JSONObject()
        
        val device = envelope.optJSONObject("device")
        val deviceId = envelope.optString("device_id").takeIf { it.isNotEmpty() } ?: device?.optString("device_id") ?: ""
        val publicKey = envelope.optString("public_key").takeIf { it.isNotEmpty() } ?: device?.optString("public_key") ?: ""
        val vendor = envelope.optString("vendor").takeIf { it.isNotBlank() } ?: device?.optString("vendor")?.takeIf { it.isNotBlank() }

        if (vendor == null) {
            issues.add(VerificationIssue("DEVICE_VENDOR_MISSING", "Device vendor is missing for device $deviceId.", Criticality.CRITICAL))
        }
        val signature = envelope.optString("signature", "")
        val canonicalStringValue = envelope.optString("canonical_string", "")
        
        val timestamp = (payload.opt("timestamp_utc") as? Number)?.toLong() 
            ?: (envelope.opt("timestamp_utc") as? Number)?.toLong()
        val counter = (payload.opt("ctr") as? Number)?.toLong()
        val genesisHash = payload.optString("genesis_hash", "")
        val previousSignature = envelope.optString("previous_signature", "")

        if (deviceId.isEmpty() || publicKey.isEmpty()) {
            issues.add(VerificationIssue("DEVICE_IDENTITY_MISSING", "Envelope is missing device_id or public_key.", Criticality.CRITICAL))
        }

        if (!isAuxRecord && counter == 0L && genesisHash.isNotEmpty() && previousSignature.isNotEmpty() && previousSignature != genesisHash) {
            issues.add(VerificationIssue("GENESIS_HASH_MISMATCH", "Genesis record (ctr=0) for device $deviceId has previous_signature that does not match genesis_hash.", Criticality.CRITICAL))
        }

        if (!isAuxRecord) {
            genesisRecordIssue(previousSignature, genesisHash, publicKey, deviceId)?.let { issues.add(it) }
        }

        val identity = envelope.optJSONObject("identity")
        // dotluku "Signature Algorithms": the record alg must be in the registry and match its key and
        // signature; the detached DAC/heartbeat signatures were removed (the record signature binds
        // the identity serials instead).
        val recordAlgorithm = SignatureAlgorithms.byName(envelope.optString("alg"))
        val trustedRoots = pinnedRootsWith(options.trustedRoots)
        val algUnsupported = LukuArchive.recordAlgorithmIssue(envelope, identity, publicKey, recordType, "")?.also { issues.add(it) } != null
        val legacyEnvelopeFields = listOf("attestation_dac_signature", "heartbeat_signature").filter { envelope.optString(it).isNotEmpty() }
        if (legacyEnvelopeFields.isNotEmpty()) {
            issues.add(VerificationIssue("RECORD_ALG_UNSUPPORTED", "Envelope carries the removed detached ${legacyEnvelopeFields.joinToString(", ")} field(s).", Criticality.CRITICAL))
        }
        LukuArchive.legacyDetachedSignatureIssue(identity, recordType, "")?.let { issues.add(it) }

        if (!options.allowUntrustedRoots) {
            val dacDer = envelope.optString("attestation_dac_der").takeIf { it.isNotEmpty() }
                ?: identity?.optString("dac_der")?.takeIf { it.isNotEmpty() }
                ?: identity?.optString("attestation_dac_der")?.takeIf { it.isNotEmpty() }
            val manDer = envelope.optString("attestation_manufacturer_der").takeIf { it.isNotEmpty() }
                ?: identity?.optString("attestation_manufacturer_der")?.takeIf { it.isNotEmpty() }
            val intDer = envelope.optString("attestation_intermediate_der").takeIf { it.isNotEmpty() }
                ?: identity?.optString("attestation_intermediate_der")?.takeIf { it.isNotEmpty() }
                
            val attestationChain = listOfNotNull(
                dacDer?.let { pemFromDerBase64(it) },
                manDer?.let { pemFromDerBase64(it) },
                intDer?.let { pemFromDerBase64(it) }
            ).joinToString("")

            // Identity Binding Suffix: DAC chain valid, DAC leaf key == public_key, DAC serial == identity.dac_serial.
            val dacSerial = identity?.optString("dac_serial")?.takeIf { it.isNotEmpty() }

            if (attestationChain.isEmpty()) {
                issues.add(VerificationIssue("ATTESTATION_CHAIN_MISSING", "Missing DAC attestation chain for device $deviceId.", Criticality.WARNING))
                if (dacSerial == null) {
                    issues.add(VerificationIssue("ATTESTATION_FAILED", "Device $deviceId failed DAC attestation: record does not bind a DAC serial (identity.dac_serial)", Criticality.CRITICAL))
                }
            } else {
                val result = verifyDacBinding(publicKey, dacSerial, attestationChain, vendor, options.trustProfile, options.revocationManager,
                    trustedRoots = trustedRoots, alg = recordAlgorithm?.name)
                if (!result.ok) {
                    if (result.algUnsupported) {
                        issues.add(VerificationIssue("RECORD_ALG_UNSUPPORTED", "Device $deviceId DAC chain does not match the registry or the record alg: ${result.reason}", Criticality.CRITICAL))
                    }
                    issues.add(VerificationIssue("ATTESTATION_FAILED", "Device $deviceId failed DAC attestation: ${result.reason}", Criticality.CRITICAL))
                }
            }

            // Check Heartbeat (SLAC): chain valid, SLAC leaf key == public_key, SLAC serial == identity.slac_serial,
            // plus the trusted heartbeat time rules.
            val slac = envelope.optString("heartbeat_slac_der").takeIf { it.isNotEmpty() }
                ?: identity?.optString("hb_slac_der")?.takeIf { it.isNotEmpty() }
                ?: identity?.optString("heartbeat_slac_der")?.takeIf { it.isNotEmpty() }
                ?: identity?.optString("slac_der")?.takeIf { it.isNotEmpty() }
            val hbMan = envelope.optString("heartbeat_der").takeIf { it.isNotEmpty() }
                ?: identity?.optString("hb_der")?.takeIf { it.isNotEmpty() }
                ?: identity?.optString("heartbeat_der")?.takeIf { it.isNotEmpty() }
            val hbInt = envelope.optString("heartbeat_intermediate_der").takeIf { it.isNotEmpty() }
                ?: identity?.optString("hb_intermediate_der")?.takeIf { it.isNotEmpty() }
                ?: identity?.optString("heartbeat_intermediate_der")?.takeIf { it.isNotEmpty() }
            val slacSerial = identity?.optString("slac_serial")?.takeIf { it.isNotEmpty() }

            if (!slac.isNullOrEmpty()) {
                val slacChain = listOfNotNull(
                    slac.let { pemFromDerBase64(it) },
                    hbMan?.let { pemFromDerBase64(it) },
                    hbInt?.let { pemFromDerBase64(it) }
                ).joinToString("")

                val slacResult = verifySlacBinding(
                    publicKey,
                    slacSerial,
                    slacChain,
                    if (options.skipCertificateTemporalChecks) null else timestamp,
                    options.trustProfile,
                    options.revocationManager,
                    trustedRoots = trustedRoots,
                    alg = recordAlgorithm?.name
                )
                val lastSyncUtc = when {
                    identity?.has("last_sync_utc") == true && !identity.isNull("last_sync_utc") -> identity.optLong("last_sync_utc")
                    envelope.has("last_sync_utc") && !envelope.isNull("last_sync_utc") -> envelope.optLong("last_sync_utc")
                    else -> null
                }
                if (!slacResult.ok) {
                    if (slacResult.algUnsupported) {
                        issues.add(VerificationIssue("RECORD_ALG_UNSUPPORTED", "Device $deviceId SLAC chain does not match the registry or the record alg: ${slacResult.reason}", Criticality.CRITICAL))
                    }
                    issues.add(VerificationIssue("HEARTBEAT_VERIFICATION_FAILED", "Device $deviceId failed SLAC (heartbeat) verification: ${slacResult.reason}", Criticality.CRITICAL))
                } else if (lastSyncUtc == null || lastSyncUtc <= 0L) {
                    issues.add(VerificationIssue("HEARTBEAT_VERIFICATION_FAILED", "Device $deviceId failed SLAC (heartbeat) verification: Missing trusted heartbeat timestamp", Criticality.CRITICAL))
                } else if (timestamp != null && lastSyncUtc > timestamp) {
                    issues.add(VerificationIssue("LAST_SYNC_AFTER_RECORD", "Device $deviceId reports last_sync_utc $lastSyncUtc after record timestamp $timestamp.", Criticality.CRITICAL))
                }
            } else if (slacSerial != null) {
                issues.add(VerificationIssue("HEARTBEAT_CHAIN_MISSING", "Missing SLAC heartbeat chain for device $deviceId.", Criticality.WARNING))
            }
        }

        LukuArchive.firmwareMissingIssue(envelope, payload, recordType, "")?.let { issues.add(it) }
        if (canonicalStringValue.isNotEmpty()) {
            val recomputedCanonical = LukuArchive.recomputeSignedCanonicalString(envelope, payload, deviceId, publicKey, previousSignature)
            if (recomputedCanonical == null) {
                issues.add(VerificationIssue("RECORD_SCHEMA_UNRECOGNIZED", "Record type $recordType has an unrecognized type or scan profile; its canonical_string cannot be independently verified.", Criticality.CRITICAL))
            } else if (recomputedCanonical != canonicalStringValue) {
                issues.add(VerificationIssue("RECORD_CANONICAL_MISMATCH", "Record type $recordType has a canonical_string that does not match its own fields (recomputed independently, not trusted as given).", Criticality.CRITICAL))
            }
        }

        if (canonicalStringValue.isEmpty()) {
            issues.add(VerificationIssue("RECORD_CANONICAL_MISSING", "Record type $recordType does not include a canonical_string.", Criticality.CRITICAL))
        } else if (signature.isEmpty()) {
            issues.add(VerificationIssue("RECORD_SIGNATURE_MISSING", "Record type $recordType is missing a signature.", Criticality.CRITICAL))
        } else if (publicKey.isNotEmpty() && !algUnsupported && recordAlgorithm != null) {
            val isSigValid = recordAlgorithm.verifyBase64(publicKey, canonicalStringValue.toByteArray(java.nio.charset.StandardCharsets.UTF_8), signature)
            if (!isSigValid) {
                issues.add(VerificationIssue("RECORD_SIGNATURE_INVALID", "Invalid signature for record type $recordType.", Criticality.CRITICAL))
            }
        }

        if (recordType == "attachment") {
            val checksum = envelope.optString("checksum", "")
            if (checksum.isNotEmpty() && options.attachments != null) {
                val content = options.attachments[checksum]
                if (content == null) {
                    issues.add(VerificationIssue("ATTACHMENT_MISSING", "Attachment with hash $checksum is missing from provided attachments.", Criticality.CRITICAL))
                } else {
                    val actualHash = sha256Hex(content)
                    if (actualHash != checksum) {
                        issues.add(VerificationIssue("ATTACHMENT_CORRUPT", "Attachment with hash $checksum is corrupt (actual hash $actualHash).", Criticality.CRITICAL))
                    }
                }
            }
        }

        val externalIdentity = envelope.optJSONObject("external_identity")
        if (externalIdentity != null && isAuxRecord) {
            val expectedPayload = expectedExternalIdentityPayload(envelope, recordType)
            val endorserId = externalIdentity.optString("endorser_id").takeIf { it.isNotEmpty() }
            val rootFingerprint = externalIdentity.optString("root_fingerprint").takeIf { it.isNotEmpty() }
            val extSignature = externalIdentity.optString("signature").takeIf { it.isNotEmpty() }
            val certChainDerArray = externalIdentity.optJSONArray("cert_chain_der")
            val certChainDer = if (certChainDerArray != null) {
                (0 until certChainDerArray.length()).mapNotNull { certChainDerArray.optString(it).takeIf { s -> s.isNotEmpty() } }
            } else null

            if (expectedPayload != null && endorserId != null && rootFingerprint != null && extSignature != null && !certChainDer.isNullOrEmpty()) {
                val input = com.lukuid.sdk.internal.ExternalIdentityInput(
                    endorserId = endorserId,
                    rootFingerprint = rootFingerprint,
                    certChainDer = certChainDer,
                    signature = extSignature,
                    expectedPayload = expectedPayload,
                    trustedFingerprints = options.trustedExternalFingerprints
                )
                val result = com.lukuid.sdk.internal.verifyExternalIdentity(input)
                if (!result.ok) {
                    issues.add(VerificationIssue("EXTERNAL_IDENTITY_VERIFICATION_FAILED", "External identity verification failed: ${result.reason}", Criticality.CRITICAL))
                }
            }
        }

        return issues
    }
}
