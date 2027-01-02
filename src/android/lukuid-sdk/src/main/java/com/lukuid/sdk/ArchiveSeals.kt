// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import com.lukuid.sdk.internal.CertificateValidityAnchor
import com.lukuid.sdk.internal.pinnedRootsWith
import com.lukuid.sdk.internal.validateCertificateChain
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.jce.ECNamedCurveTable
import org.bouncycastle.jce.interfaces.ECPublicKey
import org.bouncycastle.jce.spec.ECPublicKeySpec
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.slhdsa.SLHDSASigner
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.logging.Logger

/** Overall archive seal strength tier computed strictly from verified cryptographic checks. */
enum class SealStrength(val wireName: String) {
    HARDWARE_ORIGIN_ATTESTED("hardware_origin_attested"),
    HARDWARE_WITNESS_ATTESTED("hardware_witness_attested"),
    PLATFORM_ATTESTED("platform_attested"),
    SELF_SEALED("self_sealed"),
    INVALID("invalid")
}

/** How a verified `device` archive seal relates to the archive's record-signing blocks. */
enum class DeviceOriginMatch(val wireName: String) {
    ALL_BLOCKS("all_blocks"),
    PARTIAL_BLOCKS("partial_blocks"),
    WITNESS_VERIFIED("witness_verified"),
    UNATTESTED("unattested")
}

/** Hardware-signed archive seal produced by a connected LukuID device via `seal_archive`. */
data class DeviceArchiveSeal(
    val alg: String,
    val createdAtUtc: Long,
    val deviceId: String,
    val publicKey: String,
    val signature: String,
    val attestationDacDer: String? = null,
    val attestationManufacturerDer: String? = null,
    val attestationIntermediateDer: String? = null,
    val attestationRootFingerprint: String? = null
)

data class VerifiedSeal(
    val sealType: String,
    val alg: String,
    val family: String,
    val postQuantum: Boolean,
    val verified: Boolean,
    val createdAtUtc: Long,
    val keyFingerprint: String? = null,
    val deviceId: String? = null,
    val originMatch: DeviceOriginMatch? = null,
    val matchedBlockCount: Int? = null,
    val totalBlockCount: Int? = null,
    val platform: String? = null,
    val securityLevel: String? = null,
    val error: String? = null
)

data class ArchiveSealReport(
    val strength: SealStrength,
    val manifestHash: String,
    val createdAtUtc: Long? = null,
    val selfSealVerified: Boolean = false,
    val selfSealAlgs: List<String> = emptyList(),
    val deviceSealVerified: Boolean = false,
    val originDeviceMatchedAll: Boolean = false,
    val originDeviceMatchedAny: Boolean = false,
    val witnessDeviceCount: Int = 0,
    val androidHardwareLevel: String? = null,
    val platformSealUnsupported: Boolean = false,
    val seals: List<VerifiedSeal> = emptyList()
) {
    val originatingDeviceIds: List<String>
        get() = seals.filter {
            it.sealType == "device" && it.verified &&
                (it.originMatch == DeviceOriginMatch.ALL_BLOCKS || it.originMatch == DeviceOriginMatch.PARTIAL_BLOCKS)
        }.mapNotNull { it.deviceId }.distinct()

    val witnessDeviceIds: List<String>
        get() = seals.filter {
            it.sealType == "device" && it.verified && it.originMatch == DeviceOriginMatch.WITNESS_VERIFIED
        }.mapNotNull { it.deviceId }.distinct()
}

internal data class VerifiedBlockIdentity(
    val deviceId: String,
    val publicKey: String,
    val alg: String?,
    val dacVerified: Boolean
)

internal object ArchiveSeals {
    private val logger = Logger.getLogger(ArchiveSeals::class.java.name)

    val DEFAULT_SELF_SEAL_ALGORITHMS: List<String> = listOf(
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHAKE-128f",
        "ES384"
    )

    internal data class SealAlgMeta(
        val name: String,
        val oid: String,
        val family: String,
        val postQuantum: Boolean,
        val publicKeyBytes: Int,
        val signatureBytes: Int
    )

    private val SEAL_ONLY_META: Map<String, SealAlgMeta> = mapOf(
        "SLH-DSA-SHA2-192f" to SealAlgMeta(
            name = "SLH-DSA-SHA2-192f",
            oid = "2.16.840.1.101.3.4.3.23",
            family = "FIPS 205 Hash PQC (SHA-2)",
            postQuantum = true,
            publicKeyBytes = 48,
            signatureBytes = 35664
        ),
        "SLH-DSA-SHAKE-128f" to SealAlgMeta(
            name = "SLH-DSA-SHAKE-128f",
            oid = "2.16.840.1.101.3.4.3.27",
            family = "FIPS 205 Hash PQC (SHAKE256)",
            postQuantum = true,
            publicKeyBytes = 32,
            signatureBytes = 17088
        ),
        "ES384" to SealAlgMeta(
            name = "ES384",
            oid = "1.2.840.10045.4.3.3",
            family = "FIPS 186-5 Classical EC (P-384)",
            postQuantum = false,
            publicKeyBytes = 97,
            signatureBytes = 96
        )
    )

    internal fun sealAlgMeta(name: String?): SealAlgMeta? {
        if (name.isNullOrEmpty()) return null
        SignatureAlgorithms.byName(name)?.let { primary ->
            return SealAlgMeta(
                name = primary.name,
                oid = primary.oid,
                family = "FIPS 204 Lattice PQC",
                postQuantum = true,
                publicKeyBytes = primary.publicKeyBytes,
                signatureBytes = primary.signatureBytes
            )
        }
        return SEAL_ONLY_META[name]
    }

    internal fun hash(manifest: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(manifest).joinToString("") { "%02x".format(it) }

    internal fun payload(manifestHash: String, timestamp: Long): ByteArray =
        "LUKUID-ARCHIVE-SEAL-V1\nmanifest_hash_alg=SHA-256\nmanifest_hash=$manifestHash\ncreated_at_utc=$timestamp"
            .toByteArray(StandardCharsets.UTF_8)

    private fun keyFingerprint(pkBase64: String?): String? {
        val raw = SignatureAlgorithms.decodeBase64Strict(pkBase64) ?: return null
        return MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { "%02x".format(it) }.take(16)
    }

    internal fun deviceIdForPublicKey(rawPublicKey: ByteArray): String? {
        if (rawPublicKey.size < 4) return null
        return rawPublicKey.copyOfRange(0, 4).joinToString("") { "%02X".format(it) }
    }

    private fun slhParams(algName: String): SLHDSAParameters? = when (algName) {
        "SLH-DSA-SHA2-192f" -> SLHDSAParameters.sha2_192f
        "SLH-DSA-SHAKE-128f" -> SLHDSAParameters.shake_128f
        else -> null
    }

    private fun generateAndSignSlhDsa(algName: String, message: ByteArray): Pair<ByteArray, ByteArray> {
        val params = requireNotNull(slhParams(algName)) { "Unsupported SLH-DSA algorithm $algName" }
        val gen = SLHDSAKeyPairGenerator()
        gen.init(SLHDSAKeyGenerationParameters(SecureRandom(), params))
        val pair = gen.generateKeyPair()
        val pub = (pair.public as SLHDSAPublicKeyParameters).encoded
        val priv = pair.private as SLHDSAPrivateKeyParameters
        val signer = SLHDSASigner()
        signer.init(true, ParametersWithRandom(priv, SecureRandom()))
        val sig = signer.generateSignature(message)
        return pub to sig
    }

    private fun verifySlhDsa(algName: String, publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
        val meta = SEAL_ONLY_META[algName] ?: return false
        val params = slhParams(algName) ?: return false
        if (publicKey.size != meta.publicKeyBytes || signature.size != meta.signatureBytes) return false
        return try {
            val verifier = SLHDSASigner()
            verifier.init(false, SLHDSAPublicKeyParameters(params, publicKey))
            verifier.verifySignature(message, signature)
        } catch (_: Exception) {
            false
        }
    }

    private fun generateAndSignEs384(message: ByteArray): Pair<ByteArray, ByteArray> {
        val kpg = KeyPairGenerator.getInstance("EC", SignatureAlgorithms.provider)
        kpg.initialize(ECGenParameterSpec("secp384r1"), SecureRandom())
        val pair = kpg.generateKeyPair()
        val ecPub = pair.public as ECPublicKey
        val rawPub = ecPub.q.getEncoded(false)
        val signer = Signature.getInstance("SHA384withPLAIN-ECDSA", SignatureAlgorithms.provider)
        signer.initSign(pair.private, SecureRandom())
        signer.update(message)
        val rawSig = signer.sign()
        check(rawPub.size == 97 && rawPub[0] == 0x04.toByte() && rawSig.size == 96) {
            "Nonconforming ES384 material"
        }
        return rawPub to rawSig
    }

    private fun verifyEs384(publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
        if (publicKey.size != 97 || publicKey[0] != 0x04.toByte() || signature.size != 96) return false
        return try {
            val spec = ECNamedCurveTable.getParameterSpec("secp384r1")
            val point = spec.curve.decodePoint(publicKey)
            val keySpec = ECPublicKeySpec(point, spec)
            val pub = KeyFactory.getInstance("EC", SignatureAlgorithms.provider).generatePublic(keySpec)
            val verifier = Signature.getInstance("SHA384withPLAIN-ECDSA", SignatureAlgorithms.provider)
            verifier.initVerify(pub)
            verifier.update(message)
            verifier.verify(signature)
        } catch (_: Exception) {
            false
        }
    }

    internal fun verifySealSignature(algName: String, publicKeyBase64: String?, message: ByteArray, signatureBase64: String?): Boolean {
        SignatureAlgorithms.byName(algName)?.let { primary ->
            return primary.verifyBase64(publicKeyBase64, message, signatureBase64)
        }
        val pk = SignatureAlgorithms.decodeBase64Strict(publicKeyBase64) ?: return false
        val sig = SignatureAlgorithms.decodeBase64Strict(signatureBase64) ?: return false
        return when (algName) {
            "SLH-DSA-SHA2-192f", "SLH-DSA-SHAKE-128f" -> verifySlhDsa(algName, pk, sig, message)
            "ES384" -> verifyEs384(pk, sig, message)
            else -> false
        }
    }

    fun create(
        manifest: ByteArray,
        timestamp: Long,
        algs: List<String>? = null,
        deviceSeals: List<DeviceArchiveSeal> = emptyList()
    ): String = createWithPlatform(manifest, timestamp, AndroidPlatformSeal::create, algs, deviceSeals)

    internal fun createWithPlatform(
        manifest: ByteArray,
        timestamp: Long,
        platform: (ByteArray, ByteArray, Long) -> JSONObject?,
        algs: List<String>? = null,
        deviceSeals: List<DeviceArchiveSeal> = emptyList()
    ): String {
        val sharedTimestamp = deviceSeals.firstOrNull()?.createdAtUtc ?: timestamp
        require(sharedTimestamp >= 0) { "Archive seal timestamp is negative" }
        val manifestHash = hash(manifest)
        val canonicalPayload = payload(manifestHash, sharedTimestamp)

        val chosen = (algs ?: DEFAULT_SELF_SEAL_ALGORITHMS).distinct()
        require(chosen.isNotEmpty()) { "At least one self seal algorithm is required" }
        val metas = chosen.map { name ->
            requireNotNull(sealAlgMeta(name)) { "Self seal algorithm $name is not supported" }
        }
        require(metas.any { it.postQuantum }) { "At least one post-quantum self seal algorithm is required" }

        val seals = JSONArray()
        for (meta in metas) {
            val (rawPk, rawSig) = SignatureAlgorithms.byName(meta.name)?.let { primary ->
                val kp = primary.generate()
                kp.publicKey to primary.sign(kp, canonicalPayload)
            } ?: when (meta.name) {
                "SLH-DSA-SHA2-192f", "SLH-DSA-SHAKE-128f" -> generateAndSignSlhDsa(meta.name, canonicalPayload)
                "ES384" -> generateAndSignEs384(canonicalPayload)
                else -> error("Unsupported seal algorithm ${meta.name}")
            }
            val pkB64 = SignatureAlgorithms.encodeBase64(rawPk)
            val sigB64 = SignatureAlgorithms.encodeBase64(rawSig)
            check(verifySealSignature(meta.name, pkB64, canonicalPayload, sigB64)) {
                "Self seal ${meta.name} failed self-verification"
            }
            seals.put(
                JSONObject()
                    .put("type", "self")
                    .put("alg", meta.name)
                    .put("created_at_utc", sharedTimestamp)
                    .put("public_key", pkB64)
                    .put("signature", sigB64)
            )
        }

        val seenDevices = linkedSetOf<String>()
        for (ds in deviceSeals) {
            require(ds.createdAtUtc == sharedTimestamp) { "Device seals do not share one canonical payload timestamp" }
            val alg = requireNotNull(SignatureAlgorithms.byName(ds.alg)) {
                "Device seal algorithm ${ds.alg} is not in the primary signature algorithm registry"
            }
            val rawPk = requireNotNull(alg.decodePublicKey(ds.publicKey)) {
                "Device seal public_key invalid for ${alg.name}"
            }
            val derivedId = requireNotNull(deviceIdForPublicKey(rawPk)) {
                "Unable to derive device_id from public key"
            }
            require(derivedId == ds.deviceId) {
                "Device seal device_id ${ds.deviceId} does not match public key ($derivedId)"
            }
            require(alg.verifyBase64(ds.publicKey, canonicalPayload, ds.signature)) {
                "Device seal from $derivedId failed cryptographic verification"
            }
            if (!seenDevices.add(derivedId)) continue
            val obj = JSONObject()
                .put("type", "device")
                .put("alg", alg.name)
                .put("created_at_utc", sharedTimestamp)
                .put("device_id", derivedId)
                .put("public_key", ds.publicKey)
                .put("signature", ds.signature)
            ds.attestationDacDer?.takeIf { it.isNotBlank() }?.let { obj.put("attestation_dac_der", it) }
            ds.attestationManufacturerDer?.takeIf { it.isNotBlank() }?.let { obj.put("attestation_manufacturer_der", it) }
            ds.attestationIntermediateDer?.takeIf { it.isNotBlank() }?.let { obj.put("attestation_intermediate_der", it) }
            ds.attestationRootFingerprint?.takeIf { it.isNotBlank() }?.let { obj.put("attestation_root_fingerprint", it) }
            seals.put(obj)
        }

        try {
            platform(
                MessageDigest.getInstance("SHA-256").digest(manifest),
                canonicalPayload,
                sharedTimestamp
            )?.let { seals.put(it) }
        } catch (error: Exception) {
            logger.warning("Android platform archive seal unavailable: ${error.javaClass.simpleName}")
        }

        return JSONObject()
            .put("version", 1)
            .put("manifest_hash", JSONObject().put("alg", "SHA-256").put("value", manifestHash))
            .put("seals", seals)
            .toString(2)
    }

    private fun pemFromDerBase64(value: String?): String? {
        if (value.isNullOrBlank()) return null
        return try {
            val bytes = Base64.getDecoder().decode(value.trim())
            val b64 = Base64.getEncoder().encodeToString(bytes)
            val sb = StringBuilder("-----BEGIN CERTIFICATE-----\n")
            var i = 0
            while (i < b64.length) {
                val end = minOf(i + 64, b64.length)
                sb.append(b64.substring(i, end)).append("\n")
                i += 64
            }
            sb.append("-----END CERTIFICATE-----\n").toString()
        } catch (_: Exception) {
            null
        }
    }

    fun verify(raw: String?, manifest: ByteArray): List<VerificationIssue> =
        verifyWithContext(raw, manifest, emptyList(), null).first

    internal fun verifyWithContext(
        raw: String?,
        manifest: ByteArray,
        blocks: List<VerifiedBlockIdentity>,
        options: LukuVerifyOptions?
    ): Pair<List<VerificationIssue>, ArchiveSealReport> {
        fun critical(code: String, message: String) = VerificationIssue(code, message, Criticality.CRITICAL)
        val expectedHash = hash(manifest)
        if (raw == null) {
            val issues = listOf(critical("ARCHIVE_SEALS_MISSING", "The required seals.json file is missing."))
            return issues to ArchiveSealReport(strength = SealStrength.INVALID, manifestHash = expectedHash)
        }
        val root = try {
            JSONObject(raw)
        } catch (_: Exception) {
            val issues = listOf(critical("ARCHIVE_SEALS_MALFORMED", "seals.json is not valid JSON."))
            return issues to ArchiveSealReport(strength = SealStrength.INVALID, manifestHash = expectedHash)
        }
        val seals = root.optJSONArray("seals")
        val version = root.opt("version")
        if (!((version is Int && version == 1) || (version is Long && version == 1L)) ||
            root.optJSONObject("manifest_hash")?.optString("alg") != "SHA-256" ||
            seals == null || seals.length() == 0
        ) {
            val issues = listOf(critical("ARCHIVE_SEALS_MALFORMED", "seals.json has invalid required fields."))
            return issues to ArchiveSealReport(strength = SealStrength.INVALID, manifestHash = expectedHash)
        }
        if (root.getJSONObject("manifest_hash").optString("value") != expectedHash) {
            val issues = listOf(critical("ARCHIVE_SEALS_MANIFEST_HASH_MISMATCH", "seals.json does not commit to the exact manifest.json bytes."))
            return issues to ArchiveSealReport(strength = SealStrength.INVALID, manifestHash = expectedHash)
        }

        val issues = mutableListOf<VerificationIssue>()
        val entries = mutableListOf<VerifiedSeal>()
        val validSelfAlgs = linkedSetOf<String>()
        var validPqSelf = false
        var selfSealFailed = false
        var deviceSealFailed = false
        var originMatchedAll = false
        var originMatchedAny = false
        var witnessCount = 0
        var androidLevel: String? = null
        var platformUnsupported = false
        var sharedTimestamp: Long? = null
        val manifestDigest = MessageDigest.getInstance("SHA-256").digest(manifest)

        for (index in 0 until seals.length()) {
            val seal = seals.optJSONObject(index)
            val timestampObj = seal?.opt("created_at_utc")
            val sealTimestamp = when (timestampObj) {
                is Long -> timestampObj
                is Int -> timestampObj.toLong()
                else -> null
            }
            if (seal == null || sealTimestamp == null || sealTimestamp < 0L) {
                issues += critical("ARCHIVE_SEALS_MALFORMED", "A seal has invalid required fields.")
                continue
            }
            if (sharedTimestamp != null && sealTimestamp != sharedTimestamp) {
                issues += critical("ARCHIVE_SEALS_MALFORMED", "Seals do not share one canonical payload timestamp.")
                continue
            }
            sharedTimestamp = sealTimestamp
            val canonicalPayload = payload(expectedHash, sealTimestamp)

            when (seal.optString("type")) {
                "self" -> {
                    val algName = seal.optString("alg")
                    val pk = seal.optString("public_key")
                    val sig = seal.optString("signature")
                    val meta = sealAlgMeta(algName)
                    if (meta == null) {
                        selfSealFailed = true
                        val msg = "A self seal uses algorithm $algName, which is not supported for archive seals."
                        issues += critical("ARCHIVE_SELF_SEAL_INVALID", msg)
                        entries += VerifiedSeal(
                            sealType = "self", alg = algName, family = "Unknown",
                            postQuantum = false, verified = false, createdAtUtc = sealTimestamp,
                            keyFingerprint = keyFingerprint(pk), error = msg
                        )
                        continue
                    }
                    val valid = verifySealSignature(meta.name, pk, canonicalPayload, sig)
                    if (valid) {
                        if (meta.postQuantum) validPqSelf = true
                        validSelfAlgs += meta.name
                        entries += VerifiedSeal(
                            sealType = "self", alg = meta.name, family = meta.family,
                            postQuantum = meta.postQuantum, verified = true, createdAtUtc = sealTimestamp,
                            keyFingerprint = keyFingerprint(pk)
                        )
                    } else {
                        selfSealFailed = true
                        val msg = "A required ${meta.name} self seal failed cryptographic verification."
                        issues += critical("ARCHIVE_SELF_SEAL_INVALID", msg)
                        entries += VerifiedSeal(
                            sealType = "self", alg = meta.name, family = meta.family,
                            postQuantum = meta.postQuantum, verified = false, createdAtUtc = sealTimestamp,
                            keyFingerprint = keyFingerprint(pk), error = msg
                        )
                    }
                }
                "device" -> {
                    val algName = seal.optString("alg")
                    val devId = seal.optString("device_id")
                    val pk = seal.optString("public_key")
                    val sig = seal.optString("signature")
                    val alg = SignatureAlgorithms.byName(algName)
                    if (alg == null) {
                        deviceSealFailed = true
                        val msg = "Device seal uses algorithm $algName, which is not in the primary signature algorithm registry."
                        issues += critical("ARCHIVE_DEVICE_SEAL_INVALID", msg)
                        entries += VerifiedSeal(
                            sealType = "device", alg = algName, family = "Unknown",
                            postQuantum = false, verified = false, createdAtUtc = sealTimestamp,
                            keyFingerprint = keyFingerprint(pk), deviceId = devId.ifBlank { null },
                            totalBlockCount = blocks.size, error = msg
                        )
                        continue
                    }
                    val rawPk = alg.decodePublicKey(pk)
                    val derivedId = rawPk?.let { deviceIdForPublicKey(it) }
                    if (devId.isBlank() || derivedId != devId || !alg.verifyBase64(pk, canonicalPayload, sig)) {
                        deviceSealFailed = true
                        val msg = "Hardware device seal ($devId, ${alg.name}) failed cryptographic or device_id verification."
                        issues += critical("ARCHIVE_DEVICE_SEAL_INVALID", msg)
                        entries += VerifiedSeal(
                            sealType = "device", alg = alg.name, family = "FIPS 204 Lattice PQC · Hardware",
                            postQuantum = true, verified = false, createdAtUtc = sealTimestamp,
                            keyFingerprint = keyFingerprint(pk), deviceId = devId.ifBlank { null },
                            totalBlockCount = blocks.size, error = msg
                        )
                        continue
                    }

                    val matchedBlocks = blocks.count { b ->
                        b.dacVerified && b.deviceId == devId && b.publicKey == pk &&
                            (b.alg == null || b.alg == alg.name)
                    }
                    var originMatch = when {
                        blocks.isNotEmpty() && matchedBlocks == blocks.size -> DeviceOriginMatch.ALL_BLOCKS
                        matchedBlocks > 0 -> DeviceOriginMatch.PARTIAL_BLOCKS
                        else -> DeviceOriginMatch.UNATTESTED
                    }

                    val dacDer = seal.optString("attestation_dac_der").ifBlank { null }
                    if (originMatch == DeviceOriginMatch.UNATTESTED && dacDer != null && options != null) {
                        if (options.allowUntrustedRoots) {
                            originMatch = DeviceOriginMatch.WITNESS_VERIFIED
                        } else {
                            val chainPem = listOf(
                                pemFromDerBase64(dacDer),
                                pemFromDerBase64(seal.optString("attestation_manufacturer_der").ifBlank { null }),
                                pemFromDerBase64(seal.optString("attestation_intermediate_der").ifBlank { null })
                            ).filterNotNull().joinToString("")
                            val chainRes = validateCertificateChain(
                                certificateChain = chainPem,
                                created = null,
                                trustProfile = options.trustProfile,
                                revocationManager = options.revocationManager,
                                validityAnchor = CertificateValidityAnchor.DAC_NOT_BEFORE_PLUS_GRACE,
                                trustedRoots = pinnedRootsWith(options.trustedRoots)
                            )
                            val leafKeyMatch = chainRes.ok && chainRes.certificates.firstOrNull()?.let { leaf ->
                                val parsed = Certificate.getInstance(leaf.encoded)
                                val spki = SignatureAlgorithms.fromSpki(parsed.subjectPublicKeyInfo)
                                spki != null && spki.first === alg && spki.second.contentEquals(rawPk)
                            } == true
                            if (leafKeyMatch) {
                                originMatch = DeviceOriginMatch.WITNESS_VERIFIED
                            } else {
                                deviceSealFailed = true
                                val reason = if (!chainRes.ok) chainRes.reason ?: "invalid chain"
                                else "DAC leaf key does not match seal public key"
                                val msg = "Co-witness device seal ($devId) failed DAC certificate verification: $reason"
                                issues += critical("ARCHIVE_DEVICE_SEAL_INVALID", msg)
                                entries += VerifiedSeal(
                                    sealType = "device", alg = alg.name, family = "FIPS 204 Lattice PQC · Hardware",
                                    postQuantum = true, verified = false, createdAtUtc = sealTimestamp,
                                    keyFingerprint = keyFingerprint(pk), deviceId = devId,
                                    originMatch = DeviceOriginMatch.UNATTESTED, matchedBlockCount = 0,
                                    totalBlockCount = blocks.size, error = msg
                                )
                                continue
                            }
                        }
                    }

                    if (originMatch == DeviceOriginMatch.UNATTESTED && options != null) {
                        issues += VerificationIssue(
                            "ARCHIVE_DEVICE_SEAL_UNATTESTED",
                            "Device seal ($devId) signature is valid, but no verified DAC chain links it to a trusted LukuID device.",
                            Criticality.WARNING
                        )
                    }

                    when (originMatch) {
                        DeviceOriginMatch.ALL_BLOCKS -> {
                            originMatchedAll = true
                            originMatchedAny = true
                        }
                        DeviceOriginMatch.PARTIAL_BLOCKS -> originMatchedAny = true
                        DeviceOriginMatch.WITNESS_VERIFIED -> witnessCount += 1
                        DeviceOriginMatch.UNATTESTED -> {}
                    }

                    entries += VerifiedSeal(
                        sealType = "device", alg = alg.name, family = "FIPS 204 Lattice PQC · Hardware",
                        postQuantum = true, verified = true, createdAtUtc = sealTimestamp,
                        keyFingerprint = keyFingerprint(pk), deviceId = devId,
                        originMatch = originMatch, matchedBlockCount = matchedBlocks,
                        totalBlockCount = blocks.size
                    )
                }
                "platform" -> {
                    if (listOf("platform", "alg", "public_key", "signature").any { seal.optString(it).isEmpty() }) {
                        issues += critical("ARCHIVE_SEALS_MALFORMED", "A platform seal has invalid required fields.")
                        continue
                    }
                    val plat = seal.optString("platform")
                    val algName = seal.optString("alg")
                    val pk = seal.optString("public_key")
                    if (plat == "android" && algName == "ES256") {
                        val valid = AndroidPlatformSeal.verify(seal, manifestDigest, canonicalPayload)
                        val level = seal.optJSONObject("metadata")?.optString("security_level")
                        val levelLabel = when (level) {
                            "strongbox" -> "StrongBox-backed"
                            "tee" -> "TEE-backed"
                            else -> null
                        }
                        if (!valid) {
                            issues += critical("ARCHIVE_PLATFORM_SEAL_INVALID", "The Android hardware seal failed offline signature or attestation verification.")
                        } else if (levelLabel != null) {
                            androidLevel = levelLabel
                        }
                        entries += VerifiedSeal(
                            sealType = "platform", alg = algName, family = "Android Hardware Key Attestation",
                            postQuantum = false, verified = valid, createdAtUtc = sealTimestamp,
                            keyFingerprint = keyFingerprint(pk), platform = plat, securityLevel = levelLabel,
                            error = if (valid) null else "Android hardware seal verification failed"
                        )
                    } else {
                        platformUnsupported = true
                        issues += VerificationIssue("ARCHIVE_PLATFORM_SEAL_UNSUPPORTED", "This SDK cannot independently validate this platform seal.", Criticality.WARNING)
                        entries += VerifiedSeal(
                            sealType = "platform", alg = algName, family = "Platform Seal",
                            postQuantum = false, verified = false, createdAtUtc = sealTimestamp,
                            keyFingerprint = keyFingerprint(pk), platform = plat,
                            error = "Unsupported platform seal"
                        )
                    }
                }
                "authority" -> {
                    if (listOf("alg", "key_id", "root_fingerprint", "signature").any { seal.optString(it).isEmpty() } ||
                        seal.optJSONArray("certificate_chain") == null) {
                        issues += critical("ARCHIVE_SEALS_MALFORMED", "An authority seal has invalid required fields.")
                    } else {
                        issues += VerificationIssue("ARCHIVE_AUTHORITY_SEAL_UNSUPPORTED", "Authority seals are reserved and are not trusted by this SDK.", Criticality.WARNING)
                    }
                }
                else -> issues += critical("ARCHIVE_SEALS_MALFORMED", "Unknown seal type.")
            }
        }

        if (!validPqSelf) {
            issues += critical("ARCHIVE_SELF_SEAL_MISSING", "The archive has no valid post-quantum self seal.")
        }

        val hasCriticalSealFailure = issues.any { it.criticality == Criticality.CRITICAL }
        val selfOk = validPqSelf && !selfSealFailed && !hasCriticalSealFailure
        val deviceOk = !deviceSealFailed && (originMatchedAny || witnessCount > 0)
        val strength = when {
            hasCriticalSealFailure || !validPqSelf -> SealStrength.INVALID
            originMatchedAny -> SealStrength.HARDWARE_ORIGIN_ATTESTED
            witnessCount > 0 -> SealStrength.HARDWARE_WITNESS_ATTESTED
            androidLevel != null -> SealStrength.PLATFORM_ATTESTED
            else -> SealStrength.SELF_SEALED
        }

        val report = ArchiveSealReport(
            strength = strength,
            manifestHash = expectedHash,
            createdAtUtc = sharedTimestamp,
            selfSealVerified = selfOk,
            selfSealAlgs = validSelfAlgs.toList(),
            deviceSealVerified = deviceOk,
            originDeviceMatchedAll = originMatchedAll,
            originDeviceMatchedAny = originMatchedAny,
            witnessDeviceCount = witnessCount,
            androidHardwareLevel = androidLevel,
            platformSealUnsupported = platformUnsupported,
            seals = entries
        )
        return issues to report
    }
}
