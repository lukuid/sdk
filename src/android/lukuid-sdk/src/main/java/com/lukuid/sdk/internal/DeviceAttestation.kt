// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk.internal

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.util.Base64
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.io.ByteArrayInputStream
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import com.lukuid.sdk.SignatureAlgorithm
import com.lukuid.sdk.SignatureAlgorithms
import java.util.concurrent.ConcurrentHashMap

internal data class DeviceAttestationInput(
    val id: String,
    val key: String,
    val attestationSig: String,
    val ctr: Long? = null,
    val vendor: String? = null,
    val recordId: String? = null,
    val certificateChain: String? = null,
    val created: Long? = null,
    val attestationAlg: String? = null,
    val attestationPayloadVersion: Int? = null,
    val trustProfile: String? = "prod"
)

internal fun buildRecordAttestationPayload(id: String, key: String, ctr: Long? = null, vendor: String? = null, recordId: String? = null): String {
    return if (ctr != null && vendor != null && !recordId.isNullOrBlank()) {
        "attestation:$id:$key:$ctr:$vendor:$recordId"
    } else {
        "$id:$key"
    }
}

/**
 * The device-info proof payload (dotluku "The algorithm is signed"): "{device_id}:{public_key}:{alg}"
 * when the device reports its `alg`, the legacy "{device_id}:{public_key}" when it does not.
 */
internal fun buildDeviceInfoProofPayload(id: String, key: String, reportedAlg: String?): String =
    if (reportedAlg.isNullOrEmpty()) "$id:$key" else "$id:$key:$reportedAlg"

internal fun buildRecordHeartbeatPayload(id: String, lastSyncUtc: Long, ctr: Long? = null, recordId: String? = null): String {
    return if (ctr != null && !recordId.isNullOrBlank()) {
        "heartbeat:$id:$lastSyncUtc:$ctr:$recordId"
    } else {
        "heartbeat:$id:$lastSyncUtc"
    }
}

internal data class VerificationResult(
    val ok: Boolean,
    val reason: String?,
    /** Set when a key or certificate is not a registry algorithm or not the declared one (RECORD_ALG_UNSUPPORTED). */
    val algUnsupported: Boolean = false
)

internal data class CertificateChainValidationResult(
    val ok: Boolean,
    val reason: String?,
    val certificates: List<X509Certificate> = emptyList(),
    /** Set when a certificate in the chain is not a registry algorithm certificate (RECORD_ALG_UNSUPPORTED). */
    val algUnsupported: Boolean = false
)

internal data class ExternalIdentityInput(
    val endorserId: String,
    val rootFingerprint: String,
    val certChainDer: List<String>,
    val signature: String,
    val expectedPayload: String,
    val trustedFingerprints: List<String> = emptyList()
)

private const val DAC_VALIDITY_ANCHOR_GRACE_SECONDS = 3600L

internal enum class CertificateValidityAnchor {
    CREATED,
    DAC_NOT_BEFORE_PLUS_GRACE
}

private val TRUSTED_ROOT_CERTS_PEM = listOf(
    """
    -----BEGIN CERTIFICATE-----
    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
    DxQWGRk=
    -----END CERTIFICATE-----
    """
)

private fun ensureBouncyCastle() {
    if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
        Security.insertProviderAt(BouncyCastleProvider(), 1)
    }
}

/** The hard-pinned LukuID offline root(s). */
internal val PINNED_ROOT_CERTIFICATES: List<X509Certificate> by lazy {
    ensureBouncyCastle()
    val cf = CertificateFactory.getInstance("X.509", BouncyCastleProvider.PROVIDER_NAME)
    TRUSTED_ROOT_CERTS_PEM.map { pem ->
        cf.generateCertificate(ByteArrayInputStream(pem.trimIndent().trim().toByteArray())) as X509Certificate
    }
}

/** The pinned roots plus [extra] test-only roots (the pinned list itself when there are none, so results stay cached). */
internal fun pinnedRootsWith(extra: List<X509Certificate>): List<X509Certificate> =
    if (extra.isEmpty()) PINNED_ROOT_CERTIFICATES else PINNED_ROOT_CERTIFICATES + extra

/** The registry algorithm of a certificate's own key, or null. */
internal fun certificateKeyAlgorithm(certificate: X509Certificate): SignatureAlgorithm? = certificateKey(certificate)?.first

private fun certificateKey(certificate: X509Certificate): Pair<SignatureAlgorithm, ByteArray>? = try {
    SignatureAlgorithms.fromSpki(Certificate.getInstance(certificate.encoded).subjectPublicKeyInfo)
} catch (_: Exception) {
    null
}

private fun registryNames(): String = SignatureAlgorithms.names.joinToString(", ")

/**
 * Verifies a device `info` attestation: the device signature over "{device_id}:{public_key}:{alg}"
 * (or the record binding payload) with the device algorithm ([DeviceAttestationInput.attestationAlg],
 * the `alg` the device reported), a valid registry-algorithm DAC chain to the pinned root, and a DAC
 * leaf whose key is the device key of that algorithm. Algorithm Binding: a device that reports no
 * `alg` (firmware that predates the field) signs the legacy "{device_id}:{public_key}", accepted only
 * for ML-DSA-65. The form follows the reported alg alone; there is no fallback to any other payload,
 * key or algorithm.
 */
internal fun verifyDeviceAttestation(
    input: DeviceAttestationInput,
    revocationManager: RevocationManager? = null,
    trustedRoots: List<X509Certificate> = PINNED_ROOT_CERTIFICATES
): VerificationResult {
    ensureBouncyCastle()

    if (input.attestationSig.isEmpty()) {
        return VerificationResult(false, "attestationSig missing")
    }

    val signatureBytes = SignatureAlgorithms.decodeBase64Strict(input.attestationSig)
        ?: return VerificationResult(false, "attestationSig is not valid base64")

    // Exact, case-sensitive registry name; absent means a device that predates the `alg` field.
    val reportedAlg = input.attestationAlg?.takeIf { it.isNotEmpty() }
    val declared = reportedAlg ?: SignatureAlgorithms.LEGACY_UNDECLARED_DEVICE_ALG
    val algorithm = SignatureAlgorithms.byName(declared)
        ?: return VerificationResult(false, "RECORD_ALG_UNSUPPORTED: Unsupported attestation algorithm $declared; only ${registryNames()} are accepted", true)
    if (signatureBytes.size != algorithm.signatureBytes) {
        return VerificationResult(false, "attestationSig is not a ${algorithm.signatureBytes}-byte ${algorithm.name} signature")
    }
    val devicePublicKey = algorithm.decodePublicKey(input.key)
        ?: return VerificationResult(false, "Device public key is not a ${algorithm.publicKeyBytes}-byte ${algorithm.name} key")

    if (input.certificateChain.isNullOrEmpty()) {
        return VerificationResult(false, "DAC certificate chain missing")
    }

    val chainResult = validateCertificateChain(
        input.certificateChain,
        null,
        input.trustProfile ?: "prod",
        revocationManager,
        CertificateValidityAnchor.DAC_NOT_BEFORE_PLUS_GRACE,
        trustedRoots
    )
    if (!chainResult.ok) {
        return VerificationResult(false, chainResult.reason, chainResult.algUnsupported)
    }
    val leaf = chainResult.certificates.first()
    leafAlgorithmMismatch(leaf, algorithm, "DAC")?.let { return it }
    if (!publicKeyMatchesCertificateLeaf(leaf, input.key)) {
        return VerificationResult(false, "DAC leaf public key does not match the device public key")
    }
    vendorMismatch(leaf, input.vendor)?.let { return it }

    val hasModernAttestationBinding = input.ctr != null && !input.vendor.isNullOrEmpty() && !input.recordId.isNullOrBlank()
    val payloadString = if (hasModernAttestationBinding) {
        buildRecordAttestationPayload(input.id, input.key, input.ctr, input.vendor, input.recordId)
    } else {
        buildDeviceInfoProofPayload(input.id, input.key, reportedAlg)
    }
    if (algorithm.verify(devicePublicKey, signatureBytes, payloadString.toByteArray(StandardCharsets.UTF_8))) {
        return VerificationResult(true, null)
    }
    return VerificationResult(false, "Attestation verification failed")
}

/**
 * dotluku "Identity Binding Suffix", DAC side: the record's signature covers identity.dac_serial,
 * so the verifier requires a valid registry-algorithm DAC chain (evaluated at the DAC anchor), a
 * DAC leaf whose key algorithm is the record [alg] and whose key equals the record public_key, and
 * a DAC serial equal to the bound serial. A null [alg] (the record alg is not in the registry and
 * is already RECORD_ALG_UNSUPPORTED) checks the chain with its own leaf algorithm.
 */
internal fun verifyDacBinding(
    publicKeyBase64: String,
    dacSerial: String?,
    certificateChain: String,
    vendor: String?,
    trustProfile: String,
    revocationManager: RevocationManager? = null,
    trustedRoots: List<X509Certificate> = PINNED_ROOT_CERTIFICATES,
    alg: String? = null
): VerificationResult {
    val declared = alg?.let {
        SignatureAlgorithms.byName(it)
            ?: return VerificationResult(false, "RECORD_ALG_UNSUPPORTED: device algorithm $it is not in the signature algorithm registry", true)
    }
    if (!SignatureAlgorithms.isRegistryPublicKey(publicKeyBase64, declared)) {
        return VerificationResult(false, "record public_key is not a key of ${declared?.name ?: "a registry signature algorithm"}", true)
    }
    if (dacSerial.isNullOrEmpty()) {
        return VerificationResult(false, "record does not bind a DAC serial (identity.dac_serial)")
    }
    val chainResult = validateCertificateChain(
        certificateChain, null, trustProfile, revocationManager,
        CertificateValidityAnchor.DAC_NOT_BEFORE_PLUS_GRACE, trustedRoots
    )
    if (!chainResult.ok) return VerificationResult(false, chainResult.reason, chainResult.algUnsupported)
    val leaf = chainResult.certificates.first()
    leafAlgorithmMismatch(leaf, declared, "DAC")?.let { return it }
    if (!publicKeyMatchesCertificateLeaf(leaf, publicKeyBase64)) {
        return VerificationResult(false, "DAC leaf public key does not match the record public_key")
    }
    if (certificateSerialHex(leaf) != dacSerial) {
        return VerificationResult(false, "DAC serial does not match the bound identity.dac_serial")
    }
    vendorMismatch(leaf, vendor)?.let { return it }
    return VerificationResult(true, null)
}

/**
 * dotluku "Identity Binding Suffix", heartbeat side: a valid registry-algorithm SLAC chain, a SLAC
 * leaf whose key algorithm is the record [alg] and whose key equals the record public_key, and a
 * SLAC serial equal to identity.slac_serial. [created] is the record time used for the chain
 * validity window (null skips it). A null [alg] checks the chain with its own leaf algorithm.
 */
internal fun verifySlacBinding(
    publicKeyBase64: String,
    slacSerial: String?,
    certificateChain: String,
    created: Long?,
    trustProfile: String,
    revocationManager: RevocationManager? = null,
    trustedRoots: List<X509Certificate> = PINNED_ROOT_CERTIFICATES,
    alg: String? = null
): VerificationResult {
    val declared = alg?.let {
        SignatureAlgorithms.byName(it)
            ?: return VerificationResult(false, "RECORD_ALG_UNSUPPORTED: device algorithm $it is not in the signature algorithm registry", true)
    }
    if (!SignatureAlgorithms.isRegistryPublicKey(publicKeyBase64, declared)) {
        return VerificationResult(false, "record public_key is not a key of ${declared?.name ?: "a registry signature algorithm"}", true)
    }
    if (slacSerial.isNullOrEmpty()) {
        return VerificationResult(false, "record does not bind a SLAC serial (identity.slac_serial)")
    }
    val chainResult = validateCertificateChain(
        certificateChain, created, trustProfile, revocationManager,
        CertificateValidityAnchor.CREATED, trustedRoots
    )
    if (!chainResult.ok) return VerificationResult(false, chainResult.reason, chainResult.algUnsupported)
    val leaf = chainResult.certificates.first()
    leafAlgorithmMismatch(leaf, declared, "SLAC")?.let { return it }
    if (!publicKeyMatchesCertificateLeaf(leaf, publicKeyBase64)) {
        return VerificationResult(false, "SLAC leaf public key does not match the record public_key")
    }
    if (certificateSerialHex(leaf) != slacSerial) {
        return VerificationResult(false, "SLAC serial does not match the bound identity.slac_serial")
    }
    return VerificationResult(true, null)
}

/** RECORD_ALG_UNSUPPORTED when the leaf key is not of [expected] (or, with no expectation, of no registry algorithm). */
private fun leafAlgorithmMismatch(leaf: X509Certificate, expected: SignatureAlgorithm?, label: String): VerificationResult? {
    val leafAlg = certificateKeyAlgorithm(leaf)
    if (leafAlg != null && (expected == null || leafAlg === expected)) return null
    return VerificationResult(
        false,
        "RECORD_ALG_UNSUPPORTED: $label leaf key is ${leafAlg?.name ?: "not a registry algorithm"}, not the declared device algorithm ${expected?.name ?: "(none)"}",
        true
    )
}

private fun vendorMismatch(leaf: X509Certificate, vendor: String?): VerificationResult? {
    if (vendor == null) return null
    for (rdn in leaf.subjectX500Principal.name.split(",")) {
        if (rdn.trim().startsWith("O=")) {
            return if (rdn.trim().substring(2) == vendor) null
            else VerificationResult(false, "Certificate does not contain expected vendor $vendor")
        }
    }
    return VerificationResult(false, "Certificate does not contain expected vendor $vendor")
}

/**
 * Lowercase hex of the DER serialNumber INTEGER content octets, including any leading 00
 * (the minimal two's-complement encoding that DER mandates).
 */
internal fun certificateSerialHex(certificate: X509Certificate): String =
    certificate.serialNumber.toByteArray().joinToString("") { "%02x".format(it) }

private val certValidationCache = ConcurrentHashMap<String, CertificateChainValidationResult>()

internal fun validateCertificateChain(
    certificateChain: String,
    created: Long?,
    trustProfile: String,
    revocationManager: RevocationManager? = null,
    validityAnchor: CertificateValidityAnchor = CertificateValidityAnchor.CREATED,
    trustedRoots: List<X509Certificate> = PINNED_ROOT_CERTIFICATES
): CertificateChainValidationResult {
    // Only results against the pinned roots are cached.
    val cacheKey = if (revocationManager == null && trustedRoots === PINNED_ROOT_CERTIFICATES) {
        "$certificateChain|$created|$trustProfile|$validityAnchor"
    } else {
        null
    }

    if (cacheKey != null) {
        val cached = certValidationCache[cacheKey]
        if (cached != null) {
            return cached
        }
    }

    val result = validateCertificateChainInner(
        certificateChain,
        created,
        trustProfile,
        revocationManager,
        validityAnchor,
        trustedRoots
    )

    if (cacheKey != null) {
        certValidationCache[cacheKey] = result
    }

    return result
}

/**
 * True when the certificate's own key and its signature algorithm are both registry algorithms
 * with absent parameters (RFC 9881) and its inner and outer signature algorithms agree. The key
 * and signature algorithms may differ (the signature algorithm is the issuer's).
 */
private fun isRegistryCertificate(certificate: X509Certificate): Boolean = try {
    val parsed = Certificate.getInstance(certificate.encoded)
    val signatureAlgorithm = SignatureAlgorithms.byAlgorithmIdentifier(parsed.signatureAlgorithm)
    signatureAlgorithm != null &&
        SignatureAlgorithms.byAlgorithmIdentifier(parsed.tbsCertificate.signature) === signatureAlgorithm &&
        SignatureAlgorithms.fromSpki(parsed.subjectPublicKeyInfo) != null
} catch (_: Exception) {
    false
}

internal fun validateCertificateChainInner(
    certificateChain: String,
    created: Long?,
    trustProfile: String,
    revocationManager: RevocationManager? = null,
    validityAnchor: CertificateValidityAnchor = CertificateValidityAnchor.CREATED,
    trustedRoots: List<X509Certificate> = PINNED_ROOT_CERTIFICATES
): CertificateChainValidationResult {
    ensureBouncyCastle()

    return try {
        val cf = CertificateFactory.getInstance("X.509", BouncyCastleProvider.PROVIDER_NAME)
        val certs = cf.generateCertificates(ByteArrayInputStream(certificateChain.toByteArray()))
            .filterIsInstance<X509Certificate>()

        if (certs.isEmpty()) {
            return CertificateChainValidationResult(false, "Invalid certificate chain")
        }

        if (revocationManager != null) {
            if (!revocationManager.hasVerifiedSnapshot()) return CertificateChainValidationResult(false, "No verified CRL available")
            for (cert in certs) {
                if (revocationManager.isRevoked(cert)) {
                    return CertificateChainValidationResult(false, "Certificate is revoked: ${sha256Hex(extractRawPublicKey(cert.publicKey))}")
                }
            }
        }

        // dotluku "Signature Algorithms": every certificate's key and signature use registry algorithms.
        for ((index, cert) in certs.withIndex()) {
            if (!isRegistryCertificate(cert)) {
                return CertificateChainValidationResult(
                    false,
                    "Certificate at level $index is not ${SignatureAlgorithms.names.joinToString(" or ")} (key and signature must use a registry OID with absent parameters)",
                    algUnsupported = true
                )
            }
        }

        val requiredOu = when (trustProfile) {
            "dev" -> "lukuid-dev"
            "test" -> "lukuid-test"
            else -> "lukuid-production"
        }

        // The environment OU belongs on the root-issued intermediate (the last certificate
        // that is not self-signed), matched exactly. "Any certificate after the first"
        // missed it when the intermediate signs directly (the CRL chain).
        val intermediate = certs.lastOrNull { it.subjectX500Principal != it.issuerX500Principal }
        val hasValidProfile = intermediate != null &&
            intermediate.subjectX500Principal.getName(javax.security.auth.x500.X500Principal.RFC2253)
                .split(Regex("(?<!\\\\),"))
                .any { it.trim() == "OU=$requiredOu" }
        if (!hasValidProfile) {
            return CertificateChainValidationResult(false, "Certificate chain does not match the requested trust profile: $trustProfile")
        }

        for (i in certs.indices) {
            val current = certs[i]
            val verified = if (i + 1 < certs.size) {
                verifyCertificateSignature(current, certs[i + 1].publicKey)
            } else {
                // A root anchors a chain only if it is itself a valid self-signed registry certificate.
                trustedRoots.any { root -> verifyCertificateSignature(root, root.publicKey) && verifyCertificateSignature(current, root.publicKey) }
            }

            if (!verified) {
                return CertificateChainValidationResult(false, "Signature verification failed at level $i")
            }
        }

        val temporalReference = when (validityAnchor) {
            CertificateValidityAnchor.CREATED -> created
            CertificateValidityAnchor.DAC_NOT_BEFORE_PLUS_GRACE ->
                certs.firstOrNull()?.notBefore?.time?.div(1000)?.plus(DAC_VALIDITY_ANCHOR_GRACE_SECONDS)
        }

        if (temporalReference != null) {
            for (cert in certs) {
                val validFrom = cert.notBefore.time / 1000
                val validTo = cert.notAfter.time / 1000
                if (temporalReference < validFrom || temporalReference > validTo) {
                    return CertificateChainValidationResult(false, "Temporal birth check failed: created ($temporalReference) is outside cert window [$validFrom - $validTo]")
                }
            }
        }

        CertificateChainValidationResult(true, null, certs)
    } catch (e: Exception) {
        CertificateChainValidationResult(false, "Chain processing error: ${e.message}")
    }
}

/** True when the certificate's registry public key equals the raw key (of the same algorithm) in [publicKeyBase64]. */
internal fun publicKeyMatchesCertificateLeaf(certificate: X509Certificate, publicKeyBase64: String): Boolean {
    val (algorithm, actual) = certificateKey(certificate) ?: return false
    val expected = algorithm.decodePublicKey(publicKeyBase64) ?: return false
    return MessageDigest.isEqual(actual, expected)
}

/** An authority signature, checked with the algorithm of the authority certificate's key. */
internal fun verifyPayloadSignatureWithPublicKey(publicKey: PublicKey, signatureBase64: String, payload: String): VerificationResult {
    val signatureBytes = SignatureAlgorithms.decodeBase64Strict(signatureBase64)
        ?: return VerificationResult(false, "signature is not valid base64")

    return if (SignatureAlgorithms.verifyWithKey(publicKey, payload.toByteArray(StandardCharsets.UTF_8), signatureBytes)) {
        VerificationResult(true, null)
    } else {
        VerificationResult(false, "Signature verification failed against certificate public key")
    }
}

/**
 * The certificate's signatureAlgorithm must be the OID of the issuer key's registry algorithm, with
 * absent parameters, and the signature is verified with that algorithm.
 */
private fun verifyCertificateSignature(certificate: X509Certificate, issuerPublicKey: PublicKey): Boolean {
    val (issuerAlgorithm, issuerKey) = SignatureAlgorithms.fromPublicKey(issuerPublicKey) ?: return false
    if (certificate.sigAlgOID != issuerAlgorithm.oid || certificate.sigAlgParams != null) return false
    return try {
        issuerAlgorithm.verify(issuerKey, certificate.signature, certificate.tbsCertificate)
    } catch (_: Exception) {
        false
    }
}

private const val LUKUROOT_EXTERNAL_IDENTITY_OID = "1.3.6.1.4.1.65432.1.4"

internal fun verifyExternalIdentity(input: ExternalIdentityInput, revocationManager: RevocationManager? = null): VerificationResult {
    ensureBouncyCastle()

    val signatureBytes = decodeBase64(input.signature)
        ?: return VerificationResult(false, "signature is not valid base64")

    if (input.certChainDer.isEmpty()) {
        return VerificationResult(false, "Certificate chain is empty")
    }

    val cf = CertificateFactory.getInstance("X.509", BouncyCastleProvider.PROVIDER_NAME)
    val certs = mutableListOf<X509Certificate>()
    for (derBase64 in input.certChainDer) {
        val der = decodeBase64(derBase64) ?: return VerificationResult(false, "Invalid base64 in cert_chain_der")
        val cert = try { cf.generateCertificate(ByteArrayInputStream(der)) as X509Certificate } catch (e: Exception) { null }
            ?: return VerificationResult(false, "Failed to parse X509 certificate in chain")
        certs += cert
    }

    // Revocation Check: Check every certificate in the chain
    if (revocationManager != null) {
        if (!revocationManager.hasVerifiedSnapshot()) return VerificationResult(false, "No verified CRL available")
        for (cert in certs) {
            if (revocationManager.isRevoked(cert)) {
                return VerificationResult(false, "External identity certificate is revoked: ${sha256Hex(extractRawPublicKey(cert.publicKey))}")
            }
        }
    }

    val actualRootFingerprint = sha256Hex(certs.last().encoded)
    if (actualRootFingerprint != input.rootFingerprint.lowercase()) {
        return VerificationResult(false, "Root fingerprint mismatch: expected ${input.rootFingerprint}, got $actualRootFingerprint")
    }

    val payloadBytes = input.expectedPayload.toByteArray(StandardCharsets.UTF_8)
    val explicitlyTrusted = input.trustedFingerprints.map { it.lowercase() }.contains(actualRootFingerprint)
    val lukuRoot = PINNED_ROOT_CERTIFICATES.any { sha256Hex(it.encoded) == actualRootFingerprint }
    if (lukuRoot) {
        // Lukuroot exception: only for a leaf carrying the LukuID external-identity OID (unless the
        // auditor listed the root), and the whole chain under the LukuID root uses registry
        // algorithms (dotluku "Signature Algorithms").
        val leaf = certs[0]
        if (!explicitlyTrusted &&
            leaf.criticalExtensionOIDs?.contains(LUKUROOT_EXTERNAL_IDENTITY_OID) != true &&
            leaf.nonCriticalExtensionOIDs?.contains(LUKUROOT_EXTERNAL_IDENTITY_OID) != true) {
            return VerificationResult(false, "Root fingerprint $actualRootFingerprint is not in the trusted list")
        }
        for ((index, cert) in certs.withIndex()) {
            if (!isRegistryCertificate(cert)) {
                return VerificationResult(false, "External identity certificate at level $index is not a registry signature algorithm certificate", true)
            }
            val issuerKey = if (index + 1 < certs.size) certs[index + 1].publicKey else cert.publicKey
            if (!verifyCertificateSignature(cert, issuerKey)) {
                return VerificationResult(false, "External identity chain signature verification failed at level $index")
            }
        }
        return if (SignatureAlgorithms.verifyWithKey(leaf.publicKey, payloadBytes, signatureBytes)) {
            VerificationResult(true, null)
        } else {
            VerificationResult(false, "External identity signature verification failed")
        }
    }

    if (!explicitlyTrusted) {
        return VerificationResult(false, "Root fingerprint $actualRootFingerprint is not in the trusted list")
    }

    // Third-party roots are out of the LukuID signature profile and keep their issuers' algorithms.
    return try {
        if (verifyThirdPartySignature(signatureBytes, payloadBytes, certs[0].publicKey)) {
            VerificationResult(true, null)
        } else {
            VerificationResult(false, "External identity signature verification failed")
        }
    } catch (e: Exception) {
        VerificationResult(false, "External identity verification failed: ${e.message}")
    }
}

private fun decodeBase64(value: String): ByteArray? {
    return try { Base64.getDecoder().decode(value) } catch (_: Exception) { null }
}

private fun extractRawPublicKey(publicKey: PublicKey): ByteArray {
    return try {
        val spki = SubjectPublicKeyInfo.getInstance(publicKey.encoded)
        spki.publicKeyData.bytes
    } catch (e: Exception) {
        publicKey.encoded // Fallback to full SPKI if parsing fails
    }
}

private fun sha256Hex(input: ByteArray): String {
    val digest = java.security.MessageDigest.getInstance("SHA-256").digest(input)
    return digest.joinToString("") { "%02x".format(it) }
}

/**
 * Third-party external identities only: the algorithm is taken from the certificate key
 * (never guessed from signature length). LukuID evidence never uses this path.
 */
private fun verifyThirdPartySignature(signatureBytes: ByteArray, payloadBytes: ByteArray, publicKey: PublicKey): Boolean {
    SignatureAlgorithms.fromPublicKey(publicKey)?.let { (algorithm, raw) -> return algorithm.verify(raw, signatureBytes, payloadBytes) }
    val algorithm = when (publicKey.algorithm.uppercase()) {
        "ED25519", "EDDSA" -> "Ed25519"
        "EC", "ECDSA" -> "SHA256withECDSA"
        else -> return false
    }
    val candidates = if (algorithm == "SHA256withECDSA" && signatureBytes.size == 64) {
        listOfNotNull(rawSignatureToDer(signatureBytes))
    } else {
        listOf(signatureBytes)
    }
    return candidates.any { candidate ->
        try {
            val sig = Signature.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME)
            sig.initVerify(publicKey)
            sig.update(payloadBytes)
            sig.verify(candidate)
        } catch (_: Exception) {
            false
        }
    }
}

private fun rawSignatureToDer(raw: ByteArray): ByteArray? {
    if (raw.size != 64) return null
    val r = raw.sliceArray(0 until 32)
    val s = raw.sliceArray(32 until 64)

    fun makeInteger(data: ByteArray): ByteArray {
        var idx = 0
        while (idx < data.size && data[idx] == 0.toByte()) {
            idx++
        }
        if (idx == data.size) {
            return byteArrayOf(0x02, 0x01, 0x00)
        }

        val len = data.size - idx
        val firstByte = data[idx].toInt() and 0xFF
        return if (firstByte >= 0x80) {
            val res = ByteArray(3 + len)
            res[0] = 0x02
            res[1] = (len + 1).toByte()
            res[2] = 0x00
            System.arraycopy(data, idx, res, 3, len)
            res
        } else {
            val res = ByteArray(2 + len)
            res[0] = 0x02
            res[1] = len.toByte()
            System.arraycopy(data, idx, res, 2, len)
            res
        }
    }

    val rDer = makeInteger(r)
    val sDer = makeInteger(s)

    val der = ByteArray(2 + rDer.size + sDer.size)
    der[0] = 0x30
    der[1] = (rDer.size + sDer.size).toByte()
    System.arraycopy(rDer, 0, der, 2, rDer.size)
    System.arraycopy(sDer, 0, der, 2 + rDer.size, sDer.size)
    return der
}
