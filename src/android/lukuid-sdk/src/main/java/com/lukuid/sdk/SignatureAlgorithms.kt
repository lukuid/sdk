// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.CipherParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPublicKey
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/** A raw key pair of one registry algorithm. */
class SignatureKeyPair(
    /** Registry name of the algorithm, e.g. `ML-DSA-65`. */
    val alg: String,
    /** Raw secret key in the algorithm's standard encoding. */
    val secretKey: ByteArray,
    /** Raw public key in the algorithm's standard encoding. */
    val publicKey: ByteArray
)

/** SHA-256 (lowercase hex) of a registry algorithm's self-test outputs (samples/algorithms/vectors.json `known_answers`). */
data class SignatureKnownAnswer(
    val publicKeySha256: String,
    val secretKeySha256: String,
    val signatureSha256: String
)

/**
 * One entry of the Signature Algorithm Registry (dotluku "Signature Algorithms"). Every check
 * fails closed: a key or signature of the wrong length never verifies.
 */
class SignatureAlgorithm internal constructor(
    /** The `alg` value written into evidence (exact, case-sensitive). */
    val name: String,
    /** Dotted OID used for both SubjectPublicKeyInfo and signatureAlgorithm (absent parameters). */
    val oid: String,
    val publicKeyBytes: Int,
    val secretKeyBytes: Int,
    val signatureBytes: Int,
    private val parameters: MLDSAParameters
) {
    /** Key pair from a 32-byte seed (deterministic), or a fresh random one. */
    fun generate(seed: ByteArray? = null): SignatureKeyPair {
        require(seed == null || seed.size == SignatureAlgorithms.SEED_BYTES) { "$name seed must be ${SignatureAlgorithms.SEED_BYTES} bytes" }
        val generator = MLDSAKeyPairGenerator()
        generator.init(MLDSAKeyGenerationParameters(if (seed == null) SecureRandom() else SeedRandom(seed), parameters))
        val pair = generator.generateKeyPair()
        val publicKey = (pair.public as MLDSAPublicKeyParameters).encoded
        val secretKey = (pair.private as MLDSAPrivateKeyParameters).encoded
        check(publicKey.size == publicKeyBytes && secretKey.size == secretKeyBytes) { "$name key pair has unexpected sizes" }
        return SignatureKeyPair(name, secretKey, publicKey)
    }

    /** Hedged (randomized) signature over the exact message bytes with a raw key pair of this algorithm. */
    fun sign(keyPair: SignatureKeyPair, message: ByteArray): ByteArray = signRaw(keyPair, message, SecureRandom())

    /** Deterministic signature (no randomness), for known-answer self-tests only. */
    fun signDeterministic(keyPair: SignatureKeyPair, message: ByteArray): ByteArray = signRaw(keyPair, message, null)

    private fun signRaw(keyPair: SignatureKeyPair, message: ByteArray, random: SecureRandom?): ByteArray {
        require(keyPair.alg == name) { "The key pair is ${keyPair.alg}, not $name" }
        require(keyPair.secretKey.size == secretKeyBytes) { "$name secret key must be $secretKeyBytes bytes" }
        require(keyPair.publicKey.size == publicKeyBytes) { "$name public key must be $publicKeyBytes bytes" }
        // BouncyCastle 1.79 only rebuilds a working signing key from the raw secret key when it is
        // given the public key too (the secret-key-only constructor produces signatures that do
        // not verify).
        val key = MLDSAPrivateKeyParameters(parameters, keyPair.secretKey, MLDSAPublicKeyParameters(parameters, keyPair.publicKey))
        // Without a random source BouncyCastle uses the all-zero rnd: the FIPS 204 deterministic variant.
        val params: CipherParameters = if (random == null) key else ParametersWithRandom(key, random)
        val signer = MLDSASigner()
        signer.init(true, params)
        signer.update(message, 0, message.size)
        return signer.generateSignature().also { check(it.size == signatureBytes) { "$name signature has unexpected length" } }
    }

    /** False (never a throw) for a wrong signature or malformed input. Pure mode, empty context. */
    fun verify(publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
        if (publicKey.size != publicKeyBytes || signature.size != signatureBytes) return false
        return try {
            val verifier = MLDSASigner()
            verifier.init(false, MLDSAPublicKeyParameters(parameters, publicKey))
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signature)
        } catch (_: Exception) {
            false
        }
    }

    /** The raw public key in strict base64 [value], or null (wrong encoding or length). */
    fun decodePublicKey(value: String?): ByteArray? =
        SignatureAlgorithms.decodeBase64Strict(value)?.takeIf { it.size == publicKeyBytes }

    /** The raw signature in strict base64 [value], or null (wrong encoding or length). */
    fun decodeSignature(value: String?): ByteArray? =
        SignatureAlgorithms.decodeBase64Strict(value)?.takeIf { it.size == signatureBytes }

    /** Verifies base64 [signatureBase64] over [message] with base64 raw [publicKeyBase64]. */
    fun verifyBase64(publicKeyBase64: String?, message: ByteArray, signatureBase64: String?): Boolean {
        val key = decodePublicKey(publicKeyBase64) ?: return false
        val signature = decodeSignature(signatureBase64) ?: return false
        return verify(key, signature, message)
    }

    /** A fresh JCA (BouncyCastle) key pair of this algorithm. */
    fun generateKeyPair(): KeyPair = KeyPairGenerator.getInstance(name, SignatureAlgorithms.provider).generateKeyPair()

    /** Hedged signature with a JCA private key, which must be a key of this algorithm. */
    fun sign(privateKey: PrivateKey, message: ByteArray): ByteArray {
        require(SignatureAlgorithms.ofPrivateKey(privateKey) === this) { "The private key is not an $name key" }
        val signer = Signature.getInstance(name, SignatureAlgorithms.provider)
        signer.initSign(privateKey)
        signer.update(message)
        return signer.sign().also { check(it.size == signatureBytes) { "$name signature has unexpected length" } }
    }

    /** A JCA private key of this algorithm from its PKCS#8 encoding, or null. */
    fun privateKeyFromPkcs8(encoded: ByteArray): PrivateKey? = try {
        KeyFactory.getInstance(name, SignatureAlgorithms.provider)
            .generatePrivate(PKCS8EncodedKeySpec(encoded))
            .takeIf { SignatureAlgorithms.ofPrivateKey(it) === this }
    } catch (_: Exception) {
        null
    }

    /** A JCA public key for a raw key of this algorithm, or null. */
    fun publicKey(raw: ByteArray): PublicKey? {
        if (raw.size != publicKeyBytes) return null
        return try {
            BCMLDSAPublicKey(MLDSAPublicKeyParameters(parameters, raw))
        } catch (_: Exception) {
            null
        }
    }

    /** The raw key of a JCA public key of this algorithm, or null for any other key. */
    fun rawPublicKey(publicKey: PublicKey?): ByteArray? =
        SignatureAlgorithms.fromPublicKey(publicKey)?.takeIf { it.first === this }?.second

    override fun toString(): String = name
}

/**
 * The LukuID Signature Algorithm Registry (dotluku "Signature Algorithms"). Every LukuID signature
 * names its algorithm (record `alg`, `exporter_alg`, seal `alg`, certificate OIDs) and is checked
 * with that algorithm, looked up here. Nothing else in this SDK knows which algorithms exist.
 *
 * To add an algorithm: add an entry to [all] and its known answer to [selfTestKnownAnswers] (and to
 * samples/algorithms/registry.json and vectors.json; the tests compare them).
 * To change the algorithm new keys use: change [DEFAULT_ALG].
 */
object SignatureAlgorithms {
    /** The algorithm new keys use (exporters, seals). Existing keys keep theirs. */
    const val DEFAULT_ALG = "ML-DSA-65"

    /**
     * The algorithm of a device key whose evidence does not name one: device info and capture
     * replies from firmware that predates the `alg` field. Every such device has an ML-DSA-65 key.
     */
    const val LEGACY_UNDECLARED_DEVICE_ALG = "ML-DSA-65"

    internal const val SEED_BYTES = 32
    internal val provider = BouncyCastleProvider()

    /** The registry. Names, OIDs and sizes are unique. */
    val all: List<SignatureAlgorithm> = listOf(
        SignatureAlgorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952, 4032, 3309, MLDSAParameters.ml_dsa_65),
        SignatureAlgorithm("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592, 4896, 4627, MLDSAParameters.ml_dsa_87)
    )

    /**
     * Self-test known answers per registry algorithm: SHA-256 of the key pair from seed 0x00..0x1f
     * and of the deterministic signature of `LUKUID-KAT-<alg>`. Same values as
     * samples/algorithms/vectors.json `known_answers`; add one when adding an algorithm.
     */
    val selfTestKnownAnswers: Map<String, SignatureKnownAnswer> = mapOf(
        "ML-DSA-65" to SignatureKnownAnswer(
            "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
            "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063",
            "dd5fdf658eb483bc82157c47cdafa0bc4ef69f75dd9e7b385c134bc08629f298"
        ),
        "ML-DSA-87" to SignatureKnownAnswer(
            "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
            "764d3e223ed90c07bc91a0ab6ecd170e5c66ffe39f7039298596039a36005435",
            "1ee7e21bf31712465d91f6b81a2b5cdfe16b35c3add50fc620b2fb5975a3c18b"
        )
    )

    /** Registry names, for messages. */
    val names: List<String> get() = all.map { it.name }

    /** The entry for an exact `alg` name, or null when it is not in the registry. */
    fun byName(name: String?): SignatureAlgorithm? = all.firstOrNull { it.name == name }

    /** The entry for a certificate OID, or null. */
    fun byOid(oid: String?): SignatureAlgorithm? = all.firstOrNull { it.oid == oid }

    /** The default algorithm's entry. */
    fun defaultAlgorithm(): SignatureAlgorithm =
        byName(DEFAULT_ALG) ?: error("DEFAULT_ALG $DEFAULT_ALG is not in the registry")

    /** The entry for an AlgorithmIdentifier with absent parameters (RFC 9881), else null. */
    internal fun byAlgorithmIdentifier(algorithm: AlgorithmIdentifier?): SignatureAlgorithm? {
        if (algorithm == null || algorithm.parameters != null) return null
        return byOid(algorithm.algorithm.id)
    }

    /** Algorithm and raw key of a registry SubjectPublicKeyInfo (absent parameters, exact key length), else null. */
    internal fun fromSpki(spki: SubjectPublicKeyInfo?): Pair<SignatureAlgorithm, ByteArray>? {
        if (spki == null) return null
        val alg = byAlgorithmIdentifier(spki.algorithm) ?: return null
        if (spki.publicKeyData.padBits != 0) return null
        val raw = spki.publicKeyData.bytes
        return if (raw.size == alg.publicKeyBytes) alg to raw else null
    }

    /** Algorithm and raw key of a JCA public key of a registry algorithm, else null. */
    internal fun fromPublicKey(publicKey: PublicKey?): Pair<SignatureAlgorithm, ByteArray>? {
        val encoded = publicKey?.encoded ?: return null
        return try {
            fromSpki(SubjectPublicKeyInfo.getInstance(encoded))
        } catch (_: Exception) {
            null
        }
    }

    /** The registry algorithm of a JCA private key (from its PKCS#8 algorithm OID), or null. */
    fun ofPrivateKey(privateKey: PrivateKey?): SignatureAlgorithm? {
        val encoded = privateKey?.encoded ?: return null
        return try {
            byOid(PrivateKeyInfo.getInstance(encoded).privateKeyAlgorithm.algorithm.id)
        } catch (_: Exception) {
            null
        }
    }

    /** Strict standard base64: canonical padding, no whitespace, no URL alphabet. */
    fun decodeBase64Strict(value: String?): ByteArray? {
        if (value.isNullOrEmpty()) return null
        val decoded = try { Base64.getDecoder().decode(value) } catch (_: IllegalArgumentException) { return null }
        return if (Base64.getEncoder().encodeToString(decoded) == value) decoded else null
    }

    fun encodeBase64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    /** Verifies base64 [signatureBase64] over [message] with base64 raw [publicKeyBase64] using the declared [alg]; false for an unknown alg. */
    fun verify(alg: String?, publicKeyBase64: String?, message: ByteArray, signatureBase64: String?): Boolean =
        byName(alg)?.verifyBase64(publicKeyBase64, message, signatureBase64) ?: false

    /** Verifies with a JCA (certificate) key, using that key's own registry algorithm; false for any other key. */
    internal fun verifyWithKey(publicKey: PublicKey?, message: ByteArray, signature: ByteArray): Boolean {
        val (alg, raw) = fromPublicKey(publicKey) ?: return false
        return alg.verify(raw, signature, message)
    }

    private fun sha256(input: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(input)

    /**
     * dotluku "Signature Digest Link": base64(SHA-256(raw signature bytes)) for a signature of any
     * registry algorithm's size. Null for anything else (such a record can never be a link target).
     */
    fun digestLink(signatureBase64: String?): String? {
        val signature = decodeBase64Strict(signatureBase64) ?: return null
        if (all.none { it.signatureBytes == signature.size }) return null
        return encodeBase64(sha256(signature))
    }

    /**
     * dotluku "Genesis Anchoring": base64(SHA-256(raw public key)). With [alg] the key must be that
     * algorithm's size; without it, any registry algorithm's size. Null for an invalid key.
     */
    fun genesisLink(publicKeyBase64: String?, alg: String? = null): String? {
        val publicKey = (if (alg != null) byName(alg)?.decodePublicKey(publicKeyBase64) else decodeBase64Strict(publicKeyBase64))
            ?: return null
        if (all.none { it.publicKeyBytes == publicKey.size }) return null
        return encodeBase64(sha256(publicKey))
    }

    /** True when base64 [publicKeyBase64] is a key of [alg], or of any registry algorithm without [alg]. */
    internal fun isRegistryPublicKey(publicKeyBase64: String?, alg: SignatureAlgorithm?): Boolean {
        if (alg != null) return alg.decodePublicKey(publicKeyBase64) != null
        val bytes = decodeBase64Strict(publicKeyBase64) ?: return false
        return all.any { it.publicKeyBytes == bytes.size }
    }
}

/** Returns exactly the given 32-byte seed: deterministic key generation for known answers. */
private class SeedRandom(private val seed: ByteArray) : SecureRandom() {
    override fun nextBytes(bytes: ByteArray) {
        require(bytes.size == seed.size) { "Key generation asked for ${bytes.size} seed bytes" }
        seed.copyInto(bytes)
    }
}
