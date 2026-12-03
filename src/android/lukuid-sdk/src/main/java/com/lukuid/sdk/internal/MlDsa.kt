// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk.internal

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey
import org.bouncycastle.jcajce.provider.asymmetric.mldsa.BCMLDSAPublicKey
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.util.Base64

/**
 * dotluku "Signature Algorithm Profile (ML-DSA-65)": FIPS 204 ML-DSA-65, pure mode, empty
 * context string. Raw 1952-byte public keys, raw 3309-byte signatures, standard padded base64
 * without whitespace. This is the only signature algorithm accepted for LukuID evidence and
 * trust chains; every helper here fails closed on any other key, signature or encoding.
 */
internal object MlDsa {
    const val ALG = "ML-DSA-65"
    const val PUBLIC_KEY_BYTES = 1952
    const val SIGNATURE_BYTES = 3309
    const val OID = "2.16.840.1.101.3.4.3.18"

    private val provider = BouncyCastleProvider()
    private val oid = ASN1ObjectIdentifier(OID)

    /** Strict standard base64: canonical padding, no whitespace, no URL alphabet. */
    fun decodeBase64Strict(value: String?): ByteArray? {
        if (value.isNullOrEmpty()) return null
        val decoded = try { Base64.getDecoder().decode(value) } catch (_: IllegalArgumentException) { return null }
        return if (Base64.getEncoder().encodeToString(decoded) == value) decoded else null
    }

    fun encodeBase64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    /** The raw 1952-byte key, or null when [publicKeyBase64] is not an ML-DSA-65 public key. */
    fun decodePublicKey(publicKeyBase64: String?): ByteArray? =
        decodeBase64Strict(publicKeyBase64)?.takeIf { it.size == PUBLIC_KEY_BYTES }

    /** The raw 3309-byte signature, or null when [signatureBase64] is not an ML-DSA-65 signature. */
    fun decodeSignature(signatureBase64: String?): ByteArray? =
        decodeBase64Strict(signatureBase64)?.takeIf { it.size == SIGNATURE_BYTES }

    fun publicKeyFromRaw(raw: ByteArray): PublicKey? {
        if (raw.size != PUBLIC_KEY_BYTES) return null
        return try {
            BCMLDSAPublicKey(MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, raw))
        } catch (_: Exception) {
            null
        }
    }

    /** True when [algorithm] is the ML-DSA-65 OID with absent parameters (RFC 9881). */
    fun isMlDsa65Algorithm(algorithm: AlgorithmIdentifier?): Boolean =
        algorithm != null && algorithm.algorithm == oid && algorithm.parameters == null

    /** The raw 1952-byte key carried by an ML-DSA-65 SubjectPublicKeyInfo, else null. */
    fun rawPublicKey(spki: SubjectPublicKeyInfo?): ByteArray? {
        if (spki == null || !isMlDsa65Algorithm(spki.algorithm)) return null
        if (spki.publicKeyData.padBits != 0) return null
        return spki.publicKeyData.bytes.takeIf { it.size == PUBLIC_KEY_BYTES }
    }

    /** The raw 1952-byte key of an ML-DSA-65 JCA key, else null. */
    fun rawPublicKey(publicKey: PublicKey?): ByteArray? {
        if (publicKey == null) return null
        return try {
            rawPublicKey(SubjectPublicKeyInfo.getInstance(publicKey.encoded))
        } catch (_: Exception) {
            null
        }
    }

    /** Verifies a raw ML-DSA-65 signature. Any other key or signature size fails. */
    fun verify(rawPublicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != SIGNATURE_BYTES) return false
        val key = publicKeyFromRaw(rawPublicKey) ?: return false
        return verify(key, message, signature)
    }

    /** Verifies with a JCA key, which must itself be an ML-DSA-65 key. */
    fun verify(publicKey: PublicKey, message: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != SIGNATURE_BYTES) return false
        val raw = rawPublicKey(publicKey) ?: return false
        val key = publicKeyFromRaw(raw) ?: return false
        return try {
            val verifier = Signature.getInstance(ALG, provider)
            verifier.initVerify(key)
            verifier.update(message)
            verifier.verify(signature)
        } catch (_: Exception) {
            false
        }
    }

    fun verifyBase64(publicKeyBase64: String?, message: ByteArray, signatureBase64: String?): Boolean {
        val key = decodePublicKey(publicKeyBase64) ?: return false
        val signature = decodeSignature(signatureBase64) ?: return false
        return verify(key, message, signature)
    }

    fun generateKeyPair(): KeyPair = KeyPairGenerator.getInstance(ALG, provider).generateKeyPair()

    fun publicKeyBase64(keyPair: KeyPair): String =
        encodeBase64((keyPair.public as MLDSAPublicKey).publicData)

    /** Signs with an ML-DSA-65 private key; any other key type throws. */
    fun sign(privateKey: PrivateKey, message: ByteArray): ByteArray {
        val signer = Signature.getInstance(ALG, provider)
        signer.initSign(privateKey)
        signer.update(message)
        return signer.sign().also { check(it.size == SIGNATURE_BYTES) { "ML-DSA-65 signature has unexpected length" } }
    }

    private fun sha256(input: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(input)

    /**
     * dotluku "Signature Digest Link": base64(SHA-256(raw decoded signature bytes)) of the
     * referenced record, or null when its signature is not valid base64.
     */
    fun digestLink(signatureBase64: String?): String? =
        decodeBase64Strict(signatureBase64)?.let { encodeBase64(sha256(it)) }

    /** Genesis anchor: base64(SHA-256(raw 1952-byte public key)), or null for an invalid key. */
    fun genesisLink(publicKeyBase64: String?): String? =
        decodePublicKey(publicKeyBase64)?.let { encodeBase64(sha256(it)) }
}
