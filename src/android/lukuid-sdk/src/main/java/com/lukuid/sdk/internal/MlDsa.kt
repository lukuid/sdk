// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk.internal

import com.lukuid.sdk.SignatureAlgorithm
import com.lukuid.sdk.SignatureAlgorithms
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey

/**
 * ML-DSA-65 compatibility helpers. Which algorithms exist lives only in [SignatureAlgorithms]
 * (the Signature Algorithm Registry); every function here is a thin wrapper over its ML-DSA-65
 * entry and fails closed on any other key, signature or encoding. New code takes the algorithm
 * declared by the evidence and goes through [SignatureAlgorithms].
 */
internal object MlDsa {
    const val ALG = "ML-DSA-65"
    const val PUBLIC_KEY_BYTES = 1952
    const val SIGNATURE_BYTES = 3309
    const val OID = "2.16.840.1.101.3.4.3.18"

    private val mlDsa65: SignatureAlgorithm
        get() = SignatureAlgorithms.byName(ALG) ?: error("$ALG is not in the signature algorithm registry")

    /** Strict standard base64: canonical padding, no whitespace, no URL alphabet. */
    fun decodeBase64Strict(value: String?): ByteArray? = SignatureAlgorithms.decodeBase64Strict(value)

    fun encodeBase64(bytes: ByteArray): String = SignatureAlgorithms.encodeBase64(bytes)

    /** The raw 1952-byte key, or null when [publicKeyBase64] is not an ML-DSA-65 public key. */
    fun decodePublicKey(publicKeyBase64: String?): ByteArray? = mlDsa65.decodePublicKey(publicKeyBase64)

    /** The raw 3309-byte signature, or null when [signatureBase64] is not an ML-DSA-65 signature. */
    fun decodeSignature(signatureBase64: String?): ByteArray? = mlDsa65.decodeSignature(signatureBase64)

    fun publicKeyFromRaw(raw: ByteArray): PublicKey? = mlDsa65.publicKey(raw)

    /** True when [algorithm] is the ML-DSA-65 OID with absent parameters (RFC 9881). */
    fun isMlDsa65Algorithm(algorithm: AlgorithmIdentifier?): Boolean =
        SignatureAlgorithms.byAlgorithmIdentifier(algorithm)?.name == ALG

    /** The raw 1952-byte key carried by an ML-DSA-65 SubjectPublicKeyInfo, else null. */
    fun rawPublicKey(spki: SubjectPublicKeyInfo?): ByteArray? =
        SignatureAlgorithms.fromSpki(spki)?.takeIf { it.first.name == ALG }?.second

    /** The raw 1952-byte key of an ML-DSA-65 JCA key, else null. */
    fun rawPublicKey(publicKey: PublicKey?): ByteArray? = mlDsa65.rawPublicKey(publicKey)

    /** Verifies a raw ML-DSA-65 signature. Any other key or signature size fails. */
    fun verify(rawPublicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean =
        mlDsa65.verify(rawPublicKey, signature, message)

    /** Verifies with a JCA key, which must itself be an ML-DSA-65 key. */
    fun verify(publicKey: PublicKey, message: ByteArray, signature: ByteArray): Boolean {
        val raw = rawPublicKey(publicKey) ?: return false
        return verify(raw, message, signature)
    }

    fun verifyBase64(publicKeyBase64: String?, message: ByteArray, signatureBase64: String?): Boolean =
        mlDsa65.verifyBase64(publicKeyBase64, message, signatureBase64)

    fun generateKeyPair(): KeyPair = mlDsa65.generateKeyPair()

    fun publicKeyBase64(keyPair: KeyPair): String =
        encodeBase64((keyPair.public as MLDSAPublicKey).publicData)

    /** Signs with an ML-DSA-65 private key; any other key type throws. */
    fun sign(privateKey: PrivateKey, message: ByteArray): ByteArray = mlDsa65.sign(privateKey, message)

    /** dotluku "Signature Digest Link" of a signature of any registry algorithm (see [SignatureAlgorithms.digestLink]). */
    fun digestLink(signatureBase64: String?): String? = SignatureAlgorithms.digestLink(signatureBase64)

    /** Genesis anchor: base64(SHA-256(raw 1952-byte public key)), or null for an invalid key. */
    fun genesisLink(publicKeyBase64: String?): String? = SignatureAlgorithms.genesisLink(publicKeyBase64, ALG)
}
