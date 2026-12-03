// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import com.lukuid.sdk.internal.MlDsa
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Date

/** Test-only ML-DSA-65 keys and a throwaway ML-DSA-65 PKI (never the pinned LukuID root). */
internal object TestPki {
    private val provider = BouncyCastleProvider()

    class Key(val pair: KeyPair) {
        val publicKeyBase64: String = MlDsa.publicKeyBase64(pair)
        val privateKey: PrivateKey get() = pair.private
        val publicKey: PublicKey get() = pair.public
        fun sign(message: String): String = MlDsa.encodeBase64(MlDsa.sign(pair.private, message.toByteArray(StandardCharsets.UTF_8)))
        fun signer(): LukuSigner = LukuSigner(pair.private, publicKeyBase64)
    }

    fun key(): Key = Key(MlDsa.generateKeyPair())

    /** dotluku "Signature Digest Link" of a base64 signature. */
    fun link(signatureBase64: String): String = MlDsa.digestLink(signatureBase64)!!

    /** Genesis anchor for a base64 raw public key. */
    fun genesis(publicKeyBase64: String): String = MlDsa.genesisLink(publicKeyBase64)!!

    private const val DAY_MS = 86_400_000L

    fun certificate(
        subject: String,
        subjectKey: PublicKey,
        issuer: String,
        issuerKey: PrivateKey,
        serial: BigInteger,
        ca: Boolean,
        notBefore: Date = Date(System.currentTimeMillis() - DAY_MS),
        notAfter: Date = Date(System.currentTimeMillis() + 365 * DAY_MS)
    ): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(X500Name(issuer), serial, notBefore, notAfter, X500Name(subject), subjectKey)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        val signer = JcaContentSignerBuilder(MlDsa.ALG).setProvider(provider).build(issuerKey)
        return JcaX509CertificateConverter().setProvider(provider).getCertificate(builder.build(signer))
    }

    fun pem(vararg certificates: X509Certificate): String = certificates.joinToString("") { cert ->
        "-----BEGIN CERTIFICATE-----\n" + Base64.getEncoder().encodeToString(cert.encoded).chunked(64).joinToString("\n") + "\n-----END CERTIFICATE-----\n"
    }

    fun der(certificate: X509Certificate): String = Base64.getEncoder().encodeToString(certificate.encoded)

    /** A throwaway root, a `lukuid-dev` intermediate and a leaf certificate for [device]. */
    class Chain(device: Key, serial: BigInteger, vendor: String = "LUKUID", leafNotBefore: Date? = null, leafNotAfter: Date? = null) {
        val rootKey = key()
        val intermediateKey = key()
        private val caNotBefore = Date(System.currentTimeMillis() - 365 * DAY_MS)
        val root = certificate("CN=Test ML-DSA Root,O=LukuID", rootKey.publicKey, "CN=Test ML-DSA Root,O=LukuID", rootKey.privateKey, BigInteger.ONE, true, caNotBefore)
        val intermediate = certificate("CN=Test Intermediate,OU=lukuid-dev,O=LukuID", intermediateKey.publicKey, "CN=Test ML-DSA Root,O=LukuID", rootKey.privateKey, BigInteger.TWO, true, caNotBefore)
        val leaf = if (leafNotBefore != null && leafNotAfter != null) {
            certificate("CN=Device,O=$vendor", device.publicKey, "CN=Test Intermediate,OU=lukuid-dev,O=LukuID", intermediateKey.privateKey, serial, false, leafNotBefore, leafNotAfter)
        } else {
            certificate("CN=Device,O=$vendor", device.publicKey, "CN=Test Intermediate,OU=lukuid-dev,O=LukuID", intermediateKey.privateKey, serial, false)
        }
        val roots: List<X509Certificate> = listOf(root)
        val pemChain: String = pem(leaf, intermediate)
        val serialHex: String = serial.toByteArray().joinToString("") { "%02x".format(it) }
    }
}
