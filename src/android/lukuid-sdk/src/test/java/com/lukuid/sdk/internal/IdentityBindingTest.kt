// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk.internal

import com.lukuid.sdk.TestPki
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Date

/**
 * dotluku "Identity Binding Suffix": the DAC and SLAC chains replace the detached signatures. Each
 * chain must be ML-DSA-65, its leaf key must equal the record public_key and its leaf serial must
 * equal the bound identity serial. Uses a throwaway test root; production verification only ever
 * uses the pinned LukuID root.
 */
class IdentityBindingTest {
    private val device = TestPki.key()
    // A leading-00 serial checks the "content octets incl. leading 00" rule.
    private val serial = BigInteger("80ab12", 16)
    private val chain = TestPki.Chain(device, serial)

    @Test
    fun serialHexKeepsTheLeadingZeroOctet() {
        assertEquals("0080ab12", certificateSerialHex(chain.leaf))
        assertEquals(chain.serialHex, certificateSerialHex(chain.leaf))
    }

    @Test
    fun acceptsAMatchingDacAndSlacBinding() {
        val dac = verifyDacBinding(device.publicKeyBase64, chain.serialHex, chain.pemChain, "LUKUID", "dev", null, chain.roots)
        assertTrue(dac.reason, dac.ok)
        val slac = verifySlacBinding(device.publicKeyBase64, chain.serialHex, chain.pemChain, null, "dev", null, chain.roots)
        assertTrue(slac.reason, slac.ok)
    }

    @Test
    fun rejectsADacLeafForAnotherKey() {
        val other = TestPki.key()
        val result = verifyDacBinding(other.publicKeyBase64, chain.serialHex, chain.pemChain, "LUKUID", "dev", null, chain.roots)
        assertFalse(result.ok)
        assertTrue(result.reason!!.contains("does not match the record public_key"))
        val slac = verifySlacBinding(other.publicKeyBase64, chain.serialHex, chain.pemChain, null, "dev", null, chain.roots)
        assertFalse(slac.ok)
    }

    @Test
    fun rejectsADifferentBoundSerial() {
        val result = verifyDacBinding(device.publicKeyBase64, "01", chain.pemChain, "LUKUID", "dev", null, chain.roots)
        assertFalse(result.ok)
        assertTrue(result.reason!!.contains("dac_serial"))
        assertFalse(verifySlacBinding(device.publicKeyBase64, "01", chain.pemChain, null, "dev", null, chain.roots).ok)
        assertFalse(verifyDacBinding(device.publicKeyBase64, "", chain.pemChain, "LUKUID", "dev", null, chain.roots).ok)
    }

    @Test
    fun rejectsAnotherTrustProfileAndTheUnpinnedRoot() {
        val wrongProfile = verifyDacBinding(device.publicKeyBase64, chain.serialHex, chain.pemChain, "LUKUID", "test", null, chain.roots)
        assertFalse(wrongProfile.ok)
        assertTrue(wrongProfile.reason!!.contains("trust profile"))
        // Without the test root the chain does not reach the pinned LukuID root.
        assertFalse(verifyDacBinding(device.publicKeyBase64, chain.serialHex, chain.pemChain, "LUKUID", "dev").ok)
    }

    @Test
    fun rejectsAnEcdsaCertificateInTheChain() {
        val provider = BouncyCastleProvider()
        val ec = KeyPairGenerator.getInstance("EC", provider).apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val builder = JcaX509v3CertificateBuilder(
            X500Name("CN=Test Intermediate,OU=lukuid-dev,O=LukuID"), serial,
            Date(System.currentTimeMillis() - 86_400_000L), Date(System.currentTimeMillis() + 86_400_000L),
            X500Name("CN=Device,O=LUKUID"), ec.public
        )
        val ecLeaf = JcaX509CertificateConverter().setProvider(provider)
            .getCertificate(builder.build(JcaContentSignerBuilder("ML-DSA-65").setProvider(provider).build(chain.intermediateKey.privateKey)))
        val result = validateCertificateChain(TestPki.pem(ecLeaf, chain.intermediate), null, "dev", null, CertificateValidityAnchor.CREATED, chain.roots)
        assertFalse(result.ok)
        assertTrue(result.reason!!.contains("not ML-DSA-65"))
    }

    @Test
    fun infoAttestationVerifiesTheDeviceSignatureWithTheDacKey() {
        val ok = verifyDeviceAttestation(
            DeviceAttestationInput("AB12CD34", device.publicKeyBase64, device.sign("AB12CD34:${device.publicKeyBase64}"), certificateChain = chain.pemChain, trustProfile = "dev"),
            null, chain.roots
        )
        assertTrue(ok.reason, ok.ok)
        val other = TestPki.key()
        val mismatch = verifyDeviceAttestation(
            DeviceAttestationInput("AB12CD34", other.publicKeyBase64, other.sign("AB12CD34:${other.publicKeyBase64}"), certificateChain = chain.pemChain, trustProfile = "dev"),
            null, chain.roots
        )
        assertFalse(mismatch.ok)
        // No root fallback: without a chain the device cannot attest.
        assertFalse(verifyDeviceAttestation(DeviceAttestationInput("AB12CD34", device.publicKeyBase64, device.sign("AB12CD34:${device.publicKeyBase64}"))).ok)
    }
}
