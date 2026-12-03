// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk.internal

import org.junit.Assert.*
import org.junit.Test
import org.json.JSONObject
import java.io.File
import java.util.Base64

class DeviceAttestationTest {

    private fun getValidEnvelope(): JSONObject {
        return JSONObject(File("../../../samples/envelopes/dev/1.0.0/valid_envelope.json").readText())
    }

    private fun pemFromDerBase64(value: String): String {
        return "-----BEGIN CERTIFICATE-----\n" +
            value.chunked(64).joinToString("\n") +
            "\n-----END CERTIFICATE-----\n"
    }

    @Test
    fun `fails when signature is missing`() {
        val input = DeviceAttestationInput(
            id = "u1",
            key = "pk1",
            attestationSig = "",
            attestationAlg = "Ed25519",
            attestationPayloadVersion = 1
        )
        val result = verifyDeviceAttestation(input)
        assertFalse(result.ok)
        assertEquals("attestationSig missing", result.reason)
    }

    @Test
    fun `fails when signature is invalid base64`() {
        val input = DeviceAttestationInput(
            id = "u1",
            key = "pk1",
            attestationSig = "not-base64",
            attestationAlg = "Ed25519",
            attestationPayloadVersion = 1
        )
        val result = verifyDeviceAttestation(input)
        assertFalse(result.ok)
        assertEquals("attestationSig is not valid base64", result.reason)
    }

    @Test
    fun `fails when signature length is wrong`() {
        // "AAAA" is 3 bytes decoded: not a 3309-byte ML-DSA-65 signature
        val input = DeviceAttestationInput(
            id = "u1",
            key = "pk1",
            attestationSig = "AAAA",
            attestationAlg = "ML-DSA-65",
            attestationPayloadVersion = 1
        )
        val result = verifyDeviceAttestation(input)
        assertFalse(result.ok)
        assertEquals("attestationSig is not a 3309-byte ML-DSA-65 signature", result.reason)
    }

    @Test
    fun `rejects a legacy Ed25519 attestation algorithm`() {
        val input = DeviceAttestationInput(
            id = "u1",
            key = "pk1",
            attestationSig = "AAAA",
            attestationAlg = "Ed25519",
            attestationPayloadVersion = 1
        )
        val result = verifyDeviceAttestation(input)
        assertFalse(result.ok)
        assertTrue(result.reason!!.contains("only ML-DSA-65"))
    }

    @Test
    fun `fails when certificate is revoked`() {
        val rm = io.mockk.mockk<RevocationManager>()
        io.mockk.every { rm.hasVerifiedSnapshot() } returns true
        io.mockk.every { rm.isRevoked(any()) } returns true

        val device = com.lukuid.sdk.TestPki.key()
        val chain = com.lukuid.sdk.TestPki.Chain(device, java.math.BigInteger.valueOf(77))
        val input = DeviceAttestationInput(
            id = "u1",
            key = device.publicKeyBase64,
            attestationSig = device.sign("u1:${device.publicKeyBase64}"),
            certificateChain = chain.pemChain,
            trustProfile = "dev"
        )

        val result = verifyDeviceAttestation(input, rm, chain.roots)
        assertFalse(result.ok)
        println("REASON: ${result.reason}"); assertTrue(result.reason?.contains("revoked") == true)
    }

    @Test
    fun `uses DAC start anchor instead of record time for temporal validity`() {
        // An ML-DSA-65 DAC that has since expired still attests at its notBefore + 60 minute anchor.
        val now = System.currentTimeMillis()
        val device = com.lukuid.sdk.TestPki.key()
        val chain = com.lukuid.sdk.TestPki.Chain(device, java.math.BigInteger.valueOf(42), leafNotBefore = java.util.Date(now - 20L * 86_400_000L), leafNotAfter = java.util.Date(now - 10L * 86_400_000L))
        val result = verifyDeviceAttestation(
            DeviceAttestationInput(
                id = "u1",
                key = device.publicKeyBase64,
                attestationSig = device.sign("u1:${device.publicKeyBase64}"),
                certificateChain = chain.pemChain,
                created = 4102444800L,
                trustProfile = "dev"
            ),
            null,
            chain.roots
        )
        assertTrue("unexpected attestation failure: ${result.reason}", result.ok)
    }

    @Test
    fun `rejects the legacy Ed25519 sample DAC attestation`() {
        val envelope = getValidEnvelope()
        val identity = envelope.getJSONObject("identity")
        val device = envelope.getJSONObject("device")
        val chain = listOf(
            envelope.getString("attestation_dac_der"),
            envelope.getString("attestation_manufacturer_der"),
            envelope.getString("attestation_intermediate_der")
        ).joinToString("") { pemFromDerBase64(it) }

        val payload = envelope.getJSONObject("payload")
        val result = verifyDeviceAttestation(
            DeviceAttestationInput(
                id = device.getString("device_id"),
                key = device.getString("public_key"),
                attestationSig = identity.optString("dac_signature", identity.optString("signature", "")),
                vendor = device.optString("vendor", null),
                ctr = if (payload.has("ctr")) payload.getLong("ctr") else null,
                recordId = envelope.optString("id", null),
                certificateChain = chain,
                created = 4102444800L,
                trustProfile = "dev"
            )
        )

        assertFalse("legacy Ed25519 evidence must not attest", result.ok)
    }
}
