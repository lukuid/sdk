// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.io.File
import com.lukuid.sdk.internal.JsonUtils

class EnvelopeTest {

    private fun getValidEnvelopeStr(): String {
        val file = java.io.File("../../../samples/envelopes/dev/1.0.0/valid_envelope.json")
        return file.readText()
    }
    /** A current-format real record envelope under the test PKI (samples/dotluku/test/1.1.0/README.md). */
    private fun getCurrentValidEnvelopeStr(): String =
        java.io.File("../../../samples/envelopes/test/1.1.0/valid_envelope.json").readText()

    /** A freshly signed ML-DSA-65 environment envelope (identity suffix included in its canonical string). */
    private fun mlDsaEnvelope(): JSONObject {
        val device = TestPki.key()
        val envelope = JSONObject()
            .put("type", "environment").put("id", "ENV-MLDSA-1").put("alg", "ML-DSA-65")
            .put("device", JSONObject().put("vendor", "LUKUID").put("device_id", "ENV-MLDSA").put("public_key", device.publicKeyBase64))
            .put("previous_signature", TestPki.genesis(device.publicKeyBase64))
            .put("payload", JSONObject().put("ctr", 3).put("timestamp_utc", 1770823456L).put("uptime_us", 1000L).put("firmware", "v1.0.0").put("temp_c", 21.5))
            .put("identity", JSONObject().put("dac_serial", "01").put("slac_serial", "02").put("last_sync_utc", 1770800000L))
        val canonical = LukuArchive.recomputeSignedCanonicalString(envelope, envelope.getJSONObject("payload"), "ENV-MLDSA", device.publicKeyBase64, envelope.getString("previous_signature"))!!
        return envelope.put("canonical_string", canonical).put("signature", device.sign(canonical))
    }

    private val untrusted = LukuVerifyOptions(allowUntrustedRoots = true, skipCertificateTemporalChecks = true, trustProfile = "dev")

    @Test
    fun testVerifyEnvelopeValid() {
        val issues = LukuFile.verifyEnvelope(mlDsaEnvelope(), untrusted)
        assertEquals("Unexpected issues: ${issues.joinToString { it.code + ":" + it.message }}", emptyList<String>(), issues.map { it.code })
    }

    @Test
    fun testLegacyEd25519SampleEnvelopesAreRejected() {
        for (raw in listOf(getCurrentValidEnvelopeStr(), getValidEnvelopeStr())) {
            val issues = LukuFile.verifyEnvelope(JsonUtils.fromJson(JSONObject(raw)), LukuVerifyOptions(
                allowUntrustedRoots = false,
                skipCertificateTemporalChecks = true,
                trustProfile = "test"
            ))
            assertTrue(issues.joinToString { it.code }, issues.any { it.code == "RECORD_ALG_UNSUPPORTED" && it.criticality == Criticality.CRITICAL })
        }
    }

    @Test
    fun testEnvelopeCarryingDetachedDacSignatureIsRejected() {
        val envelope = mlDsaEnvelope()
        envelope.getJSONObject("identity").put("dac_signature", "AAAA")
        assertTrue(LukuFile.verifyEnvelope(envelope, untrusted).any { it.code == "RECORD_ALG_UNSUPPORTED" })
        val topLevel = mlDsaEnvelope().put("attestation_dac_signature", "AAAA")
        assertTrue(LukuFile.verifyEnvelope(topLevel, untrusted).any { it.code == "RECORD_ALG_UNSUPPORTED" })
    }

    @Test
    fun testVerifyEnvelopeInvalidSignature() {
        val json = mlDsaEnvelope()
        json.put("signature", Base64.getEncoder().encodeToString(ByteArray(3309)))
        val issues = LukuFile.verifyEnvelope(json, untrusted)
        assertTrue(issues.any { it.code == "RECORD_SIGNATURE_INVALID" })
    }

    @Test
    fun testVerifyEnvelopeMissingIdentity() {
        val json = JSONObject(getValidEnvelopeStr())
        json.remove("device")
        json.remove("device_id")
        json.remove("public_key")
        val map = JsonUtils.fromJson(json)

        val issues = LukuFile.verifyEnvelope(map, LukuVerifyOptions(
            allowUntrustedRoots = false,
            skipCertificateTemporalChecks = true,
            trustProfile = "dev"
        ))
        assertTrue(issues.any { it.code == "DEVICE_IDENTITY_MISSING" })
    }

    @Test
    fun testVerifyEnvelopeInvalidDac() {
        val json = JSONObject(getValidEnvelopeStr())
        json.put("attestation_intermediate_der", Base64.getEncoder().encodeToString("bad_cert".toByteArray()))
        val map = JsonUtils.fromJson(json)

        val issues = LukuFile.verifyEnvelope(map, LukuVerifyOptions(
            allowUntrustedRoots = false,
            skipCertificateTemporalChecks = true,
            trustProfile = "dev"
        ))
        assertTrue(issues.any { it.code == "ATTESTATION_FAILED" })
    }

    @Test
    fun testVerifyEnvelopeInvalidCanonicalString() {
        val json = mlDsaEnvelope()
        json.put("canonical_string", "tampered:canonical:string")
        val issues = LukuFile.verifyEnvelope(json, untrusted)
        assertTrue(issues.any { it.code == "RECORD_SIGNATURE_INVALID" })
    }

    @Test
    fun testVerifyEnvelopeTamperedMldsaSignature() {
        val json = JSONObject(getValidEnvelopeStr())
        val derBase64 = json.getString("attestation_intermediate_der")
        val der = Base64.getDecoder().decode(derBase64)
        // Tamper with the last byte of the signature (which is at the end of the DER)
        der[der.size - 1] = (der[der.size - 1].toInt() xor 0xFF).toByte()
        json.put("attestation_intermediate_der", Base64.getEncoder().encodeToString(der))
        val map = JsonUtils.fromJson(json)

        val issues = LukuFile.verifyEnvelope(map, LukuVerifyOptions(
            allowUntrustedRoots = false,
            skipCertificateTemporalChecks = true,
            trustProfile = "dev"
        ))
        assertTrue("Expected ATTESTATION_FAILED due to tampered signature", issues.any { it.code == "ATTESTATION_FAILED" })
    }

    @Test
    fun testVerifyEnvelopeWrongRoot() {
        val json = JSONObject(getValidEnvelopeStr())
        // Remove the intermediate so it tries to verify DAC against roots directly (and fails because it's signed by intermediate)
        json.remove("attestation_intermediate_der")
        val identity = json.optJSONObject("identity")
        if (identity != null) {
            identity.remove("attestation_intermediate_der")
            json.put("identity", identity)
        }
        val map = JsonUtils.fromJson(json)

        val issues = LukuFile.verifyEnvelope(map, LukuVerifyOptions(
            allowUntrustedRoots = false,
            skipCertificateTemporalChecks = true,
            trustProfile = "dev"
        ))
        assertTrue("Expected ATTESTATION_FAILED due to missing/wrong root chain", issues.any { it.code == "ATTESTATION_FAILED" })
    }

    @Test
    fun testVerifyEnvelopeMalformedSpki() {
        val json = JSONObject(getValidEnvelopeStr())
        val derBase64 = json.getString("attestation_intermediate_der")
        val der = Base64.getDecoder().decode(derBase64)
        // Search for a sequence that looks like ML-DSA-65 OID or similar and mess it up
        // Or just mess up the middle of the cert where SPKI usually is
        for (i in 100..200) { der[i] = 0x00 }
        json.put("attestation_intermediate_der", Base64.getEncoder().encodeToString(der))
        val map = JsonUtils.fromJson(json)

        val issues = LukuFile.verifyEnvelope(map, LukuVerifyOptions(
            allowUntrustedRoots = false,
            skipCertificateTemporalChecks = true,
            trustProfile = "dev"
        ))
        assertTrue("Expected ATTESTATION_FAILED or similar due to malformed SPKI", issues.any { it.code == "ATTESTATION_FAILED" })
    }

    @Test
    fun testVerifyEnvelopeMalformedTbs() {
        val json = JSONObject(getValidEnvelopeStr())
        val derBase64 = json.getString("attestation_intermediate_der")
        val der = Base64.getDecoder().decode(derBase64)
        // Mess up the start of the TBS SEQUENCE
        der[4] = 0xFF.toByte()
        der[5] = 0xFF.toByte()
        json.put("attestation_intermediate_der", Base64.getEncoder().encodeToString(der))
        val map = JsonUtils.fromJson(json)

        val issues = LukuFile.verifyEnvelope(map, LukuVerifyOptions(
            allowUntrustedRoots = false,
            skipCertificateTemporalChecks = true,
            trustProfile = "dev"
        ))
        assertTrue("Expected ATTESTATION_FAILED due to malformed TBS", issues.any { it.code == "ATTESTATION_FAILED" })
    }
}
