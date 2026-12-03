// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import com.lukuid.sdk.internal.JsonUtils
import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class LukuIDEnvironmentParityTest {

    private fun getValidEnvelopeStr(): String {
        val file = File("../../../samples/envelopes/dev/1.0.0/valid_envelope.json")
        return file.readText()
    }

    private fun verify(json: JSONObject): List<VerificationIssue> {
        val map = JsonUtils.fromJson(json)
        return LukuFile.verifyEnvelope(map, LukuVerifyOptions(
            allowUntrustedRoots = false,
            skipCertificateTemporalChecks = true,
            trustProfile = "dev"
        ))
    }

    @Test
    fun testMissingDacSerialBindingFails() {
        // ML-DSA-65 profile: the detached dac_signature is gone; a record that binds no DAC serial fails closed.
        val device = TestPki.key()
        val envelope = JSONObject()
            .put("type", "environment").put("id", "ENV-PARITY-1").put("alg", "ML-DSA-65")
            .put("device", JSONObject().put("vendor", "LUKUID").put("device_id", "ENV-PARITY").put("public_key", device.publicKeyBase64))
            .put("previous_signature", TestPki.genesis(device.publicKeyBase64))
            .put("payload", JSONObject().put("ctr", 3).put("timestamp_utc", 1770823456L).put("uptime_us", 1000L).put("firmware", "v1.0.0"))
        val canonical = LukuArchive.recomputeSignedCanonicalString(envelope, envelope.getJSONObject("payload"), "ENV-PARITY", device.publicKeyBase64, envelope.getString("previous_signature"))!!
        envelope.put("canonical_string", canonical).put("signature", device.sign(canonical))

        val issues = verify(envelope)
        val summary = issues.joinToString { "${it.code}:${it.message}" }
        assertTrue(
            "Expected missing DAC binding failure, got $summary",
            issues.any { it.code == "ATTESTATION_FAILED" && it.message.contains("identity.dac_serial") }
        )
        assertTrue(summary, issues.none { it.code == "RECORD_SIGNATURE_INVALID" || it.code == "RECORD_CANONICAL_MISMATCH" })
    }

    @Test
    fun testLegacyHeartbeatSignatureSampleIsRejected() {
        // The committed sample still carries the removed detached heartbeat_signature (Ed25519 era).
        val json = JSONObject(getValidEnvelopeStr())
        val issues = verify(json)
        val summary = issues.joinToString { "${it.code}:${it.message}" }
        assertTrue(summary, issues.any { it.code == "RECORD_ALG_UNSUPPORTED" && it.message.contains("heartbeat_signature") })
    }

    @Test
    fun testLegacySampleWithoutTrustedHeartbeatTimestampFailsClosed() {
        val json = JSONObject(getValidEnvelopeStr())
        json.getJSONObject("identity").remove("last_sync_utc")
        json.remove("last_sync_utc")
        val issues = verify(json)
        val summary = issues.joinToString { "${it.code}:${it.message}" }
        assertTrue(summary, issues.any { it.code == "RECORD_ALG_UNSUPPORTED" })
        assertTrue(summary, issues.any { it.code == "HEARTBEAT_VERIFICATION_FAILED" })
    }

    @Test
    fun testLegacySampleWithLastSyncAfterRecordFailsClosed() {
        val json = JSONObject(getValidEnvelopeStr())
        json.getJSONObject("identity").put("last_sync_utc", 1781119207L)
        val issues = verify(json)
        val summary = issues.joinToString { "${it.code}:${it.message}" }
        assertTrue(summary, issues.any { it.code == "RECORD_ALG_UNSUPPORTED" })
        assertTrue(summary, issues.any { it.criticality == Criticality.CRITICAL && it.code in setOf("HEARTBEAT_VERIFICATION_FAILED", "LAST_SYNC_AFTER_RECORD", "RECORD_CANONICAL_MISMATCH") })
    }
}
