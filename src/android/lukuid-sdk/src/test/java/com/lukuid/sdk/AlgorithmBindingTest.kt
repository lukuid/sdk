// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import com.google.protobuf.ByteString
import com.lukuid.sdk.internal.DeviceAttestationInput
import com.lukuid.sdk.internal.verifyDeviceAttestation
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.KeyPair
import java.security.MessageDigest
import java.util.Base64

/**
 * dotluku "Algorithm Binding": every device signature covers its algorithm. A record of version 1.1+
 * signs `alg` right after `public_key`; an earlier (legacy) record does not and is valid only for
 * ML-DSA-65. The same rule binds collector attestations and the device-info proof.
 */
class AlgorithmBindingTest {
    private val options = LukuVerifyOptions(allowUntrustedRoots = true, skipCertificateTemporalChecks = true, trustProfile = "dev")
    private val attachmentBytes = "algorithm-binding".toByteArray()
    private val checksum = sha256(attachmentBytes)

    private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private class Device(val alg: String) {
        val algorithm = SignatureAlgorithms.byName(alg)!!
        val pair: KeyPair = algorithm.generateKeyPair()
        val publicKeyBase64: String = SignatureAlgorithms.encodeBase64(algorithm.rawPublicKey(pair.public)!!)
        val deviceId: String = SignatureAlgorithms.decodeBase64Strict(publicKeyBase64)!!.take(4).joinToString("") { "%02X".format(it) }
        fun sign(message: String): String = SignatureAlgorithms.encodeBase64(algorithm.sign(pair.private, message.toByteArray(StandardCharsets.UTF_8)))
    }

    private val device65 by lazy { Device("ML-DSA-65") }
    private val device87 by lazy { Device("ML-DSA-87") }

    /** Puts `version` (null: absent) and `alg`, then signs the record over its recomputed canonical string. */
    private fun sign(device: Device, record: JSONObject, version: String?): String {
        if (version != null) record.put("version", version)
        record.put("alg", device.alg)
        val canonical = LukuArchive.recomputeSignedCanonicalString(record, record.optJSONObject("payload"), device.deviceId, device.publicKeyBase64, record.optString("previous_signature"))!!
        val signature = device.sign(canonical)
        record.put("canonical_string", canonical).put("signature", signature)
        return signature
    }

    /** scan, environment, biometric, attachment, location, custody: all signed in the [version] form. */
    private fun build(device: Device, version: String?): LukuArchive {
        val pk = device.publicKeyBase64
        fun base(type: String) = JSONObject().put("type", type).put("vendor", "LUKUID").put("device_id", device.deviceId).put("public_key", pk)
            .put("identity", JSONObject().put("dac_serial", "0a").put("slac_serial", "0b").put("last_sync_utc", 900))
        val scan = base("scan").put("id", "SCAN-1").put("previous_signature", SignatureAlgorithms.genesisLink(pk)).put("payload", JSONObject()
            .put("ctr", 1).put("timestamp_utc", 1000).put("uptime_us", 5).put("profile", "animal").put("firmware", "v1.0.0")
            .put("protocol", "FDX-B").put("scan_version", "1.0").put("tag_id", "999").put("genesis_hash", SignatureAlgorithms.genesisLink(pk)))
        val scanLink = SignatureAlgorithms.digestLink(sign(device, scan, version))!!
        val environment = base("environment").put("id", "ENV-1").put("previous_signature", scanLink).put("payload", JSONObject()
            .put("ctr", 2).put("timestamp_utc", 1001).put("uptime_us", 6).put("firmware", "v1.0.0").put("temp_c", 20.0))
        val environmentLink = SignatureAlgorithms.digestLink(sign(device, environment, version))!!
        val biometric = base("biometric").put("id", "BIO-1").put("previous_signature", environmentLink).put("payload", JSONObject()
            .put("ctr", 3).put("timestamp_utc", 1002).put("uptime_us", 7).put("firmware", "v1.0.0").put("modality", "fingerprint").put("match", true).put("confidence", 0.98))
        sign(device, biometric, version)
        val attachment = base("attachment").put("id", "ATT-1").put("parent_id", "SCAN-1").put("parent_signature", scanLink).put("timestamp_utc", 1003)
            .put("firmware", "v1.0.0").put("checksum", checksum).put("mime", "text/plain").put("title", "Note")
        val location = base("location").put("parent_id", "SCAN-1").put("parent_signature", scanLink).put("timestamp_utc", 1004)
            .put("firmware", "v1.0.0").put("lat", 60.1699).put("lng", 24.9384)
        val custody = base("custody").put("id", "CUS-1").put("parent_id", "SCAN-1").put("parent_signature", scanLink).put("timestamp_utc", 1005)
            .put("firmware", "v1.0.0").put("payload", JSONObject().put("event", "handoff").put("status", "received").put("context_ref", "ref-1"))
        for (record in listOf(attachment, location, custody)) sign(device, record, version)
        val block = LukuArchive.buildBlockFromRecords(0, 1006, null, LukuDeviceIdentity(device.deviceId, pk, "LUKUID"),
            listOf(scan, environment, biometric, attachment, location, custody), null)
        val exported = LukuArchive.exportBlocksWithManifest(listOf(block), mapOf(checksum to attachmentBytes), "algorithm binding", linkedMapOf(), LukuSigner.generate())
        return LukuArchive.open(exported.saveToBytes())
    }

    private fun critical(archive: LukuArchive): List<String> = archive.verify(options).filter { it.criticality == Criticality.CRITICAL }.map { it.code }

    private fun reopened(archive: LukuArchive, edit: (List<JSONObject>) -> Unit): LukuArchive {
        val copy = LukuArchive.open(archive.saveToBytes())
        edit(copy.blocks[0].batch)
        return copy
    }

    @Test
    fun newFormRecordsOfEveryTypeVerifyAndSignTheirAlgAfterThePublicKey() {
        for (device in listOf(device65, device87)) {
            for (version in listOf("1.1", "1.1.0", "2.0")) {
                val archive = build(device, version)
                assertEquals("${device.alg} $version", emptyList<String>(), critical(archive))
                val types = mutableListOf<String>()
                for (record in archive.blocks[0].batch) {
                    types += record.getString("type")
                    assertTrue(record.getString("type"), record.getString("canonical_string").contains(":${device.publicKeyBase64}:${device.alg}:${record.getString("type")}:"))
                }
                assertEquals(listOf("attachment", "biometric", "custody", "environment", "location", "scan"), types.sorted())
            }
        }
    }

    @Test
    fun aChangedAlgOnANewFormRecordFails() {
        for ((device, other) in listOf(device65 to "ML-DSA-87", device87 to "ML-DSA-65")) {
            val archive = build(device, "1.1")
            for (index in 0 until 6) {
                val codes = critical(reopened(archive) { it[index].put("alg", other) })
                assertTrue("${device.alg} [$index] $codes", "RECORD_CANONICAL_MISMATCH" in codes)
            }
        }
    }

    @Test
    fun aChangedVersionOnANewFormRecordFails() {
        for (device in listOf(device65, device87)) {
            val archive = build(device, "1.1")
            for (index in 0 until 6) {
                for (change in listOf<(JSONObject) -> Unit>({ it.put("version", "1.0") }, { it.remove("version") }, { it.put("version", 1.1) })) {
                    val codes = critical(reopened(archive) { change(it[index]) })
                    assertTrue("${device.alg} [$index] $codes", "RECORD_CANONICAL_MISMATCH" in codes)
                }
            }
        }
    }

    @Test
    fun legacyRecordsVerifyOnlyAsMlDsa65() {
        for (version in listOf("1.0", "1.0.0", null, "garbage")) {
            assertEquals("$version", emptyList<String>(), critical(build(device65, version)))
            for (record in build(device65, version).blocks[0].batch) {
                assertFalse(record.getString("canonical_string").contains(":${device65.publicKeyBase64}:ML-DSA-65:"))
            }
            val legacy87 = critical(build(device87, version))
            assertTrue("$version $legacy87", "RECORD_ALG_UNSUPPORTED" in legacy87)
            assertFalse("$version $legacy87", "RECORD_SIGNATURE_INVALID" in legacy87)
        }
    }

    @Test
    fun legacyFormSignedButLabelledNewFails() {
        // A legacy-form 87 signature cannot pass by declaring version 1.1: the recomputed string differs.
        val archive = build(device87, "1.0")
        val codes = critical(reopened(archive) { batch -> batch.forEach { it.put("version", "1.1") } })
        assertTrue(codes.toString(), "RECORD_CANONICAL_MISMATCH" in codes)
    }

    @Test
    fun envelopesFollowTheSameRule() {
        val newForm = build(device87, "1.1").blocks[0].batch[0]
        assertTrue(LukuFile.verifyEnvelope(newForm, options).none { it.criticality == Criticality.CRITICAL })
        val legacy = build(device87, "1.0").blocks[0].batch[0]
        assertTrue(LukuFile.verifyEnvelope(legacy, options).any { it.code == "RECORD_ALG_UNSUPPORTED" && it.criticality == Criticality.CRITICAL })
        val legacy65 = build(device65, null).blocks[0].batch[0]
        assertTrue(LukuFile.verifyEnvelope(legacy65, options).none { it.criticality == Criticality.CRITICAL })
    }

    // --- collector attestation -----------------------------------------------------------------

    private fun collectorArchive(device: Device, version: String?, alg: String = device.alg, signedPayloadSuffix: String? = null): LukuArchive {
        val responseBytes = "{\"status\":\"verified\"}".toByteArray()
        val record = JSONObject().put("type", "verification").put("id", "VER-1").put("vendor", "LUKUID")
            .put("response", JSONObject().put("checksum", sha256(responseBytes)).put("size_bytes", responseBytes.size).put("mime", "application/json").put("format", "json"))
            .put("scheme", "test").put("provider", "registry").put("checked_at_utc", 1700).put("status", "verified").put("result_code", "OK")
            .put("subject", JSONObject().put("type", "animal").put("identifier", "999"))
        if (version != null) record.put("version", version)
        val base = listOf(sha256(responseBytes), "test", "registry", "1700", "verified", "OK", "animal", "999", "", "", "", device.deviceId).joinToString(":")
        val signed = base + (signedPayloadSuffix ?: if (LukuArchive.versionBindsAlg(version)) ":$alg" else "")
        val signature = device.sign(signed)
        record.put("collector_attestation", JSONObject().put("device_id", device.deviceId).put("alg", alg).put("signature", signature).put("attested_at_utc", 1701))
            .put("signature", signature).put("alg", alg).put("canonical_string", signed)
        val block = LukuArchive.buildBlockFromRecords(0, 1800, null, LukuDeviceIdentity(device.deviceId, device.publicKeyBase64, "LUKUID"), listOf(record), null)
        val exported = LukuArchive.exportBlocksWithManifest(listOf(block), mapOf(sha256(responseBytes) to responseBytes), "collector", linkedMapOf(), LukuSigner.generate())
        return LukuArchive.open(exported.saveToBytes())
    }

    @Test
    fun collectorAttestationNewFormVerifiesAndEndsWithItsAlg() {
        for (device in listOf(device65, device87)) {
            val archive = collectorArchive(device, "1.1")
            assertEquals(device.alg, emptyList<String>(), critical(archive))
            assertTrue(archive.blocks[0].batch[0].getString("canonical_string").endsWith(":${device.deviceId}:${device.alg}"))
            // The legacy payload (no alg) under a 1.1 record does not verify.
            val unbound = critical(collectorArchive(device, "1.1", signedPayloadSuffix = ""))
            assertTrue("${device.alg} $unbound", "RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID" in unbound)
        }
    }

    @Test
    fun legacyCollectorAttestationIsAcceptedOnlyForMlDsa65() {
        assertEquals(emptyList<String>(), critical(collectorArchive(device65, "1.0")))
        assertEquals(emptyList<String>(), critical(collectorArchive(device65, null)))
        val legacy87 = critical(collectorArchive(device87, "1.0"))
        assertTrue(legacy87.toString(), "RECORD_ALG_UNSUPPORTED" in legacy87)
        // Flipping a new-form record's version to 1.0 breaks it.
        val flipped = reopened(collectorArchive(device65, "1.1")) { it[0].put("version", "1.0") }
        assertTrue("RECORD_CANONICAL_MISMATCH" in critical(flipped))
    }

    // --- device-info proof ---------------------------------------------------------------------

    private fun infoChain(device: Device, serial: Long): Pair<String, List<java.security.cert.X509Certificate>> {
        val chain = TestPki.Chain(TestPki.key(), BigInteger.valueOf(serial))
        val leaf = TestPki.certificate("CN=Device,O=LUKUID", device.pair.public, "CN=Test Intermediate,OU=lukuid-dev,O=LukuID", chain.intermediateKey.privateKey, BigInteger.valueOf(serial + 1), false)
        return TestPki.pem(leaf, chain.intermediate) to chain.roots
    }

    private fun info(device: Device, signed: String, reportedAlg: String?): Boolean {
        val (pem, roots) = infoChain(device, 500)
        val input = DeviceAttestationInput(id = device.deviceId, key = device.publicKeyBase64, attestationSig = device.sign(signed),
            certificateChain = pem, attestationAlg = reportedAlg, trustProfile = "dev")
        return verifyDeviceAttestation(input, null, roots).ok
    }

    @Test
    fun deviceInfoProofBindsTheReportedAlg() {
        for (device in listOf(device65, device87)) {
            val id = device.deviceId
            val key = device.publicKeyBase64
            assertTrue(device.alg, info(device, "$id:$key:${device.alg}", device.alg))
            // A device that reports its alg never passes with the legacy proof, and vice versa.
            assertFalse(device.alg, info(device, "$id:$key", device.alg))
            assertFalse(device.alg, info(device, "$id:$key:${device.alg}", null))
        }
        assertTrue(info(device65, "${device65.deviceId}:${device65.publicKeyBase64}", null))
        assertTrue(info(device65, "${device65.deviceId}:${device65.publicKeyBase64}", ""))
        // Legacy (no alg reported) is ML-DSA-65 only.
        assertFalse(info(device87, "${device87.deviceId}:${device87.publicKeyBase64}", null))
        // A relabelled alg does not verify.
        assertFalse(info(device87, "${device87.deviceId}:${device87.publicKeyBase64}:ML-DSA-87", "ML-DSA-65"))
    }

    // --- capture -------------------------------------------------------------------------------

    private fun captureReply(device: Device, version: String, token: String, bindAlg: Boolean, declaredAlg: String? = device.alg): Map<String, Any?> {
        val algSlot = if (bindAlg) ":${device.alg}" else ""
        val canonical = "${device.deviceId}:${device.publicKeyBase64}$algSlot:scan:R-1:2464:1793769018:12000000:animal:$token:v1.0.0:FDX-B:1.0:999:::prev:::"
        val record = mutableMapOf<String, Any?>("id" to "R-1", "version" to version, "canonical_string" to canonical,
            "signature" to ByteString.copyFrom(Base64.getDecoder().decode(device.sign(canonical))), "payload" to mapOf("nonce" to token))
        if (declaredAlg != null) record["alg"] = declaredAlg
        return mapOf("full_record" to mapOf("scan_record" to record))
    }

    @Test
    fun captureChecksTheAlgBindingAndFindsTheNonceAfterIt() {
        val token = "app-capture-0123456789AB"
        for (device in listOf(device65, device87)) {
            assertEquals(token, Capture.verifyReply(captureReply(device, "1.1", token, bindAlg = true), device.publicKeyBase64, token).nonce)
            expectCapture("RECORD_CANONICAL_MISMATCH") { Capture.verifyReply(captureReply(device, "1.1", token, bindAlg = false), device.publicKeyBase64, token) }
            expectCapture("RECORD_ALG_UNSUPPORTED") { Capture.verifyReply(captureReply(device, "1.1", token, bindAlg = true, declaredAlg = null), device.publicKeyBase64, token) }
        }
        assertEquals(token, Capture.verifyReply(captureReply(device65, "1.0", token, bindAlg = false), device65.publicKeyBase64, token).nonce)
        expectCapture("RECORD_ALG_UNSUPPORTED") { Capture.verifyReply(captureReply(device87, "1.0", token, bindAlg = false), device87.publicKeyBase64, token) }
    }

    private fun expectCapture(code: String, block: () -> Unit) {
        try {
            block()
            fail("expected $code")
        } catch (e: CaptureException) {
            assertEquals(code, e.code)
        }
    }

    // --- shared samples -----------------------------------------------------------

    private fun mixedSample(name: String): File {
        var current: Path? = Path.of(System.getProperty("user.dir")).toAbsolutePath()
        while (current != null) {
            val candidate = current.resolve("samples/dotluku/mixed-alg/$name")
            if (candidate.toFile().exists()) return candidate.toFile()
            current = current.parent
        }
        throw java.io.FileNotFoundException("samples/dotluku/mixed-alg/$name not found")
    }

    @Test
    fun theSharedMixedSampleIsInTheNewFormAndItsLegacy87VariantIsRejected() {
        val expected = JSONObject(mixedSample("expected.json").readText())
        val mixed = LukuArchive.open(mixedSample("mixed-algorithms.luku"))
        val recordVersion = expected.getJSONObject("mixed-algorithms.luku").getString("record_version")
        for (block in mixed.blocks) for (record in block.batch) {
            assertEquals(recordVersion, record.getString("version"))
            assertTrue(record.getString("canonical_string").contains(":${block.device.publicKey}:${record.getString("alg")}:"))
        }

        val root = java.security.cert.CertificateFactory.getInstance("X.509", org.bouncycastle.jce.provider.BouncyCastleProvider())
            .generateCertificate(mixedSample(expected.getString("trusted_root")).inputStream()) as java.security.cert.X509Certificate
        val legacy = LukuArchive.open(mixedSample("mixed-algorithms-legacy-87.luku"))
        val codes = legacy.verify(LukuVerifyOptions(trustProfile = expected.getString("trust_profile"), trustedRoots = listOf(root)))
            .filter { it.criticality == Criticality.CRITICAL }.map { it.code }
        val include = expected.getJSONObject("mixed-algorithms-legacy-87.luku").getJSONArray("critical_codes_include")
        for (index in 0 until include.length()) assertTrue(codes.toString(), include.getString(index) in codes)
    }
}
