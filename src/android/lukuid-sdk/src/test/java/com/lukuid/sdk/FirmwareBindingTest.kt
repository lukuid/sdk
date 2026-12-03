// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Path

/**
 * Every device-signed record binds the firmware that signed it (dotluku "Firmware Binding").
 * The committed test-PKI samples are legacy Ed25519 exports and are now rejected
 * (RECORD_ALG_UNSUPPORTED), so the binding rules run against freshly signed ML-DSA-65 records.
 */
class FirmwareBindingTest {
    private val samples = listOf("firmware-bound-environment.luku", "firmware-bound-reader.luku")

    /** Index of `firmware` in each type's canonical string, and whether it lives in `payload`. */
    private val slot = mapOf(
        "scan" to (9 to true),
        "environment" to (7 to true),
        "attachment" to (7 to false),
        "custody" to (7 to false),
        "location" to (6 to false)
    )

    private fun sampleFile(name: String): File {
        var current: Path? = Path.of(System.getProperty("user.dir")).toAbsolutePath()
        while (current != null) {
            val candidate = current.resolve("samples/dotluku/test/1.1.0/$name")
            if (candidate.toFile().exists()) return candidate.toFile()
            current = current.parent
        }
        throw java.io.FileNotFoundException("Missing sample archive $name")
    }

    private val options = LukuVerifyOptions(allowUntrustedRoots = true, skipCertificateTemporalChecks = true, trustProfile = "dev")
    private val attachmentBytes = "firmware-binding".toByteArray()
    private val checksum = java.security.MessageDigest.getInstance("SHA-256").digest(attachmentBytes).joinToString("") { "%02x".format(it) }

    private fun sign(key: TestPki.Key, record: JSONObject): String {
        val canonical = LukuArchive.recomputeSignedCanonicalString(record, record.optJSONObject("payload"), "FW-TEST", key.publicKeyBase64, record.optString("previous_signature"))!!
        val signature = key.sign(canonical)
        record.put("canonical_string", canonical).put("signature", signature).put("alg", "ML-DSA-65")
        return signature
    }

    /** scan, attachment, custody, environment, location: all firmware-bound and ML-DSA-65 signed. */
    private fun build(withFirmware: Boolean = true): ByteArray {
        val key = TestPki.key()
        val pk = key.publicKeyBase64
        fun base(type: String) = JSONObject().put("type", type).put("vendor", "LUKUID").put("device_id", "FW-TEST").put("public_key", pk)
        val scanPayload = JSONObject().put("ctr", 1).put("timestamp_utc", 1000).put("uptime_us", 5).put("profile", "animal").put("protocol", "FDX-B").put("scan_version", "1.0").put("tag_id", "999")
        if (withFirmware) scanPayload.put("firmware", "v1.0.0")
        val scan = base("scan").put("id", "SCAN-1").put("previous_signature", TestPki.genesis(pk)).put("payload", scanPayload)
        val scanLink = TestPki.link(sign(key, scan))
        val attachment = base("attachment").put("id", "ATT-1").put("parent_id", "SCAN-1").put("parent_signature", scanLink).put("timestamp_utc", 1001)
            .put("checksum", checksum).put("mime", "text/plain").put("title", "Note")
        val custody = base("custody").put("id", "CUS-1").put("parent_id", "SCAN-1").put("parent_signature", scanLink).put("timestamp_utc", 1002)
            .put("payload", JSONObject().put("event", "handoff").put("status", "received").put("context_ref", "ref-1"))
        val envPayload = JSONObject().put("ctr", 2).put("timestamp_utc", 1003).put("uptime_us", 6).put("temp_c", 20.0)
        if (withFirmware) envPayload.put("firmware", "v1.0.0")
        val environment = base("environment").put("id", "ENV-1").put("previous_signature", scanLink).put("payload", envPayload)
        val location = base("location").put("parent_id", "SCAN-1").put("parent_signature", scanLink).put("timestamp_utc", 1004).put("lat", 60.1699).put("lng", 24.9384)
        for (record in listOf(attachment, custody, location)) if (withFirmware) record.put("firmware", "v1.0.0")
        for (record in listOf(attachment, custody, environment, location)) sign(key, record)
        val block = LukuArchive.buildBlockFromRecords(0, 1005, null, LukuDeviceIdentity("FW-TEST", pk, "LUKUID"), listOf(scan, attachment, custody, environment, location), null)
        return LukuArchive.exportBlocksWithManifest(listOf(block), mapOf(checksum to attachmentBytes), "firmware binding", linkedMapOf(), TestPki.key().signer()).saveToBytes()
    }

    private val bound by lazy { build() }

    private fun open(): LukuArchive = LukuArchive.open(bound)

    private fun criticalCodes(archive: LukuArchive): List<String> =
        archive.verify(options).filter { it.criticality == Criticality.CRITICAL }.map { it.code }

    private fun holder(record: JSONObject): JSONObject =
        if (slot.getValue(record.getString("type")).second) record.getJSONObject("payload") else record

    private fun setSlot(record: JSONObject, value: String?) {
        val parts = record.getString("canonical_string").split(":").toMutableList()
        val index = slot.getValue(record.getString("type")).first
        if (value == null) parts.removeAt(index) else parts[index] = value
        record.put("canonical_string", parts.joinToString(":"))
    }

    private fun tampered(index: Int, edit: (JSONObject) -> Unit): List<String> {
        val archive = open()
        edit(archive.blocks[0].batch[index])
        return criticalCodes(archive)
    }

    @Test
    fun legacySampleArchivesAreRejected() {
        for (name in samples) {
            val issues = LukuArchive.open(sampleFile(name).readBytes())
                .verify(LukuVerifyOptions(allowUntrustedRoots = false, skipCertificateTemporalChecks = true, trustProfile = "test"))
            assertTrue(name, issues.any { it.code == "RECORD_ALG_UNSUPPORTED" && it.criticality == Criticality.CRITICAL })
        }
    }

    @Test
    fun firmwareBoundSamplesVerify() {
        assertEquals(emptyList<String>(), criticalCodes(open()))
    }

    @Test
    fun everyRecordSignsItsFirmwareInThePrefix() {
        val seen = mutableListOf<String>()
        for (record in open().blocks[0].batch) {
            val type = record.getString("type")
            assertEquals(type, "v1.0.0", holder(record).getString("firmware"))
            assertEquals(type, "v1.0.0", record.getString("canonical_string").split(":")[slot.getValue(type).first])
            seen.add(type)
        }
        assertEquals(listOf("attachment", "custody", "environment", "location", "scan"), seen.sorted())
    }

    @Test
    fun aChangedOrRemovedFirmwareFieldIsACanonicalMismatch() {
        for (index in 0 until 5) {
            var codes = tampered(index) { holder(it).put("firmware", "v9.9.9") }
            assertTrue("[$index] $codes", "RECORD_CANONICAL_MISMATCH" in codes)
            assertFalse("[$index] $codes", "RECORD_SIGNATURE_INVALID" in codes)
            codes = tampered(index) { holder(it).remove("firmware") }
            assertTrue("[$index] removed $codes", "RECORD_CANONICAL_MISMATCH" in codes)
        }
    }

    @Test
    fun aFirmwareChangedInTheSignedStringFailsTheSignature() {
        for (index in 0 until 5) {
            val codes = tampered(index) { holder(it).put("firmware", "v9.9.9"); setSlot(it, "v9.9.9") }
            assertTrue("[$index] $codes", "RECORD_SIGNATURE_INVALID" in codes)
            assertFalse("[$index] $codes", "RECORD_CANONICAL_MISMATCH" in codes)
        }
    }

    @Test
    fun aFirmwareBoundRecordCannotPassAsOneFromBeforeTheRule() {
        for (index in 0 until 5) {
            if (open().blocks[0].batch[index].getString("type") == "scan") continue // scan has always had the slot
            val codes = tampered(index) { holder(it).remove("firmware"); setSlot(it, null) }
            assertTrue("[$index] $codes", "RECORD_SIGNATURE_INVALID" in codes)
            assertFalse("[$index] $codes", "RECORD_CANONICAL_MISMATCH" in codes)
        }
    }

    @Test
    fun recordsFromBeforeFirmwareBindingVerifyWithAWarning() {
        val issues = LukuArchive.open(build(withFirmware = false)).verify(options)
        // scan has always carried the slot (empty here); the others keep the layout without it.
        assertTrue(issues.joinToString { it.code }, issues.none { it.criticality == Criticality.CRITICAL })
        val warned = issues.filter { it.code == "RECORD_FIRMWARE_MISSING" }
        assertTrue(warned.isNotEmpty())
        assertTrue(warned.all { it.criticality == Criticality.WARNING })
        assertTrue(open().verify(options).none { it.code == "RECORD_FIRMWARE_MISSING" })
    }
}
