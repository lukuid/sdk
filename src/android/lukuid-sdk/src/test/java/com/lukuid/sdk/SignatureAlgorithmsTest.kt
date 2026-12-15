// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import com.lukuid.sdk.internal.LukuCodec
import com.lukuid.sdk.proto.LukuIDProto
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.Path
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date

/**
 * dotluku "Signature Algorithms": the registry matches the shared samples/algorithms files, every
 * shared vector behaves as expected, and one archive can carry several algorithms (devices,
 * exporter key, seals, certificate levels), each checked with its own declared algorithm.
 */
class SignatureAlgorithmsTest {
    private val provider = BouncyCastleProvider()

    private fun samplesDir(sub: String, marker: String): File {
        var current: Path? = Path.of(System.getProperty("user.dir")).toAbsolutePath()
        while (current != null) {
            val candidate = current.resolve("samples/$sub")
            if (candidate.resolve(marker).toFile().exists()) return candidate.toFile()
            current = current.parent
        }
        throw java.io.FileNotFoundException("samples/$sub not found")
    }

    private val algorithmsDir by lazy { samplesDir("algorithms", "registry.json") }
    private fun json(file: File): JSONObject = JSONObject(file.readText())
    private fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    private fun hex(value: String): ByteArray = ByteArray(value.length / 2) { value.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun critical(issues: List<VerificationIssue>): List<String> = issues.filter { it.criticality == Criticality.CRITICAL }.map { it.code }

    // --- registry and shared vectors ---------------------------------------------------------

    @Test
    fun noTwoRegistryAlgorithmsShareAPublicKeyOrSignatureSize() {
        // Registry rule: sizes keep every unsigned position (seals, legacy records) unambiguous.
        val all = SignatureAlgorithms.all
        assertEquals(all.map { it.publicKeyBytes }, all.map { it.publicKeyBytes }.distinct())
        assertEquals(all.map { it.signatureBytes }, all.map { it.signatureBytes }.distinct())
    }

    @Test
    fun registryMatchesSamplesRegistryJson() {
        val registry = json(File(algorithmsDir, "registry.json"))
        assertEquals(registry.getString("default"), SignatureAlgorithms.DEFAULT_ALG)
        val shared = registry.getJSONArray("algorithms")
        assertEquals(shared.length(), SignatureAlgorithms.all.size)
        for (index in 0 until shared.length()) {
            val entry = shared.getJSONObject(index)
            val alg = SignatureAlgorithms.all[index]
            assertEquals(entry.getString("name"), alg.name)
            assertEquals(entry.getString("oid"), alg.oid)
            assertEquals(entry.getInt("public_key_bytes"), alg.publicKeyBytes)
            assertEquals(entry.getInt("signature_bytes"), alg.signatureBytes)
            assertSame(alg, SignatureAlgorithms.byName(alg.name))
            assertSame(alg, SignatureAlgorithms.byOid(alg.oid))
        }
        assertNull(SignatureAlgorithms.byName("ml-dsa-65"))
        assertNull(SignatureAlgorithms.byName("ML-DSA-44"))
    }

    @Test
    fun everySharedVectorBehavesAsExpected() {
        val vectors = json(File(algorithmsDir, "vectors.json")).getJSONArray("vectors")
        assertTrue(vectors.length() > 0)
        for (index in 0 until vectors.length()) {
            val vector = vectors.getJSONObject(index)
            val name = vector.getString("name")
            val alg = SignatureAlgorithms.byName(vector.getString("alg"))
            val key = vector.getString("public_key")
            val signature = vector.getString("signature")
            val message = vector.getString("message").toByteArray(StandardCharsets.UTF_8)
            val verified = SignatureAlgorithms.verify(vector.getString("alg"), key, message, signature)
            when (vector.getString("expect")) {
                "valid" -> {
                    assertNotNull(name, alg)
                    assertTrue(name, verified)
                    if (vector.has("seed_hex")) {
                        assertEquals(name, key, SignatureAlgorithms.encodeBase64(alg!!.generate(hex(vector.getString("seed_hex"))).publicKey))
                    }
                }
                "invalid" -> {
                    assertTrue(name, alg != null && alg.decodePublicKey(key) != null && alg.decodeSignature(signature) != null)
                    assertFalse(name, verified)
                }
                "malformed" -> {
                    assertNotNull(name, alg)
                    assertTrue(name, alg!!.decodePublicKey(key) == null || alg.decodeSignature(signature) == null)
                    assertFalse(name, verified)
                }
                "unsupported" -> {
                    assertNull(name, alg)
                    assertFalse(name, verified)
                }
                else -> fail("unknown expectation for $name")
            }
        }
    }

    @Test
    fun selfTestKnownAnswersMatchVectorsJson() {
        val shared = json(File(algorithmsDir, "vectors.json")).getJSONArray("known_answers")
        val expected = (0 until shared.length()).associate { index ->
            val entry = shared.getJSONObject(index)
            entry.getString("alg") to SignatureKnownAnswer(
                entry.getString("public_key_sha256"), entry.getString("secret_key_sha256"), entry.getString("deterministic_signature_sha256")
            )
        }
        assertEquals(expected, SignatureAlgorithms.selfTestKnownAnswers)
        for (alg in SignatureAlgorithms.all) {
            val known = SignatureAlgorithms.selfTestKnownAnswers[alg.name]
            assertNotNull("${alg.name} needs a known answer", known)
            val pair = alg.generate(ByteArray(32) { it.toByte() })
            assertEquals(known!!.publicKeySha256, sha256(pair.publicKey))
            assertEquals(known.secretKeySha256, sha256(pair.secretKey))
            assertEquals(known.signatureSha256, sha256(alg.signDeterministic(pair, "LUKUID-KAT-${alg.name}".toByteArray(StandardCharsets.UTF_8))))
        }
    }

    @Test
    fun selfTestCoversEveryRegistryAlgorithm() {
        val results = LukuSdk.selfTest()
        for (alg in SignatureAlgorithms.all) {
            val tag = alg.name.replace("-", "")
            for (suffix in listOf("KEYGEN", "SIGN", "VERIFY", "REJECT-MSG", "REJECT-SIG")) {
                val id = "LUKUID-KAT-$tag-$suffix-01"
                assertTrue(id, results.any { it.alg == alg.name && it.id == id && it.passed })
            }
        }
    }

    @Test
    fun signatureDigestLinksAndGenesisCoverEveryRegistrySize() {
        for (alg in SignatureAlgorithms.all) {
            val pair = alg.generate()
            val signature = SignatureAlgorithms.encodeBase64(alg.sign(pair, "x".toByteArray()))
            assertEquals(44, SignatureAlgorithms.digestLink(signature)!!.length)
            assertNotNull(SignatureAlgorithms.genesisLink(SignatureAlgorithms.encodeBase64(pair.publicKey)))
        }
        assertNull(SignatureAlgorithms.digestLink(SignatureAlgorithms.encodeBase64(ByteArray(64))))
        assertNull(SignatureAlgorithms.genesisLink(SignatureAlgorithms.encodeBase64(ByteArray(32))))
    }

    @Test
    fun exporterSignerCarriesItsKeyAlgorithm() {
        assertEquals(SignatureAlgorithms.DEFAULT_ALG, LukuSigner.generate().alg)
        val signer87 = LukuSigner.generate("ML-DSA-87")
        assertEquals("ML-DSA-87", signer87.alg)
        // Derived from the key when not given.
        assertEquals("ML-DSA-87", LukuSigner(signer87.privateKey, signer87.publicKeyBase64).alg)
        // A label that does not match the key is refused at export.
        try {
            LukuArchive.exportBlocksWithManifest(emptyList(), emptyMap(), "x", linkedMapOf(),
                LukuSigner(signer87.privateKey, signer87.publicKeyBase64, "ML-DSA-65"))
            fail("a mislabelled exporter key must be refused")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun deviceInfoCarriesTheKeyAlgorithm() {
        val messages = mutableListOf<Map<String, Any?>>()
        val codec = LukuCodec(onMessage = { messages += it }, onError = { throw AssertionError("codec error", it) })
        val info = LukuIDProto.DeviceInfoResponse.newBuilder().setId("3DB502BD").setAlg("ML-DSA-87").build()
        val payload = LukuIDProto.CommandResponse.newBuilder()
            .setAction("info").setStatus(LukuIDProto.Status.STATUS_OK).setSuccess(true).setDeviceInfo(info).build().toByteArray()
        codec.feed(frame(payload))
        assertEquals("ML-DSA-87", messages.single()["alg"])
        assertEquals(SignatureAlgorithms.LEGACY_UNDECLARED_DEVICE_ALG, DeviceInfo(transportId = "t", transport = TransportType.BLE, id = "x", key = "", verified = false).alg)
    }

    /** The LukuID wire frame: magic, little-endian length, payload, magic. */
    private fun frame(payload: ByteArray): ByteArray {
        val magic = byteArrayOf(0x4C, 0x55, 0x4B, 0x55, 0x49, 0x44, 0x01, 0x7E)
        val length = payload.size
        val header = byteArrayOf((length and 0xFF).toByte(), ((length ushr 8) and 0xFF).toByte(), ((length ushr 16) and 0xFF).toByte(), ((length ushr 24) and 0xFF).toByte())
        return magic + header + payload + magic
    }

    // --- mixed-algorithm archives ------------------------------------------------------------

    private val dayMs = 86_400_000L

    private fun keyPair(alg: String): KeyPair = SignatureAlgorithms.byName(alg)!!.generateKeyPair()

    private fun certificate(subject: String, subjectKey: PublicKey, issuer: String, issuerKey: PrivateKey, serial: BigInteger, ca: Boolean): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(X500Name(issuer), serial, Date(System.currentTimeMillis() - dayMs),
            Date(System.currentTimeMillis() + 365 * dayMs), X500Name(subject), subjectKey)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        // The certificate's signature algorithm is its issuer key's algorithm.
        val signerAlg = SignatureAlgorithms.ofPrivateKey(issuerKey)!!.name
        val signer = JcaContentSignerBuilder(signerAlg).setProvider(provider).build(issuerKey)
        return JcaX509CertificateConverter().setProvider(provider).getCertificate(builder.build(signer))
    }

    /** Root ML-DSA-65 -> intermediate ML-DSA-87 (OU lukuid-dev) -> authorities ML-DSA-65. */
    private inner class MixedPki {
        val rootKey = keyPair("ML-DSA-65")
        val intermediateKey = keyPair("ML-DSA-87")
        val attestationKey = keyPair("ML-DSA-65")
        val heartbeatKey = keyPair("ML-DSA-65")
        val root = certificate("CN=Test ML-DSA Root,O=LukuID", rootKey.public, "CN=Test ML-DSA Root,O=LukuID", rootKey.private, BigInteger.ONE, true)
        val intermediate = certificate("CN=Test Intermediate,OU=lukuid-dev,O=LukuID", intermediateKey.public, "CN=Test ML-DSA Root,O=LukuID", rootKey.private, BigInteger.TWO, true)
        val attestation = certificate("CN=Test Attestation,O=LukuID", attestationKey.public, "CN=Test Intermediate,OU=lukuid-dev,O=LukuID", intermediateKey.private, BigInteger.valueOf(3), true)
        val heartbeat = certificate("CN=Test Heartbeat,O=LukuID", heartbeatKey.public, "CN=Test Intermediate,OU=lukuid-dev,O=LukuID", intermediateKey.private, BigInteger.valueOf(4), true)
    }

    private inner class MixedDevice(pki: MixedPki, val alg: String, base: Long) {
        val key = keyPair(alg)
        val publicKeyBase64 = SignatureAlgorithms.encodeBase64(SignatureAlgorithms.byName(alg)!!.rawPublicKey(key.public)!!)
        val deviceId = SignatureAlgorithms.decodeBase64Strict(publicKeyBase64)!!.take(4).joinToString("") { "%02X".format(it) }
        private val dac = certificate("CN=Device $deviceId,O=LUKUID", key.public, "CN=Test Attestation,O=LukuID", pki.attestationKey.private, BigInteger.valueOf(base + 1), false)
        private val slac = certificate("CN=Device $deviceId,O=LUKUID", key.public, "CN=Test Heartbeat,O=LukuID", pki.heartbeatKey.private, BigInteger.valueOf(base + 2), false)
        private fun der(certificate: X509Certificate) = SignatureAlgorithms.encodeBase64(certificate.encoded)
        private fun serial(certificate: X509Certificate) = certificate.serialNumber.toByteArray().joinToString("") { "%02x".format(it) }
        val certs = mapOf(
            "dac_der" to der(dac), "attestation_manufacturer_der" to der(pki.attestation), "attestation_intermediate_der" to der(pki.intermediate),
            "slac_der" to der(slac), "heartbeat_der" to der(pki.heartbeat), "heartbeat_intermediate_der" to der(pki.intermediate)
        )

        fun scans(): List<JSONObject> {
            val records = mutableListOf<JSONObject>()
            var previous = SignatureAlgorithms.genesisLink(publicKeyBase64)!!
            for (ctr in 1..2) {
                val payload = JSONObject().put("ctr", ctr).put("timestamp_utc", 1000 + ctr).put("uptime_us", 1000000)
                    .put("profile", "animal").put("firmware", "v1.0.0").put("protocol", "FDX-B").put("scan_version", "1.0").put("tag_id", "99900000000000$ctr")
                if (ctr == 1) payload.put("genesis_hash", previous)
                val record = JSONObject().put("type", "scan").put("vendor", "LUKUID").put("id", "$deviceId-$ctr").put("device_id", deviceId)
                    .put("public_key", publicKeyBase64).put("previous_signature", previous).put("payload", payload)
                    .put("identity", JSONObject().put("dac_serial", serial(dac)).put("slac_serial", serial(slac)).put("last_sync_utc", 900))
                    .put("version", "1.1").put("alg", alg) // Algorithm Binding: version 1.1 records sign their alg.
                val canonical = LukuArchive.recomputeSignedCanonicalString(record, payload, deviceId, publicKeyBase64, previous)!!
                val signature = SignatureAlgorithms.encodeBase64(SignatureAlgorithms.byName(alg)!!.sign(key.private, canonical.toByteArray(StandardCharsets.UTF_8)))
                record.put("alg", alg).put("canonical_string", canonical).put("signature", signature)
                previous = SignatureAlgorithms.digestLink(signature)!!
                records += record
            }
            return records
        }
    }

    private val pki by lazy { MixedPki() }
    private val device65 by lazy { MixedDevice(pki, "ML-DSA-65", 100) }
    private val device87 by lazy { MixedDevice(pki, "ML-DSA-87", 200) }

    private fun options(): LukuVerifyOptions =
        LukuVerifyOptions(skipCertificateTemporalChecks = true, trustProfile = "dev", trustedRoots = listOf(pki.root))

    private fun mixedArchive(exporterAlg: String, devices: List<MixedDevice>): LukuArchive {
        val blocks = devices.mapIndexed { index, device ->
            LukuArchive.buildBlockFromRecords(index, 1010L + index, null, LukuDeviceIdentity(device.deviceId, device.publicKeyBase64, "LUKUID"), device.scans(), device.certs)
        }
        val exported = LukuArchive.exportBlocksWithManifest(blocks, emptyMap(), "mixed algorithms", linkedMapOf(), LukuSigner.generate(exporterAlg))
        return LukuArchive.open(exported.saveToBytes())
    }

    @Test
    fun verifiesAnMlDsa87ExporterWithAnMlDsa65BlockAndAnMlDsa87Block() {
        val archive = mixedArchive("ML-DSA-87", listOf(device65, device87))
        assertEquals(emptyList<String>(), critical(archive.verify(options())))
        assertEquals("ML-DSA-87", archive.manifest.extra["exporter_alg"])
        assertEquals(2592, SignatureAlgorithms.decodeBase64Strict(archive.manifest.extra["exporter_public_key"] as String)!!.size)
        assertEquals(listOf("ML-DSA-65", "ML-DSA-87"), archive.blocks.map { it.batch[0].getString("alg") })
        // Without the test root the chains do not reach the pinned LukuID root.
        assertTrue(critical(archive.verify(options().copy(trustedRoots = emptyList()))).contains("ATTESTATION_FAILED"))
    }

    @Test
    fun rejectsARecordWhoseDeclaredAlgDiffersFromItsKey() {
        val relabelled87 = mixedArchive("ML-DSA-65", listOf(device87))
        relabelled87.blocks[0].batch[0].put("alg", "ML-DSA-65")
        assertTrue(critical(relabelled87.verify(options())).contains("RECORD_ALG_UNSUPPORTED"))

        val relabelled65 = mixedArchive("ML-DSA-65", listOf(device65))
        relabelled65.blocks[0].batch[0].put("alg", "ML-DSA-87")
        assertTrue(critical(relabelled65.verify(options())).contains("RECORD_ALG_UNSUPPORTED"))
    }

    @Test
    fun rejectsAMissingOrUnknownExporterAlg() {
        val missing = mixedArchive("ML-DSA-87", listOf(device65))
        missing.manifest.extra.remove("exporter_alg")
        assertTrue(critical(missing.verify(options())).contains("RECORD_ALG_UNSUPPORTED"))

        val unknown = mixedArchive("ML-DSA-65", listOf(device65))
        unknown.manifest.extra["exporter_alg"] = "ML-DSA-44"
        assertTrue(critical(unknown.verify(options())).contains("RECORD_ALG_UNSUPPORTED"))
    }

    @Test
    fun verifiesSelfSealsOfDifferentAlgorithmsAndRejectsAnUnknownOne() {
        val manifest = "{\"type\":\"LukuArchive\"}".toByteArray(StandardCharsets.UTF_8)
        val manifestHash = sha256(manifest)
        val createdAtUtc = 1_800_000_000L
        val payload = "LUKUID-ARCHIVE-SEAL-V1\nmanifest_hash_alg=SHA-256\nmanifest_hash=$manifestHash\ncreated_at_utc=$createdAtUtc".toByteArray(StandardCharsets.UTF_8)
        fun sealsWith(names: List<String>): String {
            val seals = JSONArray()
            for (name in names) {
                val alg = SignatureAlgorithms.byName(name) ?: SignatureAlgorithms.byName("ML-DSA-65")!!
                val pair = alg.generate()
                seals.put(JSONObject().put("type", "self").put("alg", name).put("created_at_utc", createdAtUtc)
                    .put("public_key", SignatureAlgorithms.encodeBase64(pair.publicKey))
                    .put("signature", SignatureAlgorithms.encodeBase64(alg.sign(pair, payload))))
            }
            return JSONObject().put("version", 1).put("manifest_hash", JSONObject().put("alg", "SHA-256").put("value", manifestHash)).put("seals", seals).toString()
        }
        assertEquals(emptyList<String>(), critical(ArchiveSeals.verify(sealsWith(listOf("ML-DSA-65", "ML-DSA-87")), manifest)))
        assertEquals(emptyList<String>(), critical(ArchiveSeals.verify(sealsWith(listOf("ML-DSA-87")), manifest)))
        assertTrue(critical(ArchiveSeals.verify(sealsWith(listOf("ML-DSA-87", "ML-DSA-44")), manifest)).contains("ARCHIVE_SELF_SEAL_INVALID"))
    }

    // --- shared sample samples/dotluku/mixed-alg ---------------------------------------------

    private val mixedSampleDir by lazy { samplesDir("dotluku/mixed-alg", "expected.json") }
    private val expected by lazy { json(File(mixedSampleDir, "expected.json")) }

    private fun sampleOptions(roots: List<X509Certificate>): LukuVerifyOptions =
        LukuVerifyOptions(trustProfile = expected.getString("trust_profile"), trustedRoots = roots)

    private fun sampleRoot(): X509Certificate {
        val pem = File(mixedSampleDir, expected.getString("trusted_root")).readBytes()
        return CertificateFactory.getInstance("X.509", provider).generateCertificate(ByteArrayInputStream(pem)) as X509Certificate
    }

    @Test
    fun verifiesTheSharedMixedAlgorithmSample() {
        val archive = LukuArchive.open(File(mixedSampleDir, "mixed-algorithms.luku"))
        val want = expected.getJSONObject("mixed-algorithms.luku")
        val wantCodes = want.getJSONArray("critical_codes").let { codes -> (0 until codes.length()).map { codes.getString(it) } }
        assertEquals(wantCodes, critical(archive.verify(sampleOptions(listOf(sampleRoot())))))
        assertEquals(want.getString("exporter_alg"), archive.manifest.extra["exporter_alg"])
        val blocks = want.getJSONArray("blocks")
        assertEquals(blocks.length(), archive.blocks.size)
        for (index in 0 until blocks.length()) {
            val block = blocks.getJSONObject(index)
            val actual = archive.blocks[index]
            assertEquals(block.getString("device_id"), actual.device.deviceId)
            assertEquals(block.getString("alg"), actual.batch[0].getString("alg"))
            assertEquals(block.getInt("public_key_bytes"), SignatureAlgorithms.decodeBase64Strict(actual.device.publicKey)!!.size)
            assertEquals(block.getInt("records"), actual.batch.size)
        }
    }

    @Test
    fun theSharedMixedAlgorithmSampleFailsWithoutItsRoot() {
        val archive = LukuArchive.open(File(mixedSampleDir, "mixed-algorithms.luku"))
        assertTrue(critical(archive.verify(sampleOptions(emptyList()))).contains("ATTESTATION_FAILED"))
    }

    @Test
    fun rejectsTheSharedWrongAlgSample() {
        val archive = LukuArchive.open(File(mixedSampleDir, "mixed-algorithms-wrong-alg.luku"))
        val codes = critical(archive.verify(sampleOptions(listOf(sampleRoot()))))
        val include = expected.getJSONObject("mixed-algorithms-wrong-alg.luku").getJSONArray("critical_codes_include")
        for (index in 0 until include.length()) assertTrue(include.getString(index), codes.contains(include.getString(index)))
    }
}
