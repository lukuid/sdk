// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

// Genesis record rule (ML-DSA-65 profile): a native record is genesis iff its previous_signature
// equals base64(SHA-256(raw 1952-byte public key)); genesis_hash, if present, must match it.
// Genesis is identified by equality, never by length. Independent of the (reissuable) DAC.
class GenesisRecordTest {
    private val random = SecureRandom()
    private fun bytes(n: Int) = ByteArray(n).also { random.nextBytes(it) }
    private fun b64(value: ByteArray) = Base64.getEncoder().encodeToString(value)

    private val publicKey = Base64.getDecoder().decode(TestPki.key().publicKeyBase64)
    private val publicKeyB64 = b64(publicKey)
    private val keyHash = b64(MessageDigest.getInstance("SHA-256").digest(publicKey))

    @Test
    fun acceptsGenesisAnchoredToPublicKeyWithGenesisHash() {
        assertNull(genesisRecordIssue(keyHash, keyHash, publicKeyB64, "LUK-GENESIS"))
    }

    @Test
    fun acceptsGenesisAnchoredToPublicKeyWithoutGenesisHash() {
        assertNull(genesisRecordIssue(keyHash, "", publicKeyB64, "LUK-GENESIS"))
    }

    @Test
    fun rejects32BytePreviousSignatureNotMatchingPublicKey() {
        // Every Signature Digest Link is 32 bytes, so a non-matching 32-byte value is a floating
        // anchor (a chained or sliced record), not a malformed genesis record.
        assertNull(genesisRecordIssue(b64(bytes(32)), "", publicKeyB64, "LUK-GENESIS"))
    }

    @Test
    fun rejectsGenesisWithoutValidPublicKey() {
        val issue = genesisRecordIssue(keyHash, keyHash, b64(bytes(31)), "LUK-GENESIS")
        assertTrue(issue!!.message.contains("public key missing or invalid"))
    }

    @Test
    fun rejectsGenesisHashDifferingFromPreviousSignature() {
        val issue = genesisRecordIssue(keyHash, b64(bytes(32)), publicKeyB64, "LUK-GENESIS")
        assertTrue(issue!!.message.contains("genesis_hash that does not match previous_signature"))
    }

    @Test
    fun sixtyFourBytePreviousSignatureIsNotGenesis() {
        assertNull(genesisRecordIssue(b64(bytes(64)), "genesis_fake", publicKeyB64, "LUK-GENESIS"))
    }

    @Test
    fun legacyEd25519KeyCannotAnchorTheFirstRecord() {
        val legacy = bytes(32)
        val legacyHash = b64(MessageDigest.getInstance("SHA-256").digest(legacy))
        val issue = genesisRecordIssue(legacyHash, legacyHash, b64(legacy), "LUK-GENESIS")
        assertEquals("GENESIS_HASH_MISMATCH", issue?.code)
    }

    @Test
    fun invalidKeyIsOnlyAGenesisFailureOnTheFirstRecord() {
        assertNull(genesisRecordIssue(keyHash, "", b64(bytes(31)), "LUK-GENESIS", firstForDevice = false))
    }
}
