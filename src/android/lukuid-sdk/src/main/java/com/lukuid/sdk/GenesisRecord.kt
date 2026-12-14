// SPDX-License-Identifier: Apache-2.0
package com.lukuid.sdk

/**
 * Genesis record (dotluku spec "Genesis Anchoring"): a native record is the Genesis Record iff
 * its previous_signature equals the base64 SHA-256 of the device's raw public key (of any
 * registry signature algorithm). Every link is the base64 of 32 bytes, so genesis is identified by this equality,
 * never by length. genesis_hash, when present on the Genesis Record, must equal that value. The
 * key survives DAC reissue. The first native record for a device in an archive must carry a
 * valid registry-algorithm public key; any other previous_signature on it is a floating anchor.
 */
internal fun genesisRecordIssue(
    previousSignature: String,
    genesisHash: String,
    publicKeyBase64: String?,
    deviceId: String,
    firstForDevice: Boolean = true
): VerificationIssue? {
    val anchor = SignatureAlgorithms.genesisLink(publicKeyBase64)
        ?: return if (firstForDevice) VerificationIssue(
            "GENESIS_HASH_MISMATCH",
            "Genesis record for device $deviceId cannot be anchored: device public key missing or invalid.",
            Criticality.CRITICAL
        ) else null
    if (previousSignature != anchor) {
        return null
    }
    if (genesisHash.isNotEmpty() && genesisHash != previousSignature) {
        return VerificationIssue(
            "GENESIS_HASH_MISMATCH",
            "Genesis record for device $deviceId has genesis_hash that does not match previous_signature.",
            Criticality.CRITICAL
        )
    }
    return null
}
