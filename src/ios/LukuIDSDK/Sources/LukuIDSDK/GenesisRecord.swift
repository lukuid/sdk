// SPDX-License-Identifier: Apache-2.0
import Foundation

/// Genesis record (dotluku spec "Genesis Anchoring"): a native record is the Genesis Record iff its
/// previous_signature equals the base64 SHA-256 of the device's raw public key (any registry algorithm).
/// Every link is the base64 of 32 bytes, so genesis is identified by this equality, never by length.
/// genesis_hash, when present on the Genesis Record, must equal that value. The key survives DAC
/// reissue. The first native record for a device must carry a valid registry-algorithm key; any other
/// previous_signature on it is a floating anchor.
func genesisRecordIssue(previousSignature: String, genesisHash: String, publicKeyBase64: String?, deviceID: String, firstForDevice: Bool = true) -> VerificationIssue? {
    guard let anchor = SignatureAlgorithms.genesisLink(publicKeyBase64) else {
        return firstForDevice
            ? VerificationIssue(code: "GENESIS_HASH_MISMATCH", message: "Genesis record for device \(deviceID) cannot be anchored: device public key missing or invalid.", criticality: .critical)
            : nil
    }
    guard previousSignature == anchor else { return nil }
    if !genesisHash.isEmpty && genesisHash != previousSignature {
        return VerificationIssue(code: "GENESIS_HASH_MISMATCH", message: "Genesis record for device \(deviceID) has genesis_hash that does not match previous_signature.", criticality: .critical)
    }
    return nil
}
