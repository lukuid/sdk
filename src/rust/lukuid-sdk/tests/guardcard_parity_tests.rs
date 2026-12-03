// SPDX-License-Identifier: Apache-2.0
// Envelope DAC/heartbeat binding parity: the detached dac_signature/heartbeat_signature are
// gone; the record signature binds identity.dac_serial/slac_serial/last_sync_utc through the
// Identity Binding Suffix, and the DAC/SLAC leaves must carry the record key and serials.
mod common;

use common::*;
use lukuid_sdk::LukuFile;
use serde_json::Value;

fn envelope_with(edit: impl Fn(&mut Value), resign: bool) -> (TestPki, Value) {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let mut record = animal_scan(&device, "GC-PARITY-1", 1, 1_767_400_000, &device.genesis());
    device.sign_record(&mut record);
    edit(&mut record);
    if resign {
        device.sign_record(&mut record);
    }
    (pki, device.envelope(&record))
}

fn verify(pki: &TestPki, envelope: &Value) -> Vec<lukuid_sdk::VerificationIssue> {
    LukuFile::verify_envelope(envelope, pki.options())
}

#[test]
fn test_missing_bound_dac_serial_fails() {
    // Converted from test_missing_detached_dac_signature_fails.
    let (pki, envelope) = envelope_with(|r| { r["identity"].as_object_mut().unwrap().remove("dac_serial"); }, true);
    let issues = verify(&pki, &envelope);
    assert!(
        issues.iter().any(|issue| issue.code == "ATTESTATION_FAILED" && issue.message.contains("DAC serial")),
        "Expected missing DAC serial failure, got: {:?}",
        issues
    );
}

#[test]
fn test_heartbeat_binding_requires_trusted_heartbeat_timestamp() {
    let (pki, envelope) = envelope_with(|r| { r["identity"].as_object_mut().unwrap().remove("last_sync_utc"); }, true);
    let issues = verify(&pki, &envelope);
    assert!(
        issues.iter().any(|i| i.code == "HEARTBEAT_VERIFICATION_FAILED" && i.message.contains("Missing trusted heartbeat timestamp")),
        "Expected missing trusted heartbeat timestamp failure, got: {:?}",
        issues
    );
}

#[test]
fn test_heartbeat_time_must_match_the_signed_binding() {
    // Converted from test_heartbeat_signature_must_match_heartbeat_payload: last_sync_utc is
    // now covered by the record signature, so changing it breaks the canonical string.
    let (pki, envelope) = envelope_with(|r| { r["identity"]["last_sync_utc"] = Value::from(1_767_300_001_i64); }, false);
    let issues = verify(&pki, &envelope);
    assert!(
        issues.iter().any(|i| i.code == "RECORD_CANONICAL_MISMATCH"),
        "Expected canonical mismatch for an unsigned heartbeat time, got: {:?}",
        issues
    );
}

#[test]
fn test_last_sync_cannot_be_after_record_timestamp() {
    let (pki, envelope) = envelope_with(|r| { r["identity"]["last_sync_utc"] = Value::from(1_767_400_001_i64); }, true); // record is 1767400000
    let issues = verify(&pki, &envelope);
    assert!(
        issues.iter().any(|i| i.code == "LAST_SYNC_AFTER_RECORD"),
        "Expected LAST_SYNC_AFTER_RECORD, got: {:?}",
        issues
    );
}
