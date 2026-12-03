// SPDX-License-Identifier: Apache-2.0
mod common;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use common::*;
use lukuid_sdk::{LukuFile, LukuVerifyOptions};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

/// A valid ML-DSA-65 record envelope under a throwaway in-test PKI (dev profile).
fn valid_envelope() -> (TestPki, TestDevice, Value) {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let records = signed_scan_chain(&device, 1, 1_767_400_000);
    let envelope = device.envelope(&records[0]);
    (pki, device, envelope)
}

fn legacy_sample(relative: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../samples/envelopes").join(relative);
    serde_json::from_str(&fs::read_to_string(&path).expect("read sample envelope")).expect("parse sample envelope")
}

#[test]
fn test_verify_envelope_valid() {
    let (pki, _, envelope) = valid_envelope();
    let issues = LukuFile::verify_envelope(&envelope, pki.options());
    assert!(issues.is_empty(), "{:?}", issues);
}

#[test]
fn test_legacy_ed25519_sample_envelopes_are_rejected() {
    // The committed samples are Ed25519 evidence with detached dac/heartbeat signatures.
    for (relative, profile) in [("test/1.1.0/valid_envelope.json", "test"), ("dev/1.0.0/valid_envelope.json", "dev")] {
        let mut options = LukuVerifyOptions::default();
        options.allow_untrusted_roots = false;
        options.skip_certificate_temporal_checks = true;
        options.trust_profile = profile.to_string();
        let issues = LukuFile::verify_envelope(&legacy_sample(relative), options);
        assert!(issues.iter().any(|i| i.code == "RECORD_ALG_UNSUPPORTED"), "{relative}: {:?}", issues);
        assert!(issues.iter().any(|i| i.code == "ATTESTATION_FAILED"), "{relative}: {:?}", issues);
    }
}

#[test]
fn test_verify_envelope_key_mismatch() {
    let (pki, device, mut envelope) = valid_envelope();
    let stranger = TestDevice::new(&pki);

    if let Some(device_obj) = envelope.get_mut("device").and_then(|d| d.as_object_mut()) {
        device_obj.insert("public_key".to_string(), Value::String(stranger.public_key_b64.clone()));
    }
    let canonical = LukuFile::recompute_canonical_string(&envelope, &device.device_id, &stranger.public_key_b64).unwrap();
    envelope["canonical_string"] = Value::String(canonical.clone());
    envelope["signature"] = Value::String(stranger.sign(canonical.as_bytes()));

    let issues = LukuFile::verify_envelope(&envelope, pki.options());
    assert!(
        issues.iter().any(|i| i.code == "ATTESTATION_FAILED"),
        "Expected ATTESTATION_FAILED"
    );
}

#[test]
fn test_verify_envelope_invalid_signature() {
    let (pki, _, mut envelope) = valid_envelope();
    envelope["signature"] = Value::String(BASE64.encode(vec![0u8; 3309]));

    let issues = LukuFile::verify_envelope(&envelope, pki.options());
    assert!(
        issues.iter().any(|i| i.code == "RECORD_SIGNATURE_INVALID"),
        "Expected RECORD_SIGNATURE_INVALID"
    );
}

#[test]
fn test_verify_envelope_missing_identity() {
    let (pki, _, mut envelope) = valid_envelope();
    if let Some(obj) = envelope.as_object_mut() {
        obj.remove("device");
        obj.remove("device_id");
        obj.remove("public_key");
    }

    let issues = LukuFile::verify_envelope(&envelope, pki.options());
    assert!(
        issues.iter().any(|i| i.code == "DEVICE_IDENTITY_MISSING"),
        "Expected DEVICE_IDENTITY_MISSING"
    );
}

#[test]
fn test_verify_envelope_invalid_dac() {
    let (pki, _, mut envelope) = valid_envelope();
    envelope["attestation_intermediate_der"] = Value::String(BASE64.encode(b"bad_cert"));

    let issues = LukuFile::verify_envelope(&envelope, pki.options());
    assert!(
        issues.iter().any(|i| i.code == "ATTESTATION_FAILED"),
        "Expected ATTESTATION_FAILED"
    );
}

#[test]
fn test_verify_envelope_invalid_canonical_string() {
    let (pki, _, mut envelope) = valid_envelope();
    envelope["canonical_string"] = Value::String("tampered:canonical:string".to_string());

    let issues = LukuFile::verify_envelope(&envelope, pki.options());
    assert!(
        issues.iter().any(|i| i.code == "RECORD_SIGNATURE_INVALID"),
        "Expected RECORD_SIGNATURE_INVALID"
    );
}
