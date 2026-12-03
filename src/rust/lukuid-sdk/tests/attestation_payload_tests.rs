mod common;

use common::*;
use lukuid_sdk::attestation::{
    build_record_attestation_payload, build_record_heartbeat_payload, verify_dac_binding,
    verify_device_attestation, DeviceAttestationInputs, IdentityBindingInputs,
};
use serde_json::Value;
use std::fs;

#[test]
fn builds_record_attestation_payload() {
    assert_eq!(
        build_record_attestation_payload(
            "GC-2005-EU",
            "base64_device_public_key",
            Some(42),
            Some("LUKUID"),
            Some("env-123")
        ),
        "attestation:GC-2005-EU:base64_device_public_key:42:LUKUID:env-123"
    );
}

#[test]
fn builds_record_heartbeat_payload() {
    assert_eq!(
        build_record_heartbeat_payload("GC-2005-EU", 1770800000, Some(42), Some("env-123")),
        "heartbeat:GC-2005-EU:1770800000:42:env-123"
    );
}

#[test]
fn dac_attestation_uses_dac_start_anchor_instead_of_record_time() {
    // Converted from the legacy Ed25519 sample: an ML-DSA-65 DAC that expired long before the
    // record/`created` time still attests, because the chain is validated at the DAC anchor
    // (leaf notBefore + 60 minutes), never at the record time.
    let pki = TestPki::new("dev");
    let mut device = TestDevice::new(&pki);
    device.dac_der = pki.issue_dac(&device.public_key, VENDOR, &[0xa1, 2, 3, 4, 5, 6, 7, 8], NOT_BEFORE, NOT_BEFORE + 2 * 3600);
    let chain = [pem(&device.dac_der), pem(&device.manufacturer_der), pem(&device.intermediate_der)].concat();
    let record_id = "env-123";
    let payload = build_record_attestation_payload(&device.device_id, &device.public_key_b64, Some(42), Some(VENDOR), Some(record_id));

    let result = verify_device_attestation(
        &DeviceAttestationInputs {
            id: device.device_id.clone(),
            key: device.public_key_b64.clone(),
            attestation_sig: device.sign(payload.as_bytes()),
            ctr: Some(42),
            vendor: Some(VENDOR.to_string()),
            record_id: Some(record_id.to_string()),
            certificate_chain: Some(chain.clone()),
            created: Some(4102444800),
            attestation_alg: Some("ML-DSA-65".to_string()),
            attestation_payload_version: None,
            trust_profile: "dev".to_string(),
            additional_trusted_roots_der: vec![pki.root_der.clone()],
        },
        None,
    );
    assert!(result.ok, "unexpected attestation failure: {:?}", result.reason);

    // The same anchor rule applies to the record DAC binding.
    let binding = verify_dac_binding(
        &IdentityBindingInputs {
            public_key: device.public_key_b64.clone(),
            bound_serial: Some(device.dac_serial.clone()),
            vendor: Some(VENDOR.to_string()),
            certificate_chain: chain,
            created: Some(4102444800),
            trust_profile: "dev".to_string(),
            additional_trusted_roots_der: vec![pki.root_der.clone()],
        },
        None,
    );
    assert!(binding.ok, "unexpected DAC binding failure: {:?}", binding.reason);
}

#[test]
fn legacy_ed25519_sample_envelope_attestation_is_rejected() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../samples/envelopes/dev/1.0.0/valid_envelope.json");
    let envelope: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let identity = envelope.get("identity").and_then(Value::as_object).unwrap();
    let device = envelope.get("device").and_then(Value::as_object).unwrap();
    let chain = [
        envelope.get("attestation_dac_der"),
        envelope.get("attestation_manufacturer_der"),
        envelope.get("attestation_intermediate_der"),
    ]
    .iter()
    .filter_map(|value| value.and_then(Value::as_str))
    .map(|der| pem(&base64::Engine::decode(&base64::engine::general_purpose::STANDARD, der).unwrap()))
    .collect::<String>();
    let result = verify_device_attestation(
        &DeviceAttestationInputs {
            id: device.get("device_id").and_then(Value::as_str).unwrap().to_string(),
            key: device.get("public_key").and_then(Value::as_str).unwrap().to_string(),
            attestation_sig: identity.get("dac_signature").and_then(Value::as_str).unwrap().to_string(),
            ctr: envelope.get("payload").and_then(|p| p.get("ctr")).and_then(Value::as_u64),
            vendor: device.get("vendor").and_then(Value::as_str).map(String::from),
            record_id: envelope.get("id").and_then(Value::as_str).map(String::from),
            certificate_chain: Some(chain),
            created: Some(4102444800),
            attestation_alg: None,
            attestation_payload_version: None,
            trust_profile: "dev".to_string(),
            additional_trusted_roots_der: Vec::new(),
        },
        None,
    );
    assert!(!result.ok);
    assert!(result.reason.unwrap().contains("ML-DSA-65"));
}
