// SPDX-License-Identifier: Apache-2.0
mod common;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use common::*;
use lukuid_sdk::attestation::{verify_device_attestation, DeviceAttestationInputs};

fn inputs(key: String, sig: String, chain: Option<String>) -> DeviceAttestationInputs {
    DeviceAttestationInputs {
        id: "test-device".to_string(),
        key,
        attestation_sig: sig,
        ctr: None,
        vendor: None,
        record_id: None,
        certificate_chain: chain,
        created: None,
        attestation_alg: None,
        attestation_payload_version: None,
        trust_profile: "prod".to_string(),
        additional_trusted_roots_der: Vec::new(),
    }
}

#[test]
fn test_pqc_signature_rejection() {
    // 3309 bytes of zeros is an invalid ML-DSA-65 signature
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let sig = BASE64.encode(vec![0u8; 3309]);
    let result = verify_device_attestation(&inputs(device.public_key_b64.clone(), sig.clone(), Some("-----BEGIN CERTIFICATE-----\nMII...".to_string())), None);
    assert!(!result.ok);
    assert!(result.reason.unwrap().contains("Invalid certificate chain"));

    // With a valid ML-DSA-65 chain the all-zero signature still fails.
    let chain = [pem(&device.dac_der), pem(&device.manufacturer_der), pem(&device.intermediate_der)].concat();
    let mut with_chain = inputs(device.public_key_b64.clone(), sig, Some(chain));
    with_chain.trust_profile = "dev".to_string();
    with_chain.additional_trusted_roots_der = vec![pki.root_der.clone()];
    let result = verify_device_attestation(&with_chain, None);
    assert!(!result.ok);
    assert_eq!(result.reason.as_deref(), Some("Attestation verification failed"));
}

#[test]
fn test_ed25519_signature_legacy_rejected() {
    // Converted from test_ed25519_signature_legacy_pass: a 64-byte Ed25519 signature and a
    // 32-byte key are no longer a supported attestation, with or without a chain.
    let sig = BASE64.encode(vec![0u8; 64]);
    let result = verify_device_attestation(&inputs(BASE64.encode([1u8; 32]), sig.clone(), None), None);
    assert!(!result.ok);
    assert!(result.reason.unwrap().contains("ML-DSA-65"));

    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let mut legacy_alg = inputs(device.public_key_b64.clone(), device.sign(format!("test-device:{}", device.public_key_b64).as_bytes()), None);
    legacy_alg.attestation_alg = Some("Ed25519".to_string());
    let result = verify_device_attestation(&legacy_alg, None);
    assert!(!result.ok);
    assert!(result.reason.unwrap().contains("Unsupported attestation algorithm"));
}

#[test]
fn test_mldsa_device_info_attestation_passes_and_binds_the_dac_key() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let chain = [pem(&device.dac_der), pem(&device.manufacturer_der), pem(&device.intermediate_der)].concat();
    let payload = format!("{}:{}:ML-DSA-65", device.device_id, device.public_key_b64);
    let mut ok = inputs(device.public_key_b64.clone(), device.sign(payload.as_bytes()), Some(chain.clone()));
    ok.id = device.device_id.clone();
    ok.vendor = Some(VENDOR.to_string());
    ok.attestation_alg = Some("ML-DSA-65".to_string());
    ok.trust_profile = "dev".to_string();
    ok.additional_trusted_roots_der = vec![pki.root_der.clone()];
    let result = verify_device_attestation(&ok, None);
    assert!(result.ok, "{:?}", result.reason);

    // A different device key signing the same payload is not bound by this DAC.
    let other = TestDevice::new(&pki);
    let payload = format!("{}:{}", device.device_id, other.public_key_b64);
    let mut mismatch = inputs(other.public_key_b64.clone(), other.sign(payload.as_bytes()), Some(chain));
    mismatch.id = device.device_id.clone();
    mismatch.trust_profile = "dev".to_string();
    mismatch.additional_trusted_roots_der = vec![pki.root_der.clone()];
    let result = verify_device_attestation(&mismatch, None);
    assert!(!result.ok);
    assert!(result.reason.unwrap().contains("DAC leaf public key"));
}
