// SPDX-License-Identifier: Apache-2.0
// ML-DSA-65 hard cut (dotluku "Signature Algorithm Profile"): digest links, genesis by
// equality, the Identity Binding Suffix, DAC/SLAC leaf binding, legacy rejection and the
// ML-DSA-65 manifest.sig — all against a throwaway in-test ML-DSA-65 PKI.
mod common;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use common::*;
use lukuid_sdk::luku::{LukuExportOptions, LukuFile};
use lukuid_sdk::mldsa;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

fn export_and_open(device: &TestDevice, records: Vec<Value>) -> LukuFile {
    let block = LukuFile::build_block_from_records(0, 0, None, &device.identity(), records, Some(&device.common_certs()));
    let path = std::env::temp_dir().join(format!("mldsa-{}-{}.luku", device.device_id, hex::encode(random_seed())));
    LukuFile::export_blocks_with_manifest(&path, vec![block], HashMap::new(), "test".into(), HashMap::new(), &exporter_key(), LukuExportOptions::default()).unwrap();
    let file = LukuFile::open(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    file
}

#[test]
fn valid_mldsa_archive_has_no_critical_issues() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let archive = export_and_open(&device, signed_scan_chain(&device, 3, 1_767_400_000));
    let issues = archive.verify(pki.options());
    assert!(critical_codes(&issues).is_empty(), "{issues:?}");
    assert!(!codes(&issues).contains(&"EXPORTER_KEY_MISSING".to_string()));
    assert_eq!(archive.manifest.extra["exporter_alg"], json!("ML-DSA-65"));
    assert_eq!(BASE64.decode(archive.manifest.extra["exporter_public_key"].as_str().unwrap()).unwrap().len(), 1952);
    assert_eq!(BASE64.decode(archive.manifest_sig.trim()).unwrap().len(), 3309);
}

#[test]
fn digest_link_chain_break_is_detected() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let mut records = signed_scan_chain(&device, 3, 1_767_400_000);
    // The legacy link (the raw previous signature itself) is not the digest link.
    let raw_previous = records[1]["signature"].as_str().unwrap().to_string();
    records[2]["previous_signature"] = json!(raw_previous);
    device.sign_record(&mut records[2]);
    let issues = archive_issues(&pki, &device, records.clone());
    assert!(codes(&issues).contains(&"RECORD_CHAIN_BROKEN".to_string()), "{issues:?}");

    // A well-formed 32-byte link to some other signature is also broken.
    records[2]["previous_signature"] = json!(BASE64.encode(Sha256::digest(b"other")));
    device.sign_record(&mut records[2]);
    let issues = archive_issues(&pki, &device, records);
    assert!(codes(&issues).contains(&"RECORD_CHAIN_BROKEN".to_string()), "{issues:?}");
}

fn archive_issues(pki: &TestPki, device: &TestDevice, records: Vec<Value>) -> Vec<lukuid_sdk::VerificationIssue> {
    export_and_open(device, records).verify(pki.options())
}

#[test]
fn genesis_is_detected_by_equality_not_by_ctr_or_length() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);

    // Genesis with a non-zero ctr and a matching genesis_hash: accepted.
    let mut genesis = animal_scan(&device, "G-1", 9, 1_767_400_000, &device.genesis());
    genesis["payload"]["genesis_hash"] = json!(device.genesis());
    device.sign_record(&mut genesis);
    let issues = archive_issues(&pki, &device, vec![genesis.clone()]);
    assert!(critical_codes(&issues).is_empty(), "{issues:?}");

    // A 32-byte previous_signature that is not the anchor is an ordinary link (history slice),
    // not a failed genesis.
    let mut slice = animal_scan(&device, "S-1", 9, 1_767_400_000, &BASE64.encode([7u8; 32]));
    device.sign_record(&mut slice);
    let issues = archive_issues(&pki, &device, vec![slice]);
    assert!(!codes(&issues).contains(&"GENESIS_HASH_MISMATCH".to_string()), "{issues:?}");

    // genesis_hash that differs from the anchor is rejected.
    let mut bad = animal_scan(&device, "G-2", 9, 1_767_400_000, &device.genesis());
    bad["payload"]["genesis_hash"] = json!(BASE64.encode([1u8; 32]));
    device.sign_record(&mut bad);
    let issues = archive_issues(&pki, &device, vec![bad]);
    assert!(codes(&issues).contains(&"GENESIS_HASH_MISMATCH".to_string()), "{issues:?}");
}

#[test]
fn identity_binding_suffix_tamper_is_detected() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let records = signed_scan_chain(&device, 1, 1_767_400_000);
    let canonical = records[0]["canonical_string"].as_str().unwrap();
    assert!(canonical.ends_with(&format!(":{}:{}:{}", device.dac_serial, device.slac_serial, device.last_sync_utc)), "{canonical}");

    // Changing the bound identity value alone breaks the canonical reconstruction.
    let mut tampered = records.clone();
    tampered[0]["identity"]["last_sync_utc"] = json!(device.last_sync_utc + 1);
    let issues = archive_issues(&pki, &device, tampered);
    assert!(codes(&issues).contains(&"RECORD_CANONICAL_MISMATCH".to_string()), "{issues:?}");

    // Changing it in both the identity and the stored canonical string breaks the signature.
    let mut tampered = records;
    tampered[0]["identity"]["slac_serial"] = json!("51ac0002");
    let new_canonical = tampered[0]["canonical_string"].as_str().unwrap().replace(":51ac0001:", ":51ac0002:");
    tampered[0]["canonical_string"] = json!(new_canonical);
    let issues = archive_issues(&pki, &device, tampered);
    assert!(codes(&issues).contains(&"RECORD_SIGNATURE_INVALID".to_string()), "{issues:?}");
}

#[test]
fn dac_leaf_key_mismatch_fails_attestation() {
    let pki = TestPki::new("dev");
    let mut device = TestDevice::new(&pki);
    let other = mldsa::public_key_bytes(&exporter_key());
    device.dac_der = pki.issue_dac(&other, VENDOR, &[0xa1, 2, 3, 4, 5, 6, 7, 8], NOT_BEFORE, NOT_AFTER);
    let issues = archive_issues(&pki, &device, signed_scan_chain(&device, 1, 1_767_400_000));
    assert!(issues.iter().any(|i| i.code == "ATTESTATION_FAILED" && i.message.contains("leaf public key")), "{issues:?}");
}

#[test]
fn dac_and_slac_serial_mismatch_fail() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let mut record = animal_scan(&device, "R-1", 1, 1_767_400_000, &device.genesis());
    record["identity"]["dac_serial"] = json!("a102030405060708"); // leading 00 dropped
    record["identity"]["slac_serial"] = json!("51ac0009");
    device.sign_record(&mut record);
    let issues = archive_issues(&pki, &device, vec![record]);
    assert!(issues.iter().any(|i| i.code == "ATTESTATION_FAILED" && i.message.contains("serial")), "{issues:?}");
    assert!(issues.iter().any(|i| i.code == "HEARTBEAT_VERIFICATION_FAILED" && i.message.contains("serial")), "{issues:?}");
}

#[test]
fn chain_from_an_untrusted_root_fails() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let mut options = pki.options();
    options.additional_trusted_roots_der = vec![TestPki::new("dev").root_der];
    let issues = export_and_open(&device, signed_scan_chain(&device, 1, 1_767_400_000)).verify(options);
    assert!(codes(&issues).contains(&"ATTESTATION_FAILED".to_string()), "{issues:?}");
    assert!(codes(&issues).contains(&"HEARTBEAT_VERIFICATION_FAILED".to_string()), "{issues:?}");
}

#[test]
fn legacy_ed25519_record_is_rejected() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let ed = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut record = animal_scan(&device, "L-1", 1, 1_767_400_000, "");
    record["alg"] = json!("ED25519");
    record["canonical_string"] = json!("legacy-canonical");
    record["signature"] = json!(BASE64.encode(ed.sign(b"legacy-canonical").as_ref()));
    let mut legacy_device = TestDevice::new(&pki);
    legacy_device.public_key_b64 = BASE64.encode(ed.public_key().as_ref());
    let block = LukuFile::build_block_from_records(0, 0, None, &legacy_device.identity(), vec![record], None);
    let path = std::env::temp_dir().join(format!("legacy-{}.luku", hex::encode(random_seed())));
    LukuFile::export_blocks_with_manifest(&path, vec![block], HashMap::new(), "legacy".into(), HashMap::new(), &exporter_key(), LukuExportOptions::default()).unwrap();
    let archive = LukuFile::open(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let issues = archive.verify(pki.options());
    assert!(codes(&issues).contains(&"RECORD_ALG_UNSUPPORTED".to_string()), "{issues:?}");
    assert!(codes(&issues).contains(&"RECORD_SIGNATURE_INVALID".to_string()), "{issues:?}");
}

#[test]
fn record_with_detached_dac_signature_is_rejected() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let mut records = signed_scan_chain(&device, 1, 1_767_400_000);
    records[0]["identity"]["dac_signature"] = json!(device.sign(b"attestation"));
    let issues = archive_issues(&pki, &device, records);
    assert!(issues.iter().any(|i| i.code == "RECORD_ALG_UNSUPPORTED" && i.message.contains("dac_signature")), "{issues:?}");
}

#[test]
fn manifest_sig_tamper_and_legacy_exporter_alg_are_rejected() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let mut archive = export_and_open(&device, signed_scan_chain(&device, 1, 1_767_400_000));
    let other = exporter_key();
    archive.manifest_sig = mldsa::sign_b64(&other, b"some other manifest");
    let issues = archive.verify(pki.options());
    assert!(codes(&issues).contains(&"MANIFEST_SIGNATURE_INVALID".to_string()), "{issues:?}");

    let mut archive = export_and_open(&device, signed_scan_chain(&device, 1, 1_767_400_000));
    archive.manifest.extra.insert("exporter_alg".into(), json!("ED25519"));
    // verify() checks manifest_raw bytes; rebuild an archive whose raw manifest declares ED25519.
    let block = archive.blocks[0].clone();
    let path = std::env::temp_dir().join(format!("legacy-manifest-{}.luku", hex::encode(random_seed())));
    LukuFile::export_blocks_with_manifest(
        &path,
        vec![block],
        HashMap::new(),
        "legacy".into(),
        HashMap::from([("exporter_alg".to_string(), json!("ED25519"))]),
        &exporter_key(),
        LukuExportOptions::default(),
    )
    .unwrap();
    let legacy = LukuFile::open(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let issues = legacy.verify(pki.options());
    assert!(codes(&issues).contains(&"RECORD_ALG_UNSUPPORTED".to_string()), "{issues:?}");
}

#[test]
fn envelope_verifies_and_rejects_detached_signature_and_key_mismatch() {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let records = signed_scan_chain(&device, 1, 1_767_400_000);
    let envelope = device.envelope(&records[0]);
    let issues = LukuFile::verify_envelope(&envelope, pki.options());
    assert!(critical_codes(&issues).is_empty(), "{issues:?}");

    let mut legacy = envelope.clone();
    legacy["attestation_dac_signature"] = json!(device.sign(b"x"));
    let issues = LukuFile::verify_envelope(&legacy, pki.options());
    assert!(codes(&issues).contains(&"RECORD_ALG_UNSUPPORTED".to_string()), "{issues:?}");

    // Re-key the envelope with a device whose key is not in the DAC/SLAC.
    let stranger = TestDevice::new(&pki);
    let mut rekeyed = envelope;
    rekeyed["device"]["public_key"] = json!(stranger.public_key_b64);
    let canonical = LukuFile::recompute_canonical_string(&rekeyed, &device.device_id, &stranger.public_key_b64).unwrap();
    rekeyed["canonical_string"] = json!(canonical);
    rekeyed["signature"] = json!(stranger.sign(canonical.as_bytes()));
    let issues = LukuFile::verify_envelope(&rekeyed, pki.options());
    assert!(codes(&issues).contains(&"ATTESTATION_FAILED".to_string()), "{issues:?}");
    assert!(codes(&issues).contains(&"HEARTBEAT_VERIFICATION_FAILED".to_string()), "{issues:?}");
    assert!(!codes(&issues).contains(&"RECORD_SIGNATURE_INVALID".to_string()), "{issues:?}");
}

#[test]
fn non_mldsa_certificate_in_chain_is_rejected() {
    let pki = TestPki::new("dev");
    let mut device = TestDevice::new(&pki);
    // The committed legacy dev DAC (ECDSA P-256) in place of the ML-DSA-65 DAC.
    let legacy_dac = std::fs::read(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../samples/attestation/dev/attestation_dac_der.der")).unwrap();
    device.dac_der = legacy_dac;
    let issues = archive_issues(&pki, &device, signed_scan_chain(&device, 1, 1_767_400_000));
    assert!(issues.iter().any(|i| i.code == "ATTESTATION_FAILED" && i.message.contains("only ML-DSA-65")), "{issues:?}");
}
