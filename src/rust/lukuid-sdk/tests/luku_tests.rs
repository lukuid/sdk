// SPDX-License-Identifier: Apache-2.0
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
mod common;

use common::{exporter_key, link, TestDevice, TestPki};
use lukuid_sdk::mldsa::{self, SigningKey};
use lukuid_sdk::luku::{
    Criticality, LukuDeviceIdentity, LukuExportOptions, LukuFile, LukuVerifyOptions,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use zip::write::FileOptions;

/// A throwaway ML-DSA-65 test PKI ("dev" profile) and a device enrolled under it. Returns the
/// device signing key and its base64 raw public key alongside, for call sites that sign by hand.
fn generate_test_keypair() -> (TestPki, TestDevice, SigningKey, String) {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let signing_key = device.key.clone();
    let pub_b64 = device.public_key_b64.clone();
    (pki, device, signing_key, pub_b64)
}

/// Base options for tests without real certificates
fn test_options() -> LukuVerifyOptions {
    LukuVerifyOptions {
        allow_untrusted_roots: true,
        skip_certificate_temporal_checks: true,
        trusted_external_fingerprints: Vec::new(),
        trust_profile: "dev".to_string(), // tests probably use dev/test certs
        policy: None,
        require_continuity: false,
        attachments: None,
        revocation_manager: None,
        additional_trusted_roots_der: Vec::new(),
    }
}

/// Current-format real exports under the test PKI (samples/dotluku/test/1.1.0/README.md).
fn current_samples_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../samples/dotluku/test/1.1.0")
        .canonicalize()
        .expect("current samples directory should exist")
}

fn current_sample_options() -> LukuVerifyOptions {
    let mut options = test_options();
    options.trust_profile = "test".to_string();
    options
}

fn samples_dir() -> PathBuf {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("SDK repo root should exist");
    for version in ["1.0.0", "1.0"] {
        let candidate = repo_root
            .join("samples")
            .join("dotluku")
            .join("dev")
            .join(version);
        if candidate.exists() {
            return candidate;
        }
    }
    repo_root
        .join("samples")
        .join("dotluku")
        .join("dev")
        .join("1.0.0")
}

fn external_identity_fixture() -> serde_json::Value {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("SDK repo root should exist");
    let fixture_path = repo_root
        .join("samples")
        .join("external_identity")
        .join("dev")
        .join("self_signed_ed25519.json");
    let bytes = fs::read(fixture_path).expect("external identity fixture should exist");
    serde_json::from_slice(&bytes).expect("fixture JSON should parse")
}

/// Signs `record` (ML-DSA-65) over the canonical string recomputed from its own fields
/// (LUKU.md Field Order rule, Identity Binding Suffix included) and stores both; returns the
/// signature. Chain the next record with `link(&signature)`.
fn sign_in_place(record: &mut Value, device_id: &str, public_key: &str, key: &SigningKey) -> String {
    record["alg"] = json!(mldsa::ALG);
    let canonical = LukuFile::recompute_canonical_string(record, device_id, public_key).expect("known record type");
    let signature = mldsa::sign_b64(key, canonical.as_bytes());
    record["canonical_string"] = json!(canonical);
    record["signature"] = json!(signature.clone());
    signature
}

/// An animal-profile scan record (payload fields only; sign it with `sign_in_place`).
fn animal_scan(device: &TestDevice, id: &str, ctr: u64, timestamp_utc: u64, previous_signature: &str) -> Value {
    json!({
        "type": "scan",
        "vendor": "LUKUID",
        "id": id,
        "previous_signature": previous_signature,
        "identity": device.identity_json_with_certs(),
        "payload": {
            "ctr": ctr,
            "timestamp_utc": timestamp_utc,
            "uptime_us": 1000000,
            "profile": "animal",
            "firmware": "v1.0.0",
            "protocol": "FDX-B",
            "scan_version": "1.0",
            "tag_id": "999000000000001"
        }
    })
}

/// A genesis-anchored chain of three signed scans, exported (DAC/SLAC chains lifted from the
/// records' identity into the block) and reopened.
fn create_valid_export(temp_dir: &std::path::Path, device_id: &str) -> (LukuFile, TestPki) {
    let (pki, device, signing_key, pub_b64) = generate_test_keypair();
    let device_id = device_id.to_string();

    let identity = LukuDeviceIdentity {
        device_id: device_id.clone(),
        public_key: pub_b64.clone(),
        vendor: Some("LUKUID".to_string()),
    };

    let mut records = vec![
        animal_scan(&device, "SCAN-VALID-1", 1, 1767400000, &device.genesis()),
        animal_scan(&device, "SCAN-VALID-2", 2, 1767400005, ""),
        animal_scan(&device, "SCAN-VALID-3", 3, 1767400010, ""),
    ];
    records[0]["payload"]["genesis_hash"] = json!(device.genesis());
    let mut previous = String::new();
    for record in records.iter_mut() {
        if !previous.is_empty() {
            record["previous_signature"] = json!(previous);
        }
        previous = link(&sign_in_place(record, &device_id, &pub_b64, &signing_key));
    }

    let luku_path = temp_dir.join(format!("{}.luku", device_id));
    LukuFile::export_with_identity(
        records,
        &luku_path,
        identity,
        HashMap::new(),
        &exporter_key(),
        LukuExportOptions::default(),
    )
    .unwrap();

    let luku = LukuFile::open(&luku_path).unwrap();
    (luku, pki)
}

// ------------------------------------------------------------------
// Core Logic Validation
// ------------------------------------------------------------------

#[test]
fn test_luku_verify_valid_file() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_valid");
    fs::create_dir_all(&temp_dir).unwrap();
    let (luku, pki) = create_valid_export(&temp_dir, "LUK-VALID");
    assert_eq!(luku.blocks.len(), 1, "a digest-linked chain must stay in one block");

    let strict = luku.verify(pki.options());
    assert!(
        common::critical_codes(&strict).is_empty(),
        "Expected no critical issues under the pinned test PKI, found: {:?}",
        strict
    );

    let issues = luku.verify(test_options());

    let critical_record_issues: Vec<_> = issues
        .into_iter()
        .filter(|i| i.criticality == Criticality::Critical)
        .collect();

    assert!(
        critical_record_issues.is_empty(),
        "Expected no critical issues, found: {:?}",
        critical_record_issues
    );
}

#[test]
fn test_luku_manifest_preserves_temporal_continuity_metadata() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_manifest_extra");
    fs::create_dir_all(&temp_dir).unwrap();
    let (_pki, test_device, signing_key, pub_b64) = generate_test_keypair();
    let device = LukuDeviceIdentity {
        device_id: "LUK-META".to_string(),
        public_key: pub_b64,
        vendor: None,
    };
    let canonical = "manifest-extra-scan";
    let signature = mldsa::sign_b64(&signing_key, canonical.as_bytes());

    let block = LukuFile::build_block_from_records(
        0,
        1000,
        None,
        &device,
        vec![json!({
            "type": "scan",
            "signature": signature,
            "previous_signature": test_device.genesis(),
            "canonical_string": canonical,
            "payload": {
                "ctr": 1,
                "timestamp_utc": 1000,
                "genesis_hash": test_device.genesis()
            }
        })],
        None,
    );

    let mut manifest_extra = HashMap::new();
    manifest_extra.insert(
        "lukuid_block_reasons".to_string(),
        json!([{
            "block_id": 0,
            "code": "archive_start",
            "label": "Block start",
            "detail_code": serde_json::Value::Null,
            "detail_label": serde_json::Value::Null
        }]),
    );

    let path = temp_dir.join("manifest-extra.luku");
    LukuFile::export_blocks_with_manifest(
        &path,
        vec![block],
        HashMap::new(),
        "Manifest extra parity".to_string(),
        manifest_extra,
        &exporter_key(),
        LukuExportOptions {
            policy: Some(lukuid_sdk::luku::LukuPolicy {
                name: "test_policy".to_string(),
                native_continuity_gap_seconds: Some(600),
            }),
            ..Default::default()
        },
    )
    .unwrap();

    let reopened = LukuFile::open(&path).unwrap();
    assert_eq!(reopened.manifest.native_continuity_gap_seconds, Some(600));
    let reasons = reopened
        .manifest
        .extra
        .get("lukuid_block_reasons")
        .and_then(|value| value.as_array())
        .expect("lukuid_block_reasons should be preserved");
    assert_eq!(reasons.len(), 1);
    assert_eq!(
        reasons[0].get("code").and_then(|value| value.as_str()),
        Some("archive_start")
    );
    assert_eq!(
        reasons[0].get("label").and_then(|value| value.as_str()),
        Some("Block start")
    );

    let _ = fs::remove_file(path);
}

#[test]
fn test_luku_export_emits_current_manifest_version() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_version");
    fs::create_dir_all(&temp_dir).unwrap();
    let (luku, _) = create_valid_export(&temp_dir, "LUK-VERSION");
    assert_eq!(luku.manifest.version, "1.0.0");
}

#[test]
fn test_luku_verify_enforces_native_continuity_when_requested() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_continuity");
    fs::create_dir_all(&temp_dir).unwrap();
    let (_pki, test_device, signing_key, pub_b64) = generate_test_keypair();
    let identity = LukuDeviceIdentity {
        device_id: "LUK-CONT".to_string(),
        public_key: pub_b64,
        vendor: None,
    };

    let env1 = "env-1";
    let env1_sig = mldsa::sign_b64(&signing_key, env1.as_bytes());
    let env2 = "env-2";
    let env2_sig = mldsa::sign_b64(&signing_key, env2.as_bytes());

    let path = temp_dir.join("continuity.luku");
    LukuFile::export_with_identity(
        vec![
            json!({
                "type": "environment",
                "signature": env1_sig.clone(),
                "previous_signature": test_device.genesis(),
                "canonical_string": env1,
                "payload": {
                    "ctr": 1,
                    "timestamp_utc": 1000,
                    "genesis_hash": test_device.genesis()
                }
            }),
            json!({
                "type": "environment",
                "signature": env2_sig,
                "previous_signature": link(&env1_sig),
                "canonical_string": env2,
                "payload": {
                    "ctr": 2,
                    "timestamp_utc": 2000,
                    "genesis_hash": test_device.genesis()
                }
            }),
        ],
        &path,
        identity,
        HashMap::new(),
        &exporter_key(),
        LukuExportOptions {
            policy: Some(lukuid_sdk::luku::LukuPolicy {
                name: "environment".to_string(),
                native_continuity_gap_seconds: Some(600),
            }),
            ..Default::default()
        },
    )
    .unwrap();

    let luku = LukuFile::open(&path).unwrap();
    let issues = luku.verify(LukuVerifyOptions {
        allow_untrusted_roots: true,
        skip_certificate_temporal_checks: true,
        trusted_external_fingerprints: Vec::new(),
        trust_profile: "dev".to_string(),
        policy: None,
        require_continuity: true,
        attachments: None,
        revocation_manager: None,
        additional_trusted_roots_der: Vec::new(),
    });
    assert!(issues
        .iter()
        .any(|issue| issue.code == "CONTINUITY_GAP_EXCEEDED"));
}

#[test]
fn test_luku_verify_rejects_untrusted_external_identity_endorsements() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_external_identity");
    fs::create_dir_all(&temp_dir).unwrap();
    let fixture = external_identity_fixture();
    let (_pki, _device, signing_key, pub_b64) = generate_test_keypair();
    let identity = LukuDeviceIdentity {
        device_id: "LUK-EXT".to_string(),
        public_key: pub_b64,
        vendor: None,
    };

    let canonical = "attachment-ext";
    let device_sig = mldsa::sign_b64(&signing_key, canonical.as_bytes());
    let checksum = fixture
        .get("checksum")
        .and_then(|value| value.as_str())
        .unwrap();
    let attachment_bytes = fixture
        .get("attachment_utf8")
        .and_then(|value| value.as_str())
        .unwrap()
        .as_bytes()
        .to_vec();

    let path = temp_dir.join("external-identity.luku");
    let mut attachments = HashMap::new();
    attachments.insert(checksum.to_string(), attachment_bytes);

    LukuFile::export_with_identity(
        vec![json!({
            "type": "attachment",
            "id": "ATT-EXT-1",
            "signature": device_sig,
            "previous_signature": "",
            "canonical_string": canonical,
            "checksum": checksum,
            "external_identity": {
                "endorser_id": fixture.get("endorser_id").and_then(|value| value.as_str()).unwrap(),
                "root_fingerprint": fixture.get("root_fingerprint").and_then(|value| value.as_str()).unwrap(),
                "cert_chain_der": fixture.get("cert_chain_der").cloned().unwrap(),
                "signature": fixture.get("signature").and_then(|value| value.as_str()).unwrap()
            }
        })],
        &path,
        identity,
        attachments,
        &exporter_key(),
        LukuExportOptions::default(),
    )
    .unwrap();

    let luku = LukuFile::open(&path).unwrap();
    let trusted = luku.verify(LukuVerifyOptions {
        allow_untrusted_roots: true,
        skip_certificate_temporal_checks: true,
        trusted_external_fingerprints: vec![fixture
            .get("root_fingerprint")
            .and_then(|value| value.as_str())
            .unwrap()
            .to_string()],
        trust_profile: "dev".to_string(),
        policy: None,
        require_continuity: false,
        attachments: None,
        revocation_manager: None,
        additional_trusted_roots_der: Vec::new(),
    });
    assert!(!trusted
        .iter()
        .any(|issue| issue.code == "EXTERNAL_IDENTITY_VERIFICATION_FAILED"));

    let untrusted = luku.verify(test_options());
    assert!(untrusted
        .iter()
        .any(|issue| issue.code == "EXTERNAL_IDENTITY_VERIFICATION_FAILED"));
}

// ------------------------------------------------------------------
// Cryptographic Guarantees Validation (dotluku/spec.md mapping)
// ------------------------------------------------------------------

#[test]
fn test_crypto_guarantee_record_deletion() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_del");
    fs::create_dir_all(&temp_dir).unwrap();
    let (mut luku, _) = create_valid_export(&temp_dir, "LUK-DEL");

    // Deleting the middle record (index 1) causes the third record's `previous_signature`
    // (which points to record 1) to mismatch the actual previous record in the archive (record 0).
    luku.blocks[0].batch.remove(1);

    let issues = luku.verify(test_options());
    assert!(
        issues.iter().any(|i| i.code == "RECORD_CHAIN_BROKEN"),
        "Failed to detect record deletion in the middle of a chain. Issues: {:?}",
        issues
    );
}

#[test]
fn test_crypto_guarantee_record_injection() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_inj");
    fs::create_dir_all(&temp_dir).unwrap();
    let (mut luku, _) = create_valid_export(&temp_dir, "LUK-INJ");

    // Inject a fake record in the middle
    luku.blocks[0].batch.insert(
        1,
        json!({
            "type": "scan",
            "signature": "fake_sig",
            "previous_signature": "doesnt_matter",
            "payload": { "ctr": 2, "timestamp_utc": 1002 }
        }),
    );

    let issues = luku.verify(test_options());
    assert!(
        issues
            .iter()
            .any(|i| i.code == "RECORD_CHAIN_BROKEN" || i.code == "RECORD_SIGNATURE_INVALID"),
        "Failed to detect injection"
    );
}

#[test]
fn test_crypto_guarantee_clock_winding() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_time");
    fs::create_dir_all(&temp_dir).unwrap();
    let (mut luku, _) = create_valid_export(&temp_dir, "LUK-TIME");

    // Rewind clock
    luku.blocks[0].batch[1]["payload"]["timestamp_utc"] = json!(999);

    let issues = luku.verify(test_options());
    assert!(
        issues.iter().any(|i| i.code == "TIME_REGRESSION"),
        "Failed to detect clock winding (time regression)"
    );
}

#[test]
fn test_crypto_guarantee_replay_counter() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_ctr_reg");
    fs::create_dir_all(&temp_dir).unwrap();
    let (mut luku, _) = create_valid_export(&temp_dir, "LUK-CTR");

    luku.blocks[0].batch[1]["payload"]["ctr"] = json!(1);

    let issues = luku.verify(test_options());
    assert!(
        issues.iter().any(|i| i.code == "COUNTER_REGRESSION"),
        "Failed to detect counter regression"
    );
}

#[test]
fn test_crypto_guarantee_export_tampering() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_exp_tamper");
    fs::create_dir_all(&temp_dir).unwrap();
    let (luku, _) = create_valid_export(&temp_dir, "LUK-EXP");

    // Manually alter blocks.jsonl in the zip
    let altered_path = temp_dir.join("LUK-EXP_altered.luku");
    let file = File::create(&altered_path).unwrap();
    let mut zip = zip::ZipWriter::new(file);
    zip.start_file(
        "mimetype",
        FileOptions::<()>::default().compression_method(zip::CompressionMethod::Stored),
    )
    .unwrap();
    zip.write_all(lukuid_sdk::LUKU_MIMETYPE.as_bytes()).unwrap();

    // Modify blocks hash content to be invalid but still valid JSON structure
    let mut altered_block = luku.blocks[0].clone();
    altered_block.block_id = 999; // Tampered

    zip.start_file("blocks.jsonl", FileOptions::<()>::default())
        .unwrap();
    zip.write_all(serde_json::to_string(&altered_block).unwrap().as_bytes())
        .unwrap();
    zip.write_all(b"\n").unwrap();

    zip.start_file("manifest.json", FileOptions::<()>::default())
        .unwrap();
    zip.write_all(serde_json::to_string(&luku.manifest).unwrap().as_bytes())
        .unwrap();

    zip.start_file("manifest.sig", FileOptions::<()>::default())
        .unwrap();
    zip.write_all(b"placeholder_signature").unwrap();

    zip.finish().unwrap();

    let altered_luku = LukuFile::open(&altered_path).unwrap();
    let issues = altered_luku.verify(test_options());

    assert!(
        issues.iter().any(|i| i.code == "BLOCKS_HASH_MISMATCH"),
        "Failed to detect export zip tampering"
    );
}

#[test]
fn test_crypto_guarantee_large_file_tamper() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_att_corr");
    fs::create_dir_all(&temp_dir).unwrap();
    let (mut luku, _) = create_valid_export(&temp_dir, "LUK-ATT2");

    let hash = luku.add_attachment(b"valid_data".to_vec());

    luku.blocks[0].batch.push(json!({
        "type": "attachment",
        "checksum": hash,
        "payload": { "ctr": 3 }
    }));

    luku.attachments
        .insert(hash.clone(), b"tampered_data".to_vec());

    let issues = luku.verify(test_options());
    assert!(
        issues.iter().any(|i| i.code == "ATTACHMENT_CORRUPT"),
        "Failed to detect corrupt attachment"
    );
}

#[test]
fn test_luku_verify_attested_attachment_does_not_advance_device_chain() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_attested_attachment");
    fs::create_dir_all(&temp_dir).unwrap();

    let (_pki, test_device, signing_key, pub_b64) = generate_test_keypair();
    let device_id = "LUK-ATTEST";
    let attachment_bytes = b"desktop-added-attachment".to_vec();
    let attachment_hash = format!("{:x}", Sha256::digest(&attachment_bytes));

    let device = LukuDeviceIdentity {
        device_id: device_id.to_string(),
        public_key: pub_b64.clone(),
        vendor: None,
    };

    let mut scan = animal_scan(&test_device, "SCAN-ATTEST-1", 1, 1767400000, &test_device.genesis());
    let scan_sig = link(&sign_in_place(&mut scan, device_id, &pub_b64, &signing_key));
    let mut attachment = json!({
        "type": "attachment",
        "vendor": "LUKUID",
        "id": "ATT-ATTEST-1",
        "parent_record_id": "SCAN-ATTEST-1",
        "parent_id": "SCAN-ATTEST-1",
        "device_id": device_id,
        "public_key": pub_b64.clone(),
        "parent_signature": scan_sig.clone(),
        "timestamp_utc": 1767400001,
        "checksum": attachment_hash,
        "mime": "text/plain",
        "title": "Desktop Note"
    });
    sign_in_place(&mut attachment, device_id, &pub_b64, &signing_key);
    let mut environment = json!({
        "type": "environment",
        "vendor": "LUKUID",
        "id": "ENV-ATTEST-1",
        "device_id": device_id,
        "public_key": pub_b64.clone(),
        "previous_signature": scan_sig,
        "payload": {
            "ctr": 2,
            "timestamp_utc": 1767400002
        }
    });
    sign_in_place(&mut environment, device_id, &pub_b64, &signing_key);
    let records = vec![scan, attachment, environment];

    let path = temp_dir.join("attested_attachment.luku");
    let block = LukuFile::build_block_from_records(0, 1767400003, None, &device, records, None);
    LukuFile::export_blocks_with_manifest(
        &path,
        vec![block],
        HashMap::from([(attachment_hash.clone(), attachment_bytes)]),
        "Attested attachment export".to_string(),
        HashMap::new(),
        &exporter_key(),
        LukuExportOptions::default(),
    )
    .unwrap();

    let luku = LukuFile::open(&path).unwrap();
    let issues = luku.verify(test_options());
    let criticals: Vec<_> = issues
        .iter()
        .filter(|issue| issue.criticality == Criticality::Critical)
        .collect();

    assert!(
        criticals.is_empty(),
        "Attested attachment export should remain openable: {:?}",
        criticals
    );
    assert!(
        issues
            .iter()
            .all(|issue| issue.code != "RECORD_CHAIN_BROKEN"),
        "Attested aux records must not advance device continuity state."
    );
}

#[test]
fn test_luku_verify_attested_custody_does_not_advance_device_chain() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_attested_custody");
    fs::create_dir_all(&temp_dir).unwrap();

    let (_pki, test_device, signing_key, pub_b64) = generate_test_keypair();
    let device_id = "LUK-CUSTODY";

    let device = LukuDeviceIdentity {
        device_id: device_id.to_string(),
        public_key: pub_b64.clone(),
        vendor: None,
    };

    let mut scan = animal_scan(&test_device, "SCAN-CUSTODY-1", 1, 1767400000, &test_device.genesis());
    let scan_sig = link(&sign_in_place(&mut scan, device_id, &pub_b64, &signing_key));
    let mut custody = json!({
        "type": "custody",
        "vendor": "LUKUID",
        "id": "CUSTODY-1",
        "parent_record_id": "SCAN-CUSTODY-1",
        "parent_id": "SCAN-CUSTODY-1",
        "device_id": device_id,
        "public_key": pub_b64.clone(),
        "parent_signature": scan_sig.clone(),
        "timestamp_utc": 1767400001,
        "payload": {
            "event": "handoff",
            "status": "received",
            "context_ref": "shipment-123"
        }
    });
    sign_in_place(&mut custody, device_id, &pub_b64, &signing_key);
    let mut environment = json!({
        "type": "environment",
        "vendor": "LUKUID",
        "id": "ENV-CUSTODY-1",
        "device_id": device_id,
        "public_key": pub_b64.clone(),
        "previous_signature": scan_sig,
        "payload": {
            "ctr": 2,
            "timestamp_utc": 1767400002
        }
    });
    sign_in_place(&mut environment, device_id, &pub_b64, &signing_key);
    let records = vec![scan, custody, environment];

    let path = temp_dir.join("attested_custody.luku");
    let block = LukuFile::build_block_from_records(0, 1767400003, None, &device, records, None);
    LukuFile::export_blocks_with_manifest(
        &path,
        vec![block],
        HashMap::new(),
        "Attested custody export".to_string(),
        HashMap::new(),
        &exporter_key(),
        LukuExportOptions::default(),
    )
    .unwrap();

    let luku = LukuFile::open(&path).unwrap();
    let issues = luku.verify(test_options());
    let criticals: Vec<_> = issues
        .iter()
        .filter(|issue| issue.criticality == Criticality::Critical)
        .collect();

    assert!(
        criticals.is_empty(),
        "Attested custody export should remain openable: {:?}",
        criticals
    );
    assert!(
        issues
            .iter()
            .all(|issue| issue.code != "RECORD_CHAIN_BROKEN"),
        "Attested custody records must not advance device continuity state."
    );
}

// ------------------------------------------------------------------
// Attestation Verification Failure Path
// ------------------------------------------------------------------

#[test]
fn test_luku_verify_attestation_failure_when_strict() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_strict_att");
    fs::create_dir_all(&temp_dir).unwrap();
    let (mut luku, pki) = create_valid_export(&temp_dir, "LUK-STRICT");
    // Strict checking with the test PKI root pinned: the untouched export attests.
    assert!(!luku.verify(pki.options()).iter().any(|i| i.code == "ATTESTATION_FAILED"));

    // Inject fake DER chain (block-level and the record-level copies in identity)
    luku.blocks[0].attestation_dac_der = Some(BASE64.encode(b"fake_der_data"));
    for record in luku.blocks[0].batch.iter_mut() {
        record["identity"]["dac_der"] = json!(BASE64.encode(b"fake_der_data"));
    }

    let strict_options = pki.options(); // strict checking (allow_untrusted_roots = false)

    let issues = luku.verify(strict_options);

    assert!(
        issues
            .iter()
            .any(|i| i.code == "ATTESTATION_FAILED" || i.code == "ATTESTATION_CHAIN_MISSING"),
        "Failed to enforce strict attestation check on untrusted/fake roots."
    );
}

// ------------------------------------------------------------------
// Fuzz Testing (Structural Failures)
// ------------------------------------------------------------------

#[test]
fn test_luku_fuzz_bad_zip() {
    let temp_dir = std::env::temp_dir().join("lukuid_tests_fuzz");
    fs::create_dir_all(&temp_dir).unwrap();

    // 1. Not a zip file
    let bad_zip_path = temp_dir.join("not_a_zip.luku");
    let mut file = File::create(&bad_zip_path).unwrap();
    file.write_all(b"just random garbage bytes").unwrap();

    let res = LukuFile::open(&bad_zip_path);
    assert!(res.is_err(), "Should fail on non-zip file");

    // 2. Valid zip, wrong mimetype
    let wrong_mime_path = temp_dir.join("wrong_mime.luku");
    let file = File::create(&wrong_mime_path).unwrap();
    let mut zip = zip::ZipWriter::new(file);
    zip.start_file("mimetype", FileOptions::<()>::default())
        .unwrap();
    zip.write_all(b"application/pdf").unwrap();
    zip.finish().unwrap();

    let res2 = LukuFile::open(&wrong_mime_path);
    assert!(res2.is_err());
    assert!(res2.unwrap_err().contains("Invalid mimetype"));

    // 3. Valid zip, missing manifest
    let no_manifest_path = temp_dir.join("no_manifest.luku");
    let file = File::create(&no_manifest_path).unwrap();
    let mut zip = zip::ZipWriter::new(file);
    zip.start_file(
        "mimetype",
        FileOptions::<()>::default().compression_method(zip::CompressionMethod::Stored),
    )
    .unwrap();
    zip.write_all(lukuid_sdk::LUKU_MIMETYPE.as_bytes()).unwrap();
    zip.finish().unwrap();

    let res3 = LukuFile::open(&no_manifest_path);
    assert!(res3.is_err());
    assert!(res3.unwrap_err().contains("manifest.json missing"));
}

// ------------------------------------------------------------------
// INSTRUCTIONS FOR FUTURE FIXTURE TESTING
// ------------------------------------------------------------------

#[test]
#[ignore = "Awaiting real .luku fixtures"]
fn test_fixtures_valid_files() {
    let fixture_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("valid_files");

    if fixture_dir.exists() {
        for entry in fs::read_dir(fixture_dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("luku") {
                let luku =
                    LukuFile::open(&path).expect(&format!("Failed to open fixture {:?}", path));
                let issues = luku.verify(LukuVerifyOptions {
                    allow_untrusted_roots: false,
                    skip_certificate_temporal_checks: false,
                    trusted_external_fingerprints: Vec::new(),
                    trust_profile: "dev".to_string(),
                    policy: None,
                    require_continuity: false,
                    attachments: None,
                    revocation_manager: None,
                    additional_trusted_roots_der: Vec::new(),
                });

                let criticals: Vec<_> = issues
                    .iter()
                    .filter(|i| i.criticality == Criticality::Critical)
                    .collect();
                assert!(
                    criticals.is_empty(),
                    "Fixture {:?} failed verification: {:?}",
                    path,
                    criticals
                );
            }
        }
    }
}

/// Two-block ML-DSA-65 export: a digest-linked chain of four scans split two per block, so
/// the first record of block 1 is a floating anchor for that block.
fn two_block_export(temp_dir: &std::path::Path, name: &str) -> (LukuFile, TestPki) {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let records = common::signed_scan_chain(&device, 4, 1_767_400_000);
    let block0 = LukuFile::build_block_from_records(0, 0, None, &device.identity(), records[..2].to_vec(), Some(&device.common_certs()));
    let block1 = LukuFile::build_block_from_records(1, 0, None, &device.identity(), records[2..].to_vec(), Some(&device.common_certs()));
    let path = temp_dir.join(format!("{name}.luku"));
    LukuFile::export_blocks_with_manifest(&path, vec![block0, block1], HashMap::new(), "two blocks".into(), HashMap::new(), &exporter_key(), LukuExportOptions::default()).unwrap();
    let luku = LukuFile::open(&path).unwrap();
    let _ = fs::remove_file(&path);
    (luku, pki)
}

#[test]
fn test_real_sample_in_memory_mutations() {
    // The committed sample is legacy Ed25519 evidence: rejected under the ML-DSA-65 hard cut.
    let sample_path = current_samples_dir().join("first-passable-verification-sample.luku");
    let sample = LukuFile::open(&sample_path).expect("Failed to open sample .luku file");
    let sample_issues = sample.verify(current_sample_options());
    assert!(
        sample_issues.iter().any(|i| i.code == "RECORD_ALG_UNSUPPORTED"),
        "Legacy Ed25519 sample must be rejected: {:?}",
        sample_issues
    );

    // The mutation checks now run on an ML-DSA-65 export under the pinned test PKI.
    let temp_dir = std::env::temp_dir().join("lukuid_tests_mutations");
    fs::create_dir_all(&temp_dir).unwrap();
    let (original_luku, pki) = two_block_export(&temp_dir, "mutations");
    let fresh = || two_block_reopen(&original_luku);

    // 1. Verify the untouched file is valid
    let options = pki.options();
    let original_issues = original_luku.verify(options.clone());

    let criticals: Vec<_> = original_issues
        .iter()
        .filter(|i| i.criticality == Criticality::Critical)
        .collect();
    assert!(
        criticals.is_empty(),
        "Original export has critical issues: {:?}",
        criticals
    );

    // 2. Mutate a record's signature to be invalid format (corrupt base64)
    let mut mutated_luku = fresh();
    let first_block = &mut mutated_luku.blocks[0];
    let first_record = first_block.batch[0].as_object_mut().unwrap();
    first_record.insert(
        "signature".to_string(),
        serde_json::Value::String("not_base64_data!!!".to_string()),
    );

    let issues = mutated_luku.verify(options.clone());
    assert!(
        issues
            .iter()
            .any(|i| i.code == "RECORD_SIGNATURE_INVALID" || i.code == "ATTESTATION_FAILED"),
        "Failed to catch invalid signature format"
    );

    // 3. Mutate a record's canonical_string (wrong hash/signature mismatch)
    let mut mutated_luku = fresh();
    let first_record = mutated_luku.blocks[0].batch[0].as_object_mut().unwrap();
    let current_canonical = first_record
        .get("canonical_string")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    first_record.insert(
        "canonical_string".to_string(),
        serde_json::Value::String(format!("{}X", current_canonical)),
    );

    let issues = mutated_luku.verify(options.clone());
    assert!(
        issues.iter().any(|i| i.code == "RECORD_SIGNATURE_INVALID"),
        "Failed to catch canonical_string mutation"
    );

    // 4. Mutate previous_signature to break the chain (not on the first record to avoid floating anchor logic)
    assert!(original_luku.blocks[0].batch.len() > 1);
    let mut mutated_luku = fresh();
    let second_record = mutated_luku.blocks[0].batch[1].as_object_mut().unwrap();
    second_record.insert(
        "previous_signature".to_string(),
        serde_json::Value::String("broken_link".to_string()),
    );

    let issues = mutated_luku.verify(options.clone());
    assert!(
        issues.iter().any(|i| i.code == "RECORD_CHAIN_BROKEN"),
        "Failed to catch broken record chain"
    );

    // 5. Test Floating Anchor Logic by creating a gap between blocks
    assert!(original_luku.blocks.len() > 1);
    let mut mutated_luku = fresh();
    // Modify the previous_signature of the FIRST record in the SECOND block.
    // Because of our dynamic block chunking, this is a floating anchor and SHOULD NOT trigger RECORD_CHAIN_BROKEN
    let second_block_first_record = mutated_luku.blocks[1].batch[0].as_object_mut().unwrap();
    second_block_first_record.insert(
        "previous_signature".to_string(),
        serde_json::Value::String("floating_anchor_test".to_string()),
    );

    let issues = mutated_luku.verify(options.clone());
    // Should NOT have a RECORD_CHAIN_BROKEN issue for this specific gap between blocks
    assert!(
        !issues.iter().any(|i| i.code == "RECORD_CHAIN_BROKEN"),
        "Floating anchor test failed: triggered RECORD_CHAIN_BROKEN between blocks"
    );

    // 6. Mutate the counter to cause a regression
    let mut mutated_luku = fresh();
    let second_record = mutated_luku.blocks[0].batch[1].as_object_mut().unwrap();
    let payload = second_record
        .get_mut("payload")
        .unwrap()
        .as_object_mut()
        .unwrap();
    payload.insert(
        "ctr".to_string(),
        serde_json::Value::Number(serde_json::Number::from(0)),
    ); // regress to 0

    let issues = mutated_luku.verify(options.clone());
    assert!(
        issues.iter().any(|i| i.code == "COUNTER_REGRESSION"),
        "Failed to catch counter regression"
    );
}

/// A mutable copy of an opened archive (same raw manifest/blocks bytes).
fn two_block_reopen(luku: &LukuFile) -> LukuFile {
    let path = std::env::temp_dir().join(format!("lukuid-reopen-{}.luku", hex::encode(common::random_seed())));
    luku.save_to(&path).unwrap();
    let reopened = LukuFile::open(&path).unwrap();
    let _ = fs::remove_file(&path);
    reopened
}

#[test]
fn test_samples_directory_files() {
    let samples_dir = current_samples_dir();
    let options = current_sample_options(); // uses allow_untrusted_roots

    // The committed samples are legacy Ed25519 evidence. Every one is rejected as
    // RECORD_ALG_UNSUPPORTED under the ML-DSA-65 hard cut, strict or not.
    // 1. first-passable-verification-sample.luku (formerly valid, now rejected)
    let passable_path = samples_dir.join("first-passable-verification-sample.luku");
    let luku = LukuFile::open(&passable_path).unwrap();
    let mut strict_options = options.clone();
    strict_options.allow_untrusted_roots = false;
    let issues = luku.verify(strict_options);
    assert!(
        issues.iter().any(|i| i.code == "RECORD_ALG_UNSUPPORTED" && i.criticality == Criticality::Critical),
        "Expected legacy passable sample to be rejected, found: {:?}",
        issues
    );
    // Its P-256 certificate chain is not an ML-DSA-65 chain either.
    assert!(issues.iter().any(|i| i.code == "ATTESTATION_FAILED"), "{:?}", issues);

    // 2. signature-mismatch.luku (Invalid)
    let mismatch_path = samples_dir.join("signature-mismatch.luku");
    let luku = LukuFile::open(&mismatch_path).unwrap();
    let mut mismatch_options = options.clone();
    mismatch_options.allow_untrusted_roots = false; // enforce checking
    let issues = luku.verify(mismatch_options);
    assert!(
        issues.iter().any(|i| i.code == "ATTESTATION_FAILED"
            || i.code == "RECORD_SIGNATURE_INVALID"
            || i.code == "ATTESTATION_CHAIN_MISSING"),
        "Expected signature-mismatch.luku to fail attestation or signature checks"
    );
    assert!(issues.iter().any(|i| i.code == "RECORD_ALG_UNSUPPORTED"), "{:?}", issues);

    // 3. invalid-chain.luku (Invalid)
    let invalid_chain_path = samples_dir.join("invalid-chain.luku");
    let luku = LukuFile::open(&invalid_chain_path).unwrap();
    let issues = luku.verify(options.clone());
    assert!(
        issues.iter().any(|i| i.code == "RECORD_CHAIN_BROKEN"
            || i.code == "BLOCK_HASH_MISMATCH"
            || i.code == "ATTESTATION_FAILED"),
        "Expected invalid-chain.luku to fail verification"
    );
    assert!(issues.iter().any(|i| i.code == "RECORD_ALG_UNSUPPORTED"), "{:?}", issues);

    // 4. Trust Profile Logic (valid test-PKI export rejected by dev/prod profiles), now on an
    //    ML-DSA-65 export whose intermediate carries OU lukuid-test.
    let pki = TestPki::new("test");
    let device = TestDevice::new(&pki);
    let block = LukuFile::build_block_from_records(0, 0, None, &device.identity(), common::signed_scan_chain(&device, 2, 1_767_400_000), Some(&device.common_certs()));
    let path = std::env::temp_dir().join(format!("lukuid-profile-{}.luku", device.device_id));
    LukuFile::export_blocks_with_manifest(&path, vec![block], HashMap::new(), "profile".into(), HashMap::new(), &exporter_key(), LukuExportOptions::default()).unwrap();
    let luku = LukuFile::open(&path).unwrap();
    let _ = fs::remove_file(&path);
    let profile_issues = |profile: &str| {
        let mut options = pki.options();
        options.allow_untrusted_roots = false; // enforce checking against pinned roots
        options.trust_profile = profile.to_string();
        luku.verify(options)
    };
    let mismatch = |issues: &Vec<lukuid_sdk::VerificationIssue>| {
        issues.iter().any(|i| i.code == "ATTESTATION_FAILED"
            && i.message.contains("Certificate chain does not match the requested trust profile"))
    };
    let test_issues = profile_issues("test");
    assert!(!mismatch(&test_issues), "Expected test-PKI export to pass trust profile check under 'test' profile");
    assert!(common::critical_codes(&test_issues).is_empty(), "{:?}", test_issues);
    assert!(mismatch(&profile_issues("dev")), "Expected test-PKI export to fail trust profile check under 'dev' profile");
    assert!(mismatch(&profile_issues("prod")), "Expected test-PKI export to fail trust profile check under 'prod' profile");
}

#[test]
fn test_lukuid_sdk_self_test() {
    let results = lukuid_sdk::LukuidSdk::self_test();
    assert!(!results.is_empty());
    // ML-DSA-65 known-answer tests plus SHA-256; no classical algorithms remain.
    for (alg, operation) in [("ML-DSA-65", "KEYGEN"), ("ML-DSA-65", "SIGN"), ("ML-DSA-65", "VERIFY"), ("ML-DSA-65", "REJECT"), ("SHA-256", "HASH")] {
        assert!(
            results.iter().any(|r| r.alg == alg && r.operation == operation),
            "missing self-test {alg} {operation}"
        );
    }
    assert!(results.iter().all(|r| {
        lukuid_sdk::SignatureAlgorithm::from_name(&r.alg).is_some()
            || lukuid_sdk::SealAlgorithm::from_name(&r.alg).is_some()
            || r.alg == "SHA-256"
    }));
    for result in results {
        println!(
            "{} {} {} : {}",
            result.alg, result.operation, result.id, result.passed
        );
        assert!(
            result.passed,
            "Self-test failed for {} {}",
            result.alg, result.operation
        );
    }
}
