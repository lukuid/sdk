// SPDX-License-Identifier: Apache-2.0
// Genesis record rule: a native record is the Genesis Record iff its previous_signature
// equals base64(SHA-256(raw 1952-byte ML-DSA-65 public key)), whatever its ctr; genesis_hash,
// when present, must match. Independent of the (reissuable) DAC. Every link is 32 bytes, so
// genesis is never detected by length.
mod common;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use common::*;
use lukuid_sdk::luku::{LukuExportOptions, LukuFile, LukuVerifyOptions, VerificationIssue};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use std::collections::HashMap;

fn random_b64(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    BASE64.encode(bytes)
}

fn own(key_hash: &str) -> String {
    key_hash.to_string()
}

fn genesis_issues(
    previous: fn(&str) -> String,
    genesis_hash: Option<fn(&str) -> String>,
    dac_b64: Option<String>,
) -> Vec<VerificationIssue> {
    let pki = TestPki::new("dev");
    let device = TestDevice::new(&pki);
    let key_hash = device.genesis();
    let mut payload = json!({ "ctr": 7, "timestamp_utc": 1000 });
    if let Some(hash) = genesis_hash {
        payload["genesis_hash"] = json!(hash(&key_hash));
    }
    let records = vec![json!({
        "type": "scan",
        "vendor": "LUKUID",
        "alg": "ML-DSA-65",
        "signature": device.sign(b"can1"),
        "previous_signature": previous(&key_hash),
        "canonical_string": "can1",
        "payload": payload
    })];
    let path = std::env::temp_dir().join(format!("{}-{}.luku", device.device_id, OsRng.next_u32()));
    LukuFile::export_with_identity(records, &path, device.identity(), HashMap::new(), &exporter_key(), LukuExportOptions::default()).unwrap();
    let data = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let mut archive = LukuFile::open_bytes(&data).unwrap();
    if dac_b64.is_some() {
        archive.blocks[0].attestation_dac_der = dac_b64;
    }
    archive
        .verify(LukuVerifyOptions { allow_untrusted_roots: false, trust_profile: "dev".to_string(), ..Default::default() })
        .into_iter()
        .filter(|i| i.code == "GENESIS_HASH_MISMATCH")
        .collect()
}

#[test]
fn accepts_genesis_anchored_to_public_key_with_genesis_hash() {
    assert!(genesis_issues(own, Some(own), None).is_empty());
}

#[test]
fn accepts_genesis_anchored_to_public_key_without_genesis_hash() {
    assert!(genesis_issues(own, None, None).is_empty());
}

#[test]
fn does_not_depend_on_the_dac() {
    assert!(genesis_issues(own, Some(own), Some(random_b64(300))).is_empty());
}

#[test]
fn rejects_genesis_hash_not_matching_public_key() {
    // Converted: a 32-byte previous_signature is now an ordinary digest link, so the
    // mismatch is caught through a genesis_hash that is not the SHA-256 of the key.
    let issues = genesis_issues(|_: &str| random_b64(32), Some(|_: &str| random_b64(32)), None);
    assert!(issues.iter().any(|i| i.message.contains("SHA-256 of its public key")), "{issues:?}");
}

#[test]
fn rejects_genesis_hash_differing_from_previous_signature() {
    let issues = genesis_issues(own, Some(|_: &str| random_b64(32)), None);
    assert!(issues.iter().any(|i| i.message.contains("genesis_hash that does not match previous_signature")));
}

#[test]
fn thirty_two_byte_link_that_is_not_the_anchor_is_not_genesis() {
    // Converted from "64-byte previous_signature is not genesis": every link is now 32 bytes,
    // and only equality with the anchor makes a record genesis.
    assert!(genesis_issues(|_: &str| random_b64(32), None, None).is_empty());
}
