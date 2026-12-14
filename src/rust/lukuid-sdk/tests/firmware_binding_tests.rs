// Every device-signed record binds the firmware that signed it (dotluku "Firmware Binding").
// Converted from the committed Ed25519 test-PKI exports (now rejected as legacy evidence) to
// equivalent ML-DSA-65 archives built under a throwaway in-test PKI: an Environment-card
// archive (environment + attachment/custody/location) and an Animal Reader archive (scan + ...).
mod common;

use common::*;
use lukuid_sdk::luku::{LukuExportOptions, LukuFile, LukuVerifyOptions};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::OnceLock;

const SAMPLES: [&str; 2] = ["firmware-bound-environment.luku", "firmware-bound-reader.luku"];
const PRE_RULE: &str = "first-passable-verification-sample.luku";

struct Built {
    pki: TestPki,
    archives: HashMap<&'static str, Vec<u8>>,
}

fn native_record(device: &TestDevice, kind: &str, firmware: Option<&str>) -> Value {
    let mut record = if kind == "scan" {
        animal_scan(device, "LUKUID-1767400000-1", 1, 1_767_400_000, &device.genesis())
    } else {
        json!({
            "type": "environment",
            "id": "ENV-1",
            "previous_signature": device.genesis(),
            "identity": device.identity_json(),
            "payload": {
                "ctr": 1, "timestamp_utc": 1_767_400_000, "uptime_us": 3_600_000_000_i64,
                "firmware": "v1.0.0", "battery_percent": 85, "lux": 350.5, "temp_c": 22.4,
                "humidity_pct": 45.2, "pressure_hpa": 1013.2, "tamper": false, "vbus_present": false,
                "accel_g": { "x": 0.01, "y": 0.02, "z": 1.0 }
            }
        })
    };
    match firmware {
        Some(fw) => record["payload"]["firmware"] = json!(fw),
        None => {
            record["payload"].as_object_mut().unwrap().remove("firmware");
        }
    }
    device.sign_record(&mut record);
    record
}

fn aux_records(device: &TestDevice, parent: &Value, checksum: &str, firmware: Option<&str>) -> Vec<Value> {
    let parent_id = parent["id"].as_str().unwrap();
    let parent_signature = link(parent["signature"].as_str().unwrap());
    let mut records = vec![
        json!({
            "type": "attachment", "id": "ATT-1", "parent_id": parent_id, "parent_signature": parent_signature,
            "timestamp_utc": 1_767_400_010, "checksum": checksum, "mime": "text/plain", "title": "note",
            "identity": device.identity_json()
        }),
        json!({
            "type": "custody", "id": "CUS-1", "parent_id": parent_id, "parent_signature": parent_signature,
            "timestamp_utc": 1_767_400_020, "identity": device.identity_json(),
            "payload": { "event": "handover", "status": "ok", "context_ref": "lot-7" }
        }),
        json!({
            "type": "location", "parent_id": parent_id, "parent_signature": parent_signature,
            "timestamp_utc": 1_767_400_030, "lat": 52.370216, "lng": 4.895168, "identity": device.identity_json()
        }),
    ];
    for record in records.iter_mut() {
        if let Some(fw) = firmware {
            record["firmware"] = json!(fw);
        }
        device.sign_record(record);
    }
    records
}

fn build_archive(device: &TestDevice, kind: &str, firmware: Option<&str>) -> Vec<u8> {
    let attachment = b"firmware binding attachment".to_vec();
    let checksum = sha256_hex(&attachment);
    let native = native_record(device, kind, firmware);
    let mut records = vec![native.clone()];
    records.extend(aux_records(device, &native, &checksum, firmware));
    let block = LukuFile::build_block_from_records(0, 0, None, &device.identity(), records, Some(&device.common_certs()));
    let path = std::env::temp_dir().join(format!("fw-binding-{}.luku", hex::encode(random_seed())));
    LukuFile::export_blocks_with_manifest(&path, vec![block], HashMap::from([(checksum, attachment)]), "firmware binding".into(), HashMap::new(), &exporter_key(), LukuExportOptions::default()).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    bytes
}

fn built() -> &'static Built {
    static BUILT: OnceLock<Built> = OnceLock::new();
    BUILT.get_or_init(|| {
        let pki = TestPki::new("test");
        let device = TestDevice::new(&pki);
        let archives = HashMap::from([
            (SAMPLES[0], build_archive(&device, "environment", Some("v1.0.0"))),
            (SAMPLES[1], build_archive(&device, "scan", Some("v1.0.0"))),
            (PRE_RULE, build_archive(&device, "environment", None)),
        ]);
        Built { pki, archives }
    })
}

fn open(name: &str) -> LukuFile {
    LukuFile::open_bytes(&built().archives[name]).unwrap()
}

fn options() -> LukuVerifyOptions {
    built().pki.options()
}

fn critical_codes(luku: &LukuFile) -> Vec<String> {
    luku.verify(options())
        .into_iter()
        .filter(|i| matches!(i.criticality, lukuid_sdk::luku::Criticality::Critical))
        .map(|i| i.code)
        .collect()
}

/// Where the record keeps `firmware`, and its index in the canonical string (version 1.1
/// records: `alg` follows `public_key`, Algorithm Binding).
fn firmware_slot(record_type: &str) -> (bool, usize) {
    match record_type {
        "scan" => (true, 10),
        "environment" => (true, 8),
        "attachment" | "custody" => (false, 8),
        "location" => (false, 7),
        other => panic!("unexpected record type {other}"),
    }
}

fn holder<'a>(record: &'a mut Map<String, Value>, in_payload: bool) -> &'a mut Map<String, Value> {
    if in_payload { record.get_mut("payload").and_then(Value::as_object_mut).unwrap() } else { record }
}

/// Opens the sample, applies `edit` to record `index`, and returns its critical codes.
fn tampered(name: &str, index: usize, edit: impl Fn(&mut Map<String, Value>, bool, usize)) -> Vec<String> {
    let mut luku = open(name);
    let record = luku.blocks[0].batch[index].as_object_mut().unwrap();
    let (in_payload, slot) = firmware_slot(record["type"].as_str().unwrap());
    edit(record, in_payload, slot);
    critical_codes(&luku)
}

fn set_canonical_slot(record: &mut Map<String, Value>, slot: usize, value: Option<&str>) {
    let mut parts: Vec<String> = record["canonical_string"].as_str().unwrap().split(':').map(str::to_string).collect();
    match value {
        Some(v) => parts[slot] = v.to_string(),
        None => {
            parts.remove(slot);
        }
    }
    record.insert("canonical_string".to_string(), Value::String(parts.join(":")));
}

#[test]
fn firmware_bound_samples_verify() {
    for name in SAMPLES {
        let luku = open(name);
        assert!(critical_codes(&luku).is_empty(), "{name}: {:?}", critical_codes(&luku));
    }
}

#[test]
fn every_record_signs_its_firmware_in_the_prefix() {
    let mut seen = Vec::new();
    for name in SAMPLES {
        let mut luku = open(name);
        for record in luku.blocks[0].batch.iter_mut() {
            let record = record.as_object_mut().unwrap();
            let record_type = record["type"].as_str().unwrap().to_string();
            let (in_payload, slot) = firmware_slot(&record_type);
            let canonical = record["canonical_string"].as_str().unwrap().to_string();
            let firmware = holder(record, in_payload)["firmware"].as_str().unwrap().to_string();
            assert_eq!(firmware, "v1.0.0", "{name} {record_type}");
            assert_eq!(canonical.split(':').nth(slot), Some(firmware.as_str()), "{name} {record_type}: {canonical}");
            seen.push(record_type);
        }
    }
    seen.sort();
    assert_eq!(seen, ["attachment", "attachment", "custody", "custody", "environment", "location", "location", "scan"]);
}

#[test]
fn a_changed_firmware_field_is_a_canonical_mismatch() {
    for name in SAMPLES {
        for index in 0..4 {
            let codes = tampered(name, index, |r, in_payload, _| {
                holder(r, in_payload).insert("firmware".into(), Value::String("v9.9.9".into()));
            });
            assert!(codes.contains(&"RECORD_CANONICAL_MISMATCH".to_string()), "{name}[{index}]: {codes:?}");
            assert!(!codes.contains(&"RECORD_SIGNATURE_INVALID".to_string()), "{name}[{index}]: {codes:?}");
            let codes = tampered(name, index, |r, in_payload, _| {
                holder(r, in_payload).remove("firmware");
            });
            assert!(codes.contains(&"RECORD_CANONICAL_MISMATCH".to_string()), "{name}[{index}] removed: {codes:?}");
        }
    }
}

#[test]
fn a_firmware_changed_in_the_signed_string_fails_the_signature() {
    for name in SAMPLES {
        for index in 0..4 {
            let codes = tampered(name, index, |r, in_payload, slot| {
                holder(r, in_payload).insert("firmware".into(), Value::String("v9.9.9".into()));
                set_canonical_slot(r, slot, Some("v9.9.9"));
            });
            assert!(codes.contains(&"RECORD_SIGNATURE_INVALID".to_string()), "{name}[{index}]: {codes:?}");
            assert!(!codes.contains(&"RECORD_CANONICAL_MISMATCH".to_string()), "{name}[{index}]: {codes:?}");
        }
    }
}

#[test]
fn a_firmware_bound_record_cannot_pass_as_one_from_before_the_rule() {
    // Removing the slot and the field gives the older layout; the device signed the slot.
    for name in SAMPLES {
        for index in 0..4 {
            if open(name).blocks[0].batch[index]["type"] == "scan" {
                continue; // scan has always had a firmware slot
            }
            let codes = tampered(name, index, |r, in_payload, slot| {
                holder(r, in_payload).remove("firmware");
                set_canonical_slot(r, slot, None);
            });
            assert!(codes.contains(&"RECORD_SIGNATURE_INVALID".to_string()), "{name}[{index}]: {codes:?}");
            assert!(!codes.contains(&"RECORD_CANONICAL_MISMATCH".to_string()), "{name}[{index}]: {codes:?}");
        }
    }
}

#[test]
fn records_from_before_firmware_binding_verify_with_a_warning() {
    let legacy = open(PRE_RULE);
    let issues = legacy.verify(options());
    assert!(!issues.iter().any(|i| matches!(i.criticality, lukuid_sdk::luku::Criticality::Critical)), "{issues:?}");
    let warned: Vec<_> = issues.iter().filter(|i| i.code == "RECORD_FIRMWARE_MISSING").collect();
    assert!(!warned.is_empty());
    assert!(warned.iter().all(|i| matches!(i.criticality, lukuid_sdk::luku::Criticality::Warning)));
    for name in SAMPLES {
        let issues = open(name).verify(options());
        assert!(!issues.iter().any(|i| i.code == "RECORD_FIRMWARE_MISSING"), "{name}: {issues:?}");
    }
}

#[test]
fn a_stripped_firmware_is_flagged_as_missing() {
    for name in SAMPLES {
        for index in 0..4 {
            let mut luku = open(name);
            let record = luku.blocks[0].batch[index].as_object_mut().unwrap();
            let (in_payload, _) = firmware_slot(record["type"].as_str().unwrap());
            holder(record, in_payload).remove("firmware");
            assert!(luku.verify(options()).iter().any(|i| i.code == "RECORD_FIRMWARE_MISSING"), "{name}[{index}]");
        }
    }
}

#[test]
fn committed_ed25519_firmware_bound_samples_are_rejected_as_legacy() {
    for name in SAMPLES.iter().chain([&PRE_RULE]) {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../samples/dotluku/test/1.1.0").join(name);
        let luku = LukuFile::open(path).unwrap();
        let issues = luku.verify(LukuVerifyOptions { trust_profile: "test".to_string(), ..LukuVerifyOptions::default() });
        assert!(issues.iter().any(|i| i.code == "RECORD_ALG_UNSUPPORTED"), "{name}: {issues:?}");
    }
}
