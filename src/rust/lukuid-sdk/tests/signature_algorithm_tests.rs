// SPDX-License-Identifier: Apache-2.0
// dotluku "Signature Algorithms": the registry matches the shared samples/algorithms files, every
// shared vector behaves as expected, and one archive can carry several algorithms (devices,
// exporter key, seals, certificate levels), each checked with its own declared algorithm.
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use lukuid_sdk::algorithms::{self, SignatureAlgorithm, SignatureKeyPair};
use lukuid_sdk::luku::{LukuDeviceIdentity, LukuExportOptions, LukuFile, LukuVerifyOptions};
use lukuid_sdk::{Criticality, VerificationIssue, DEFAULT_SIGNATURE_ALG, SIGNATURE_ALGORITHMS};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;

fn samples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../samples")
}

fn read_json(path: PathBuf) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn alg(name: &str) -> SignatureAlgorithm {
    SignatureAlgorithm::from_name(name).unwrap()
}

fn critical(issues: &[VerificationIssue]) -> Vec<String> {
    issues.iter().filter(|i| i.criticality == Criticality::Critical).map(|i| i.code.clone()).collect()
}

fn random_seed() -> [u8; 32] {
    use rand_core::{OsRng, RngCore};
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    seed
}

// ---------------------------------------------------------------- registry and vectors

#[test]
fn registry_matches_samples_registry_json() {
    let registry = read_json(samples().join("algorithms/registry.json"));
    assert_eq!(registry["default"], json!(DEFAULT_SIGNATURE_ALG));
    let ours: Vec<Value> = SIGNATURE_ALGORITHMS
        .iter()
        .map(|a| json!({ "name": a.name(), "oid": a.oid(), "public_key_bytes": a.public_key_bytes(), "signature_bytes": a.signature_bytes() }))
        .collect();
    let shared: Vec<Value> = registry["algorithms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| json!({ "name": a["name"], "oid": a["oid"], "public_key_bytes": a["public_key_bytes"], "signature_bytes": a["signature_bytes"] }))
        .collect();
    assert_eq!(ours, shared);
    for a in SIGNATURE_ALGORITHMS {
        assert_eq!(SignatureAlgorithm::from_name(a.name()), Some(*a));
        assert_eq!(SignatureAlgorithm::from_oid(a.oid()), Some(*a));
    }
    assert_eq!(SignatureAlgorithm::default_alg().name(), DEFAULT_SIGNATURE_ALG);
}

#[test]
fn shared_vectors_behave_as_expected() {
    let vectors = read_json(samples().join("algorithms/vectors.json"));
    for vector in vectors["vectors"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let alg_name = vector["alg"].as_str().unwrap();
        let key = vector["public_key"].as_str().unwrap();
        let signature = vector["signature"].as_str().unwrap();
        let message = vector["message"].as_str().unwrap().as_bytes();
        let entry = SignatureAlgorithm::from_name(alg_name);
        match vector["expect"].as_str().unwrap() {
            "valid" => {
                let entry = entry.unwrap_or_else(|| panic!("{name}"));
                assert!(entry.verify_b64(key, message, signature), "{name}");
                if let Some(seed_hex) = vector["seed_hex"].as_str() {
                    let seed: [u8; 32] = hex::decode(seed_hex).unwrap().try_into().unwrap();
                    assert_eq!(entry.key_from_seed(&seed).public_key_b64(), key, "{name}");
                }
            }
            "invalid" => {
                let entry = entry.unwrap_or_else(|| panic!("{name}"));
                assert!(entry.decode_public_key_b64(key).is_some() && entry.decode_signature_b64(signature).is_some(), "{name}");
                assert!(!entry.verify_b64(key, message, signature), "{name}");
            }
            "malformed" => {
                let entry = entry.unwrap_or_else(|| panic!("{name}"));
                assert!(entry.decode_public_key_b64(key).is_none() || entry.decode_signature_b64(signature).is_none(), "{name}");
                assert!(!entry.verify_b64(key, message, signature), "{name}");
            }
            "unsupported" => {
                assert!(entry.is_none(), "{name}");
                assert!(!algorithms::verify_b64(alg_name, key, message, signature), "{name}");
            }
            other => panic!("unknown expectation {other}"),
        }
    }
}

#[test]
fn self_test_known_answers_match_shared_vectors() {
    let vectors = read_json(samples().join("algorithms/vectors.json"));
    let shared: Vec<(String, String, String, String)> = vectors["known_answers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            let s = |f: &str| k[f].as_str().unwrap().to_string();
            (s("alg"), s("public_key_sha256"), s("secret_key_sha256"), s("deterministic_signature_sha256"))
        })
        .collect();
    let ours: Vec<(String, String, String, String)> = lukuid_sdk::SELF_TEST_KNOWN_ANSWERS
        .iter()
        .map(|(a, b, c, d)| (a.to_string(), b.to_string(), c.to_string(), d.to_string()))
        .collect();
    assert_eq!(ours, shared);
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    for a in SIGNATURE_ALGORITHMS {
        let (_, pk, sk, sig) = ours.iter().find(|k| k.0 == a.name()).unwrap_or_else(|| panic!("{a} needs a known answer"));
        let key = a.key_from_seed(&seed);
        assert_eq!(&hex::encode(Sha256::digest(key.public_key_bytes())), pk);
        assert_eq!(&hex::encode(Sha256::digest(key.secret_key_bytes())), sk);
        let signature = key.sign_deterministic(format!("LUKUID-KAT-{}", a.name()).as_bytes());
        assert_eq!(&hex::encode(Sha256::digest(signature)), sig);
    }
    let results = lukuid_sdk::LukuidSdk::self_test();
    for a in SIGNATURE_ALGORITHMS {
        let tag = a.name().replace('-', "");
        for suffix in ["KEYGEN-01", "SIGN-01", "VERIFY-01", "REJECT-MSG-01", "REJECT-SIG-01"] {
            let id = format!("LUKUID-KAT-{tag}-{suffix}");
            assert!(results.iter().any(|r| r.id == id && r.passed && r.alg == a.name()), "{id}: {results:?}");
        }
    }
}

#[test]
fn hedged_signatures_differ_and_verify() {
    for a in SIGNATURE_ALGORITHMS {
        let key = a.generate();
        let one = key.sign(b"m");
        let two = key.sign(b"m");
        assert_eq!(one.len(), a.signature_bytes());
        assert_ne!(one, two, "{a} signing must be hedged");
        assert!(a.verify(&key.public_key_bytes(), b"m", &one));
        assert!(a.verify(&key.public_key_bytes(), b"m", &two));
        let other = SIGNATURE_ALGORITHMS.iter().find(|o| *o != a).unwrap();
        assert!(!other.verify(&key.public_key_bytes(), b"m", &one));
        let restored = a.key_from_seed(&key.seed());
        assert_eq!(restored.public_key_bytes(), key.public_key_bytes());
    }
}

// ---------------------------------------------------------------- multi-algorithm test PKI

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn integer(bytes: &[u8]) -> Vec<u8> {
    let mut content = bytes.to_vec();
    if content.first().is_some_and(|b| b & 0x80 != 0) {
        content.insert(0, 0);
    }
    tlv(0x02, &content)
}

fn oid(dotted: &str) -> Vec<u8> {
    let parts: Vec<u64> = dotted.split('.').map(|p| p.parse().unwrap()).collect();
    let mut out = vec![(40 * parts[0] + parts[1]) as u8];
    for part in &parts[2..] {
        let mut chunk = vec![(part & 0x7f) as u8];
        let mut value = part >> 7;
        while value > 0 {
            chunk.insert(0, ((value & 0x7f) as u8) | 0x80);
            value >>= 7;
        }
        out.extend(chunk);
    }
    tlv(0x06, &out)
}

fn alg_id(a: SignatureAlgorithm) -> Vec<u8> {
    seq(&[oid(a.oid())])
}

fn name(attrs: &[(&str, &str)]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = attrs.iter().map(|(t, v)| tlv(0x31, &seq(&[oid(t), tlv(0x0c, v.as_bytes())]))).collect();
    seq(&rdns)
}

fn time(unix: i64) -> Vec<u8> {
    let t = chrono::DateTime::from_timestamp(unix, 0).unwrap();
    tlv(0x18, t.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

const O: &str = "2.5.4.10";
const OU: &str = "2.5.4.11";
const CN: &str = "2.5.4.3";
const NOT_BEFORE: i64 = 1767225600;
const NOT_AFTER: i64 = 2713910400;

/// An X.509 v3 certificate: SPKI of the subject key's algorithm, signed with the issuer key's.
fn certificate(serial: &[u8], issuer: &[u8], subject: &[u8], subject_alg: SignatureAlgorithm, subject_key: &[u8], issuer_key: &SignatureKeyPair) -> Vec<u8> {
    let tbs = seq(&[
        tlv(0xa0, &integer(&[2])),
        integer(serial),
        alg_id(issuer_key.alg()),
        issuer.to_vec(),
        seq(&[time(NOT_BEFORE), time(NOT_AFTER)]),
        subject.to_vec(),
        seq(&[alg_id(subject_alg), bit_string(subject_key)]),
    ]);
    let signature = issuer_key.sign(&tbs);
    seq(&[tbs, alg_id(issuer_key.alg()), bit_string(&signature)])
}

struct Pki {
    root_der: Vec<u8>,
    intermediate_der: Vec<u8>,
    manufacturer_name: Vec<u8>,
    manufacturer_key: SignatureKeyPair,
    manufacturer_der: Vec<u8>,
    heartbeat_name: Vec<u8>,
    heartbeat_key: SignatureKeyPair,
    heartbeat_der: Vec<u8>,
}

/// Root ML-DSA-65 -> intermediate ML-DSA-87 (OU lukuid-dev) -> authorities ML-DSA-65.
fn mixed_pki() -> Pki {
    let root_key = alg("ML-DSA-65").key_from_seed(&random_seed());
    let root_name = name(&[(O, "LukuID Test"), (CN, "Mixed Test Root")]);
    let root_der = certificate(&[1], &root_name, &root_name, root_key.alg(), &root_key.public_key_bytes(), &root_key);
    let intermediate_key = alg("ML-DSA-87").key_from_seed(&random_seed());
    let intermediate_name = name(&[(O, "LukuID Test"), (OU, "lukuid-dev"), (CN, "Mixed Test Intermediate")]);
    let intermediate_der = certificate(&[2], &root_name, &intermediate_name, intermediate_key.alg(), &intermediate_key.public_key_bytes(), &root_key);
    let manufacturer_key = alg("ML-DSA-65").key_from_seed(&random_seed());
    let manufacturer_name = name(&[(O, "LukuID Test"), (CN, "Mixed Test Manufacturer")]);
    let manufacturer_der = certificate(&[3], &intermediate_name, &manufacturer_name, manufacturer_key.alg(), &manufacturer_key.public_key_bytes(), &intermediate_key);
    let heartbeat_key = alg("ML-DSA-65").key_from_seed(&random_seed());
    let heartbeat_name = name(&[(O, "LukuID Test"), (CN, "Mixed Test Heartbeat")]);
    let heartbeat_der = certificate(&[4], &intermediate_name, &heartbeat_name, heartbeat_key.alg(), &heartbeat_key.public_key_bytes(), &intermediate_key);
    Pki { root_der, intermediate_der, manufacturer_name, manufacturer_key, manufacturer_der, heartbeat_name, heartbeat_key, heartbeat_der }
}

struct Device {
    key: SignatureKeyPair,
    public_key_b64: String,
    device_id: String,
    certs: HashMap<String, String>,
    root_fingerprint: String,
}

fn device(pki: &Pki, alg_name: &str) -> Device {
    let key = alg(alg_name).key_from_seed(&random_seed());
    let pk = key.public_key_bytes();
    let device_id = hex::encode_upper(&pk[..4]);
    let dac = certificate(&[0xa1, 2, 3, 4], &pki.manufacturer_name, &name(&[(O, "LUKUID"), (CN, &device_id)]), key.alg(), &pk, &pki.manufacturer_key);
    let slac = certificate(&[0x51, 0xac, 0, 1], &pki.heartbeat_name, &name(&[(O, "LUKUID"), (CN, &format!("SLAC {device_id}"))]), key.alg(), &pk, &pki.heartbeat_key);
    let root_fingerprint = hex::encode(Sha256::digest(&pki.root_der));
    let certs = HashMap::from([
        ("dac_der".to_string(), BASE64.encode(&dac)),
        ("attestation_manufacturer_der".to_string(), BASE64.encode(&pki.manufacturer_der)),
        ("attestation_intermediate_der".to_string(), BASE64.encode(&pki.intermediate_der)),
        ("attestation_root_fingerprint".to_string(), root_fingerprint.clone()),
        ("slac_der".to_string(), BASE64.encode(&slac)),
        ("heartbeat_der".to_string(), BASE64.encode(&pki.heartbeat_der)),
        ("heartbeat_intermediate_der".to_string(), BASE64.encode(&pki.intermediate_der)),
        ("heartbeat_root_fingerprint".to_string(), root_fingerprint.clone()),
    ]);
    Device { public_key_b64: BASE64.encode(&pk), device_id, key, certs, root_fingerprint }
}

impl Device {
    fn identity(&self) -> LukuDeviceIdentity {
        LukuDeviceIdentity { device_id: self.device_id.clone(), public_key: self.public_key_b64.clone(), vendor: Some("LUKUID".to_string()) }
    }

    /// Two chained, signed native scans from genesis.
    fn scans(&self, base: u64) -> Vec<Value> {
        let alg_name = self.key.alg().name();
        let mut previous = BASE64.encode(Sha256::digest(BASE64.decode(&self.public_key_b64).unwrap()));
        let mut records = Vec::new();
        for i in 1..=2u64 {
            let mut record = json!({
                "type": "scan",
                "id": format!("S{}", base + i),
                "previous_signature": previous,
                "version": "1.1",
                "alg": alg_name,
                "identity": {
                    "version": 1, "alg": alg_name, "dac_serial": "00a1020304", "slac_serial": "51ac0001",
                    "attestation_root_fingerprint": self.root_fingerprint,
                    "heartbeat_root_fingerprint": self.root_fingerprint,
                    "last_sync_utc": 1_767_300_000,
                },
                "payload": {
                    "ctr": i, "timestamp_utc": 1_767_400_000 + base + i * 60, "uptime_us": 1000000,
                    "firmware": "v1.0.0", "profile": "animal", "protocol": "FDX-B", "scan_version": "1.0.0",
                    "tag_id": format!("98200000000{:04}", base + i), "temperature_c": 38.5
                }
            });
            let canonical = LukuFile::recompute_canonical_string(&record, &self.device_id, &self.public_key_b64).unwrap();
            let signature = self.key.sign_b64(canonical.as_bytes());
            record["canonical_string"] = json!(canonical);
            record["signature"] = json!(signature);
            previous = algorithms::signature_digest_link(&signature).unwrap();
            records.push(record);
        }
        records
    }
}

fn export(exporter: &SignatureKeyPair, blocks: Vec<(&Device, Vec<Value>)>) -> LukuFile {
    let blocks = blocks
        .into_iter()
        .enumerate()
        .map(|(i, (device, records))| LukuFile::build_block_from_records(i as u32, 0, None, &device.identity(), records, Some(&device.certs)))
        .collect();
    let path = std::env::temp_dir().join(format!("mixed-alg-{}.luku", hex::encode(random_seed())));
    LukuFile::export_blocks_with_manifest(&path, blocks, HashMap::new(), "mixed".into(), HashMap::new(), exporter, LukuExportOptions::default()).unwrap();
    let archive = LukuFile::open(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    archive
}

fn options(pki: &Pki) -> LukuVerifyOptions {
    LukuVerifyOptions {
        allow_untrusted_roots: false,
        skip_certificate_temporal_checks: true,
        trust_profile: "dev".to_string(),
        additional_trusted_roots_der: vec![pki.root_der.clone()],
        ..Default::default()
    }
}

#[test]
fn mixed_algorithm_archive_verifies_and_rejects_mismatches() {
    let pki = mixed_pki();
    let d65 = device(&pki, "ML-DSA-65");
    let d87 = device(&pki, "ML-DSA-87");
    let exporter = alg("ML-DSA-87").generate();

    // An ML-DSA-87 exporter, an ML-DSA-65 block and an ML-DSA-87 block, mixed chain levels.
    let archive = export(&exporter, vec![(&d65, d65.scans(0)), (&d87, d87.scans(10))]);
    let issues = archive.verify(options(&pki));
    assert!(critical(&issues).is_empty(), "{issues:?}");
    assert_eq!(archive.manifest.extra["exporter_alg"], json!("ML-DSA-87"));
    assert_eq!(BASE64.decode(archive.manifest.extra["exporter_public_key"].as_str().unwrap()).unwrap().len(), 2592);
    let algs: Vec<&Value> = archive.blocks.iter().map(|b| &b.batch[0]["alg"]).collect();
    assert_eq!(algs, vec![&json!("ML-DSA-65"), &json!("ML-DSA-87")]);

    // exporter_public_key without exporter_alg.
    let mut missing = export(&exporter, vec![(&d65, d65.scans(0))]);
    missing.manifest.extra.remove("exporter_alg");
    assert!(critical(&missing.verify(options(&pki))).contains(&"RECORD_ALG_UNSUPPORTED".to_string()));

    // exporter_alg outside the registry.
    let mut unknown = export(&exporter, vec![(&d65, d65.scans(0))]);
    unknown.manifest.extra.insert("exporter_alg".into(), json!("ML-DSA-44"));
    assert!(critical(&unknown.verify(options(&pki))).contains(&"RECORD_ALG_UNSUPPORTED".to_string()));

    // Record alg != DAC key algorithm, both directions.
    let mut relabelled = d87.scans(0);
    relabelled[0]["alg"] = json!("ML-DSA-65");
    let issues = export(&exporter, vec![(&d87, relabelled)]).verify(options(&pki));
    assert!(critical(&issues).contains(&"RECORD_ALG_UNSUPPORTED".to_string()), "{issues:?}");
    let mut relabelled = d65.scans(0);
    relabelled[0]["alg"] = json!("ML-DSA-87");
    let issues = export(&exporter, vec![(&d65, relabelled)]).verify(options(&pki));
    assert!(critical(&issues).contains(&"RECORD_ALG_UNSUPPORTED".to_string()), "{issues:?}");
}

#[test]
fn exporter_alg_and_key_default_to_the_signer() {
    let pki = mixed_pki();
    let d65 = device(&pki, "ML-DSA-65");
    let exporter = alg("ML-DSA-87").generate();
    let path = std::env::temp_dir().join(format!("mixed-alg-extra-{}.luku", hex::encode(random_seed())));
    let block = LukuFile::build_block_from_records(0, 0, None, &d65.identity(), d65.scans(0), Some(&d65.certs));
    LukuFile::export_blocks_with_manifest(&path, vec![block], HashMap::new(), "x".into(), HashMap::new(), &exporter, LukuExportOptions::default()).unwrap();
    let archive = LukuFile::open(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(archive.manifest.extra["exporter_alg"], json!("ML-DSA-87"));
    assert_eq!(archive.manifest.extra["exporter_public_key"], json!(exporter.public_key_b64()));
    assert!(critical(&archive.verify(options(&pki))).is_empty());
}

#[test]
fn self_seals_of_several_algorithms() {
    let pki = mixed_pki();
    let d65 = device(&pki, "ML-DSA-65");
    let mut archive = export(&alg("ML-DSA-65").generate(), vec![(&d65, d65.scans(0))]);
    let original: Value = serde_json::from_str(archive.seals_raw.as_deref().unwrap()).unwrap();
    assert_eq!(original["seals"][0]["alg"], json!(DEFAULT_SIGNATURE_ALG));
    let hash = original["manifest_hash"]["value"].as_str().unwrap().to_string();
    let created = 1_800_000_000i64;
    let payload = format!("LUKUID-ARCHIVE-SEAL-V1\nmanifest_hash_alg=SHA-256\nmanifest_hash={hash}\ncreated_at_utc={created}");
    let seals_with = |names: &[&str]| -> String {
        let seals: Vec<Value> = names
            .iter()
            .map(|n| {
                let key = SignatureAlgorithm::from_name(n).unwrap_or(SignatureAlgorithm::MlDsa65).generate();
                json!({ "type": "self", "alg": n, "created_at_utc": created, "public_key": key.public_key_b64(), "signature": key.sign_b64(payload.as_bytes()) })
            })
            .collect();
        json!({ "version": 1, "manifest_hash": { "alg": "SHA-256", "value": hash }, "seals": seals }).to_string()
    };
    archive.seals_raw = Some(seals_with(&["ML-DSA-65", "ML-DSA-87"]));
    let issues = archive.verify(options(&pki));
    assert!(critical(&issues).is_empty(), "{issues:?}");
    archive.seals_raw = Some(seals_with(&["ML-DSA-87"]));
    assert!(critical(&archive.verify(options(&pki))).is_empty());
    archive.seals_raw = Some(seals_with(&["ML-DSA-87", "ML-DSA-44"]));
    assert!(critical(&archive.verify(options(&pki))).contains(&"ARCHIVE_SELF_SEAL_INVALID".to_string()));
}

// ---------------------------------------------------------------- shared sample

fn sample_root_der(file: &str) -> Vec<u8> {
    let pem = std::fs::read_to_string(samples().join("dotluku/mixed-alg").join(file)).unwrap();
    BASE64.decode(pem.lines().filter(|l| !l.starts_with("-----")).collect::<String>()).unwrap()
}

#[test]
fn shared_mixed_algorithm_sample_verifies_as_expected() {
    let dir = samples().join("dotluku/mixed-alg");
    let expected = read_json(dir.join("expected.json"));
    let sample_options = |roots: Vec<Vec<u8>>| LukuVerifyOptions {
        trust_profile: expected["trust_profile"].as_str().unwrap().to_string(),
        additional_trusted_roots_der: roots,
        ..Default::default()
    };
    let root = sample_root_der(expected["trusted_root"].as_str().unwrap());

    let want = &expected["mixed-algorithms.luku"];
    let archive = LukuFile::open(dir.join("mixed-algorithms.luku")).unwrap();
    let issues = archive.verify(sample_options(vec![root.clone()]));
    assert_eq!(json!(critical(&issues)), want["critical_codes"], "{issues:?}");
    assert_eq!(archive.manifest.extra["exporter_alg"], want["exporter_alg"]);
    let blocks: Vec<Value> = archive
        .blocks
        .iter()
        .map(|b| json!({
            "device_id": b.device.device_id,
            "alg": b.batch[0]["alg"],
            "public_key_bytes": BASE64.decode(&b.device.public_key).unwrap().len(),
            "records": b.batch.len(),
        }))
        .collect();
    assert_eq!(json!(blocks), want["blocks"]);

    let issues = archive.verify(sample_options(Vec::new()));
    assert!(critical(&issues).contains(&"ATTESTATION_FAILED".to_string()), "{issues:?}");

    let wrong = LukuFile::open(dir.join("mixed-algorithms-wrong-alg.luku")).unwrap();
    let codes = critical(&wrong.verify(sample_options(vec![root])));
    for code in expected["mixed-algorithms-wrong-alg.luku"]["critical_codes_include"].as_array().unwrap() {
        assert!(codes.contains(&code.as_str().unwrap().to_string()), "{code} in {codes:?}");
    }
}

#[test]
fn real_hardware_evidence_with_mldsa87_exporter_verifies_under_test_profile() {
    let dir = samples().join("dotluku/mixed-alg");
    let want = read_json(dir.join("expected.json"))["animalreader-hardware-mldsa87-exporter.luku"].clone();
    let archive = LukuFile::open(dir.join("animalreader-hardware-mldsa87-exporter.luku")).unwrap();
    let options = |profile: &str| LukuVerifyOptions { trust_profile: profile.to_string(), ..Default::default() };
    let issues = archive.verify(options(want["trust_profile"].as_str().unwrap()));
    assert_eq!(json!(critical(&issues)), want["critical_codes"], "{issues:?}");
    assert_eq!(archive.manifest.extra["exporter_alg"], want["exporter_alg"]);
    assert_eq!(json!(archive.blocks[0].device.device_id), want["device_id"]);
    let types: Vec<Value> = archive.blocks[0].batch.iter().map(|r| r["type"].clone()).collect();
    assert_eq!(json!(types), want["record_types"]);
    assert!(archive.blocks[0].batch.iter().all(|r| r["alg"] == want["record_alg"]));
    assert!(critical(&archive.verify(options("prod"))).contains(&"ATTESTATION_FAILED".to_string()));
}

// ---------------------------------------------------------------- Algorithm Binding (dotluku 1.2.0)

#[test]
fn registry_algorithms_have_unique_key_and_signature_sizes() {
    // Unsigned positions (seals, legacy records) stay unambiguous only while no two algorithms
    // share a public-key size or a signature size.
    for (i, a) in SIGNATURE_ALGORITHMS.iter().enumerate() {
        for b in &SIGNATURE_ALGORITHMS[i + 1..] {
            assert_ne!(a.public_key_bytes(), b.public_key_bytes(), "{a} and {b} share a public-key size");
            assert_ne!(a.signature_bytes(), b.signature_bytes(), "{a} and {b} share a signature size");
        }
    }
}

impl Device {
    fn identity_json(&self) -> Value {
        json!({
            "version": 1, "alg": self.key.alg().name(), "dac_serial": "00a1020304", "slac_serial": "51ac0001",
            "attestation_root_fingerprint": self.root_fingerprint,
            "heartbeat_root_fingerprint": self.root_fingerprint,
            "last_sync_utc": 1_767_300_000,
        })
    }

    /// Sets `alg` and `version`, recomputes the canonical string, signs it. Returns the signature.
    fn sign_record_as(&self, record: &mut Value, version: Option<&str>) -> String {
        record["alg"] = json!(self.key.alg().name());
        match version {
            Some(v) => record["version"] = json!(v),
            None => {
                record.as_object_mut().unwrap().remove("version");
            }
        }
        let canonical = LukuFile::recompute_canonical_string(record, &self.device_id, &self.public_key_b64).unwrap();
        let signature = self.key.sign_b64(canonical.as_bytes());
        record["canonical_string"] = json!(canonical);
        record["signature"] = json!(signature);
        signature
    }

    /// One record of every device-signed type (scan, environment, biometric chained from genesis;
    /// attachment, location, custody on the scan) plus a collector-attested verification record,
    /// all of record `version` `version`. Returns the records and the attachment bytes.
    fn every_record_type(&self, version: Option<&str>) -> (Vec<Value>, HashMap<String, Vec<u8>>) {
        let genesis = BASE64.encode(Sha256::digest(BASE64.decode(&self.public_key_b64).unwrap()));
        let mut scan = json!({
            "type": "scan", "id": "S1", "previous_signature": genesis, "identity": self.identity_json(),
            "payload": { "ctr": 1, "timestamp_utc": 1_767_400_060, "uptime_us": 1000000, "firmware": "v1.0.0",
                "profile": "animal", "protocol": "FDX-B", "scan_version": "1.0.0", "tag_id": "982000000000001", "temperature_c": 38.5 }
        });
        let scan_sig = self.sign_record_as(&mut scan, version);
        let mut environment = json!({
            "type": "environment", "id": "ENV-2", "previous_signature": algorithms::signature_digest_link(&scan_sig).unwrap(),
            "identity": self.identity_json(),
            "payload": { "ctr": 2, "timestamp_utc": 1_767_400_120, "uptime_us": 2000000, "firmware": "v1.0.0",
                "battery_percent": 85, "lux": 350.5, "temp_c": 22.4, "humidity_pct": 45.2, "pressure_hpa": 1013.2,
                "tamper": false, "vbus_present": false, "accel_g": { "x": 0.01, "y": 0.02, "z": 1.0 } }
        });
        let env_sig = self.sign_record_as(&mut environment, version);
        let mut biometric = json!({
            "type": "biometric", "id": "BIO-3", "previous_signature": algorithms::signature_digest_link(&env_sig).unwrap(),
            "identity": self.identity_json(),
            "payload": { "ctr": 3, "timestamp_utc": 1_767_400_180, "uptime_us": 3000000, "firmware": "v1.0.0",
                "checks": ["liveness_check", "minutiae_valid"], "confidence": 0.98, "match": true,
                "metrics": [1.0, 2.5], "modality": "fingerprint", "template_id_hash": "abc123" }
        });
        self.sign_record_as(&mut biometric, version);
        let attachment_bytes = b"algorithm binding attachment".to_vec();
        let checksum = hex::encode(Sha256::digest(&attachment_bytes));
        let parent_signature = algorithms::signature_digest_link(&scan_sig).unwrap();
        let mut aux = vec![
            json!({ "type": "attachment", "id": "ATT-1", "parent_id": "S1", "parent_signature": parent_signature,
                "timestamp_utc": 1_767_400_070, "firmware": "v1.0.0", "checksum": checksum, "mime": "text/plain", "title": "note",
                "identity": self.identity_json() }),
            json!({ "type": "location", "parent_id": "S1", "parent_signature": parent_signature,
                "timestamp_utc": 1_767_400_080, "firmware": "v1.0.0", "lat": 52.370216, "lng": 4.895168, "identity": self.identity_json() }),
            json!({ "type": "custody", "id": "CUS-1", "parent_id": "S1", "parent_signature": parent_signature,
                "timestamp_utc": 1_767_400_090, "firmware": "v1.0.0", "identity": self.identity_json(),
                "payload": { "event": "handover", "status": "ok", "context_ref": "lot-7" } }),
        ];
        for record in aux.iter_mut() {
            self.sign_record_as(record, version);
        }
        let verification = self.collector_verification(version, &parent_signature);
        let mut records = vec![scan, environment, biometric];
        records.extend(aux);
        records.push(verification);
        (records, HashMap::from([(checksum, attachment_bytes)]))
    }

    /// A `verification` record attested by this device as collector.
    fn collector_verification(&self, version: Option<&str>, parent_signature: &str) -> Value {
        let mut record = json!({
            "type": "verification", "id": "VER-1", "parent_id": "S1", "parent_signature": parent_signature,
            "scheme": "registry", "provider": "example-registry", "checked_at_utc": 1_767_400_100,
            "status": "verified", "result_code": "OK",
            "subject": { "type": "animal_tag", "identifier": "982000000000001", "commitment": "" },
            "response": { "checksum": "a".repeat(64), "size_bytes": 10, "mime": "application/json", "format": "json" },
            "collector_attestation": { "device_id": self.device_id, "alg": self.key.alg().name(), "attested_at_utc": 1_767_400_101 },
        });
        if let Some(v) = version {
            record["version"] = json!(v);
        }
        let payload = LukuFile::recompute_canonical_string(&record, &self.device_id, &self.public_key_b64).unwrap();
        let signature = self.key.sign_b64(payload.as_bytes());
        record["collector_attestation"]["signature"] = json!(signature);
        record["signature"] = json!(signature);
        record["alg"] = json!(self.key.alg().name());
        record["canonical_string"] = json!(payload);
        record
    }
}

fn export_with(exporter: &SignatureKeyPair, device: &Device, records: Vec<Value>, attachments: HashMap<String, Vec<u8>>) -> LukuFile {
    let block = LukuFile::build_block_from_records(0, 0, None, &device.identity(), records, Some(&device.certs));
    let path = std::env::temp_dir().join(format!("alg-binding-{}.luku", hex::encode(random_seed())));
    LukuFile::export_blocks_with_manifest(&path, vec![block], attachments, "alg binding".into(), HashMap::new(), exporter, LukuExportOptions::default()).unwrap();
    let archive = LukuFile::open(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    archive
}

#[test]
fn new_form_records_of_every_type_verify_and_sign_their_alg() {
    let pki = mixed_pki();
    let exporter = alg("ML-DSA-65").generate();
    for alg_name in ["ML-DSA-65", "ML-DSA-87"] {
        let device = device(&pki, alg_name);
        for version in ["1.1", "1.1.0", "1.2"] {
            let (records, attachments) = device.every_record_type(Some(version));
            for record in &records {
                let canonical = record["canonical_string"].as_str().unwrap();
                if record["type"] == "verification" {
                    assert!(canonical.ends_with(&format!(":{}:{alg_name}", device.device_id)), "{canonical}");
                } else {
                    assert!(canonical.contains(&format!(":{}:{alg_name}:{}:", device.public_key_b64, record["type"].as_str().unwrap())), "{}", record["type"]);
                }
            }
            let archive = export_with(&exporter, &device, records, attachments);
            let issues = archive.verify(options(&pki));
            assert!(critical(&issues).is_empty(), "{alg_name} {version}: {issues:?}");
        }
    }
}

/// Critical codes after `edit` is applied to record `index` of a freshly exported archive.
fn tampered_codes(pki: &Pki, device: &Device, version: Option<&str>, index: usize, edit: impl Fn(&mut Value)) -> Vec<String> {
    let (records, attachments) = device.every_record_type(version);
    let mut archive = export_with(&alg("ML-DSA-65").generate(), device, records, attachments);
    edit(&mut archive.blocks[0].batch[index]);
    critical(&archive.verify(options(pki)))
}

#[test]
fn a_changed_alg_or_version_on_a_new_form_record_fails() {
    let pki = mixed_pki();
    for alg_name in ["ML-DSA-65", "ML-DSA-87"] {
        let device = device(&pki, alg_name);
        let other = if alg_name == "ML-DSA-65" { "ML-DSA-87" } else { "ML-DSA-65" };
        for index in 0..6 {
            let codes = tampered_codes(&pki, &device, Some("1.1"), index, |r| r["alg"] = json!(other));
            assert!(codes.contains(&"RECORD_CANONICAL_MISMATCH".to_string()), "{alg_name}[{index}] alg: {codes:?}");
            let codes = tampered_codes(&pki, &device, Some("1.1"), index, |r| r["version"] = json!("1.0"));
            assert!(codes.contains(&"RECORD_CANONICAL_MISMATCH".to_string()), "{alg_name}[{index}] version: {codes:?}");
            // Stripping alg from the signed string too (posing as legacy) fails the signature.
            let codes = tampered_codes(&pki, &device, Some("1.1"), index, |r| {
                r["version"] = json!("1.0");
                let stripped = r["canonical_string"].as_str().unwrap().replacen(&format!(":{alg_name}:"), ":", 1);
                r["canonical_string"] = json!(stripped);
            });
            assert!(codes.contains(&"RECORD_SIGNATURE_INVALID".to_string()), "{alg_name}[{index}] stripped: {codes:?}");
        }
    }
}

#[test]
fn legacy_form_records_verify_only_for_mldsa65() {
    let pki = mixed_pki();
    let exporter = alg("ML-DSA-65").generate();
    for version in [None, Some("1.0"), Some("1.0.0"), Some("x.y")] {
        let d65 = device(&pki, "ML-DSA-65");
        let (records, attachments) = d65.every_record_type(version);
        assert!(!records[0]["canonical_string"].as_str().unwrap().contains(":ML-DSA-65:"));
        let issues = export_with(&exporter, &d65, records, attachments).verify(options(&pki));
        assert!(critical(&issues).is_empty(), "{version:?}: {issues:?}");

        let d87 = device(&pki, "ML-DSA-87");
        let (records, attachments) = d87.every_record_type(version);
        let archive = export_with(&exporter, &d87, records, attachments);
        let issues = archive.verify(options(&pki));
        let unsupported = issues.iter().filter(|i| i.code == "RECORD_ALG_UNSUPPORTED" && i.criticality == Criticality::Critical).count();
        assert!(unsupported >= 7, "{version:?}: every record is rejected: {issues:?}");
    }
}

#[test]
fn collector_attestation_binds_its_alg() {
    let pki = mixed_pki();
    let link = "x".repeat(44);
    for alg_name in ["ML-DSA-65", "ML-DSA-87"] {
        let device = device(&pki, alg_name);
        let record = device.collector_verification(Some("1.1"), &link);
        let (result, issues) = LukuFile::evaluate_verification_record(&record, &HashMap::new(), &device.device_id, &device.public_key_b64, &LukuVerifyOptions::default());
        assert_eq!(result.collector_attestation_verified, Some(true), "{issues:?}");
        assert!(critical(&issues).is_empty(), "{issues:?}");

        // Relabelled collector alg: the payload no longer matches.
        let mut relabelled = record.clone();
        let other = if alg_name == "ML-DSA-65" { "ML-DSA-87" } else { "ML-DSA-65" };
        relabelled["collector_attestation"]["alg"] = json!(other);
        relabelled["alg"] = json!(other);
        let (result, _) = LukuFile::evaluate_verification_record(&relabelled, &HashMap::new(), &device.device_id, &device.public_key_b64, &LukuVerifyOptions::default());
        assert_eq!(result.collector_attestation_verified, Some(false));

        let legacy = device.collector_verification(None, &link);
        assert!(legacy["canonical_string"].as_str().unwrap().ends_with(&format!(":{}", device.device_id)));
        let (result, issues) = LukuFile::evaluate_verification_record(&legacy, &HashMap::new(), &device.device_id, &device.public_key_b64, &LukuVerifyOptions::default());
        if alg_name == "ML-DSA-65" {
            assert_eq!(result.collector_attestation_verified, Some(true), "{issues:?}");
        } else {
            assert_eq!(result.collector_attestation_verified, Some(false));
            assert!(critical(&issues).contains(&"RECORD_ALG_UNSUPPORTED".to_string()), "{issues:?}");
        }
    }
}

#[test]
fn device_info_proof_signs_the_reported_alg() {
    use lukuid_sdk::attestation::{build_device_info_proof_payload, verify_device_attestation, DeviceAttestationInputs};
    let pki = mixed_pki();
    let pem = |der: &str| {
        let b64 = der.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n");
        format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
    };
    for alg_name in ["ML-DSA-65", "ML-DSA-87"] {
        let device = device(&pki, alg_name);
        let chain = [&device.certs["dac_der"], &device.certs["attestation_manufacturer_der"], &device.certs["attestation_intermediate_der"]]
            .iter()
            .map(|d| pem(d))
            .collect::<String>();
        let inputs = |reported: Option<&str>, signed: &str| DeviceAttestationInputs {
            id: device.device_id.clone(),
            key: device.public_key_b64.clone(),
            attestation_sig: device.key.sign_b64(signed.as_bytes()),
            ctr: None,
            vendor: None,
            record_id: None,
            certificate_chain: Some(chain.clone()),
            created: None,
            attestation_alg: reported.map(str::to_string),
            attestation_payload_version: None,
            trust_profile: "dev".to_string(),
            additional_trusted_roots_der: vec![pki.root_der.clone()],
        };
        let new_form = build_device_info_proof_payload(&device.device_id, &device.public_key_b64, Some(alg_name));
        assert_eq!(new_form, format!("{}:{}:{alg_name}", device.device_id, device.public_key_b64));
        let legacy = build_device_info_proof_payload(&device.device_id, &device.public_key_b64, None);

        let result = verify_device_attestation(&inputs(Some(alg_name), &new_form), None);
        assert!(result.ok, "{alg_name}: {:?}", result.reason);
        // Reported alg, legacy signature: never both forms.
        assert!(!verify_device_attestation(&inputs(Some(alg_name), &legacy), None).ok);
        // No alg reported: the legacy proof, accepted only for ML-DSA-65.
        let result = verify_device_attestation(&inputs(None, &legacy), None);
        if alg_name == "ML-DSA-65" {
            assert!(result.ok, "{:?}", result.reason);
        } else {
            assert!(!result.ok);
            assert!(result.reason.unwrap().contains("RECORD_ALG_UNSUPPORTED"));
        }
        // A reported alg that is not the device key's algorithm.
        let other = if alg_name == "ML-DSA-65" { "ML-DSA-87" } else { "ML-DSA-65" };
        let relabelled = build_device_info_proof_payload(&device.device_id, &device.public_key_b64, Some(other));
        assert!(!verify_device_attestation(&inputs(Some(other), &relabelled), None).ok);
    }
}

#[test]
fn capture_reply_record_version_selects_the_form() {
    use lukuid_sdk::capture::verify_capture_reply;
    let pki = mixed_pki();
    for alg_name in ["ML-DSA-65", "ML-DSA-87"] {
        let device = device(&pki, alg_name);
        let (records, _) = device.every_record_type(Some("1.1"));
        let reply = |record: &Value| json!({ "records": [{ "scan_full": record }] });
        verify_capture_reply(&reply(&records[0]), &device.device_id, &device.public_key_b64, None).unwrap();

        let mut relabelled = records[0].clone();
        relabelled["alg"] = json!(if alg_name == "ML-DSA-65" { "ML-DSA-87" } else { "ML-DSA-65" });
        assert!(verify_capture_reply(&reply(&relabelled), &device.device_id, &device.public_key_b64, None).is_err());

        let (legacy, _) = device.every_record_type(Some("1.0"));
        let result = verify_capture_reply(&reply(&legacy[0]), &device.device_id, &device.public_key_b64, None);
        if alg_name == "ML-DSA-65" {
            result.unwrap();
        } else {
            assert!(result.unwrap_err().starts_with("RECORD_ALG_UNSUPPORTED"));
        }
    }
}

#[test]
fn shared_legacy_mldsa87_sample_is_rejected() {
    let dir = samples().join("dotluku/mixed-alg");
    let expected = read_json(dir.join("expected.json"));
    let archive = LukuFile::open(dir.join("mixed-algorithms-legacy-87.luku")).unwrap();
    let options = LukuVerifyOptions {
        trust_profile: expected["trust_profile"].as_str().unwrap().to_string(),
        additional_trusted_roots_der: vec![sample_root_der(expected["trusted_root"].as_str().unwrap())],
        ..Default::default()
    };
    let codes = critical(&archive.verify(options));
    for code in expected["mixed-algorithms-legacy-87.luku"]["critical_codes_include"].as_array().unwrap() {
        assert!(codes.contains(&code.as_str().unwrap().to_string()), "{code} in {codes:?}");
    }
    // The regenerated new-form sample carries the expected record version.
    let sample = LukuFile::open(dir.join("mixed-algorithms.luku")).unwrap();
    let want = &expected["mixed-algorithms.luku"]["record_version"];
    assert!(sample.blocks.iter().flat_map(|b| b.batch.iter()).all(|r| &r["version"] == want));
}

#[test]
fn seal_only_registry_and_vectors_match_shared_samples() {
    use lukuid_sdk::archive_seals::{
        SealAlgorithm, DEFAULT_SELF_SEAL_ALGORITHMS, SEAL_ONLY_ALGORITHMS,
        SEAL_SELF_TEST_KNOWN_ANSWERS,
    };
    let registry = read_json(samples().join("algorithms/registry.json"));
    let ours: Vec<Value> = SEAL_ONLY_ALGORITHMS
        .iter()
        .map(|a| {
            json!({
                "name": a.name(),
                "oid": a.oid(),
                "public_key_bytes": a.public_key_bytes(),
                "signature_bytes": a.signature_bytes(),
            })
        })
        .collect();
    let shared: Vec<Value> = registry["seal_only_algorithms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            json!({
                "name": a["name"],
                "oid": a["oid"],
                "public_key_bytes": a["public_key_bytes"],
                "signature_bytes": a["signature_bytes"],
            })
        })
        .collect();
    assert_eq!(ours, shared);
    let default_names: Vec<&str> = DEFAULT_SELF_SEAL_ALGORITHMS.iter().map(|a| a.name()).collect();
    let shared_defaults: Vec<&str> = registry["default_self_seal_algorithms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(default_names, shared_defaults);

    // Seal-only algorithms must NEVER be accepted as primary registry algorithms.
    for alg in SEAL_ONLY_ALGORITHMS {
        assert!(SignatureAlgorithm::from_name(alg.name()).is_none());
    }

    let vectors = read_json(samples().join("algorithms/vectors.json"));
    for vector in vectors["seal_vectors"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let alg = SealAlgorithm::from_name(vector["alg"].as_str().unwrap()).expect(name);
        let key = vector["public_key"].as_str().unwrap();
        let sig = vector["signature"].as_str().unwrap();
        let msg = vector["message"].as_str().unwrap().as_bytes();
        match vector["expect"].as_str().unwrap() {
            "valid" => assert!(alg.verify_b64(key, msg, sig), "{name}"),
            "invalid" | "malformed" => assert!(!alg.verify_b64(key, msg, sig), "{name}"),
            other => panic!("unexpected expect {other}"),
        }
    }

    let shared_kats: Vec<(String, String, String, String)> = vectors["seal_known_answers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            let s = |f: &str| k[f].as_str().unwrap().to_string();
            (
                s("alg"),
                s("public_key_sha256"),
                s("secret_key_sha256"),
                s("deterministic_signature_sha256"),
            )
        })
        .collect();
    let our_kats: Vec<(String, String, String, String)> = SEAL_SELF_TEST_KNOWN_ANSWERS
        .iter()
        .map(|(a, b, c, d)| (a.to_string(), b.to_string(), c.to_string(), d.to_string()))
        .collect();
    assert_eq!(our_kats, shared_kats);
}

#[test]
fn archive_device_seal_origin_and_witness_end_to_end() {
    use lukuid_sdk::archive_seals::{
        canonical_payload, manifest_hash, DeviceArchiveSeal, DeviceOriginMatch, SealStrength,
    };
    let pki = mixed_pki();
    let origin = device(&pki, "ML-DSA-65");
    let witness = device(&pki, "ML-DSA-87");
    let (records, attachments) = origin.every_record_type(Some("1.1"));
    let exporter = SignatureAlgorithm::MlDsa65.generate();

    let dir = std::env::temp_dir().join(format!("lukuid-dev-seal-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("origin-and-witness.luku");
    let block = LukuFile::build_block_from_records(
        0,
        1_800_000_000,
        None,
        &origin.identity(),
        records,
        Some(&origin.certs),
    );
    // First export to obtain the canonical manifest_raw, then re-seal with origin + witness device seals.
    LukuFile::export_blocks_with_manifest(
        &path,
        vec![block.clone()],
        attachments.clone(),
        "Hardware-sealed test".into(),
        std::collections::HashMap::new(),
        &exporter,
        lukuid_sdk::luku::LukuExportOptions::default(),
    )
    .unwrap();
    let mut luku = LukuFile::open(&path).unwrap();
    // Read exact raw manifest bytes from the archive ZIP.
    let raw_zip = std::fs::read(&path).unwrap();
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(raw_zip)).unwrap();
    let mut exact_manifest = String::new();
    std::io::Read::read_to_string(&mut zip.by_name("manifest.json").unwrap(), &mut exact_manifest)
        .unwrap();
    let mhash = manifest_hash(exact_manifest.as_bytes());
    let ts = luku.manifest.created_at_utc as i64;
    let payload = canonical_payload(&mhash, ts);

    let witness_certs = &witness.certs;
    let origin_seal = DeviceArchiveSeal {
        alg: "ML-DSA-65".into(),
        created_at_utc: ts,
        device_id: origin.device_id.clone(),
        public_key: origin.public_key_b64.clone(),
        signature: origin.key.sign_b64(&payload),
        attestation_dac_der: None,
        attestation_manufacturer_der: None,
        attestation_intermediate_der: None,
        attestation_root_fingerprint: None,
    };
    let witness_seal = DeviceArchiveSeal {
        alg: "ML-DSA-87".into(),
        created_at_utc: ts,
        device_id: witness.device_id.clone(),
        public_key: witness.public_key_b64.clone(),
        signature: witness.key.sign_b64(&payload),
        attestation_dac_der: witness_certs.get("dac_der").cloned(),
        attestation_manufacturer_der: witness_certs.get("attestation_manufacturer_der").cloned(),
        attestation_intermediate_der: witness_certs.get("attestation_intermediate_der").cloned(),
        attestation_root_fingerprint: witness_certs.get("attestation_root_fingerprint").cloned(),
    };
    luku.seals_raw = Some(
        lukuid_sdk::archive_seals::create_with_options(
            exact_manifest.as_bytes(),
            ts,
            None,
            &[origin_seal, witness_seal],
        )
        .unwrap(),
    );
    let options = LukuVerifyOptions {
        trust_profile: "dev".into(),
        additional_trusted_roots_der: vec![pki.root_der.clone()],
        ..Default::default()
    };
    let (issues, report) = luku.verify_with_seal_report(options.clone());
    assert!(
        critical(&issues).is_empty(),
        "unexpected critical issues: {issues:?}"
    );
    assert_eq!(report.strength, SealStrength::HardwareOriginAttested);
    assert!(report.origin_device_matched_all);
    assert_eq!(report.witness_device_count, 1);
    assert_eq!(report.self_seal_algs.len(), 5);
    assert!(report.seals.iter().any(|s| s.seal_type == "device"
        && s.device_id.as_deref() == Some(origin.device_id.as_str())
        && s.origin_match == Some(DeviceOriginMatch::AllBlocks)));
    assert!(report.seals.iter().any(|s| s.seal_type == "device"
        && s.device_id.as_deref() == Some(witness.device_id.as_str())
        && s.origin_match == Some(DeviceOriginMatch::WitnessVerified)));

    // Tampered device signature fails closed.
    let mut bad_seals: Value = serde_json::from_str(luku.seals_raw.as_deref().unwrap()).unwrap();
    for seal in bad_seals["seals"].as_array_mut().unwrap() {
        if seal["type"] == "device" && seal["device_id"] == origin.device_id {
            let mut raw = base64::engine::general_purpose::STANDARD
                .decode(seal["signature"].as_str().unwrap())
                .unwrap();
            raw[10] ^= 0x01;
            seal["signature"] = json!(base64::engine::general_purpose::STANDARD.encode(raw));
        }
    }
    luku.seals_raw = Some(bad_seals.to_string());
    let (bad_issues, bad_report) = luku.verify_with_seal_report(options);
    assert_eq!(bad_report.strength, SealStrength::Invalid);
    assert!(critical(&bad_issues).contains(&"ARCHIVE_DEVICE_SEAL_INVALID".to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}
