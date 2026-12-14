// SPDX-License-Identifier: Apache-2.0
//! Throwaway in-test ML-DSA-65 PKI and device: root -> intermediate (OU lukuid-<profile>) ->
//! manufacturer / heartbeat authorities -> DAC / SLAC, all ML-DSA-65 (RFC 9881 OIDs, absent
//! parameters). The root is trusted only through `LukuVerifyOptions::additional_trusted_roots_der`;
//! nothing here relaxes verification.
#![allow(dead_code)]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use lukuid_sdk::luku::{LukuDeviceIdentity, LukuFile, LukuVerifyOptions};
use lukuid_sdk::mldsa;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const VENDOR: &str = "LUKUID";
/// 2026-01-01T00:00:00Z
pub const NOT_BEFORE: i64 = 1767225600;
/// 2056-01-01T00:00:00Z
pub const NOT_AFTER: i64 = 2713910400;

// ---------------------------------------------------------------- minimal DER encoder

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

/// DER INTEGER from big-endian magnitude bytes (adds a leading 00 when the high bit is set).
fn integer(bytes: &[u8]) -> Vec<u8> {
    let mut content = bytes.to_vec();
    if content.first().is_some_and(|b| b & 0x80 != 0) {
        content.insert(0, 0);
    }
    tlv(0x02, &content)
}

fn oid(der_content: &[u8]) -> Vec<u8> {
    tlv(0x06, der_content)
}

const OID_MLDSA65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_C: &[u8] = &[0x55, 0x04, 0x06];
const OID_O: &[u8] = &[0x55, 0x04, 0x0a];
const OID_OU: &[u8] = &[0x55, 0x04, 0x0b];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];

fn mldsa_alg_id() -> Vec<u8> {
    seq(&[oid(OID_MLDSA65)])
}

fn name(attrs: &[(&[u8], &str)]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = attrs
        .iter()
        .map(|(attr_oid, value)| tlv(0x31, &seq(&[oid(attr_oid), tlv(0x0c, value.as_bytes())])))
        .collect();
    seq(&rdns)
}

fn generalized_time(unix: i64) -> Vec<u8> {
    let t = chrono::DateTime::from_timestamp(unix, 0).unwrap();
    tlv(0x18, t.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

/// One ML-DSA-65 X.509 v3 certificate.
pub fn build_certificate(
    serial: &[u8],
    issuer: &[u8],
    subject: &[u8],
    subject_public_key: &[u8],
    not_before: i64,
    not_after: i64,
    issuer_key: &mldsa::SigningKey,
) -> Vec<u8> {
    let tbs = seq(&[
        tlv(0xa0, &integer(&[2])),
        integer(serial),
        mldsa_alg_id(),
        issuer.to_vec(),
        seq(&[generalized_time(not_before), generalized_time(not_after)]),
        subject.to_vec(),
        seq(&[mldsa_alg_id(), bit_string(subject_public_key)]),
    ]);
    let signature = mldsa::sign(issuer_key, &tbs);
    seq(&[tbs, mldsa_alg_id(), bit_string(&signature)])
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn random_seed() -> [u8; 32] {
    use rand_core::{OsRng, RngCore};
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    seed
}

pub fn pem(der: &[u8]) -> String {
    let b64 = BASE64.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

// ---------------------------------------------------------------- test PKI

pub struct TestPki {
    pub profile: String,
    pub root_name: Vec<u8>,
    pub root_key: mldsa::SigningKey,
    pub root_der: Vec<u8>,
    pub intermediate_name: Vec<u8>,
    pub intermediate_key: mldsa::SigningKey,
    pub intermediate_der: Vec<u8>,
    pub manufacturer_name: Vec<u8>,
    pub manufacturer_key: mldsa::SigningKey,
    pub manufacturer_der: Vec<u8>,
    pub heartbeat_name: Vec<u8>,
    pub heartbeat_key: mldsa::SigningKey,
    pub heartbeat_der: Vec<u8>,
}

impl TestPki {
    /// A fresh PKI whose intermediate carries OU `lukuid-<profile>` ("dev", "test", or "production").
    pub fn new(profile: &str) -> Self {
        let ou = match profile {
            "dev" => "lukuid-dev",
            "test" => "lukuid-test",
            _ => "lukuid-production",
        };
        let root_key = mldsa::signing_key_from_seed(&random_seed());
        let root_name = name(&[(OID_C, "EU"), (OID_O, "LukuID Test"), (OID_CN, "LukuID Test Root")]);
        let root_der = build_certificate(&[1], &root_name, &root_name, &mldsa::public_key_bytes(&root_key), NOT_BEFORE, NOT_AFTER, &root_key);

        let intermediate_key = mldsa::signing_key_from_seed(&random_seed());
        let intermediate_name = name(&[(OID_O, "LukuID Test"), (OID_OU, ou), (OID_CN, "LukuID Test Intermediate")]);
        let intermediate_der = build_certificate(&[2], &root_name, &intermediate_name, &mldsa::public_key_bytes(&intermediate_key), NOT_BEFORE, NOT_AFTER, &root_key);

        let manufacturer_key = mldsa::signing_key_from_seed(&random_seed());
        let manufacturer_name = name(&[(OID_O, "LukuID Test"), (OID_CN, "LukuID Test Manufacturer Authority")]);
        let manufacturer_der = build_certificate(&[3], &intermediate_name, &manufacturer_name, &mldsa::public_key_bytes(&manufacturer_key), NOT_BEFORE, NOT_AFTER, &intermediate_key);

        let heartbeat_key = mldsa::signing_key_from_seed(&random_seed());
        let heartbeat_name = name(&[(OID_O, "LukuID Test"), (OID_CN, "LukuID Test Heartbeat Authority")]);
        let heartbeat_der = build_certificate(&[4], &intermediate_name, &heartbeat_name, &mldsa::public_key_bytes(&heartbeat_key), NOT_BEFORE, NOT_AFTER, &intermediate_key);

        Self {
            profile: profile.to_string(),
            root_name,
            root_key,
            root_der,
            intermediate_name,
            intermediate_key,
            intermediate_der,
            manufacturer_name,
            manufacturer_key,
            manufacturer_der,
            heartbeat_name,
            heartbeat_key,
            heartbeat_der,
        }
    }

    pub fn root_fingerprint(&self) -> String {
        sha256_hex(&self.root_der)
    }

    pub fn issue_dac(&self, device_public_key: &[u8], vendor: &str, serial: &[u8], not_before: i64, not_after: i64) -> Vec<u8> {
        let subject = name(&[(OID_O, vendor), (OID_CN, &hex::encode_upper(&device_public_key[..4]))]);
        build_certificate(serial, &self.manufacturer_name, &subject, device_public_key, not_before, not_after, &self.manufacturer_key)
    }

    pub fn issue_slac(&self, device_public_key: &[u8], serial: &[u8], not_before: i64, not_after: i64) -> Vec<u8> {
        let subject = name(&[(OID_O, VENDOR), (OID_CN, &format!("SLAC {}", hex::encode_upper(&device_public_key[..4])))]);
        build_certificate(serial, &self.heartbeat_name, &subject, device_public_key, not_before, not_after, &self.heartbeat_key)
    }

    /// Strict verification options trusting this PKI's root (plus the built-in LukuID root).
    pub fn options(&self) -> LukuVerifyOptions {
        LukuVerifyOptions {
            allow_untrusted_roots: false,
            skip_certificate_temporal_checks: true,
            trust_profile: self.profile.clone(),
            additional_trusted_roots_der: vec![self.root_der.clone()],
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------- test device

pub struct TestDevice {
    pub key: mldsa::SigningKey,
    pub public_key: Vec<u8>,
    pub public_key_b64: String,
    pub device_id: String,
    pub dac_der: Vec<u8>,
    pub slac_der: Vec<u8>,
    pub dac_serial: String,
    pub slac_serial: String,
    pub last_sync_utc: i64,
    pub attestation_root_fingerprint: String,
    pub heartbeat_root_fingerprint: String,
    pub manufacturer_der: Vec<u8>,
    pub heartbeat_der: Vec<u8>,
    pub intermediate_der: Vec<u8>,
}

impl TestDevice {
    /// A device with a DAC (serial `00 a1 ...`, leading 00 kept) and a SLAC under `pki`.
    pub fn new(pki: &TestPki) -> Self {
        Self::with_key(pki, mldsa::signing_key_from_seed(&random_seed()))
    }

    pub fn with_key(pki: &TestPki, key: mldsa::SigningKey) -> Self {
        let public_key = mldsa::public_key_bytes(&key);
        let dac_serial_bytes = [0xa1, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let slac_serial_bytes = [0x51, 0xac, 0x00, 0x01];
        let dac_der = pki.issue_dac(&public_key, VENDOR, &dac_serial_bytes, NOT_BEFORE, NOT_AFTER);
        let slac_der = pki.issue_slac(&public_key, &slac_serial_bytes, NOT_BEFORE, NOT_AFTER);
        Self {
            public_key_b64: BASE64.encode(&public_key),
            device_id: hex::encode_upper(&public_key[..4]),
            public_key,
            key,
            dac_der,
            slac_der,
            // INTEGER content octets incl. the leading 00 the high bit forces.
            dac_serial: "00a102030405060708".to_string(),
            slac_serial: "51ac0001".to_string(),
            last_sync_utc: 1_767_300_000,
            attestation_root_fingerprint: pki.root_fingerprint(),
            heartbeat_root_fingerprint: pki.root_fingerprint(),
            manufacturer_der: pki.manufacturer_der.clone(),
            heartbeat_der: pki.heartbeat_der.clone(),
            intermediate_der: pki.intermediate_der.clone(),
        }
    }

    pub fn identity(&self) -> LukuDeviceIdentity {
        LukuDeviceIdentity {
            device_id: self.device_id.clone(),
            public_key: self.public_key_b64.clone(),
            vendor: Some(VENDOR.to_string()),
        }
    }

    /// The record `identity` object (binding values + root fingerprints, no certificates).
    pub fn identity_json(&self) -> Value {
        json!({
            "version": 1,
            "alg": mldsa::ALG,
            "dac_serial": self.dac_serial,
            "slac_serial": self.slac_serial,
            "attestation_root_fingerprint": self.attestation_root_fingerprint,
            "heartbeat_root_fingerprint": self.heartbeat_root_fingerprint,
            "last_sync_utc": self.last_sync_utc,
        })
    }

    /// Record `identity` that also carries the DAC/SLAC chains, so exports lift them into the block.
    pub fn identity_json_with_certs(&self) -> Value {
        let mut identity = self.identity_json();
        let obj = identity.as_object_mut().unwrap();
        obj.insert("dac_der".into(), json!(BASE64.encode(&self.dac_der)));
        obj.insert("attestation_manufacturer_der".into(), json!(BASE64.encode(&self.manufacturer_der)));
        obj.insert("attestation_intermediate_der".into(), json!(BASE64.encode(&self.intermediate_der)));
        obj.insert("slac_der".into(), json!(BASE64.encode(&self.slac_der)));
        obj.insert("heartbeat_der".into(), json!(BASE64.encode(&self.heartbeat_der)));
        obj.insert("heartbeat_intermediate_der".into(), json!(BASE64.encode(&self.intermediate_der)));
        identity
    }

    /// Block-level certificate map for `LukuFile::build_block_from_records(.., Some(&certs))`.
    pub fn common_certs(&self) -> HashMap<String, String> {
        HashMap::from([
            ("dac_der".to_string(), BASE64.encode(&self.dac_der)),
            ("attestation_manufacturer_der".to_string(), BASE64.encode(&self.manufacturer_der)),
            ("attestation_intermediate_der".to_string(), BASE64.encode(&self.intermediate_der)),
            ("attestation_root_fingerprint".to_string(), self.attestation_root_fingerprint.clone()),
            ("slac_der".to_string(), BASE64.encode(&self.slac_der)),
            ("heartbeat_der".to_string(), BASE64.encode(&self.heartbeat_der)),
            ("heartbeat_intermediate_der".to_string(), BASE64.encode(&self.intermediate_der)),
            ("heartbeat_root_fingerprint".to_string(), self.heartbeat_root_fingerprint.clone()),
        ])
    }

    /// Genesis anchor: base64(SHA-256(raw public key)).
    pub fn genesis(&self) -> String {
        BASE64.encode(Sha256::digest(&self.public_key))
    }

    /// Sets `alg` (and record `version` "1.1" when the record has none, so `alg` is signed per
    /// Algorithm Binding), recomputes the canonical string (Identity Binding Suffix included)
    /// from the record's own fields, signs it, and stores both. Returns the signature (base64).
    pub fn sign_record(&self, record: &mut Value) -> String {
        record["alg"] = json!(mldsa::ALG);
        if record.get("version").is_none() {
            record["version"] = json!(RECORD_VERSION);
        }
        let canonical = LukuFile::recompute_canonical_string(record, &self.device_id, &self.public_key_b64)
            .expect("known record type");
        record["canonical_string"] = json!(canonical);
        let signature = mldsa::sign_b64(&self.key, canonical.as_bytes());
        record["signature"] = json!(signature);
        signature
    }

    /// Signs an exact canonical string (for tests that need a hand-made one).
    pub fn sign(&self, message: &[u8]) -> String {
        mldsa::sign_b64(&self.key, message)
    }

    /// A record envelope (dotluku "Record Envelope Projection") for `record`.
    pub fn envelope(&self, record: &Value) -> Value {
        let mut envelope = record.clone();
        let obj = envelope.as_object_mut().unwrap();
        obj.insert("device".into(), json!({ "vendor": VENDOR, "device_id": self.device_id, "public_key": self.public_key_b64 }));
        obj.insert("attestation_dac_der".into(), json!(BASE64.encode(&self.dac_der)));
        obj.insert("attestation_manufacturer_der".into(), json!(BASE64.encode(&self.manufacturer_der)));
        obj.insert("attestation_intermediate_der".into(), json!(BASE64.encode(&self.intermediate_der)));
        obj.insert("attestation_root_fingerprint".into(), json!(self.attestation_root_fingerprint));
        obj.insert("heartbeat_slac_der".into(), json!(BASE64.encode(&self.slac_der)));
        obj.insert("heartbeat_der".into(), json!(BASE64.encode(&self.heartbeat_der)));
        obj.insert("heartbeat_intermediate_der".into(), json!(BASE64.encode(&self.intermediate_der)));
        obj.insert("heartbeat_root_fingerprint".into(), json!(self.heartbeat_root_fingerprint));
        envelope
    }
}

/// Record version producers emit: 1.1 signs `alg` in the canonical string (Algorithm Binding).
pub const RECORD_VERSION: &str = "1.1";

/// Signature Digest Link: base64(SHA-256(raw signature bytes)).
pub fn link(signature_b64: &str) -> String {
    mldsa::signature_digest_link(signature_b64).expect("3309-byte ML-DSA-65 signature")
}

/// A fresh random ML-DSA-65 exporter key.
pub fn exporter_key() -> mldsa::SigningKey {
    mldsa::signing_key_from_seed(&random_seed())
}

/// A native animal-profile scan record (unsigned; call `TestDevice::sign_record`).
pub fn animal_scan(device: &TestDevice, id: &str, ctr: u64, timestamp_utc: u64, previous_signature: &str) -> Value {
    json!({
        "type": "scan",
        "id": id,
        "previous_signature": previous_signature,
        "identity": device.identity_json(),
        "payload": {
            "ctr": ctr,
            "timestamp_utc": timestamp_utc,
            "uptime_us": 1000000,
            "firmware": "v1.0.0",
            "profile": "animal",
            "protocol": "FDX-B",
            "scan_version": "1.0.0",
            "tag_id": format!("98109810981{:04}", ctr % 10000),
            "temperature_c": 38.5
        }
    })
}

/// A signed chain of `count` native scans starting at genesis.
pub fn signed_scan_chain(device: &TestDevice, count: u64, start_ts: u64) -> Vec<Value> {
    let mut previous = device.genesis();
    let mut records = Vec::new();
    for i in 0..count {
        let mut record = animal_scan(device, &format!("LUKUID-{}-{}", start_ts + i, i + 1), i + 1, start_ts + i * 60, &previous);
        let sig = device.sign_record(&mut record);
        previous = link(&sig);
        records.push(record);
    }
    records
}

pub fn codes(issues: &[lukuid_sdk::VerificationIssue]) -> Vec<String> {
    issues.iter().map(|i| i.code.clone()).collect()
}

pub fn critical_codes(issues: &[lukuid_sdk::VerificationIssue]) -> Vec<String> {
    issues
        .iter()
        .filter(|i| i.criticality == lukuid_sdk::Criticality::Critical)
        .map(|i| i.code.clone())
        .collect()
}
