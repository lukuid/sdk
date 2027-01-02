// SPDX-License-Identifier: Apache-2.0
//! Archive-level seals (`seals.json`, dotluku "Archive seals"):
//! - Multi-algorithm NIST `self` seals spanning FIPS 204 (ML-DSA-65, ML-DSA-87),
//!   FIPS 205 (SLH-DSA-SHA2-192f, SLH-DSA-SHAKE-128f), and FIPS 186-5 (ES384).
//! - Optional hardware-attested `device` seals signed by connected LukuID devices
//!   (originating record signers and same-root hardware co-witnesses) over the
//!   domain-separated `LUKUID-ARCHIVE-SEAL-V1` manifest-hash payload.
//! - Optional offline `platform` seals (Android StrongBox / TEE hardware attestation).

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ring::rand::SecureRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair as RingKeyPair, UnparsedPublicKey, ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use slh_dsa::signature::Keypair as _;
use slh_dsa::{Sha2_192f, Shake128f, SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey};
use std::collections::HashSet;

use crate::algorithms::{decode_b64_strict, device_id_for_public_key, SignatureAlgorithm};
use crate::luku::{Criticality, LukuVerifyOptions, VerificationIssue};

/// All algorithms accepted for `seals.json` `self` seals: the primary PQC Signature Algorithm
/// Registry (`ML-DSA-65`, `ML-DSA-87`) plus the seal-only extension algorithms (`SLH-DSA-SHA2-192f`,
/// `SLH-DSA-SHAKE-128f`, `ES384`). Seal-only algorithms are strictly forbidden outside `self` seals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SealAlgorithm {
    MlDsa65,
    MlDsa87,
    SlhDsaSha2_192f,
    SlhDsaShake128f,
    Es384,
}

/// Default `self` seal algorithm suite emitted by SDK archive exports: all five NIST-standardized
/// algorithms across lattice PQC (FIPS 204), stateless hash-based PQC (FIPS 205 SHA-2 & SHAKE256),
/// and classical elliptic-curve (FIPS 186-5 P-384).
pub const DEFAULT_SELF_SEAL_ALGORITHMS: &[SealAlgorithm] = &[
    SealAlgorithm::MlDsa65,
    SealAlgorithm::MlDsa87,
    SealAlgorithm::SlhDsaSha2_192f,
    SealAlgorithm::SlhDsaShake128f,
    SealAlgorithm::Es384,
];

/// Seal-only algorithms (mirroring `seal_only_algorithms` in `samples/algorithms/registry.json`).
pub const SEAL_ONLY_ALGORITHMS: &[SealAlgorithm] = &[
    SealAlgorithm::SlhDsaSha2_192f,
    SealAlgorithm::SlhDsaShake128f,
    SealAlgorithm::Es384,
];

/// Known answers for deterministic FIPS 205 SLH-DSA seal algorithms (cross-checked with OpenSSL 3.5.5,
/// matching `seal_known_answers` in `samples/algorithms/vectors.json`).
pub const SEAL_SELF_TEST_KNOWN_ANSWERS: &[(&str, &str, &str, &str)] = &[
    (
        "SLH-DSA-SHA2-192f",
        "305951b67f8a79021a7f6ad01ac0e4ecc111f7c8aeb07579741431f1e6cbe9d9",
        "13d9d4e00ef66bcd20e6ee5b53a3f94227e607c849a9805985b52846203688b2",
        "e0134f43872fb0899e3f6305e6b0536ce9b4cbf621110c7f354562fcbc55cc41",
    ),
    (
        "SLH-DSA-SHAKE-128f",
        "99197c0060fec43eaefd42ebb68848f66cf3b2db814670dee2ac5c37d4aade64",
        "215e7d26a839c7a4d619e378003d8e60e8009ee317280c279a0382bf2ea5898f",
        "1f2ddf6353f9e6ed072739a4dcce15f7ff838124247b7c791edd473e36f91364",
    ),
];

impl SealAlgorithm {
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::SlhDsaSha2_192f => "SLH-DSA-SHA2-192f",
            Self::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            Self::Es384 => "ES384",
        }
    }

    pub fn oid(self) -> &'static str {
        match self {
            Self::MlDsa65 => SignatureAlgorithm::MlDsa65.oid(),
            Self::MlDsa87 => SignatureAlgorithm::MlDsa87.oid(),
            Self::SlhDsaSha2_192f => "2.16.840.1.101.3.4.3.23",
            Self::SlhDsaShake128f => "2.16.840.1.101.3.4.3.27",
            Self::Es384 => "1.2.840.10045.4.3.3",
        }
    }

    pub fn family(self) -> &'static str {
        match self {
            Self::MlDsa65 => "FIPS 204 Lattice PQC",
            Self::MlDsa87 => "FIPS 204 Lattice PQC",
            Self::SlhDsaSha2_192f => "FIPS 205 Hash PQC (SHA-2)",
            Self::SlhDsaShake128f => "FIPS 205 Hash PQC (SHAKE256)",
            Self::Es384 => "FIPS 186-5 Classical EC (P-384)",
        }
    }

    pub fn is_post_quantum(self) -> bool {
        !matches!(self, Self::Es384)
    }

    pub fn public_key_bytes(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::SlhDsaSha2_192f => 48,
            Self::SlhDsaShake128f => 32,
            Self::Es384 => 97,
        }
    }

    pub fn signature_bytes(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
            Self::SlhDsaSha2_192f => 35664,
            Self::SlhDsaShake128f => 17088,
            Self::Es384 => 96,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            "SLH-DSA-SHA2-192f" => Some(Self::SlhDsaSha2_192f),
            "SLH-DSA-SHAKE-128f" => Some(Self::SlhDsaShake128f),
            "ES384" => Some(Self::Es384),
            _ => None,
        }
    }

    /// Generates a fresh ephemeral key pair and signs `message`, returning `(public_key, signature)`.
    pub fn generate_and_sign(self, message: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        match self {
            Self::MlDsa65 => {
                let kp = SignatureAlgorithm::MlDsa65.generate();
                Ok((kp.public_key_bytes(), kp.sign(message)))
            }
            Self::MlDsa87 => {
                let kp = SignatureAlgorithm::MlDsa87.generate();
                Ok((kp.public_key_bytes(), kp.sign(message)))
            }
            Self::SlhDsaSha2_192f => {
                let mut seed = [0u8; 72];
                let mut opt_rand = [0u8; 24];
                fill_random(&mut seed)?;
                fill_random(&mut opt_rand)?;
                let sk = SlhSigningKey::<Sha2_192f>::slh_keygen_internal(
                    &seed[0..24],
                    &seed[24..48],
                    &seed[48..72],
                );
                let pk = sk.verifying_key().to_bytes().as_slice().to_vec();
                let sig = sk
                    .try_sign_with_context(message, &[], Some(&opt_rand))
                    .map_err(|_| "SLH-DSA-SHA2-192f signing failed".to_string())?
                    .to_bytes()
                    .as_slice()
                    .to_vec();
                Ok((pk, sig))
            }
            Self::SlhDsaShake128f => {
                let mut seed = [0u8; 48];
                let mut opt_rand = [0u8; 16];
                fill_random(&mut seed)?;
                fill_random(&mut opt_rand)?;
                let sk = SlhSigningKey::<Shake128f>::slh_keygen_internal(
                    &seed[0..16],
                    &seed[16..32],
                    &seed[32..48],
                );
                let pk = sk.verifying_key().to_bytes().as_slice().to_vec();
                let sig = sk
                    .try_sign_with_context(message, &[], Some(&opt_rand))
                    .map_err(|_| "SLH-DSA-SHAKE-128f signing failed".to_string())?
                    .to_bytes()
                    .as_slice()
                    .to_vec();
                Ok((pk, sig))
            }
            Self::Es384 => {
                let rng = ring::rand::SystemRandom::new();
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
                    .map_err(|_| "ES384 key generation failed".to_string())?;
                let kp = EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P384_SHA384_FIXED_SIGNING,
                    pkcs8.as_ref(),
                    &rng,
                )
                .map_err(|_| "ES384 key load failed".to_string())?;
                let pk = kp.public_key().as_ref().to_vec();
                let sig = kp
                    .sign(&rng, message)
                    .map_err(|_| "ES384 signing failed".to_string())?
                    .as_ref()
                    .to_vec();
                if pk.len() != 97 || pk[0] != 0x04 || sig.len() != 96 {
                    return Err("Nonconforming ES384 key or signature size".into());
                }
                Ok((pk, sig))
            }
        }
    }

    /// Deterministic keygen + signing for FIPS 205 SLH-DSA known-answer self-tests.
    pub fn slh_dsa_deterministic_kat(
        self,
        seed: &[u8],
        message: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), String> {
        match self {
            Self::SlhDsaSha2_192f => {
                if seed.len() != 72 {
                    return Err("SLH-DSA-SHA2-192f seed must be 72 bytes".into());
                }
                let sk = SlhSigningKey::<Sha2_192f>::slh_keygen_internal(
                    &seed[0..24],
                    &seed[24..48],
                    &seed[48..72],
                );
                let pk = sk.verifying_key().to_bytes().as_slice().to_vec();
                let sk_bytes = sk.to_bytes().as_slice().to_vec();
                let sig = sk
                    .try_sign_with_context(message, &[], None)
                    .map_err(|_| "SLH-DSA-SHA2-192f deterministic sign failed".to_string())?
                    .to_bytes()
                    .as_slice()
                    .to_vec();
                Ok((pk, sk_bytes, sig))
            }
            Self::SlhDsaShake128f => {
                if seed.len() != 48 {
                    return Err("SLH-DSA-SHAKE-128f seed must be 48 bytes".into());
                }
                let sk = SlhSigningKey::<Shake128f>::slh_keygen_internal(
                    &seed[0..16],
                    &seed[16..32],
                    &seed[32..48],
                );
                let pk = sk.verifying_key().to_bytes().as_slice().to_vec();
                let sk_bytes = sk.to_bytes().as_slice().to_vec();
                let sig = sk
                    .try_sign_with_context(message, &[], None)
                    .map_err(|_| "SLH-DSA-SHAKE-128f deterministic sign failed".to_string())?
                    .to_bytes()
                    .as_slice()
                    .to_vec();
                Ok((pk, sk_bytes, sig))
            }
            _ => Err(format!("{} is not an SLH-DSA algorithm", self.name())),
        }
    }

    pub fn verify(self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if public_key.len() != self.public_key_bytes() || signature.len() != self.signature_bytes() {
            return false;
        }
        match self {
            Self::MlDsa65 => SignatureAlgorithm::MlDsa65.verify(public_key, message, signature),
            Self::MlDsa87 => SignatureAlgorithm::MlDsa87.verify(public_key, message, signature),
            Self::SlhDsaSha2_192f => {
                let Ok(vk) = SlhVerifyingKey::<Sha2_192f>::try_from(public_key) else {
                    return false;
                };
                let Ok(sig) = slh_dsa::Signature::<Sha2_192f>::try_from(signature) else {
                    return false;
                };
                vk.try_verify_with_context(message, &[], &sig).is_ok()
            }
            Self::SlhDsaShake128f => {
                let Ok(vk) = SlhVerifyingKey::<Shake128f>::try_from(public_key) else {
                    return false;
                };
                let Ok(sig) = slh_dsa::Signature::<Shake128f>::try_from(signature) else {
                    return false;
                };
                vk.try_verify_with_context(message, &[], &sig).is_ok()
            }
            Self::Es384 => {
                if public_key.first().copied() != Some(0x04) {
                    return false;
                }
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key)
                    .verify(message, signature)
                    .is_ok()
            }
        }
    }

    pub fn verify_b64(self, public_key_b64: &str, message: &[u8], signature_b64: &str) -> bool {
        let Some(pk) = decode_b64_strict(public_key_b64) else {
            return false;
        };
        let Some(sig) = decode_b64_strict(signature_b64) else {
            return false;
        };
        self.verify(&pk, message, &sig)
    }
}

fn fill_random(dest: &mut [u8]) -> Result<(), String> {
    ring::rand::SystemRandom::new()
        .fill(dest)
        .map_err(|_| "System random source unavailable".to_string())
}

/// Hardware-signed archive seal produced by a connected LukuID device via `seal_archive`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceArchiveSeal {
    pub alg: String,
    pub created_at_utc: i64,
    pub device_id: String,
    pub public_key: String,
    pub signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_dac_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_manufacturer_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_intermediate_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_root_fingerprint: Option<String>,
}

/// Overall archive seal strength tier computed strictly from verified cryptographic checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealStrength {
    /// At least one verified `device` seal matches DAC-verified originating record key(s).
    HardwareOriginAttested,
    /// At least one verified `device` seal comes from a DAC-verified co-witness LukuID device.
    HardwareWitnessAttested,
    /// Verified Android StrongBox/TEE platform hardware seal + valid self seal(s).
    PlatformAttested,
    /// Valid post-quantum (and optional classical) self seal(s) only.
    SelfSealed,
    /// One or more critical archive seal verification checks failed.
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceOriginMatch {
    /// Same DAC-verified hardware public key signed every block in the archive.
    AllBlocks,
    /// Same DAC-verified hardware public key signed some (not all) blocks in a multi-device archive.
    PartialBlocks,
    /// Independent LukuID device whose attached DAC chain verified against the pinned trust root.
    WitnessVerified,
    /// Raw signature verified, but no verified DAC chain authenticates the device key.
    Unattested,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedSeal {
    pub seal_type: String,
    pub alg: String,
    pub family: String,
    pub post_quantum: bool,
    pub verified: bool,
    pub created_at_utc: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_match: Option<DeviceOriginMatch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_block_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_block_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchiveSealReport {
    pub strength: SealStrength,
    pub manifest_hash: String,
    pub created_at_utc: Option<i64>,
    pub self_seal_verified: bool,
    pub self_seal_algs: Vec<String>,
    pub device_seal_verified: bool,
    pub origin_device_matched_all: bool,
    pub origin_device_matched_any: bool,
    pub witness_device_count: usize,
    pub android_hardware_level: Option<String>,
    pub platform_seal_unsupported: bool,
    pub seals: Vec<VerifiedSeal>,
}

/// Verified block hardware identities passed from `LukuFile::verify` into seal verification so
/// `device` seals are cross-bound strictly against DAC-authenticated archive blocks.
#[derive(Debug, Clone)]
pub struct VerifiedBlockIdentity {
    pub device_id: String,
    pub public_key: String,
    pub alg: Option<String>,
    pub dac_verified: bool,
}

trait PlatformSealProvider {
    fn available(&self) -> bool;
    fn create_seal(&self, canonical_payload: &[u8], created_at_utc: i64) -> Result<Value, String>;
}

// No desktop OS currently supplies a bundled, independently verifiable hardware attestation
// path in this SDK. Native providers are registered here only after their offline verifier exists.
fn platform_providers() -> Vec<Box<dyn PlatformSealProvider>> {
    Vec::new()
}

fn issue(code: &str, message: &str, criticality: Criticality) -> VerificationIssue {
    VerificationIssue {
        code: code.into(),
        message: message.into(),
        criticality,
    }
}

pub fn manifest_hash(manifest: &[u8]) -> String {
    hex::encode(Sha256::digest(manifest))
}

pub fn canonical_payload(hash: &str, timestamp: i64) -> Vec<u8> {
    format!(
        "LUKUID-ARCHIVE-SEAL-V1\nmanifest_hash_alg=SHA-256\nmanifest_hash={hash}\ncreated_at_utc={timestamp}"
    )
    .into_bytes()
}

fn key_fingerprint_b64(public_key_b64: &str) -> Option<String> {
    let raw = decode_b64_strict(public_key_b64)?;
    Some(hex::encode(&Sha256::digest(&raw)[..8]))
}

/// Creates `seals.json` with all five default NIST self-seals (`ML-DSA-65`, `ML-DSA-87`,
/// `SLH-DSA-SHA2-192f`, `SLH-DSA-SHAKE-128f`, `ES384`) and no device seals.
pub(crate) fn create(manifest: &[u8], timestamp: i64) -> Result<String, String> {
    create_with_options(manifest, timestamp, None, &[])
}

/// Creates `seals.json` with the requested self-seal algorithms (defaulting to all five NIST
/// algorithms) and optional pre-signed `device_seals`. When `device_seals` are supplied, every
/// device seal is cryptographically verified against `manifest` before writing and all seals share
/// the device seal's `created_at_utc`.
pub fn create_with_options(
    manifest: &[u8],
    timestamp: i64,
    self_algs: Option<&[String]>,
    device_seals: &[DeviceArchiveSeal],
) -> Result<String, String> {
    create_with_providers_and_devices(
        manifest,
        timestamp,
        self_algs,
        device_seals,
        platform_providers(),
    )
}

fn create_with_providers_and_devices(
    manifest: &[u8],
    timestamp: i64,
    self_algs: Option<&[String]>,
    device_seals: &[DeviceArchiveSeal],
    providers: Vec<Box<dyn PlatformSealProvider>>,
) -> Result<String, String> {
    let shared_ts = if let Some(first) = device_seals.first() {
        if first.created_at_utc < 0 {
            return Err("Device archive seal timestamp is negative".into());
        }
        first.created_at_utc
    } else {
        if timestamp < 0 {
            return Err("Archive seal timestamp is negative".into());
        }
        timestamp
    };

    let hash = manifest_hash(manifest);
    let canonical = canonical_payload(&hash, shared_ts);

    let resolved_algs: Vec<SealAlgorithm> = match self_algs {
        Some(names) => {
            if names.is_empty() {
                return Err("At least one self seal algorithm is required".into());
            }
            let mut out = Vec::with_capacity(names.len());
            for name in names {
                let alg = SealAlgorithm::from_name(name)
                    .ok_or_else(|| format!("Self seal algorithm {name:?} is not supported"))?;
                if !out.contains(&alg) {
                    out.push(alg);
                }
            }
            out
        }
        None => DEFAULT_SELF_SEAL_ALGORITHMS.to_vec(),
    };
    if !resolved_algs.iter().any(|alg| alg.is_post_quantum()) {
        return Err("At least one post-quantum self seal algorithm is required".into());
    }

    let mut seals: Vec<Value> = Vec::new();
    for alg in resolved_algs {
        let (pk, sig) = alg.generate_and_sign(&canonical)?;
        if !alg.verify(&pk, &canonical, &sig) {
            return Err(format!("Generated {} self seal failed self-verification", alg.name()));
        }
        seals.push(json!({
            "type": "self",
            "alg": alg.name(),
            "created_at_utc": shared_ts,
            "public_key": BASE64.encode(pk),
            "signature": BASE64.encode(sig),
        }));
    }

    let mut seen_device_ids = HashSet::new();
    for ds in device_seals {
        if ds.created_at_utc != shared_ts {
            return Err("Device seals do not share one canonical payload timestamp".into());
        }
        let alg = SignatureAlgorithm::from_name(&ds.alg).ok_or_else(|| {
            format!("Device seal algorithm {:?} is not in the signature algorithm registry", ds.alg)
        })?;
        let pk = alg
            .decode_public_key_b64(&ds.public_key)
            .ok_or_else(|| format!("Device seal public key invalid for {}", alg.name()))?;
        let expected_id = device_id_for_public_key(&pk)
            .ok_or_else(|| "Unable to derive device_id from device seal public key".to_string())?;
        if expected_id != ds.device_id {
            return Err(format!(
                "Device seal device_id {} does not match public key ({expected_id})",
                ds.device_id
            ));
        }
        if !alg.verify_b64(&ds.public_key, &canonical, &ds.signature) {
            return Err(format!(
                "Device seal from {} failed cryptographic verification",
                ds.device_id
            ));
        }
        if !seen_device_ids.insert(ds.device_id.clone()) {
            continue;
        }
        let mut obj = json!({
            "type": "device",
            "alg": alg.name(),
            "created_at_utc": shared_ts,
            "device_id": ds.device_id,
            "public_key": ds.public_key,
            "signature": ds.signature,
        });
        if let Value::Object(ref mut map) = obj {
            if let Some(v) = ds.attestation_dac_der.as_deref().filter(|s| !s.is_empty()) {
                map.insert("attestation_dac_der".into(), Value::String(v.into()));
            }
            if let Some(v) = ds.attestation_manufacturer_der.as_deref().filter(|s| !s.is_empty()) {
                map.insert("attestation_manufacturer_der".into(), Value::String(v.into()));
            }
            if let Some(v) = ds.attestation_intermediate_der.as_deref().filter(|s| !s.is_empty()) {
                map.insert("attestation_intermediate_der".into(), Value::String(v.into()));
            }
            if let Some(v) = ds.attestation_root_fingerprint.as_deref().filter(|s| !s.is_empty()) {
                map.insert("attestation_root_fingerprint".into(), Value::String(v.into()));
            }
        }
        seals.push(obj);
    }

    for provider in providers {
        if provider.available() {
            match provider.create_seal(&canonical, shared_ts) {
                Ok(seal) => seals.push(seal),
                Err(error) => log::warn!("Archive platform seal provider failed: {error}"),
            }
        }
    }

    serde_json::to_string_pretty(&json!({
        "version": 1,
        "manifest_hash": { "alg": "SHA-256", "value": hash },
        "seals": seals
    }))
    .map_err(|error| error.to_string())
}

fn pem_from_b64_der(value: Option<&str>) -> Option<String> {
    let raw = decode_b64_strict(value?.trim())?;
    let b64 = BASE64.encode(raw);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).ok()?);
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    Some(pem)
}

/// Verifies `seals.json` without block/PKI context (structural + cryptographic seal checks only).
pub(crate) fn verify(seals_raw: Option<&str>, manifest: &[u8]) -> Vec<VerificationIssue> {
    verify_with_context(seals_raw, manifest, &[], None).1
}

/// Full offline verification of `seals.json`, cross-binding `device` seals against DAC-verified
/// archive blocks and validating witness DAC chains against pinned roots + CRL.
pub fn verify_with_context(
    seals_raw: Option<&str>,
    manifest: &[u8],
    blocks: &[VerifiedBlockIdentity],
    options: Option<&LukuVerifyOptions>,
) -> (ArchiveSealReport, Vec<VerificationIssue>) {
    let hash = manifest_hash(manifest);
    let mut report = ArchiveSealReport {
        strength: SealStrength::Invalid,
        manifest_hash: hash.clone(),
        created_at_utc: None,
        self_seal_verified: false,
        self_seal_algs: Vec::new(),
        device_seal_verified: false,
        origin_device_matched_all: false,
        origin_device_matched_any: false,
        witness_device_count: 0,
        android_hardware_level: None,
        platform_seal_unsupported: false,
        seals: Vec::new(),
    };
    let mut issues = Vec::new();

    let Some(raw) = seals_raw else {
        issues.push(issue(
            "ARCHIVE_SEALS_MISSING",
            "The required seals.json file is missing.",
            Criticality::Critical,
        ));
        return (report, issues);
    };
    let Ok(root): Result<Value, _> = serde_json::from_str(raw) else {
        issues.push(issue(
            "ARCHIVE_SEALS_MALFORMED",
            "seals.json is not valid JSON.",
            Criticality::Critical,
        ));
        return (report, issues);
    };
    let Some(seals) = root.get("seals").and_then(Value::as_array) else {
        issues.push(issue(
            "ARCHIVE_SEALS_MALFORMED",
            "seals.json has no seals array.",
            Criticality::Critical,
        ));
        return (report, issues);
    };
    if root.get("version").and_then(Value::as_u64) != Some(1)
        || root.pointer("/manifest_hash/alg").and_then(Value::as_str) != Some("SHA-256")
        || seals.is_empty()
    {
        issues.push(issue(
            "ARCHIVE_SEALS_MALFORMED",
            "seals.json has invalid required fields.",
            Criticality::Critical,
        ));
        return (report, issues);
    }
    if root.pointer("/manifest_hash/value").and_then(Value::as_str) != Some(hash.as_str()) {
        issues.push(issue(
            "ARCHIVE_SEALS_MANIFEST_HASH_MISMATCH",
            "seals.json does not commit to the exact manifest.json bytes.",
            Criticality::Critical,
        ));
        return (report, issues);
    }

    let mut valid_pq_self = false;
    let mut self_seal_failed = false;
    let mut device_seal_failed = false;
    let mut platform_seal_failed = false;
    let mut shared_timestamp: Option<i64> = None;

    for seal in seals {
        let Some(kind) = seal.get("type").and_then(Value::as_str) else {
            issues.push(issue(
                "ARCHIVE_SEALS_MALFORMED",
                "A seal has no type.",
                Criticality::Critical,
            ));
            continue;
        };
        let Some(timestamp) = seal
            .get("created_at_utc")
            .and_then(Value::as_i64)
            .filter(|time| *time >= 0)
        else {
            issues.push(issue(
                "ARCHIVE_SEALS_MALFORMED",
                "A seal has an invalid timestamp.",
                Criticality::Critical,
            ));
            continue;
        };
        if shared_timestamp.is_some_and(|expected| expected != timestamp) {
            issues.push(issue(
                "ARCHIVE_SEALS_MALFORMED",
                "Seals do not share one canonical payload timestamp.",
                Criticality::Critical,
            ));
            continue;
        }
        shared_timestamp = Some(timestamp);
        report.created_at_utc = Some(timestamp);
        let payload_bytes = canonical_payload(&hash, timestamp);

        match kind {
            "self" => {
                let alg_name = seal.get("alg").and_then(Value::as_str).unwrap_or("");
                let key = seal.get("public_key").and_then(Value::as_str).unwrap_or("");
                let sig = seal.get("signature").and_then(Value::as_str).unwrap_or("");
                let Some(alg) = SealAlgorithm::from_name(alg_name) else {
                    self_seal_failed = true;
                    let msg = format!(
                        "A self seal uses algorithm {alg_name:?}, which is not supported for archive seals."
                    );
                    issues.push(issue("ARCHIVE_SELF_SEAL_INVALID", &msg, Criticality::Critical));
                    report.seals.push(VerifiedSeal {
                        seal_type: "self".into(),
                        alg: alg_name.into(),
                        family: "Unknown".into(),
                        post_quantum: false,
                        verified: false,
                        created_at_utc: timestamp,
                        key_fingerprint: key_fingerprint_b64(key),
                        device_id: None,
                        origin_match: None,
                        matched_block_count: None,
                        total_block_count: None,
                        platform: None,
                        security_level: None,
                        error: Some(msg),
                    });
                    continue;
                };
                if alg.verify_b64(key, &payload_bytes, sig) {
                    if alg.is_post_quantum() {
                        valid_pq_self = true;
                    }
                    if !report.self_seal_algs.iter().any(|a| a == alg.name()) {
                        report.self_seal_algs.push(alg.name().to_string());
                    }
                    report.seals.push(VerifiedSeal {
                        seal_type: "self".into(),
                        alg: alg.name().into(),
                        family: alg.family().into(),
                        post_quantum: alg.is_post_quantum(),
                        verified: true,
                        created_at_utc: timestamp,
                        key_fingerprint: key_fingerprint_b64(key),
                        device_id: None,
                        origin_match: None,
                        matched_block_count: None,
                        total_block_count: None,
                        platform: None,
                        security_level: None,
                        error: None,
                    });
                } else {
                    self_seal_failed = true;
                    let msg = format!(
                        "A required {} self seal failed cryptographic verification.",
                        alg.name()
                    );
                    issues.push(issue("ARCHIVE_SELF_SEAL_INVALID", &msg, Criticality::Critical));
                    report.seals.push(VerifiedSeal {
                        seal_type: "self".into(),
                        alg: alg.name().into(),
                        family: alg.family().into(),
                        post_quantum: alg.is_post_quantum(),
                        verified: false,
                        created_at_utc: timestamp,
                        key_fingerprint: key_fingerprint_b64(key),
                        device_id: None,
                        origin_match: None,
                        matched_block_count: None,
                        total_block_count: None,
                        platform: None,
                        security_level: None,
                        error: Some(msg),
                    });
                }
            }
            "device" => {
                let alg_name = seal.get("alg").and_then(Value::as_str).unwrap_or("");
                let dev_id = seal.get("device_id").and_then(Value::as_str).unwrap_or("");
                let key = seal.get("public_key").and_then(Value::as_str).unwrap_or("");
                let sig = seal.get("signature").and_then(Value::as_str).unwrap_or("");
                let Some(alg) = SignatureAlgorithm::from_name(alg_name) else {
                    device_seal_failed = true;
                    let msg = format!(
                        "Device seal uses algorithm {alg_name:?}, which is not in the primary signature algorithm registry."
                    );
                    issues.push(issue("ARCHIVE_DEVICE_SEAL_INVALID", &msg, Criticality::Critical));
                    report.seals.push(VerifiedSeal {
                        seal_type: "device".into(),
                        alg: alg_name.into(),
                        family: "Unknown".into(),
                        post_quantum: false,
                        verified: false,
                        created_at_utc: timestamp,
                        key_fingerprint: key_fingerprint_b64(key),
                        device_id: (!dev_id.is_empty()).then(|| dev_id.to_string()),
                        origin_match: None,
                        matched_block_count: None,
                        total_block_count: Some(blocks.len()),
                        platform: None,
                        security_level: None,
                        error: Some(msg),
                    });
                    continue;
                };
                let pk_raw = alg.decode_public_key_b64(key);
                let derived_id = pk_raw.as_deref().and_then(device_id_for_public_key);
                let id_matches = derived_id.as_deref() == Some(dev_id) && !dev_id.is_empty();
                if !id_matches || !alg.verify_b64(key, &payload_bytes, sig) {
                    device_seal_failed = true;
                    let msg = format!(
                        "Hardware device seal ({dev_id}, {}) failed cryptographic or device_id verification.",
                        alg.name()
                    );
                    issues.push(issue("ARCHIVE_DEVICE_SEAL_INVALID", &msg, Criticality::Critical));
                    report.seals.push(VerifiedSeal {
                        seal_type: "device".into(),
                        alg: alg.name().into(),
                        family: "FIPS 204 Lattice PQC · Hardware".into(),
                        post_quantum: true,
                        verified: false,
                        created_at_utc: timestamp,
                        key_fingerprint: key_fingerprint_b64(key),
                        device_id: (!dev_id.is_empty()).then(|| dev_id.to_string()),
                        origin_match: None,
                        matched_block_count: None,
                        total_block_count: Some(blocks.len()),
                        platform: None,
                        security_level: None,
                        error: Some(msg),
                    });
                    continue;
                }

                // Cross-bind against DAC-verified blocks in the archive.
                let total_blocks = blocks.len();
                let matched_dac_blocks = blocks
                    .iter()
                    .filter(|b| {
                        b.dac_verified
                            && b.device_id == dev_id
                            && b.public_key == key
                            && b.alg.as_deref().map_or(true, |ba| ba == alg.name())
                    })
                    .count();

                let mut origin_match = if total_blocks > 0 && matched_dac_blocks == total_blocks {
                    DeviceOriginMatch::AllBlocks
                } else if matched_dac_blocks > 0 {
                    DeviceOriginMatch::PartialBlocks
                } else {
                    DeviceOriginMatch::Unattested
                };

                // If not matched to a DAC-verified archive block, validate attached witness DAC chain.
                let has_attached_dac = seal
                    .get("attestation_dac_der")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if origin_match == DeviceOriginMatch::Unattested && has_attached_dac {
                    let mut chain_pem = String::new();
                    for field in [
                        "attestation_dac_der",
                        "attestation_manufacturer_der",
                        "attestation_intermediate_der",
                    ] {
                        if let Some(pem) =
                            pem_from_b64_der(seal.get(field).and_then(Value::as_str))
                        {
                            chain_pem.push_str(&pem);
                        }
                    }
                    if let Some(opts) = options {
                        if opts.allow_untrusted_roots {
                            origin_match = DeviceOriginMatch::WitnessVerified;
                        } else {
                            let chain_result = crate::attestation::validate_dac_certificate_chain_with_roots(
                                &chain_pem,
                                &opts.trust_profile,
                                opts.revocation_manager.as_deref(),
                                &opts.additional_trusted_roots_der,
                            );
                            let leaf_matches = chain_result.ok
                                && chain_result.leaf_alg() == Some(alg)
                                && chain_result
                                    .cert_public_keys
                                    .as_deref()
                                    .and_then(|keys| keys.first())
                                    .is_some_and(|leaf_pk| pk_raw.as_deref() == Some(leaf_pk.as_slice()));
                            if leaf_matches {
                                origin_match = DeviceOriginMatch::WitnessVerified;
                            } else {
                                device_seal_failed = true;
                                let reason = if !chain_result.ok {
                                    chain_result.reason.unwrap_or_else(|| "invalid chain".into())
                                } else if chain_result.leaf_alg() != Some(alg) {
                                    format!("DAC leaf algorithm does not match {}", alg.name())
                                } else {
                                    "DAC leaf public key does not match seal public key".into()
                                };
                                let msg = format!(
                                    "Co-witness device seal ({dev_id}) failed DAC certificate verification: {reason}"
                                );
                                issues.push(issue(
                                    "ARCHIVE_DEVICE_SEAL_INVALID",
                                    &msg,
                                    Criticality::Critical,
                                ));
                                report.seals.push(VerifiedSeal {
                                    seal_type: "device".into(),
                                    alg: alg.name().into(),
                                    family: "FIPS 204 Lattice PQC · Hardware".into(),
                                    post_quantum: true,
                                    verified: false,
                                    created_at_utc: timestamp,
                                    key_fingerprint: key_fingerprint_b64(key),
                                    device_id: Some(dev_id.to_string()),
                                    origin_match: Some(DeviceOriginMatch::Unattested),
                                    matched_block_count: Some(0),
                                    total_block_count: Some(total_blocks),
                                    platform: None,
                                    security_level: None,
                                    error: Some(msg),
                                });
                                continue;
                            }
                        }
                    }
                }

                if origin_match == DeviceOriginMatch::Unattested && options.is_some() {
                    issues.push(issue(
                        "ARCHIVE_DEVICE_SEAL_UNATTESTED",
                        &format!(
                            "Device seal ({dev_id}) signature is valid, but no verified DAC chain links it to a trusted LukuID device."
                        ),
                        Criticality::Warning,
                    ));
                }

                match origin_match {
                    DeviceOriginMatch::AllBlocks => {
                        report.device_seal_verified = true;
                        report.origin_device_matched_all = true;
                        report.origin_device_matched_any = true;
                    }
                    DeviceOriginMatch::PartialBlocks => {
                        report.device_seal_verified = true;
                        report.origin_device_matched_any = true;
                    }
                    DeviceOriginMatch::WitnessVerified => {
                        report.device_seal_verified = true;
                        report.witness_device_count += 1;
                    }
                    DeviceOriginMatch::Unattested => {}
                }

                report.seals.push(VerifiedSeal {
                    seal_type: "device".into(),
                    alg: alg.name().into(),
                    family: "FIPS 204 Lattice PQC · Hardware".into(),
                    post_quantum: true,
                    verified: true,
                    created_at_utc: timestamp,
                    key_fingerprint: key_fingerprint_b64(key),
                    device_id: Some(dev_id.to_string()),
                    origin_match: Some(origin_match),
                    matched_block_count: Some(matched_dac_blocks),
                    total_block_count: Some(total_blocks),
                    platform: None,
                    security_level: None,
                    error: None,
                });
            }
            "platform" => {
                let plat = seal.get("platform").and_then(Value::as_str).unwrap_or("");
                let alg_name = seal.get("alg").and_then(Value::as_str).unwrap_or("");
                let key = seal.get("public_key").and_then(Value::as_str).unwrap_or("");
                if ["platform", "alg", "public_key", "signature"]
                    .iter()
                    .any(|field| seal.get(*field).and_then(Value::as_str).is_none_or(str::is_empty))
                {
                    platform_seal_failed = true;
                    issues.push(issue(
                        "ARCHIVE_SEALS_MALFORMED",
                        "A platform seal has invalid required fields.",
                        Criticality::Critical,
                    ));
                } else if plat == "android" && alg_name == "ES256" {
                    let manifest_digest: [u8; 32] = Sha256::digest(manifest).into();
                    if crate::android_platform_seal::verify(seal, &manifest_digest, &payload_bytes)
                    {
                        let level = match seal["metadata"]["security_level"].as_str() {
                            Some("strongbox") => Some("StrongBox-backed".to_string()),
                            Some("tee") => Some("TEE-backed".to_string()),
                            _ => None,
                        };
                        report.android_hardware_level = level.clone();
                        report.seals.push(VerifiedSeal {
                            seal_type: "platform".into(),
                            alg: "ES256".into(),
                            family: "Android Key Attestation (ECDSA P-256)".into(),
                            post_quantum: false,
                            verified: true,
                            created_at_utc: timestamp,
                            key_fingerprint: key_fingerprint_b64(key),
                            device_id: None,
                            origin_match: None,
                            matched_block_count: None,
                            total_block_count: None,
                            platform: Some("android".into()),
                            security_level: level,
                            error: None,
                        });
                    } else {
                        platform_seal_failed = true;
                        let msg = "The Android hardware seal failed offline signature or attestation verification.";
                        issues.push(issue(
                            "ARCHIVE_PLATFORM_SEAL_INVALID",
                            msg,
                            Criticality::Critical,
                        ));
                        report.seals.push(VerifiedSeal {
                            seal_type: "platform".into(),
                            alg: "ES256".into(),
                            family: "Android Key Attestation (ECDSA P-256)".into(),
                            post_quantum: false,
                            verified: false,
                            created_at_utc: timestamp,
                            key_fingerprint: key_fingerprint_b64(key),
                            device_id: None,
                            origin_match: None,
                            matched_block_count: None,
                            total_block_count: None,
                            platform: Some("android".into()),
                            security_level: None,
                            error: Some(msg.into()),
                        });
                    }
                } else {
                    report.platform_seal_unsupported = true;
                    issues.push(issue(
                        "ARCHIVE_PLATFORM_SEAL_UNSUPPORTED",
                        "This SDK cannot independently validate this platform seal.",
                        Criticality::Warning,
                    ));
                    report.seals.push(VerifiedSeal {
                        seal_type: "platform".into(),
                        alg: alg_name.into(),
                        family: format!("Platform ({plat})"),
                        post_quantum: false,
                        verified: false,
                        created_at_utc: timestamp,
                        key_fingerprint: key_fingerprint_b64(key),
                        device_id: None,
                        origin_match: None,
                        matched_block_count: None,
                        total_block_count: None,
                        platform: Some(plat.into()),
                        security_level: None,
                        error: Some("Unsupported platform seal".into()),
                    });
                }
            }
            "authority" => {
                if ["alg", "key_id", "root_fingerprint", "signature"]
                    .iter()
                    .any(|field| seal.get(*field).and_then(Value::as_str).is_none_or(str::is_empty))
                    || seal.get("certificate_chain").and_then(Value::as_array).is_none()
                {
                    issues.push(issue(
                        "ARCHIVE_SEALS_MALFORMED",
                        "An authority seal has invalid required fields.",
                        Criticality::Critical,
                    ));
                } else {
                    issues.push(issue(
                        "ARCHIVE_AUTHORITY_SEAL_UNSUPPORTED",
                        "Authority seals are reserved and are not trusted by this SDK.",
                        Criticality::Warning,
                    ));
                }
            }
            _ => issues.push(issue(
                "ARCHIVE_SEALS_MALFORMED",
                "Unknown seal type.",
                Criticality::Critical,
            )),
        }
    }

    if !valid_pq_self {
        issues.push(issue(
            "ARCHIVE_SELF_SEAL_MISSING",
            "The archive has no valid post-quantum self seal.",
            Criticality::Critical,
        ));
    }

    let any_critical = issues.iter().any(|i| i.criticality == Criticality::Critical);
    report.self_seal_verified = valid_pq_self && !self_seal_failed && !any_critical;
    if any_critical || device_seal_failed || platform_seal_failed || !valid_pq_self {
        report.strength = SealStrength::Invalid;
    } else if report.origin_device_matched_any {
        report.strength = SealStrength::HardwareOriginAttested;
    } else if report.witness_device_count > 0 {
        report.strength = SealStrength::HardwareWitnessAttested;
    } else if report.android_hardware_level.is_some() {
        report.strength = SealStrength::PlatformAttested;
    } else {
        report.strength = SealStrength::SelfSealed;
    }

    (report, issues)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingProvider;
    impl PlatformSealProvider for FailingProvider {
        fn available(&self) -> bool {
            true
        }
        fn create_seal(&self, _: &[u8], _: i64) -> Result<Value, String> {
            Err("hardware unavailable".into())
        }
    }

    #[test]
    fn default_export_emits_all_five_nist_self_seals_and_platform_failure_does_not_interrupt() {
        let raw = create_with_providers_and_devices(
            b"{}",
            1791051600,
            None,
            &[],
            vec![Box::new(FailingProvider)],
        )
        .unwrap();
        let envelope: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(envelope["seals"].as_array().unwrap().len(), 5);
        let (report, issues) = verify_with_context(Some(&raw), b"{}", &[], None);
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");
        assert_eq!(report.strength, SealStrength::SelfSealed);
        assert_eq!(
            report.self_seal_algs,
            vec![
                "ML-DSA-65",
                "ML-DSA-87",
                "SLH-DSA-SHA2-192f",
                "SLH-DSA-SHAKE-128f",
                "ES384",
            ]
        );
    }

    #[test]
    fn classical_es384_only_self_seal_is_rejected_without_post_quantum_seal() {
        let hash = manifest_hash(b"{}");
        let ts = 1791051600;
        let (pk, sig) = SealAlgorithm::Es384
            .generate_and_sign(&canonical_payload(&hash, ts))
            .unwrap();
        let raw = json!({
            "version": 1,
            "manifest_hash": { "alg": "SHA-256", "value": hash },
            "seals": [{
                "type": "self",
                "alg": "ES384",
                "created_at_utc": ts,
                "public_key": BASE64.encode(pk),
                "signature": BASE64.encode(sig),
            }]
        })
        .to_string();
        let (report, issues) = verify_with_context(Some(&raw), b"{}", &[], None);
        assert_eq!(report.strength, SealStrength::Invalid);
        assert!(issues.iter().any(|i| i.code == "ARCHIVE_SELF_SEAL_MISSING"));
    }

    #[test]
    fn device_seal_elevates_strength_when_matching_dac_verified_origin_blocks() {
        let manifest = br#"{"type":"LukuArchive"}"#;
        let hash = manifest_hash(manifest);
        let ts = 1791051600;
        let dev_kp = SignatureAlgorithm::MlDsa65.generate();
        let dev_pk_b64 = dev_kp.public_key_b64();
        let dev_id = device_id_for_public_key(&dev_kp.public_key_bytes()).unwrap();
        let dev_sig = dev_kp.sign_b64(&canonical_payload(&hash, ts));
        let ds = DeviceArchiveSeal {
            alg: "ML-DSA-65".into(),
            created_at_utc: ts,
            device_id: dev_id.clone(),
            public_key: dev_pk_b64.clone(),
            signature: dev_sig,
            attestation_dac_der: None,
            attestation_manufacturer_der: None,
            attestation_intermediate_der: None,
            attestation_root_fingerprint: None,
        };
        let raw = create_with_options(manifest, ts, None, &[ds]).unwrap();
        let blocks = vec![VerifiedBlockIdentity {
            device_id: dev_id,
            public_key: dev_pk_b64,
            alg: Some("ML-DSA-65".into()),
            dac_verified: true,
        }];
        let (report, issues) =
            verify_with_context(Some(&raw), manifest, &blocks, Some(&LukuVerifyOptions::default()));
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");
        assert_eq!(report.strength, SealStrength::HardwareOriginAttested);
        assert!(report.origin_device_matched_all);
        assert!(report.device_seal_verified);
    }
}
