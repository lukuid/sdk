// SPDX-License-Identifier: Apache-2.0
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

const DAC_VALIDITY_ANCHOR_GRACE_SECONDS: i64 = 3600;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
enum CertificateValidityAnchor {
    Created,
    DacNotBeforePlusGrace,
}

const TRUSTED_ROOT_CERTS_PEM: &[&str] = &[r#"-----BEGIN CERTIFICATE-----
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
DxQWGRk=
-----END CERTIFICATE-----"#];


use crate::algorithms::{self, registry_names, SignatureAlgorithm};
use crate::mldsa;
use crate::revocation::RevocationManager;

/// Built-in pinned roots plus caller-pinned additional roots (DER). Every root must carry a
/// registry-algorithm SubjectPublicKeyInfo; the algorithms and raw keys are returned.
fn trusted_root_keys(additional_roots_der: &[Vec<u8>]) -> Vec<(SignatureAlgorithm, Vec<u8>)> {
    let mut keys = Vec::new();
    for root_pem in TRUSTED_ROOT_CERTS_PEM {
        if let Some(p) = x509_parser::pem::Pem::iter_from_buffer(root_pem.as_bytes())
            .filter_map(|r| r.ok())
            .next()
        {
            if let Ok(root_cert) = p.parse_x509() {
                if let Some(key) = algorithms::certificate_public_key(&root_cert) {
                    keys.push(key);
                }
            }
        }
    }
    for der in additional_roots_der {
        if let Ok((_, root_cert)) = X509Certificate::from_der(der) {
            if let Some(key) = algorithms::certificate_public_key(&root_cert) {
                keys.push(key);
            }
        }
    }
    keys
}

/// Device info attestation (`info` command): the device signs the device-info proof
/// `{device_id}:{public_key}:{alg}` (or the record-bound attestation payload) with its key, and
/// the DAC chain must bind that same key. `attestation_alg` is the algorithm the device reported
/// (DeviceInfoResponse `alg`); it is signed in the proof (Algorithm Binding) and must equal the
/// DAC leaf key's algorithm. `None` means the device reported none (firmware from before the
/// rule): the legacy proof `{device_id}:{public_key}`, accepted only for an ML-DSA-65 key.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceAttestationInputs {
    pub id: String,
    pub key: String,
    pub attestation_sig: String,
    pub ctr: Option<u64>,
    pub vendor: Option<String>,
    pub record_id: Option<String>,
    pub certificate_chain: Option<String>,
    pub created: Option<i64>,
    pub attestation_alg: Option<String>,
    pub attestation_payload_version: Option<u32>,
    pub trust_profile: String,
    /// Caller-pinned extra registry-algorithm root certificates (DER), e.g. a test PKI. Empty by default.
    #[serde(default)]
    pub additional_trusted_roots_der: Vec<Vec<u8>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerificationResult {
    pub ok: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CertificateChainValidationResult {
    pub ok: bool,
    pub reason: Option<String>,
    /// Raw public keys, leaf first.
    pub cert_public_keys: Option<Vec<Vec<u8>>>,
    /// Registry algorithm names of `cert_public_keys`, leaf first.
    pub cert_public_key_algs: Option<Vec<String>>,
    pub leaf_vendor: Option<String>,
    /// Leaf serial in Identity Binding Suffix format (lowercase hex of the INTEGER content octets).
    pub leaf_serial: Option<String>,
}

impl CertificateChainValidationResult {
    fn fail(reason: impl Into<String>) -> Self {
        Self { ok: false, reason: Some(reason.into()), cert_public_keys: None, cert_public_key_algs: None, leaf_vendor: None, leaf_serial: None }
    }

    /// Registry algorithm of the leaf certificate's key.
    pub fn leaf_alg(&self) -> Option<SignatureAlgorithm> {
        self.cert_public_key_algs.as_ref()?.first().and_then(|name| SignatureAlgorithm::from_name(name))
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ExternalIdentityInputs {
    pub endorser_id: String,
    pub root_fingerprint: String,
    pub cert_chain_der: Vec<String>,
    pub signature: String,
    pub expected_payload: String,
    pub trusted_fingerprints: Vec<String>,
}

/// Record identity binding (dotluku "Identity Binding Suffix"): the DAC or SLAC chain must
/// be a valid registry-algorithm chain to a pinned root, its leaf key must equal the record's
/// `public_key`, and its leaf serial must equal the record's bound `identity` serial.
#[derive(Debug, Clone)]
pub struct IdentityBindingInputs {
    /// Base64 raw device public key.
    pub public_key: String,
    /// `identity.dac_serial` / `identity.slac_serial` bound by the record signature.
    pub bound_serial: Option<String>,
    /// Expected leaf organization (DAC only).
    pub vendor: Option<String>,
    /// PEM chain, leaf first.
    pub certificate_chain: String,
    /// Validity reference time for the SLAC chain (ignored for the DAC, which uses its anchor rule).
    pub created: Option<i64>,
    pub trust_profile: String,
    pub additional_trusted_roots_der: Vec<Vec<u8>>,
}

pub fn build_record_attestation_payload(id: &str, key: &str, ctr: Option<u64>, vendor: Option<&str>, record_id: Option<&str>) -> String {
    match (ctr, vendor, record_id) {
        (Some(ctr), Some(vendor), Some(record_id)) if !record_id.is_empty() => {
            format!("attestation:{}:{}:{}:{}:{}", id, key, ctr, vendor, record_id)
        }
        _ => format!("{}:{}", id, key),
    }
}

/// Device-info proof payload (Algorithm Binding): `{id}:{key}:{alg}` when the device reported its
/// algorithm, the legacy `{id}:{key}` when it did not.
pub fn build_device_info_proof_payload(id: &str, key: &str, alg: Option<&str>) -> String {
    match alg {
        Some(alg) => format!("{}:{}:{}", id, key, alg),
        None => format!("{}:{}", id, key),
    }
}

pub fn build_record_heartbeat_payload(
    id: &str,
    last_sync_utc: i64,
    ctr: Option<u64>,
    record_id: Option<&str>,
) -> String {
    match (ctr, record_id) {
        (Some(ctr), Some(record_id)) if !record_id.is_empty() => {
            format!("heartbeat:{}:{}:{}:{}", id, last_sync_utc, ctr, record_id)
        }
        _ => format!("heartbeat:{}:{}", id, last_sync_utc),
    }
}

fn fail(reason: impl Into<String>) -> VerificationResult {
    VerificationResult { ok: false, reason: Some(reason.into()) }
}

fn check_leaf_vendor(expected_vendor: Option<&str>, leaf_vendor: Option<&str>) -> Result<(), String> {
    if let Some(expected_vendor) = expected_vendor {
        match leaf_vendor {
            Some(cert_vendor) if cert_vendor == expected_vendor => {}
            Some(cert_vendor) => {
                return Err(format!("Vendor mismatch: expected {}, got {}", expected_vendor, cert_vendor))
            }
            None => return Err("Certificate does not contain a vendor organization".to_string()),
        }
    }
    Ok(())
}

/// The device key in `key_b64` as a registry key: of `declared`'s length when the algorithm is
/// declared, otherwise of any registry algorithm's length.
fn decode_device_key(key_b64: &str, declared: Option<SignatureAlgorithm>) -> Option<(SignatureAlgorithm, Vec<u8>)> {
    let bytes = algorithms::decode_b64_strict(key_b64)?;
    let alg = SignatureAlgorithm::from_public_key_len(bytes.len())?;
    (declared.is_none() || declared == Some(alg)).then_some((alg, bytes))
}

/// The leaf algorithm of a validated chain must be the declared device algorithm (dotluku
/// "Signature Algorithms": record `alg` = device key = DAC/SLAC SPKI algorithm).
fn check_leaf_alg(chain: &CertificateChainValidationResult, declared: Option<SignatureAlgorithm>, label: &str) -> Result<SignatureAlgorithm, String> {
    let Some(leaf_alg) = chain.leaf_alg() else {
        return Err(format!("RECORD_ALG_UNSUPPORTED: {label} leaf key is not a registry signature algorithm"));
    };
    match declared {
        Some(alg) if alg != leaf_alg => Err(format!(
            "RECORD_ALG_UNSUPPORTED: {label} leaf key is {leaf_alg}, not the declared device algorithm {alg}"
        )),
        _ => Ok(leaf_alg),
    }
}

pub fn verify_device_attestation(
    inputs: &DeviceAttestationInputs,
    revocation_manager: Option<&RevocationManager>,
) -> VerificationResult {
    let declared = match inputs.attestation_alg.as_deref() {
        None => None,
        Some(name) => match SignatureAlgorithm::from_name(name) {
            Some(alg) => Some(alg),
            None => {
                return fail(format!("Unsupported attestation algorithm {} (only {} is accepted)", name, registry_names()))
            }
        },
    };
    let Some((key_alg, device_key)) = decode_device_key(inputs.key.trim(), declared) else {
        return fail(format!("Device key is not a public key of the declared algorithm (only {} is accepted)", registry_names()));
    };
    if declared.is_none() && key_alg != SignatureAlgorithm::MlDsa65 {
        return fail(format!(
            "RECORD_ALG_UNSUPPORTED: the device reported no alg (proof from before Algorithm Binding), which is accepted only for an ML-DSA-65 key, not {key_alg}"
        ));
    }
    let Some(signature_bytes) = key_alg.decode_signature_b64(inputs.attestation_sig.trim()) else {
        return fail(format!("attestationSig is not a {}-byte {} signature", key_alg.signature_bytes(), key_alg));
    };
    let Some(chain_pem) = &inputs.certificate_chain else {
        return fail("Device attestation certificate chain is missing");
    };

    let chain_result = validate_certificate_chain_with_anchor(
        chain_pem,
        None,
        &inputs.trust_profile,
        revocation_manager,
        CertificateValidityAnchor::DacNotBeforePlusGrace,
        &inputs.additional_trusted_roots_der,
    );
    if !chain_result.ok {
        return fail(chain_result.reason.unwrap_or_default());
    }
    let leaf_key = chain_result.cert_public_keys.as_ref().and_then(|keys| keys.first());
    if leaf_key != Some(&device_key) {
        return fail("DAC leaf public key does not match the device key");
    }
    if let Err(reason) = check_leaf_alg(&chain_result, Some(key_alg), "DAC") {
        return fail(reason);
    }
    if let Err(reason) = check_leaf_vendor(inputs.vendor.as_deref(), chain_result.leaf_vendor.as_deref()) {
        return fail(reason);
    }

    let payload = match (inputs.ctr, inputs.vendor.as_deref(), inputs.record_id.as_deref()) {
        (Some(_), Some(_), Some(record_id)) if !record_id.is_empty() => build_record_attestation_payload(
            &inputs.id,
            &inputs.key,
            inputs.ctr,
            inputs.vendor.as_deref(),
            inputs.record_id.as_deref(),
        ),
        _ => build_device_info_proof_payload(&inputs.id, &inputs.key, declared.map(SignatureAlgorithm::name)),
    };
    if key_alg.verify(&device_key, payload.as_bytes(), &signature_bytes) {
        VerificationResult { ok: true, reason: None }
    } else {
        fail("Attestation verification failed")
    }
}

fn verify_identity_binding(
    inputs: &IdentityBindingInputs,
    record_alg: Option<&str>,
    revocation_manager: Option<&RevocationManager>,
    anchor: CertificateValidityAnchor,
    label: &str,
) -> Result<CertificateChainValidationResult, String> {
    // A record alg outside the registry is already RECORD_ALG_UNSUPPORTED; the chain is then
    // checked with its own leaf algorithm.
    let declared = record_alg.and_then(SignatureAlgorithm::from_name);
    let Some((_, device_key)) = decode_device_key(&inputs.public_key, None) else {
        return Err(format!("Record public_key is not a public key of a registry algorithm ({})", registry_names()));
    };
    let chain_result = validate_certificate_chain_with_anchor(
        &inputs.certificate_chain,
        inputs.created,
        &inputs.trust_profile,
        revocation_manager,
        anchor,
        &inputs.additional_trusted_roots_der,
    );
    if !chain_result.ok {
        return Err(chain_result.reason.unwrap_or_default());
    }
    let leaf_key = chain_result.cert_public_keys.as_ref().and_then(|keys| keys.first());
    if leaf_key != Some(&device_key) {
        return Err(format!("{label} leaf public key does not match the record public_key"));
    }
    check_leaf_alg(&chain_result, declared, label)?;
    let bound_serial = inputs.bound_serial.as_deref().unwrap_or("");
    if bound_serial.is_empty() {
        return Err(format!("Record does not bind a {label} serial in its identity"));
    }
    if chain_result.leaf_serial.as_deref() != Some(bound_serial) {
        return Err(format!(
            "{label} serial {} does not match the record's bound serial {}",
            chain_result.leaf_serial.clone().unwrap_or_default(),
            bound_serial
        ));
    }
    Ok(chain_result)
}

/// DAC binding: chain validated at the DAC anchor (leaf notBefore + 60 min), leaf key and
/// serial bound by the record, leaf organization equal to the vendor.
pub fn verify_dac_binding(
    inputs: &IdentityBindingInputs,
    revocation_manager: Option<&RevocationManager>,
) -> VerificationResult {
    verify_dac_binding_for_alg(inputs, None, revocation_manager)
}

/// As [`verify_dac_binding`]; with `record_alg` (the record's `alg`), the DAC leaf key must
/// also be of that registry algorithm.
pub fn verify_dac_binding_for_alg(
    inputs: &IdentityBindingInputs,
    record_alg: Option<&str>,
    revocation_manager: Option<&RevocationManager>,
) -> VerificationResult {
    match verify_identity_binding(inputs, record_alg, revocation_manager, CertificateValidityAnchor::DacNotBeforePlusGrace, "DAC")
        .and_then(|chain| check_leaf_vendor(inputs.vendor.as_deref(), chain.leaf_vendor.as_deref()))
    {
        Ok(()) => VerificationResult { ok: true, reason: None },
        Err(reason) => fail(reason),
    }
}

/// SLAC binding: chain validated at `created` (when given), leaf key and serial bound by the record.
pub fn verify_slac_binding(
    inputs: &IdentityBindingInputs,
    revocation_manager: Option<&RevocationManager>,
) -> VerificationResult {
    verify_slac_binding_for_alg(inputs, None, revocation_manager)
}

/// As [`verify_slac_binding`]; with `record_alg` (the record's `alg`), the SLAC leaf key must
/// also be of that registry algorithm.
pub fn verify_slac_binding_for_alg(
    inputs: &IdentityBindingInputs,
    record_alg: Option<&str>,
    revocation_manager: Option<&RevocationManager>,
) -> VerificationResult {
    match verify_identity_binding(inputs, record_alg, revocation_manager, CertificateValidityAnchor::Created, "SLAC") {
        Ok(_) => VerificationResult { ok: true, reason: None },
        Err(reason) => fail(reason),
    }
}

pub fn validate_certificate_chain(
    chain_pem: &str,
    created: Option<i64>,
    trust_profile: &str,
    revocation_manager: Option<&RevocationManager>,
) -> CertificateChainValidationResult {
    validate_certificate_chain_with_anchor(
        chain_pem,
        created,
        trust_profile,
        revocation_manager,
        CertificateValidityAnchor::Created,
        &[],
    )
}

/// As [`validate_certificate_chain`], also trusting caller-pinned registry-algorithm roots (DER).
pub fn validate_certificate_chain_with_roots(
    chain_pem: &str,
    created: Option<i64>,
    trust_profile: &str,
    revocation_manager: Option<&RevocationManager>,
    additional_trusted_roots_der: &[Vec<u8>],
) -> CertificateChainValidationResult {
    validate_certificate_chain_with_anchor(
        chain_pem,
        created,
        trust_profile,
        revocation_manager,
        CertificateValidityAnchor::Created,
        additional_trusted_roots_der,
    )
}

/// As [`validate_certificate_chain_with_roots`], using the DAC validity anchor (leaf notBefore + 60 min).
pub(crate) fn validate_dac_certificate_chain_with_roots(
    chain_pem: &str,
    trust_profile: &str,
    revocation_manager: Option<&RevocationManager>,
    additional_trusted_roots_der: &[Vec<u8>],
) -> CertificateChainValidationResult {
    validate_certificate_chain_with_anchor(
        chain_pem,
        None,
        trust_profile,
        revocation_manager,
        CertificateValidityAnchor::DacNotBeforePlusGrace,
        additional_trusted_roots_der,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ValidationCacheKey {
    chain_pem: String,
    created: Option<i64>,
    trust_profile: String,
    validity_anchor: CertificateValidityAnchor,
    additional_roots: Vec<Vec<u8>>,
}

static CERT_VALIDATION_CACHE: OnceLock<Mutex<HashMap<ValidationCacheKey, CertificateChainValidationResult>>> = OnceLock::new();

fn validate_certificate_chain_with_anchor(
    chain_pem: &str,
    created: Option<i64>,
    trust_profile: &str,
    revocation_manager: Option<&RevocationManager>,
    validity_anchor: CertificateValidityAnchor,
    additional_roots_der: &[Vec<u8>],
) -> CertificateChainValidationResult {
    let key = ValidationCacheKey {
        chain_pem: chain_pem.to_string(),
        created,
        trust_profile: trust_profile.to_string(),
        validity_anchor,
        additional_roots: additional_roots_der.to_vec(),
    };
    if revocation_manager.is_none() {
        let cache = CERT_VALIDATION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock() {
            if let Some(cached) = guard.get(&key) {
                return cached.clone();
            }
        }
    }

    let result = validate_certificate_chain_with_anchor_inner(
        chain_pem,
        created,
        trust_profile,
        revocation_manager,
        validity_anchor,
        additional_roots_der,
    );

    if revocation_manager.is_none() {
        let cache = CERT_VALIDATION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(mut guard) = cache.lock() {
            guard.insert(key, result.clone());
        }
    }

    result
}

fn validate_certificate_chain_with_anchor_inner(
    chain_pem: &str,
    created: Option<i64>,
    trust_profile: &str,
    revocation_manager: Option<&RevocationManager>,
    validity_anchor: CertificateValidityAnchor,
    additional_roots_der: &[Vec<u8>],
) -> CertificateChainValidationResult {
    let mut pems = Vec::new();
    for pem in x509_parser::pem::Pem::iter_from_buffer(chain_pem.as_bytes()) {
        match pem {
            Ok(pem) => pems.push(pem),
            Err(_) => return CertificateChainValidationResult::fail("Invalid certificate chain"),
        }
    }
    let mut certs = Vec::new();
    for pem in &pems {
        match pem.parse_x509() {
            Ok(cert) => certs.push(cert),
            // Fail closed: an unparseable certificate is never silently dropped from the chain.
            Err(_) => return CertificateChainValidationResult::fail("Invalid certificate chain"),
        }
    }

    if certs.is_empty() {
        return CertificateChainValidationResult::fail("Invalid certificate chain");
    }

    // dotluku "Signature Algorithms": every certificate carries a registry key and a registry
    // signature algorithm (absent parameters, TBS and outer algorithm equal). Levels may use
    // different algorithms; each signature is checked with its issuer key's algorithm below.
    let mut cert_keys = Vec::with_capacity(certs.len());
    for (i, cert) in certs.iter().enumerate() {
        let Some(key) = algorithms::certificate_public_key(cert) else {
            return CertificateChainValidationResult::fail(format!(
                "Unsupported certificate key algorithm at chain level {} (only {} is accepted)",
                i,
                registry_names()
            ));
        };
        if algorithms::certificate_signature_algorithm(cert).is_none() {
            return CertificateChainValidationResult::fail(format!(
                "Unsupported certificate signature algorithm at chain level {} (only {} is accepted)",
                i,
                registry_names()
            ));
        }
        cert_keys.push(key);
    }

    let required_ou = match trust_profile {
        "dev" => "lukuid-dev",
        "test" => "lukuid-test",
        _ => "lukuid-production",
    };

    // The environment OU belongs on the root-issued intermediate: the last certificate
    // that is not self-signed. Checking "any certificate after the first" missed it when
    // the intermediate is itself the signer (the CRL chain), and would accept an OU on a
    // lower certificate. The OU value must match exactly, as the device firmware checks.
    let has_valid_profile = certs
        .iter()
        .rev()
        .find(|cert| cert.subject() != cert.issuer())
        .map(|intermediate| {
            intermediate
                .subject()
                .iter_organizational_unit()
                .filter_map(|ou| ou.as_str().ok())
                .any(|ou| ou == required_ou)
        })
        .unwrap_or(false);

    if !has_valid_profile {
        return CertificateChainValidationResult::fail(format!(
            "Certificate chain does not match the requested trust profile: {}",
            trust_profile
        ));
    }

    let root_keys = trusted_root_keys(additional_roots_der);
    for i in 0..certs.len() {
        let current = &certs[i];
        let verified = if i + 1 < certs.len() {
            let (issuer_alg, issuer_key) = &cert_keys[i + 1];
            algorithms::verify_certificate_signature(current, *issuer_alg, issuer_key)
        } else {
            root_keys
                .iter()
                .any(|(root_alg, root_key)| algorithms::verify_certificate_signature(current, *root_alg, root_key))
        };

        if !verified {
            return CertificateChainValidationResult::fail(format!(
                "Signature verification failed at chain level {}",
                i
            ));
        }
    }

    if let Some(rm) = revocation_manager {
        if !rm.has_verified_snapshot() {
            return CertificateChainValidationResult::fail("No verified CRL available");
        }
        for cert in &certs {
            if rm.is_revoked(cert) {
                return CertificateChainValidationResult::fail(format!(
                    "Certificate is revoked: {}",
                    rm.get_fingerprint(cert)
                ));
            }
        }
    }

    let temporal_reference = match validity_anchor {
        CertificateValidityAnchor::Created => created,
        CertificateValidityAnchor::DacNotBeforePlusGrace => certs
            .first()
            .map(|cert| cert.validity().not_before.timestamp() + DAC_VALIDITY_ANCHOR_GRACE_SECONDS),
    };

    if let Some(created_ts) = temporal_reference {
        for cert in &certs {
            let valid_from = cert.validity().not_before.timestamp();
            let valid_to = cert.validity().not_after.timestamp();
            if created_ts < valid_from || created_ts > valid_to {
                return CertificateChainValidationResult::fail(format!(
                    "Temporal birth check failed: created ({}) is outside cert window",
                    created_ts
                ));
            }
        }
    }

    let mut leaf_vendor = None;
    if let Some(leaf) = certs.first() {
        for rdn in leaf.subject().iter() {
            for attr in rdn.iter() {
                if attr.attr_type().to_string() == "2.5.4.10" { // OID for organizationName
                    if let Ok(value) = attr.attr_value().as_str() {
                        leaf_vendor = Some(value.to_string());
                    } else if let Ok(value) = std::str::from_utf8(attr.attr_value().data) {
                        leaf_vendor = Some(value.to_string());
                    }
                }
            }
        }
    }

    CertificateChainValidationResult {
        ok: true,
        reason: None,
        cert_public_key_algs: Some(cert_keys.iter().map(|(alg, _)| alg.name().to_string()).collect()),
        cert_public_keys: Some(cert_keys.into_iter().map(|(_, key)| key).collect()),
        leaf_vendor,
        leaf_serial: certs.first().map(mldsa::certificate_serial_hex),
    }
}

/// Verifies a base64 ML-DSA-65 signature over `payload` with a raw ML-DSA-65 public key.
/// Compatibility wrapper; use [`verify_payload_signature_with_alg`].
pub fn verify_payload_signature_with_public_key(
    certificate_public_key: &[u8],
    signature_base64: &str,
    payload: &[u8],
) -> VerificationResult {
    verify_payload_signature_with_alg(SignatureAlgorithm::MlDsa65, certificate_public_key, signature_base64, payload)
}

/// Verifies a base64 signature of registry algorithm `alg` over `payload` with a raw public key.
pub fn verify_payload_signature_with_alg(
    alg: SignatureAlgorithm,
    public_key: &[u8],
    signature_base64: &str,
    payload: &[u8],
) -> VerificationResult {
    let Some(signature_bytes) = alg.decode_signature_b64(signature_base64.trim()) else {
        return fail(format!("signature is not a {}-byte {} signature", alg.signature_bytes(), alg));
    };

    if alg.verify(public_key, payload, &signature_bytes) {
        VerificationResult { ok: true, reason: None }
    } else {
        fail("Signature verification failed against certificate public key")
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Third-party (non-LukuID-rooted) external identity leaf signature, keeping the issuer's
/// own algorithm (dotluku "Out of scope"): Ed25519, ECDSA P-256 or a registry algorithm,
/// selected by the leaf SubjectPublicKeyInfo algorithm OID.
fn verify_third_party_leaf_signature(leaf: &X509Certificate, payload: &[u8], signature: &[u8]) -> bool {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ED25519};
    let spki = leaf.public_key();
    let key = spki.subject_public_key.data.as_ref();
    match spki.algorithm.algorithm.to_id_string().as_str() {
        // id-Ed25519
        "1.3.101.112" => UnparsedPublicKey::new(&ED25519, key).verify(payload, signature).is_ok(),
        // id-ecPublicKey on prime256v1
        "1.2.840.10045.2.1" => {
            let is_p256 = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|params| params.as_oid().ok())
                .is_some_and(|curve| curve.to_id_string() == "1.2.840.10045.3.1.7");
            is_p256
                && (UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key).verify(payload, signature).is_ok()
                    || UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key).verify(payload, signature).is_ok())
        }
        // A registry algorithm (absent parameters, key of the registry length).
        _ => algorithms::certificate_public_key(leaf).is_some_and(|(alg, key)| alg.verify(&key, payload, signature)),
    }
}

pub fn verify_external_identity(
    inputs: &ExternalIdentityInputs,
    revocation_manager: Option<&RevocationManager>,
) -> VerificationResult {
    let signature_bytes = match BASE64.decode(inputs.signature.trim()) {
        Ok(bytes) => bytes,
        Err(_) => return fail("signature is not valid base64"),
    };

    if inputs.cert_chain_der.is_empty() {
        return fail("Certificate chain is empty");
    }

    let mut cert_ders = Vec::new();
    for der_b64 in &inputs.cert_chain_der {
        match BASE64.decode(der_b64.trim()) {
            Ok(d) => cert_ders.push(d),
            Err(_) => return fail("Invalid base64 in cert_chain_der"),
        }
    }

    // Revocation Check: Check every certificate in the chain
    if let Some(rm) = revocation_manager {
        if !rm.has_verified_snapshot() {
            return fail("No verified CRL available");
        }
        for der in &cert_ders {
            if let Ok((_, cert)) = X509Certificate::from_der(der) {
                if rm.is_revoked(&cert) {
                    return fail(format!(
                        "External identity certificate is revoked: {}",
                        rm.get_fingerprint(&cert)
                    ));
                }
            }
        }
    }

    let actual_root_fingerprint = sha256_hex(&cert_ders[cert_ders.len() - 1]);

    if actual_root_fingerprint != inputs.root_fingerprint.to_lowercase() {
        return fail(format!(
            "Root fingerprint mismatch: expected {}, got {}",
            inputs.root_fingerprint, actual_root_fingerprint
        ));
    }

    let lukuid_root_fingerprints: Vec<String> = TRUSTED_ROOT_CERTS_PEM
        .iter()
        .filter_map(|root_pem| {
            x509_parser::pem::Pem::iter_from_buffer(root_pem.as_bytes())
                .filter_map(|r| r.ok())
                .next()
                .map(|p| sha256_hex(&p.contents))
        })
        .collect();
    let is_lukuid_rooted = lukuid_root_fingerprints.contains(&actual_root_fingerprint);

    let Ok((_, leaf)) = X509Certificate::from_der(&cert_ders[0]) else {
        return fail("Failed to parse leaf certificate");
    };

    if is_lukuid_rooted {
        // Lukuroot exception: the leaf must carry the endorsement extension, and the whole
        // chain (to the pinned root) plus the payload signature must use registry algorithms.
        let endorsed = leaf.extensions().iter().any(|ext| ext.oid.to_string() == "1.3.6.1.4.1.65432.1.4");
        let pinned = inputs.trusted_fingerprints.iter().any(|f| f.to_lowercase() == actual_root_fingerprint);
        if !endorsed && !pinned {
            return fail(format!("Root fingerprint {} is not in the trusted list", actual_root_fingerprint));
        }
        let mut certs = Vec::new();
        for der in &cert_ders {
            match X509Certificate::from_der(der) {
                Ok((_, cert)) => certs.push(cert),
                Err(_) => return fail("Failed to parse external identity certificate"),
            }
        }
        let mut keys = Vec::new();
        for cert in &certs {
            match algorithms::certificate_public_key(cert) {
                Some(key) => keys.push(key),
                None => {
                    return fail(format!(
                        "LukuID-rooted external identity uses an unsupported key algorithm (only {} is accepted)",
                        registry_names()
                    ))
                }
            }
        }
        for i in 0..certs.len() {
            let (issuer_alg, issuer_key) = if i + 1 < certs.len() { &keys[i + 1] } else { &keys[i] };
            if !algorithms::verify_certificate_signature(&certs[i], *issuer_alg, issuer_key) {
                return fail(format!("External identity chain signature verification failed at level {}", i));
            }
        }
        let (leaf_alg, leaf_key) = &keys[0];
        return if leaf_alg.verify(leaf_key, inputs.expected_payload.as_bytes(), &signature_bytes) {
            VerificationResult { ok: true, reason: None }
        } else {
            fail("External identity signature verification failed")
        };
    }

    let is_trusted = inputs
        .trusted_fingerprints
        .iter()
        .any(|f| f.to_lowercase() == actual_root_fingerprint);
    if !is_trusted {
        return fail(format!(
            "Root fingerprint {} is not in the trusted list",
            actual_root_fingerprint
        ));
    }

    if verify_third_party_leaf_signature(&leaf, inputs.expected_payload.as_bytes(), &signature_bytes) {
        VerificationResult { ok: true, reason: None }
    } else {
        fail("External identity signature verification failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Converted from the former P-256 acceptance test: a classical ECDSA P-256 signature is
    // no longer accepted anywhere in the LukuID trust path; ML-DSA-65 is.
    #[test]
    fn test_payload_signature_rejects_p256_and_accepts_mldsa65() {
        use ring::signature::{self, EcdsaKeyPair, KeyPair};
        let rng = ring::rand::SystemRandom::new();
        let pkcs8_bytes = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        ).unwrap();
        let key_pair = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8_bytes.as_ref(),
            &rng,
        ).unwrap();

        let msg = b"hello world";
        let sig = key_pair.sign(&rng, msg).unwrap();
        assert_eq!(sig.as_ref().len(), 64);
        let result = verify_payload_signature_with_public_key(
            key_pair.public_key().as_ref(),
            &BASE64.encode(sig.as_ref()),
            msg,
        );
        assert!(!result.ok);

        let key = mldsa::signing_key_from_seed(&[3u8; 32]);
        let ok = verify_payload_signature_with_public_key(
            &mldsa::public_key_bytes(&key),
            &mldsa::sign_b64(&key, msg),
            msg,
        );
        assert!(ok.ok, "{:?}", ok.reason);
    }
}
