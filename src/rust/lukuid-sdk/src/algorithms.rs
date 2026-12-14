// SPDX-License-Identifier: Apache-2.0
//! The LukuID Signature Algorithm Registry (dotluku "Signature Algorithms").
//!
//! Every LukuID signature names its algorithm (record `alg`, `exporter_alg`, seal `alg`,
//! `collector_attestation.alg`, device info `alg`, certificate OIDs) and is checked with that
//! algorithm, looked up here. Nothing else in this crate knows which algorithms exist.
//!
//! To add an algorithm: add a variant and its row in `SPECS` (and an entry in
//! samples/algorithms/registry.json plus its known answer in vectors.json; the tests compare).
//! To change the algorithm new keys use: change [`DEFAULT_SIGNATURE_ALG`].
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ml_dsa::signature::Keypair;
use ml_dsa::{MlDsa65, MlDsa87, MlDsaParams};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

/// The algorithm new keys use (exporters, self seals, app keys). Existing keys keep theirs.
pub const DEFAULT_SIGNATURE_ALG: &str = "ML-DSA-65";

/// The algorithm of a device key whose evidence does not name one: device info or a captured
/// record from firmware that predates the `alg` field. Every such device has an ML-DSA-65 key.
pub const LEGACY_UNDECLARED_DEVICE_ALG: &str = "ML-DSA-65";

/// A registry signature algorithm. All are FIPS 204 ML-DSA, pure mode, empty context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    MlDsa65,
    MlDsa87,
}

/// The registry. Names, OIDs and sizes are unique.
pub const SIGNATURE_ALGORITHMS: &[SignatureAlgorithm] = &[SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87];

struct Spec {
    name: &'static str,
    oid: &'static str,
    public_key_bytes: usize,
    secret_key_bytes: usize,
    signature_bytes: usize,
}

const SPEC_ML_DSA_65: Spec = Spec {
    name: "ML-DSA-65",
    oid: "2.16.840.1.101.3.4.3.18",
    public_key_bytes: 1952,
    secret_key_bytes: 4032,
    signature_bytes: 3309,
};

const SPEC_ML_DSA_87: Spec = Spec {
    name: "ML-DSA-87",
    oid: "2.16.840.1.101.3.4.3.19",
    public_key_bytes: 2592,
    secret_key_bytes: 4896,
    signature_bytes: 4627,
};

impl SignatureAlgorithm {
    fn spec(self) -> &'static Spec {
        match self {
            Self::MlDsa65 => &SPEC_ML_DSA_65,
            Self::MlDsa87 => &SPEC_ML_DSA_87,
        }
    }

    /// The `alg` value written into evidence (exact, case-sensitive).
    pub fn name(self) -> &'static str {
        self.spec().name
    }

    /// Dotted OID for both SubjectPublicKeyInfo and signatureAlgorithm (absent parameters).
    pub fn oid(self) -> &'static str {
        self.spec().oid
    }

    pub fn public_key_bytes(self) -> usize {
        self.spec().public_key_bytes
    }

    pub fn secret_key_bytes(self) -> usize {
        self.spec().secret_key_bytes
    }

    pub fn signature_bytes(self) -> usize {
        self.spec().signature_bytes
    }

    /// The registry entry for an exact `alg` name, or `None` when it is not in the registry.
    pub fn from_name(name: &str) -> Option<Self> {
        SIGNATURE_ALGORITHMS.iter().copied().find(|alg| alg.name() == name)
    }

    /// The registry entry for a certificate OID, or `None`.
    pub fn from_oid(oid: &str) -> Option<Self> {
        SIGNATURE_ALGORITHMS.iter().copied().find(|alg| alg.oid() == oid)
    }

    /// The algorithm whose public keys are `len` bytes, or `None`.
    pub fn from_public_key_len(len: usize) -> Option<Self> {
        SIGNATURE_ALGORITHMS.iter().copied().find(|alg| alg.public_key_bytes() == len)
    }

    /// The default algorithm ([`DEFAULT_SIGNATURE_ALG`]).
    pub fn default_alg() -> Self {
        Self::from_name(DEFAULT_SIGNATURE_ALG).expect("DEFAULT_SIGNATURE_ALG is in the registry")
    }

    /// Deterministic key generation from a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal).
    pub fn key_from_seed(self, seed: &[u8; 32]) -> SignatureKeyPair {
        let key = match self {
            Self::MlDsa65 => KeyInner::MlDsa65(Box::new(ml_dsa::SigningKey::from_seed(&(*seed).into()))),
            Self::MlDsa87 => KeyInner::MlDsa87(Box::new(ml_dsa::SigningKey::from_seed(&(*seed).into()))),
        };
        SignatureKeyPair { alg: self, key }
    }

    /// A fresh random key of this algorithm.
    pub fn generate(self) -> SignatureKeyPair {
        self.key_from_seed(&random_bytes())
    }

    /// Verifies a raw signature over `message` with a raw public key. False (never a panic) for
    /// a wrong signature or a key/signature of any other length.
    pub fn verify(self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::MlDsa65 => verify_with::<MlDsa65>(public_key, message, signature),
            Self::MlDsa87 => verify_with::<MlDsa87>(public_key, message, signature),
        }
    }

    /// Strict base64 raw public key of exactly this algorithm's length.
    pub fn decode_public_key_b64(self, value: &str) -> Option<Vec<u8>> {
        decode_b64_strict(value).filter(|bytes| bytes.len() == self.public_key_bytes())
    }

    /// Strict base64 raw signature of exactly this algorithm's length.
    pub fn decode_signature_b64(self, value: &str) -> Option<Vec<u8>> {
        decode_b64_strict(value).filter(|bytes| bytes.len() == self.signature_bytes())
    }

    /// Verifies a base64 signature with a base64 raw public key (both strictly decoded).
    pub fn verify_b64(self, public_key_b64: &str, message: &[u8], signature_b64: &str) -> bool {
        match (self.decode_public_key_b64(public_key_b64), self.decode_signature_b64(signature_b64)) {
            (Some(pk), Some(sig)) => self.verify(&pk, message, &sig),
            _ => false,
        }
    }
}

impl std::fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The registry names joined for messages, e.g. `ML-DSA-65 or ML-DSA-87`.
pub fn registry_names() -> String {
    SIGNATURE_ALGORITHMS.iter().map(|alg| alg.name()).collect::<Vec<_>>().join(" or ")
}

/// Verifies base64 `signature_b64` over `message` with base64 `public_key_b64` using the declared
/// `alg` name. False for an algorithm outside the registry.
pub fn verify_b64(alg: &str, public_key_b64: &str, message: &[u8], signature_b64: &str) -> bool {
    SignatureAlgorithm::from_name(alg).is_some_and(|alg| alg.verify_b64(public_key_b64, message, signature_b64))
}

/// Signature Digest Link (dotluku): base64(SHA-256(raw signature bytes)) for a signature of any
/// registry algorithm's length. `None` for any other encoding or length (never a valid link target).
pub fn signature_digest_link(signature_b64: &str) -> Option<String> {
    decode_b64_strict(signature_b64)
        .filter(|sig| SIGNATURE_ALGORITHMS.iter().any(|alg| alg.signature_bytes() == sig.len()))
        .map(|sig| BASE64.encode(Sha256::digest(sig)))
}

/// Genesis anchor (dotluku "Genesis Anchoring"): base64(SHA-256(raw public key)) for a key of any
/// registry algorithm's length.
pub fn genesis_anchor(public_key_b64: &str) -> Option<String> {
    decode_b64_strict(public_key_b64)
        .filter(|pk| SignatureAlgorithm::from_public_key_len(pk.len()).is_some())
        .map(|pk| BASE64.encode(Sha256::digest(pk)))
}

/// device_id rule: uppercase hex of the first 4 bytes of the raw public key (any registry algorithm).
pub fn device_id_for_public_key(public_key: &[u8]) -> Option<String> {
    SignatureAlgorithm::from_public_key_len(public_key.len()).map(|_| hex::encode_upper(&public_key[..4]))
}

/// Strict standard padded base64 decode: rejects whitespace and non-canonical encodings.
pub fn decode_b64_strict(value: &str) -> Option<Vec<u8>> {
    let bytes = BASE64.decode(value).ok()?;
    (BASE64.encode(&bytes) == value).then_some(bytes)
}

fn random_bytes() -> [u8; 32] {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .expect("system random source unavailable");
    bytes
}

fn verify_with<P: MlDsaParams>(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <&ml_dsa::EncodedVerifyingKey<P>>::try_from(public_key),
        <&ml_dsa::EncodedSignature<P>>::try_from(signature),
    ) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(pk);
    match ml_dsa::Signature::<P>::decode(sig) {
        Some(sig) => vk.verify_with_context(message, &[], &sig),
        None => false,
    }
}

/// Hedged (randomized) pure signature with an empty context: Sign_internal over
/// M' = 0x00 || 0x00 (empty context) || message, with fresh 32-byte randomness.
fn sign_hedged<P: MlDsaParams>(key: &ml_dsa::SigningKey<P>, message: &[u8]) -> Vec<u8> {
    let rnd: ml_dsa::B32 = random_bytes().into();
    key.expanded_key().sign_internal(&[&[0u8, 0u8], message], &rnd).encode().to_vec()
}

fn sign_deterministic<P: MlDsaParams>(key: &ml_dsa::SigningKey<P>, message: &[u8]) -> Vec<u8> {
    key.expanded_key()
        .sign_deterministic(message, &[])
        .expect("empty context is valid")
        .encode()
        .to_vec()
}

#[allow(deprecated)]
fn secret_key<P: MlDsaParams>(key: &ml_dsa::SigningKey<P>) -> Vec<u8> {
    key.expanded_key().to_expanded().to_vec()
}

#[derive(Clone)]
enum KeyInner {
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<MlDsa87>>),
}

/// A signing key that carries its registry algorithm (exporter keys, seals, app keys, tests).
#[derive(Clone)]
pub struct SignatureKeyPair {
    alg: SignatureAlgorithm,
    key: KeyInner,
}

impl std::fmt::Debug for SignatureKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureKeyPair").field("alg", &self.alg).finish_non_exhaustive()
    }
}

impl SignatureKeyPair {
    /// A fresh random key of the default algorithm.
    pub fn generate_default() -> Self {
        SignatureAlgorithm::default_alg().generate()
    }

    pub fn alg(&self) -> SignatureAlgorithm {
        self.alg
    }

    /// The 32-byte FIPS 204 seed this key was derived from (store it with the `alg` name).
    pub fn seed(&self) -> [u8; 32] {
        match &self.key {
            KeyInner::MlDsa65(key) => key.to_seed().into(),
            KeyInner::MlDsa87(key) => key.to_seed().into(),
        }
    }

    /// Raw public key in the algorithm's standard encoding.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match &self.key {
            KeyInner::MlDsa65(key) => key.verifying_key().encode().to_vec(),
            KeyInner::MlDsa87(key) => key.verifying_key().encode().to_vec(),
        }
    }

    /// Standard padded base64 of the raw public key.
    pub fn public_key_b64(&self) -> String {
        BASE64.encode(self.public_key_bytes())
    }

    /// Raw secret key in the algorithm's standard (expanded) encoding.
    pub fn secret_key_bytes(&self) -> Vec<u8> {
        match &self.key {
            KeyInner::MlDsa65(key) => secret_key(key.as_ref()),
            KeyInner::MlDsa87(key) => secret_key(key.as_ref()),
        }
    }

    /// Hedged (randomized) pure signature over the exact message bytes.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.key {
            KeyInner::MlDsa65(key) => sign_hedged(key.as_ref(), message),
            KeyInner::MlDsa87(key) => sign_hedged(key.as_ref(), message),
        }
    }

    /// Hedged signature, standard base64.
    pub fn sign_b64(&self, message: &[u8]) -> String {
        BASE64.encode(self.sign(message))
    }

    /// Deterministic signature (no randomness), for known-answer self-tests only.
    pub fn sign_deterministic(&self, message: &[u8]) -> Vec<u8> {
        match &self.key {
            KeyInner::MlDsa65(key) => sign_deterministic(key.as_ref(), message),
            KeyInner::MlDsa87(key) => sign_deterministic(key.as_ref(), message),
        }
    }
}

impl From<ml_dsa::SigningKey<MlDsa65>> for SignatureKeyPair {
    fn from(key: ml_dsa::SigningKey<MlDsa65>) -> Self {
        Self { alg: SignatureAlgorithm::MlDsa65, key: KeyInner::MlDsa65(Box::new(key)) }
    }
}

impl From<ml_dsa::SigningKey<MlDsa87>> for SignatureKeyPair {
    fn from(key: ml_dsa::SigningKey<MlDsa87>) -> Self {
        Self { alg: SignatureAlgorithm::MlDsa87, key: KeyInner::MlDsa87(Box::new(key)) }
    }
}

/// Anything that can sign LukuID evidence with a registry algorithm (exporter keys for
/// `manifest.sig`). Implemented by [`SignatureKeyPair`] and by the plain ML-DSA keys, so
/// callers holding a `mldsa::SigningKey` keep working.
pub trait SignatureSigner {
    fn signature_algorithm(&self) -> SignatureAlgorithm;
    fn public_key_bytes(&self) -> Vec<u8>;
    /// Hedged pure signature over the exact message bytes.
    fn sign_message(&self, message: &[u8]) -> Vec<u8>;
}

impl SignatureSigner for SignatureKeyPair {
    fn signature_algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }
    fn public_key_bytes(&self) -> Vec<u8> {
        SignatureKeyPair::public_key_bytes(self)
    }
    fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        self.sign(message)
    }
}

impl SignatureSigner for ml_dsa::SigningKey<MlDsa65> {
    fn signature_algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::MlDsa65
    }
    fn public_key_bytes(&self) -> Vec<u8> {
        self.verifying_key().encode().to_vec()
    }
    fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        sign_hedged(self, message)
    }
}

impl SignatureSigner for ml_dsa::SigningKey<MlDsa87> {
    fn signature_algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::MlDsa87
    }
    fn public_key_bytes(&self) -> Vec<u8> {
        self.verifying_key().encode().to_vec()
    }
    fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        sign_hedged(self, message)
    }
}

// ---------------------------------------------------------------- certificates

fn registry_algorithm_id(alg: &AlgorithmIdentifier) -> Option<SignatureAlgorithm> {
    if alg.parameters.is_some() {
        return None;
    }
    SignatureAlgorithm::from_oid(&alg.algorithm.to_id_string())
}

/// The registry algorithm and raw public key of a certificate's SubjectPublicKeyInfo, or `None`
/// unless it is a registry OID with absent parameters and a key of that algorithm's length.
pub fn certificate_public_key(cert: &X509Certificate) -> Option<(SignatureAlgorithm, Vec<u8>)> {
    let spki = cert.public_key();
    let alg = registry_algorithm_id(&spki.algorithm)?;
    let key = spki.subject_public_key.data.as_ref();
    (spki.subject_public_key.unused_bits == 0 && key.len() == alg.public_key_bytes()).then(|| (alg, key.to_vec()))
}

/// The registry algorithm a certificate is signed with, or `None` unless the outer and TBS
/// signatureAlgorithm are the same registry OID with absent parameters and the signature value
/// has that algorithm's length.
pub fn certificate_signature_algorithm(cert: &X509Certificate) -> Option<SignatureAlgorithm> {
    let alg = registry_algorithm_id(&cert.signature_algorithm)?;
    (registry_algorithm_id(&cert.tbs_certificate.signature) == Some(alg)
        && cert.tbs_certificate.signature.algorithm == cert.signature_algorithm.algorithm
        && cert.signature_value.unused_bits == 0
        && cert.signature_value.data.len() == alg.signature_bytes())
    .then_some(alg)
}

/// Verifies `cert`'s signature over its TBSCertificate with the issuer's key. The certificate's
/// signatureAlgorithm must be the issuer key's algorithm.
pub fn verify_certificate_signature(cert: &X509Certificate, issuer_alg: SignatureAlgorithm, issuer_public_key: &[u8]) -> bool {
    certificate_signature_algorithm(cert) == Some(issuer_alg)
        && issuer_alg.verify(issuer_public_key, cert.tbs_certificate.as_ref(), cert.signature_value.data.as_ref())
}
