// SPDX-License-Identifier: Apache-2.0
//! ML-DSA-65 compatibility names. Which algorithms exist lives only in [`crate::algorithms`]
//! (the Signature Algorithm Registry); internal code goes through it by `alg` name or OID.
//! The ML-DSA-65-named items here are kept so existing callers keep compiling.
use crate::algorithms::{self, SignatureAlgorithm};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ml_dsa::MlDsa65;
use x509_parser::prelude::*;

const ML_DSA_65: SignatureAlgorithm = SignatureAlgorithm::MlDsa65;

/// The ML-DSA-65 `alg` name.
pub const ALG: &str = "ML-DSA-65";
/// Raw ML-DSA-65 public key length.
pub const PUBLIC_KEY_LEN: usize = 1952;
/// Raw ML-DSA-65 signature length.
pub const SIGNATURE_LEN: usize = 3309;
/// id-ml-dsa-65 (RFC 9881), used for both SubjectPublicKeyInfo and signatureAlgorithm.
pub const OID: &str = "2.16.840.1.101.3.4.3.18";

/// An ML-DSA-65 signing key. Converts into [`algorithms::SignatureKeyPair`] with `.into()`.
pub type SigningKey = ml_dsa::SigningKey<MlDsa65>;

/// Deterministic ML-DSA-65 key generation from a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal).
pub fn signing_key_from_seed(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_seed(&(*seed).into())
}

/// A fresh random ML-DSA-65 signing key.
pub fn generate_signing_key() -> SigningKey {
    use ml_dsa::Generate;
    SigningKey::generate()
}

/// Raw 1952-byte public key of a signing key.
pub fn public_key_bytes(key: &SigningKey) -> Vec<u8> {
    algorithms::SignatureSigner::public_key_bytes(key)
}

/// Standard padded base64 of the raw public key.
pub fn public_key_b64(key: &SigningKey) -> String {
    BASE64.encode(public_key_bytes(key))
}

/// Hedged pure ML-DSA-65 signature (empty context) over `message`, raw 3309 bytes.
pub fn sign(key: &SigningKey, message: &[u8]) -> Vec<u8> {
    algorithms::SignatureSigner::sign_message(key, message)
}

/// Hedged pure ML-DSA-65 signature (empty context) over `message`, standard base64.
pub fn sign_b64(key: &SigningKey, message: &[u8]) -> String {
    BASE64.encode(sign(key, message))
}

/// Strict standard padded base64 decode: rejects whitespace and non-canonical encodings.
pub fn decode_b64_strict(value: &str) -> Option<Vec<u8>> {
    algorithms::decode_b64_strict(value)
}

/// Decodes a base64 ML-DSA-65 public key, requiring exactly 1952 bytes.
pub fn decode_public_key_b64(value: &str) -> Option<Vec<u8>> {
    ML_DSA_65.decode_public_key_b64(value)
}

/// Decodes a base64 ML-DSA-65 signature, requiring exactly 3309 bytes.
pub fn decode_signature_b64(value: &str) -> Option<Vec<u8>> {
    ML_DSA_65.decode_signature_b64(value)
}

/// Verifies a pure ML-DSA-65 signature (empty context). Any other key or signature length fails.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    ML_DSA_65.verify(public_key, message, signature)
}

/// Verifies a base64 ML-DSA-65 signature with a base64 public key (both strictly decoded and length-checked).
pub fn verify_b64(public_key_b64: &str, message: &[u8], signature_b64: &str) -> bool {
    ML_DSA_65.verify_b64(public_key_b64, message, signature_b64)
}

/// Signature Digest Link (see [`algorithms::signature_digest_link`]).
pub fn signature_digest_link(signature_b64: &str) -> Option<String> {
    algorithms::signature_digest_link(signature_b64)
}

/// Genesis anchor (see [`algorithms::genesis_anchor`]).
pub fn genesis_anchor(public_key_b64: &str) -> Option<String> {
    algorithms::genesis_anchor(public_key_b64)
}

/// device_id rule (see [`algorithms::device_id_for_public_key`]).
pub fn device_id_for_public_key(public_key: &[u8]) -> Option<String> {
    algorithms::device_id_for_public_key(public_key)
}

/// The raw ML-DSA-65 public key of a certificate, `None` for any other key.
/// Use [`algorithms::certificate_public_key`] for every registry algorithm.
pub fn certificate_public_key(cert: &X509Certificate) -> Option<Vec<u8>> {
    algorithms::certificate_public_key(cert).filter(|(alg, _)| *alg == ML_DSA_65).map(|(_, key)| key)
}

/// True when the certificate is signed with ML-DSA-65 (outer and TBS algorithm, signature length).
pub fn certificate_signature_is_mldsa65(cert: &X509Certificate) -> bool {
    algorithms::certificate_signature_algorithm(cert) == Some(ML_DSA_65)
}

/// Verifies `cert`'s ML-DSA-65 signature over its TBSCertificate with the issuer's raw ML-DSA-65 key.
pub fn verify_certificate_signature(cert: &X509Certificate, issuer_public_key: &[u8]) -> bool {
    algorithms::verify_certificate_signature(cert, ML_DSA_65, issuer_public_key)
}

/// Certificate serial in the Identity Binding Suffix format: lowercase hex of the DER
/// serialNumber INTEGER content octets, including any leading 00 octet.
pub fn certificate_serial_hex(cert: &X509Certificate) -> String {
    hex::encode(cert.tbs_certificate.raw_serial())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_reject() {
        let key = signing_key_from_seed(&[1u8; 32]);
        let pk = public_key_bytes(&key);
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let sig = sign(&key, b"abc");
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(verify(&pk, b"abc", &sig));
        assert!(!verify(&pk, b"abd", &sig));
        assert!(!verify(&pk[..32], b"abc", &sig));
        assert!(!verify(&pk, b"abc", &sig[..64]));
        // Explicit empty-context FIPS 204 verification accepts the Signer output (pure mode).
        let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&<[u8; PUBLIC_KEY_LEN]>::try_from(pk.as_slice()).unwrap().into());
        let parsed = ml_dsa::Signature::<MlDsa65>::decode(&<[u8; SIGNATURE_LEN]>::try_from(sig.as_slice()).unwrap().into()).unwrap();
        assert!(vk.verify_with_context(b"abc", &[], &parsed));
        assert!(!vk.verify_with_context(b"abc", b"ctx", &parsed));
    }

    #[test]
    fn self_test_known_answers_pass() {
        let results = crate::LukuidSdk::self_test();
        assert!(results.iter().all(|r| r.passed), "{results:?}");
        assert!(results.iter().all(|r| {
            SignatureAlgorithm::from_name(&r.alg).is_some()
                || crate::archive_seals::SealAlgorithm::from_name(&r.alg).is_some()
                || r.alg == "SHA-256"
        }));
    }

    #[test]
    fn spki_prefix_matches_contract() {
        // SPKI DER prefix 308207b2300b0609608648016503040312038207a100 + raw key (RFC 9881).
        let oid_der = [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
        let parsed = x509_parser::der_parser::oid::Oid::from(&[2u64, 16, 840, 1, 101, 3, 4, 3, 18][..]).unwrap();
        assert_eq!(parsed.to_id_string(), OID);
        assert_eq!(&parsed.as_bytes()[..], &oid_der[2..]);
    }

    #[test]
    fn strict_base64() {
        let key = signing_key_from_seed(&[2u8; 32]);
        let pk = public_key_b64(&key);
        assert_eq!(pk.len(), 2604);
        assert!(decode_public_key_b64(&pk).is_some());
        assert!(decode_public_key_b64(&format!(" {pk}")).is_none());
        let sig = sign_b64(&key, b"m");
        assert_eq!(sig.len(), 4412);
        assert!(verify_b64(&pk, b"m", &sig));
        assert_eq!(BASE64.decode(signature_digest_link(&sig).unwrap()).unwrap().len(), 32);
        assert!(signature_digest_link(&BASE64.encode([0u8; 64])).is_none());
    }
}
