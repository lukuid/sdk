// Real ML-DSA-65 export from an Animal Reader provisioned against a throwaway local PKI.
use lukuid_sdk::{LukuFile, LukuVerifyOptions};
use std::path::PathBuf;

fn sample_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../samples/dotluku/local-mldsa")
}

fn root_der() -> Vec<u8> {
    let pem = std::fs::read_to_string(sample_dir().join("local-test-root.crt.pem")).unwrap();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(b64).unwrap()
}

#[test]
fn hardware_mldsa_sample_verifies_with_its_root() {
    let luku = LukuFile::open(sample_dir().join("animalreader-scans-attest.luku")).unwrap();
    let mut options = LukuVerifyOptions::default();
    options.trust_profile = "test".to_string();
    options.require_continuity = true;
    options.additional_trusted_roots_der = vec![root_der()];
    let issues = luku.verify(options);
    assert!(issues.is_empty(), "unexpected issues: {:?}", issues.iter().map(|i| &i.code).collect::<Vec<_>>());
}

#[test]
fn hardware_mldsa_sample_fails_without_its_root() {
    let luku = LukuFile::open(sample_dir().join("animalreader-scans-attest.luku")).unwrap();
    let mut options = LukuVerifyOptions::default();
    options.trust_profile = "test".to_string();
    let issues = luku.verify(options);
    assert!(issues.iter().any(|i| i.code == "ATTESTATION_FAILED"), "untrusted root must fail: {:?}", issues.iter().map(|i| &i.code).collect::<Vec<_>>());
}
