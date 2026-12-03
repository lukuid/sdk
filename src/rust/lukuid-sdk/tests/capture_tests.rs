// SPDX-License-Identifier: Apache-2.0
// verify_capture_reply: a capture reply is the stored record, accepted only when its
// canonical string recomputes, its ML-DSA-65 signature verifies with the device key and
// its signed nonce equals the challenge token.
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use lukuid_sdk::capture::{create_challenge_token, is_valid_challenge_token, verify_capture_reply};
use lukuid_sdk::mldsa::{self, SigningKey};
use lukuid_sdk::LukuFile;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const DEVICE: &str = "AR-TEST-1";
const TOKEN: &str = "app-capture-0123456789AB";

fn signed_scan(key: &SigningKey, nonce: &str) -> (Value, String) {
    let public_key = mldsa::public_key_b64(key);
    let mut record = json!({
        "type": "scan", "id": "LUKUID-1793769018-2464-999000000000002", "alg": "ML-DSA-65",
        "previous_signature": BASE64.encode(Sha256::digest([3u8; 3309])),
        "identity": { "dac_serial": "00a1", "slac_serial": "51ac", "last_sync_utc": 1793760000 },
        "payload": { "ctr": 2464, "timestamp_utc": 1793769018, "uptime_us": 12000000, "nonce": nonce, "firmware": "v1.0.0",
                     "profile": "animal", "protocol": "FDX-B", "scan_version": "1.0", "tag_id": "999000000000002" }
    });
    let canonical = LukuFile::recompute_canonical_string(&record, DEVICE, &public_key).expect("animal profile");
    assert!(canonical.ends_with(":00a1:51ac:1793760000"));
    record["canonical_string"] = json!(canonical);
    record["signature"] = json!(mldsa::sign_b64(key, canonical.as_bytes()));
    (json!({ "records": [{ "id": record["id"], "scan_full": record }] }), public_key)
}

#[test]
fn accepts_the_signed_record_with_the_token() {
    let key = mldsa::signing_key_from_seed(&[9u8; 32]);
    let (reply, pk) = signed_scan(&key, TOKEN);
    let result = verify_capture_reply(&reply, DEVICE, &pk, Some(TOKEN)).expect("valid");
    assert_eq!(result.record_type, "scan");
    assert_eq!(result.nonce, TOKEN);
    assert_eq!(result.id, "LUKUID-1793769018-2464-999000000000002");
}

#[test]
fn rejects_wrong_token_changed_value_and_foreign_key() {
    let key = mldsa::signing_key_from_seed(&[9u8; 32]);
    let (reply, pk) = signed_scan(&key, TOKEN);
    let err = verify_capture_reply(&reply, DEVICE, &pk, Some("some-other-token-0123")).unwrap_err();
    assert!(err.starts_with("NONCE_MISMATCH"), "{err}");

    let mut changed = reply.clone();
    changed["records"][0]["scan_full"]["payload"]["tag_id"] = json!("999000000000777");
    let err = verify_capture_reply(&changed, DEVICE, &pk, Some(TOKEN)).unwrap_err();
    assert!(err.starts_with("RECORD_CANONICAL_MISMATCH"), "{err}");

    let other = mldsa::signing_key_from_seed(&[8u8; 32]);
    let canonical = reply["records"][0]["scan_full"]["canonical_string"].as_str().unwrap().to_string();
    let mut forged = reply.clone();
    forged["records"][0]["scan_full"]["signature"] = json!(mldsa::sign_b64(&other, canonical.as_bytes()));
    let err = verify_capture_reply(&forged, DEVICE, &pk, Some(TOKEN)).unwrap_err();
    assert!(err.starts_with("RECORD_SIGNATURE_INVALID"), "{err}");

    let err = verify_capture_reply(&json!({ "records": [] }), DEVICE, &pk, None).unwrap_err();
    assert!(err.starts_with("CAPTURE_INVALID_REPLY"), "{err}");
}

#[test]
fn rejects_legacy_ed25519_capture() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    let ed = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let ed_pk = BASE64.encode(ed.public_key().as_ref());
    let key = mldsa::signing_key_from_seed(&[9u8; 32]);
    let (mut reply, _) = signed_scan(&key, TOKEN);
    let mut record = reply["records"][0]["scan_full"].clone();
    record["alg"] = json!("ED25519");
    let canonical = LukuFile::recompute_canonical_string(&json!({"type": "scan", "id": record["id"], "previous_signature": record["previous_signature"], "identity": record["identity"], "payload": record["payload"]}), DEVICE, &ed_pk).unwrap();
    record["canonical_string"] = json!(canonical);
    record["signature"] = json!(BASE64.encode(ed.sign(canonical.as_bytes()).as_ref()));
    reply["records"][0]["scan_full"] = record;
    let err = verify_capture_reply(&reply, DEVICE, &ed_pk, Some(TOKEN)).unwrap_err();
    assert!(err.starts_with("RECORD_ALG_UNSUPPORTED"), "{err}");
}

#[test]
fn challenge_tokens() {
    for _ in 0..20 {
        assert!(is_valid_challenge_token(&create_challenge_token().unwrap()));
    }
    for bad in ["short-token", &"a".repeat(32), "abcdefgh:ijklmnop", "abcdefgh ijklmnop"] {
        assert!(!is_valid_challenge_token(bad), "{bad}");
    }
    assert!(is_valid_challenge_token("ABCDEFGHIJKLMNOPQRSTUVWXYZ-_.~+"));
}
