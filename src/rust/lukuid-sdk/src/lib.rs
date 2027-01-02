// SPDX-License-Identifier: Apache-2.0
pub mod algorithms;
pub mod attestation;
pub mod archive_seals;
pub mod capture;
pub mod device;
pub mod framing;
pub mod luku;
pub mod mldsa;
mod android_platform_seal;
pub mod models;
pub mod parser;
pub mod revocation;
pub mod transport;
pub(crate) mod url_utils;

pub use algorithms::{
    SignatureAlgorithm, SignatureKeyPair, SignatureSigner, DEFAULT_SIGNATURE_ALG, SIGNATURE_ALGORITHMS,
};
pub use archive_seals::{
    ArchiveSealReport, DeviceArchiveSeal, DeviceOriginMatch, SealAlgorithm, SealStrength,
    VerifiedSeal, DEFAULT_SELF_SEAL_ALGORITHMS, SEAL_SELF_TEST_KNOWN_ANSWERS,
};
pub use device::{Device, DeviceError};
pub use luku::{
    Criticality, LukuBlock, LukuFile, LukuManifest, LukuVerifyOptions, VerificationIssue,
    LUKU_MIMETYPE,
};
pub use models::{
    AttestationItem, CheckResult, DeviceEventPayload, DeviceInfo, DiscoveredDevice,
    HeartbeatSyncResult, LukuidSdkOptions, SelfTestResult, TransportType,
};
pub use parser::{parse, parse_bytes, LukuItemResult, LukuParseResult};
use revocation::RevocationManager;
pub use transport::{Connection, Transport};

/// SHA-256 of the raw ML-DSA-65 public key for seed 01 00..00 (self-test known answer,
/// cross-checked against OpenSSL 3.5 `genpkey -algorithm ML-DSA-65 -pkeyopt hexseed:`).
const MLDSA65_KAT_PK_SHA256: &str = "5cf5ca52795ec3625aa2a4f78896a05d727be90ad855a17793f3ca152205dbc3";
/// SHA-256 of the deterministic pure ML-DSA-65 signature (empty context) of "abc" under that
/// key (OpenSSL 3.5 `pkeyutl -sign -rawin -pkeyopt deterministic:1` gives the same bytes).
const MLDSA65_KAT_SIG_SHA256: &str = "cb43faa30ad92fabd065ecae78563be72937812f0bd32a43fa326182e1566b73";

/// Known answer per registry algorithm (dotluku "Signature Algorithms"; the same values as
/// samples/algorithms/vectors.json `known_answers`, cross-checked against OpenSSL 3.5): SHA-256
/// of the public key, the secret key (seed 00..1f) and the deterministic signature of
/// `LUKUID-KAT-<alg>`. An algorithm without a known answer fails the self-test.
pub const SELF_TEST_KNOWN_ANSWERS: &[(&str, &str, &str, &str)] = &[
    (
        "ML-DSA-65",
        "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
        "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063",
        "dd5fdf658eb483bc82157c47cdafa0bc4ef69f75dd9e7b385c134bc08629f298",
    ),
    (
        "ML-DSA-87",
        "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
        "764d3e223ed90c07bc91a0ab6ecd170e5c66ffe39f7039298596039a36005435",
        "1ee7e21bf31712465d91f6b81a2b5cdfe16b35c3add50fc620b2fb5975a3c18b",
    ),
];

pub struct LukuidSdk {
    options: LukuidSdkOptions,
    http_client: reqwest::Client,
    pub revocation_manager: RevocationManager,
}

impl LukuidSdk {
    pub fn new() -> Self {
        Self::with_options(LukuidSdkOptions::default())
    }

    pub fn with_options(options: LukuidSdkOptions) -> Self {
        let revocation_manager = RevocationManager::new(options.clone());
        let http_client = options.http_client();
        Self {
            options,
            http_client,
            revocation_manager,
        }
    }

    /**
     * Performs an optional Level 2 Cloud Attestation check.
     */
    pub async fn check(
        &self,
        attestations: Vec<AttestationItem>,
    ) -> Result<CheckResult, reqwest::Error> {
        let api_url = self.options.api_url.trim_end_matches('/');
        let url = format!("{}/check", api_url);

        let response = self
            .http_client
            .post(&url)
            .json(&serde_json::json!({ "attestations": attestations }))
            .send()
            .await?;

        response.error_for_status()?.json().await
    }

    /**
     * Fetches a signed heartbeat payload from the LukuID API.
     */
    pub async fn heartbeat(
        &self,
        device_id: &str,
        public_key: &str,
        signature: &str,
        csr: &str,
        attestation: &str,
        attestation_root_fingerprint: Option<&str>,
        counter: u64,
        previous_state: serde_json::Value,
        source: serde_json::Value,
        network_participation_enabled: bool,
        telemetry: Option<serde_json::Value>,
        firmware: Option<&str>,
    ) -> Result<serde_json::Value, reqwest::Error> {
        let api_url = self.options.api_url.clone();
        self.heartbeat_with_api_url(
            &api_url,
            device_id,
            public_key,
            signature,
            csr,
            attestation,
            attestation_root_fingerprint,
            counter,
            previous_state,
            source,
            network_participation_enabled,
            telemetry,
            firmware,
        )
        .await
    }

    /**
     * Fetches a signed heartbeat payload from the LukuID API using an explicit
     * base URL. This is used when the device publishes a custom heartbeat URL
     * that must override the SDK default.
     */
    pub async fn heartbeat_with_api_url(
        &self,
        api_url: &str,
        device_id: &str,
        public_key: &str,
        signature: &str,
        csr: &str,
        attestation: &str,
        attestation_root_fingerprint: Option<&str>,
        counter: u64,
        previous_state: serde_json::Value,
        source: serde_json::Value,
        network_participation_enabled: bool,
        telemetry: Option<serde_json::Value>,
        firmware: Option<&str>,
    ) -> Result<serde_json::Value, reqwest::Error> {
        self.heartbeat_with_api_url_and_alg(
            api_url,
            device_id,
            public_key,
            signature,
            csr,
            attestation,
            attestation_root_fingerprint,
            counter,
            previous_state,
            source,
            network_participation_enabled,
            telemetry,
            firmware,
            None,
        )
        .await
    }

    /**
     * As `heartbeat_with_api_url`, relaying the `alg` the device reported with its heartbeat
     * request (Algorithm Binding): the device then signs
     * "device_id:public_key:alg:counter:firmware" and the API verifies that form. Without it
     * the API verifies the legacy form, accepted only for ML-DSA-65 keys.
     */
    pub async fn heartbeat_with_api_url_and_alg(
        &self,
        api_url: &str,
        device_id: &str,
        public_key: &str,
        signature: &str,
        csr: &str,
        attestation: &str,
        attestation_root_fingerprint: Option<&str>,
        counter: u64,
        previous_state: serde_json::Value,
        source: serde_json::Value,
        network_participation_enabled: bool,
        telemetry: Option<serde_json::Value>,
        firmware: Option<&str>,
        alg: Option<&str>,
    ) -> Result<serde_json::Value, reqwest::Error> {
        let clean_api_url = api_url.trim_end_matches('/');
        if !url_utils::is_external_call_allowed(clean_api_url, self.options.disable_external_calls)
        {
            if self.options.debug_logging {
                eprintln!(
                    "[lukuid-sdk] External calls disabled, dropping heartbeat to {}",
                    clean_api_url
                );
            }
            return Ok(serde_json::json!({
                "status": "dropped",
                "reason": "LUKUID_DISABLE_EXTERNAL_CALLS"
            }));
        }

        let url = format!("{}/heartbeat", clean_api_url);
        let mut payload = serde_json::json!({
            "device_id": device_id,
            "public_key": public_key,
            "signature": signature,
            "csr": csr,
            "attestation": attestation,
            "counter": counter,
            "previous_state": previous_state,
            "source": source,
            "network_participation_enabled": network_participation_enabled,
        });

        if let Some(root_fingerprint) = attestation_root_fingerprint
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            payload["attestation_root_fingerprint"] =
                serde_json::Value::String(root_fingerprint.to_string());
        }

        // The device signs "device_id:public_key:counter:firmware"; the API only
        // includes the firmware in the verified string when it is sent.
        if let Some(firmware) = firmware.map(str::trim).filter(|value| !value.is_empty()) {
            payload["firmware"] = serde_json::Value::String(firmware.to_string());
        }

        if let Some(alg) = alg.map(str::trim).filter(|value| !value.is_empty()) {
            payload["alg"] = serde_json::Value::String(alg.to_string());
        }

        if let Some(mut tel) = telemetry {
            if std::env::var("LUKUID_DISABLE_TELEMETRY").unwrap_or_default() != "1" {
                tel["device_counter"] = serde_json::json!(counter);
                payload["telemetry"] = tel;
            }
        }

        if self.options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Heartbeat HTTP request POST {} body={}",
                url, payload
            );
        }

        let response = self.http_client.post(&url).json(&payload).send().await?;
        let response = response.error_for_status()?;
        let response_body: serde_json::Value = response.json().await?;

        if self.options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Heartbeat HTTP response from {} body={}",
                url, response_body
            );
        }

        Ok(response_body)
    }

    /**
     * Pushes telemetry data to the LukuID API.
     */
    pub async fn telemetry(
        &self,
        api_url: Option<&str>,
        device_id: &str,
        device_counter: u64,
        data: serde_json::Value,
        signature: Option<&str>,
        canonical_string: Option<&str>,
        telemetry_chain_version: Option<u32>,
        telemetry_chain_tail: Option<&str>,
    ) -> Result<serde_json::Value, reqwest::Error> {
        let base_url = api_url
            .unwrap_or(&self.options.api_url)
            .trim_end_matches('/');

        if !url_utils::is_external_call_allowed(base_url, self.options.disable_external_calls) {
            if self.options.debug_logging {
                eprintln!(
                    "[lukuid-sdk] External calls disabled, dropping telemetry to {}",
                    base_url
                );
            }
            return Ok(serde_json::json!({
                "status": "dropped",
                "reason": "LUKUID_DISABLE_EXTERNAL_CALLS"
            }));
        }

        if std::env::var("LUKUID_DISABLE_TELEMETRY").unwrap_or_default() == "1" {
            if self.options.debug_logging {
                eprintln!("[lukuid-sdk] Telemetry disabled via LUKUID_DISABLE_TELEMETRY env var");
            }
            return Ok(serde_json::json!({
                "status": "dropped",
                "reason": "LUKUID_DISABLE_TELEMETRY"
            }));
        }

        let url = format!("{}/participate", base_url);
        let mut payload = serde_json::json!({
            "device_id": device_id,
            "device_counter": device_counter,
            "rows": data,
        });

        if let Some(arr) = data.as_array() {
            payload["row_count"] = serde_json::json!(arr.len());
        }

        if let Some(sig) = signature {
            payload["signature"] = serde_json::json!(sig);
        }
        if let Some(can) = canonical_string {
            payload["canonical_string"] = serde_json::json!(can);
        }
        if let Some(ver) = telemetry_chain_version {
            payload["telemetry_chain_version"] = serde_json::json!(ver);
        }
        if let Some(tail) = telemetry_chain_tail {
            payload["telemetry_chain_tail"] = serde_json::json!(tail);
        }

        if self.options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Telemetry HTTP request POST {} body={}",
                url, payload
            );
        }

        let response = self.http_client.post(&url).json(&payload).send().await?;

        let response = response.error_for_status()?;
        let response_body: serde_json::Value = response.json().await?;

        if self.options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Telemetry HTTP response from {} body={}",
                url, response_body
            );
        }

        Ok(response_body)
    }

    /**
     * Requests the latest firmware information from the LukuID API.
     */
    pub async fn request_ota(
        &self,
        device_id: &str,
        public_key: &str,
        attestation: &str,
    ) -> Result<serde_json::Value, reqwest::Error> {
        let api_url = self.options.api_url.trim_end_matches('/');
        let url = format!("{}/firmware/request", api_url);

        let response = self
            .http_client
            .post(&url)
            .json(&serde_json::json!({
                "device_id": device_id,
                "public_key": public_key,
                "attestation": attestation,
            }))
            .send()
            .await?;

        response.error_for_status()?.json().await
    }

    /**
     * Performs NIST Known Answer Tests (KAT) for the supported cryptographic
     * algorithms to ensure environment integrity.
     */
    pub fn self_test() -> Vec<SelfTestResult> {
        let mut results = Vec::new();

        // 3. SHA-256 (FIPS 180-4 "abc")
        {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(b"abc");
            let result = hasher.finalize();
            let expected = [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ];
            results.push(SelfTestResult {
                alg: "SHA-256".to_string(),
                operation: "HASH".to_string(),
                passed: result.as_slice() == &expected,
                id: "NIST-KAT-SHA256-01".to_string(),
            });
        }

        // 2. ML-DSA-65 known-answer test (FIPS 204 pure mode, empty context, deterministic
        // signing): fixed seed -> fixed key, fixed message -> fixed signature, then verify,
        // and reject a changed message and a changed signature. Kept with its original ids.
        {
            use sha2::{Digest, Sha256};
            let mut seed = [0u8; 32];
            seed[0] = 1;
            let alg = SignatureAlgorithm::MlDsa65;
            let sk = alg.key_from_seed(&seed);
            let pk = sk.public_key_bytes();
            let msg = b"abc";
            let sig = sk.sign_deterministic(msg);

            let push = |results: &mut Vec<SelfTestResult>, operation: &str, passed: bool, id: &str| {
                results.push(SelfTestResult {
                    alg: alg.name().to_string(),
                    operation: operation.to_string(),
                    passed,
                    id: id.to_string(),
                });
            };

            push(&mut results, "KEYGEN", hex::encode(Sha256::digest(&pk)) == MLDSA65_KAT_PK_SHA256, "NIST-KAT-MLDSA-KEYGEN-01");
            push(&mut results, "SIGN", hex::encode(Sha256::digest(&sig)) == MLDSA65_KAT_SIG_SHA256, "NIST-KAT-MLDSA-SIGN-01");
            push(&mut results, "VERIFY", alg.verify(&pk, msg, &sig), "NIST-KAT-MLDSA-VERIFY-01");
            let mut tampered = sig.clone();
            tampered[100] ^= 0x01;
            push(
                &mut results,
                "REJECT",
                !alg.verify(&pk, b"abd", &sig) && !alg.verify(&pk, msg, &tampered),
                "NIST-KAT-MLDSA-REJECT-01",
            );
        }

        // 4. One known-answer test per registry algorithm (SELF_TEST_KNOWN_ANSWERS): key
        // generation from seed 00..1f and deterministic signing of `LUKUID-KAT-<alg>` must
        // reproduce the known answer, the signature must verify, and a changed message or a
        // flipped signature bit must be rejected.
        for alg in SIGNATURE_ALGORITHMS.iter().copied() {
            use sha2::{Digest, Sha256};
            let tag = alg.name().replace('-', "");
            let id = |suffix: &str| format!("LUKUID-KAT-{tag}-{suffix}");
            let mut push = |operation: &str, passed: bool, suffix: &str| {
                results.push(SelfTestResult {
                    alg: alg.name().to_string(),
                    operation: operation.to_string(),
                    passed,
                    id: id(suffix),
                });
            };
            let Some(&(_, known_pk, known_sk, known_sig)) =
                SELF_TEST_KNOWN_ANSWERS.iter().find(|(name, ..)| *name == alg.name())
            else {
                push("KEYGEN", false, "KEYGEN-01");
                push("SIGN", false, "SIGN-01");
                push("VERIFY", false, "VERIFY-01");
                push("REJECT", false, "REJECT-MSG-01");
                push("REJECT", false, "REJECT-SIG-01");
                continue;
            };
            let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
            let message = format!("LUKUID-KAT-{}", alg.name());
            let key = alg.key_from_seed(&seed);
            let pk = key.public_key_bytes();
            push(
                "KEYGEN",
                hex::encode(Sha256::digest(&pk)) == known_pk
                    && hex::encode(Sha256::digest(key.secret_key_bytes())) == known_sk,
                "KEYGEN-01",
            );
            let sig = key.sign_deterministic(message.as_bytes());
            push(
                "SIGN",
                sig.len() == alg.signature_bytes() && hex::encode(Sha256::digest(&sig)) == known_sig,
                "SIGN-01",
            );
            push("VERIFY", alg.verify(&pk, message.as_bytes(), &sig), "VERIFY-01");
            push("REJECT", !alg.verify(&pk, format!("{message}!").as_bytes(), &sig), "REJECT-MSG-01");
            let mut tampered = sig.clone();
            tampered[100] ^= 0x01;
            push("REJECT", !alg.verify(&pk, message.as_bytes(), &tampered), "REJECT-SIG-01");
        }

        // 5. Seal-only NIST algorithms: FIPS 205 SLH-DSA deterministic KATs + FIPS 186-5 ES384
        // sign/verify/reject self-test.
        for &(name, known_pk, known_sk, known_sig) in SEAL_SELF_TEST_KNOWN_ANSWERS {
            use sha2::{Digest, Sha256};
            let tag = name.replace('-', "");
            let mut push = |operation: &str, passed: bool, suffix: &str| {
                results.push(SelfTestResult {
                    alg: name.to_string(),
                    operation: operation.to_string(),
                    passed,
                    id: format!("LUKUID-KAT-{tag}-{suffix}"),
                });
            };
            let Some(alg) = SealAlgorithm::from_name(name) else {
                push("KEYGEN", false, "KEYGEN-01");
                continue;
            };
            let seed_len = if alg == SealAlgorithm::SlhDsaSha2_192f { 72 } else { 48 };
            let seed: Vec<u8> = (0..seed_len).map(|i| i as u8).collect();
            let message = format!("LUKUID-KAT-{name}");
            match alg.slh_dsa_deterministic_kat(&seed, message.as_bytes()) {
                Ok((pk, sk, sig)) => {
                    push(
                        "KEYGEN",
                        hex::encode(Sha256::digest(&pk)) == known_pk
                            && hex::encode(Sha256::digest(&sk)) == known_sk,
                        "KEYGEN-01",
                    );
                    push(
                        "SIGN",
                        sig.len() == alg.signature_bytes()
                            && hex::encode(Sha256::digest(&sig)) == known_sig,
                        "SIGN-01",
                    );
                    push("VERIFY", alg.verify(&pk, message.as_bytes(), &sig), "VERIFY-01");
                    push(
                        "REJECT",
                        !alg.verify(&pk, format!("{message}!").as_bytes(), &sig),
                        "REJECT-MSG-01",
                    );
                    let mut tampered = sig.clone();
                    tampered[100] ^= 0x01;
                    push("REJECT", !alg.verify(&pk, message.as_bytes(), &tampered), "REJECT-SIG-01");
                }
                Err(_) => {
                    push("KEYGEN", false, "KEYGEN-01");
                    push("SIGN", false, "SIGN-01");
                    push("VERIFY", false, "VERIFY-01");
                    push("REJECT", false, "REJECT-MSG-01");
                    push("REJECT", false, "REJECT-SIG-01");
                }
            }
        }
        {
            let alg = SealAlgorithm::Es384;
            let message = b"LUKUID-KAT-ES384";
            let mut push = |operation: &str, passed: bool, suffix: &str| {
                results.push(SelfTestResult {
                    alg: "ES384".to_string(),
                    operation: operation.to_string(),
                    passed,
                    id: format!("LUKUID-KAT-ES384-{suffix}"),
                });
            };
            match alg.generate_and_sign(message) {
                Ok((pk, sig)) => {
                    push("SIGN", pk.len() == 97 && sig.len() == 96, "SIGN-01");
                    push("VERIFY", alg.verify(&pk, message, &sig), "VERIFY-01");
                    let mut tampered = sig.clone();
                    tampered[10] ^= 0x01;
                    push(
                        "REJECT",
                        !alg.verify(&pk, b"LUKUID-KAT-ES384!", &sig)
                            && !alg.verify(&pk, message, &tampered),
                        "REJECT-01",
                    );
                }
                Err(_) => {
                    push("SIGN", false, "SIGN-01");
                    push("VERIFY", false, "VERIFY-01");
                    push("REJECT", false, "REJECT-01");
                }
            }
        }

        results
    }
}

impl Default for LukuidSdk {
    fn default() -> Self {
        Self::new()
    }
}
