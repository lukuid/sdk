// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportType {
    #[serde(rename = "ble")]
    Ble,
    #[serde(rename = "usb")]
    Usb,
    #[serde(rename = "serial")]
    Serial,
}

#[derive(Debug, Clone)]
pub struct LukuidSdkOptions {
    /**
     * If true, emit verbose discovery and validation diagnostics through the
     * standard Rust `log` facade at debug level. Default is `false`.
     */
    pub debug_logging: bool,
    /**
     * Deprecated compatibility flag. Devices that fail cryptographic attestation
     * are always exposed with `verified = false`.
     */
    pub allow_unverified_devices: bool,
    /**
     * Base URL for the LukuID API. Defaults to https://api.lukuid.com.
     */
    pub api_url: String,
    /**
     * If true, Device::connect(...) will immediately attempt the built-in
     * heartbeat/OTA lifecycle sync after verification. Default is `true`.
     */
    pub connect_lifecycle_sync: bool,
    /**
     * Global timeout for device commands in seconds. Default is 30.
     */
    pub command_timeout: u64,
    /**
     * Trust profile for evaluating device intermediate certificates.
     * Can be "prod", "test", or "dev". Default is "prod".
     */
    pub trust_profile: String,
    /**
     * Completely disables network calls to LukuID (e.g. heartbeats, CRL fetches).
     * Set by LUKUID_DISABLE_EXTERNAL_CALLS=1. Defaults to false.
     * Custom endpoints configured on the device bypass this check.
     */
    pub disable_external_calls: bool,
    /**
     * If true, certificate revocation list (CRL) is only kept in memory.
     * Default is `false`.
     */
    pub crl_memory_only: bool,
    /**
     * Local folder for storing the CRL cache.
     * Defaults to ~/.lukuid
     */
    pub crl_cache_path: Option<String>,
    /**
     * Frequency of CRL background refresh in hours.
     * Set to 0 to disable auto-refresh.
     * Default is 4 hours.
     */
    pub crl_refresh_interval_hours: u32,
    /**
     * Extra HTTP headers sent with every request the SDK makes to LukuID (heartbeat,
     * telemetry, firmware, CRL). Apps use it to identify themselves, e.g.
     * `X-LukuID-App`, `X-LukuID-App-Version`, `X-LukuID-Platform`, and to state a firmware
     * channel preference (`X-LukuID-Firmware-Channel`). Invalid header names or values are
     * skipped. Default: none.
     */
    pub extra_headers: Vec<(String, String)>,
    /**
     * Caller-pinned extra registry-algorithm root certificates (DER) trusted for device
     * attestation in addition to the built-in LukuID root. Empty by default; chains to
     * these roots get exactly the same checks as chains to the built-in root. Intended
     * for development PKIs and tests only.
     */
    pub additional_trusted_roots_der: Vec<Vec<u8>>,
}

impl LukuidSdkOptions {
    /// The extra headers as a reqwest header map (invalid entries are skipped).
    pub fn header_map(&self) -> reqwest::header::HeaderMap {
        let mut map = reqwest::header::HeaderMap::new();
        for (name, value) in &self.extra_headers {
            if let (Ok(name), Ok(value)) = (
                reqwest::header::HeaderName::from_bytes(name.as_bytes()),
                reqwest::header::HeaderValue::from_str(value),
            ) {
                map.insert(name, value);
            }
        }
        map
    }

    /// An HTTP client that sends the extra headers with every request.
    pub fn http_client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .default_headers(self.header_map())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    }
}

impl Default for LukuidSdkOptions {
    fn default() -> Self {
        let trust_profile =
            std::env::var("LUKUID_TRUST_PROFILE").unwrap_or_else(|_| "prod".to_string());

        let disable_external_calls = std::env::var("LUKUID_DISABLE_EXTERNAL_CALLS")
            .map(|val| val == "1" || val.to_lowercase() == "true")
            .unwrap_or(false);

        Self {
            debug_logging: false,
            allow_unverified_devices: false,
            api_url: "https://api.lukuid.com".to_string(),
            connect_lifecycle_sync: true,
            command_timeout: 30,
            trust_profile,
            disable_external_calls,
            crl_memory_only: false,
            crl_cache_path: None,
            crl_refresh_interval_hours: 4,
            extra_headers: Vec::new(),
            additional_trusted_roots_der: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationItem {
    pub r#type: String,
    pub data: serde_json::Value,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub status: String,
    pub attestations: Vec<AttestationResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestationResult {
    pub r#type: String,
    pub verified: bool,
    pub status: String,
    #[serde(flatten)]
    pub meta: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    #[serde(rename = "transportId")]
    pub transport_id: String,
    pub transport: TransportType,
    pub name: Option<String>,
    pub product: Option<String>,
    #[serde(default)]
    pub meta: HashMap<String, serde_json::Value>,
    pub id: String,
    pub key: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub firmware: Option<String>,
    pub model: Option<String>,
    pub signature: Option<String>,
    pub custom_heartbeat_url: Option<String>,
    pub attestation_dac_der: Option<String>,
    pub attestation_manufacturer_der: Option<String>,
    pub attestation_intermediate_der: Option<String>,
    pub attestation_root_fingerprint: Option<String>,
    pub heartbeat_slac_der: Option<String>,
    pub heartbeat_der: Option<String>,
    pub heartbeat_intermediate_der: Option<String>,
    pub heartbeat_root_fingerprint: Option<String>,
    pub verified: bool,
    #[serde(rename = "network_participation_enabled", default)]
    pub network_participation_enabled: bool,
    #[serde(rename = "lastSync")]
    pub last_sync: Option<u64>,
    pub counter: u64,
    #[serde(rename = "syncRequired", default)]
    pub sync_required: bool,
}

impl DeviceInfo {
    /// Signature Algorithm Registry name of the device key (from device info `alg`, kept in
    /// `meta`). Firmware that predates the field has an ML-DSA-65 key.
    pub fn alg(&self) -> &str {
        self.meta
            .get("alg")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::algorithms::LEGACY_UNDECLARED_DEVICE_ALG)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceEventPayload {
    pub key: String,
    pub data: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatSyncResult {
    pub api_url: String,
    pub generate_response: serde_json::Value,
    pub heartbeat_payload: serde_json::Value,
    pub apply_response: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfTestResult {
    pub alg: String,
    pub operation: String,
    pub passed: bool,
    pub id: String,
}

#[derive(Debug, Clone)]
pub struct DiscoveredDevice {
    pub id: String,
    pub label: Option<String>,
    pub transport: TransportType,
}
