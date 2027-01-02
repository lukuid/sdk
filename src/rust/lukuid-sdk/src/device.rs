// SPDX-License-Identifier: Apache-2.0
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::{timeout, Duration};
use uuid::Uuid;

use crate::attestation::{verify_device_attestation, DeviceAttestationInputs};
use crate::framing::LukuDecoder;
use crate::models::{DeviceEventPayload, DeviceInfo, HeartbeatSyncResult, LukuidSdkOptions};
use crate::transport::Transport;
use crate::LukuidSdk;

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("Transport error: {0}")]
    Transport(String),
    #[error("Protocol error: {0}")]
    Protocol(String),
    #[error("Verification error: {0}")]
    Verification(String),
    #[error("Device closed")]
    Closed,
    #[error("Command failed: {0}")]
    CommandFailed(String),
    #[error("Timeout")]
    Timeout,
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub const DEFAULT_COMMAND_TIMEOUT_SEC: u64 = 30;
pub const DEFAULT_RPC_TIMEOUT_SEC: u64 = 5;

type CommandCallback = oneshot::Sender<Result<Value, DeviceError>>;

struct PendingCommand {
    action: String,
    callback: CommandCallback,
    accumulated_data: Vec<Value>,
    accumulated_batches: Vec<Value>,
    accumulated_export_entries: Vec<Value>,
    accumulated_full_records: Vec<Value>,
    // Last time a frame for this command arrived; streamed replies (`has_more`)
    // keep the command alive, so the timeout measures inactivity, not total time.
    last_activity: std::time::Instant,
    // Highest `frame_seq` received so far for this reply (0: none yet).
    last_frame_seq: u64,
}

/// Checks the `frame_seq` of the next frame of a reply. Streamed replies number every
/// frame 1, 2, 3...; a gap, or an unnumbered frame after numbered ones, means a frame
/// was lost and the reply is incomplete. Replies from firmware that does not number
/// frames carry none and are not checked.
fn check_frame_seq(last: &mut u64, frame_seq: Option<u64>) -> Result<(), String> {
    match frame_seq {
        Some(seq) if seq == *last + 1 => {
            *last = seq;
            Ok(())
        }
        Some(seq) => Err(format!(
            "FRAME_SEQUENCE_GAP: expected frame {}, received frame {}",
            *last + 1,
            seq
        )),
        None if *last > 0 => Err(format!(
            "FRAME_SEQUENCE_GAP: unnumbered frame after frame {}",
            *last
        )),
        None => Ok(()),
    }
}

fn value_as_u64_integral(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value.as_f64().and_then(|number| {
            if number.is_finite()
                && number >= 0.0
                && number.fract() == 0.0
                && number <= u64::MAX as f64
            {
                Some(number as u64)
            } else {
                None
            }
        })
    })
}

fn pem_from_der_value(value: Option<&Value>) -> Option<String> {
    let encoded = value.and_then(|v| v.as_str())?;
    let decoded = BASE64.decode(encoded.trim()).ok()?;

    if let Ok(text) = String::from_utf8(decoded.clone()) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            return Some(text);
        }
    }

    let b64 = BASE64.encode(decoded);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).ok()?);
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    Some(pem)
}

fn assemble_certificate_chain(info_obj: &serde_json::Map<String, Value>) -> Option<String> {
    let mut chain = String::new();

    for key in [
        "attestation_dac_der",
        "attestation_manufacturer_der",
        "attestation_intermediate_der",
    ] {
        if let Some(pem) = pem_from_der_value(info_obj.get(key)) {
            chain.push_str(&pem);
        }
    }

    if chain.is_empty() {
        None
    } else {
        Some(chain)
    }
}

fn pem_from_der_string(value: Option<&str>) -> Option<String> {
    let encoded = value?.trim();
    if encoded.is_empty() {
        return None;
    }
    let decoded = BASE64.decode(encoded).ok()?;

    if let Ok(text) = String::from_utf8(decoded.clone()) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            return Some(text);
        }
    }

    let b64 = BASE64.encode(decoded);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).ok()?);
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    Some(pem)
}

fn assemble_attestation_chain_from_info(info: &DeviceInfo) -> Option<String> {
    let mut chain = String::new();

    for value in [
        info.attestation_dac_der.as_deref(),
        info.attestation_manufacturer_der.as_deref(),
        info.attestation_intermediate_der.as_deref(),
    ] {
        if let Some(pem) = pem_from_der_string(value) {
            chain.push_str(&pem);
        }
    }

    if chain.is_empty() {
        None
    } else {
        Some(chain)
    }
}

fn required_string_field(value: &Value, field: &str) -> Result<String, DeviceError> {
    value
        .get(field)
        .and_then(|v| v.as_str())
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.to_string())
        .ok_or_else(|| DeviceError::Protocol(format!("Heartbeat field '{}' is missing", field)))
}

fn required_i64_field(value: &Value, field: &str) -> Result<i64, DeviceError> {
    value
        .get(field)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| DeviceError::Protocol(format!("Heartbeat field '{}' is missing", field)))
}

fn resolve_heartbeat_api_url(custom_heartbeat_url: Option<&str>, default_api_url: &str) -> String {
    custom_heartbeat_url
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(default_api_url)
        .trim_end_matches('/')
        .to_string()
}

fn log_device_target(info: &DeviceInfo) -> &str {
    if info.id.is_empty() {
        &info.transport_id
    } else {
        &info.id
    }
}

use crate::revocation::RevocationManager;

pub struct Device {
    pub info: Arc<DeviceInfo>,
    debug_logging: bool,
    command_timeout: u64,
    cmd_tx: mpsc::Sender<(String, String, Value, CommandCallback)>,
    raw_tx: mpsc::Sender<(Vec<u8>, oneshot::Sender<Result<(), String>>)>,
    event_tx: broadcast::Sender<DeviceEventPayload>,
    close_tx: mpsc::Sender<oneshot::Sender<()>>,
    _event_rx: broadcast::Receiver<DeviceEventPayload>,
    cmd_mutex: tokio::sync::Mutex<()>,
    pending_cmds: Arc<Mutex<HashMap<String, PendingCommand>>>,
    revocation_manager: Option<Arc<RevocationManager>>,
}

impl Device {
    pub fn with_info(&self, info: Arc<DeviceInfo>) -> Self {
        Device {
            info,
            debug_logging: self.debug_logging,
            command_timeout: self.command_timeout,
            cmd_tx: self.cmd_tx.clone(),
            raw_tx: self.raw_tx.clone(),
            event_tx: self.event_tx.clone(),
            close_tx: self.close_tx.clone(),
            _event_rx: self.event_tx.subscribe(),
            cmd_mutex: tokio::sync::Mutex::new(()),
            pending_cmds: self.pending_cmds.clone(),
            revocation_manager: self.revocation_manager.clone(),
        }
    }

    pub async fn connect(
        transport: &dyn Transport,
        device_id: &str,
        options: LukuidSdkOptions,
        revocation_manager: Option<Arc<RevocationManager>>,
    ) -> Result<Self, DeviceError> {
        if options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Connecting to device {} over transport {}",
                device_id,
                transport.name()
            );
        }
        let (incoming_tx, mut incoming_rx) = mpsc::channel(100);

        let connection = transport
            .open(device_id, incoming_tx)
            .await
            .map_err(DeviceError::Transport)?;

        let connection = Arc::new(tokio::sync::Mutex::new(connection));

        let (cmd_tx, mut cmd_rx) =
            mpsc::channel::<(String, String, Value, CommandCallback)>(32);
        let (raw_tx, mut raw_rx) =
            mpsc::channel::<(Vec<u8>, oneshot::Sender<Result<(), String>>)>(32);
        let (close_tx, mut close_rx) = mpsc::channel::<oneshot::Sender<()>>(1);
        let (event_tx, event_rx) = broadcast::channel(100);

        let pending_cmds: Arc<Mutex<HashMap<String, PendingCommand>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let conn_loop = connection.clone();
        let pending_cmds_loop = pending_cmds.clone();
        let event_tx_loop = event_tx.clone();
        let debug_logging = options.debug_logging;

        tokio::spawn(async move {
            let mut decoder = LukuDecoder::new();

            loop {
                tokio::select! {
                    Some(chunk) = incoming_rx.recv() => {
                        if debug_logging {
                            eprintln!(
                                "[lukuid-sdk] Received serial chunk ({} bytes): {:?}",
                                chunk.len(),
                                chunk
                            );
                        }
                        let frames = decoder.feed(&chunk);
                        for frame in frames {
                            process_frame(frame, &pending_cmds_loop, &event_tx_loop, debug_logging);
                        }
                    }

                    Some((id, key, opts, callback)) = cmd_rx.recv() => {
                        let frame = json!({
                            "action": key,
                            "id": id,
                            "opts": opts
                        });

                        let payload = LukuDecoder::encode(&frame);

                        if debug_logging {
                            eprintln!(
                                "[lukuid-sdk] Sending device command action={} id={} opts={} frame_bytes={:?}",
                                key,
                                id,
                                opts,
                                payload
                            );
                        }

                        {
                            let mut map = pending_cmds_loop.lock().unwrap_or_else(|e| e.into_inner());
                            map.insert(id.clone(), PendingCommand {
                                action: key,
                                callback,
                                accumulated_data: Vec::new(),
                                accumulated_batches: Vec::new(),
                                accumulated_full_records: Vec::new(),
                                accumulated_export_entries: Vec::new(),
                                last_activity: std::time::Instant::now(),
                                last_frame_seq: 0,
                            });
                        }

                        let conn = conn_loop.lock().await;
                        if let Err(e) = conn.write(&payload).await {
                             let mut map = pending_cmds_loop.lock().unwrap_or_else(|e| e.into_inner());
                             if let Some(pending) = map.remove(&id) {
                                 let _ = pending.callback.send(Err(DeviceError::Transport(e)));
                             }
                        }
                    }

                    Some((payload, callback)) = raw_rx.recv() => {
                        let conn = conn_loop.lock().await;
                        let result = conn.write(&payload).await;
                        let _ = callback.send(result);
                    }

                    done = close_rx.recv() => {
                        let conn = conn_loop.lock().await;
                        let _ = conn.close().await;
                        if let Some(done) = done {
                            let _ = done.send(());
                        }
                        break;
                    }
                }
            }
        });

        let dev = Device {
            info: Arc::new(DeviceInfo {
                transport_id: device_id.to_string(),
                transport: transport.transport_type(),
                name: None,
                product: None,
                meta: HashMap::new(),
                id: "".to_string(),
                key: "".to_string(),
                capabilities: vec![],
                firmware: None,
                model: None,
                signature: None,
                custom_heartbeat_url: None,
                attestation_dac_der: None,
                attestation_manufacturer_der: None,
                attestation_intermediate_der: None,
                attestation_root_fingerprint: None,
                heartbeat_slac_der: None,
                heartbeat_der: None,
                heartbeat_intermediate_der: None,
                heartbeat_root_fingerprint: None,
                verified: false,
                network_participation_enabled: false,
                last_sync: None,
                counter: 0,
                sync_required: false,
            }),
            debug_logging: options.debug_logging,
            command_timeout: options.command_timeout,
            cmd_tx: cmd_tx.clone(),
            raw_tx: raw_tx.clone(),
            event_tx: event_tx.clone(),
            close_tx: close_tx.clone(),
            _event_rx: event_rx,
            cmd_mutex: tokio::sync::Mutex::new(()),
            pending_cmds: pending_cmds.clone(),
            revocation_manager,
        };

        // Initial Handshake
        let status_val = dev
            .call("status", json!({}))
            .await
            .map_err(|e| DeviceError::CommandFailed(format!("STATUS failed: {}", e)))?;

        if options.debug_logging {
            eprintln!("[lukuid-sdk] STATUS handshake completed for {}", device_id);
        }

        let status_obj = status_val
            .as_object()
            .ok_or(DeviceError::Protocol("Invalid STATUS".to_string()))?;

        let id = status_obj
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let sync_required = status_obj
            .get("needs_sync")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let final_info = DeviceInfo {
            transport_id: device_id.to_string(),
            transport: transport.transport_type(),
            name: status_obj
                .get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            product: status_obj
                .get("product")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            meta: HashMap::new(),
            id: id.clone(),
            key: "".to_string(),
            capabilities: vec![],
            firmware: None,
            model: status_obj
                .get("model")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            signature: None,
            custom_heartbeat_url: None,
            attestation_dac_der: None,
            attestation_manufacturer_der: None,
            attestation_intermediate_der: None,
            attestation_root_fingerprint: None,
            heartbeat_slac_der: None,
            heartbeat_der: None,
            heartbeat_intermediate_der: None,
            heartbeat_root_fingerprint: None,
            verified: false,
            network_participation_enabled: false,
            last_sync: None,
            counter: 0,
            sync_required,
        };

        let device = dev.with_info(Arc::new(final_info));

        if options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Device {} connected via status",
                device.info.id
            );
        }

        Ok(device)
    }

    pub async fn verify(&self, options: LukuidSdkOptions) -> Result<Self, DeviceError> {
        let info_val = self
            .call("info", json!({}))
            .await
            .map_err(|e| DeviceError::CommandFailed(format!("INFO failed: {}", e)))?;

        if options.debug_logging {
            eprintln!("[lukuid-sdk] INFO handshake completed for {}", self.info.id);
        }

        let mut info_obj = info_val
            .as_object()
            .ok_or(DeviceError::Protocol("Invalid INFO".to_string()))?
            .clone();

        let certs = [
            "attestation_dac",
            "attestation_manufacturer",
            "attestation_intermediate",
            "heartbeat_slac",
            "heartbeat",
            "heartbeat_intermediate",
        ];

        for name in certs {
            if let Ok(cert_val) = self.call("get_certificate", json!({ "name": name })).await {
                if let Some(cert_obj) = cert_val.as_object() {
                    if let Some(der) = cert_obj.get("der") {
                        info_obj.insert(format!("{}_der", name), der.clone());
                    }
                }
            }
        }

        let id = info_obj
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let key = info_obj
            .get("key")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let attestation_sig = info_obj
            .get("signature")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let certificate_chain = assemble_certificate_chain(&info_obj);

        let vendor = info_obj
            .get("vendor")
            .and_then(|v| v.as_str())
            .map(String::from);

        // The device key's Signature Algorithm Registry name (DeviceInfoResponse `alg`, field 33).
        // A reported alg is signed in the device-info proof (Algorithm Binding). Firmware that
        // predates the field reports none, signs the legacy proof, and its key is ML-DSA-65.
        let reported_alg = ["alg", "attestationAlg"]
            .iter()
            .find_map(|field| info_obj.get(*field).and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
            .map(str::to_string);
        let device_alg = reported_alg
            .clone()
            .unwrap_or_else(|| crate::algorithms::LEGACY_UNDECLARED_DEVICE_ALG.to_string());

        let inputs = DeviceAttestationInputs {
            id: id.clone(),
            key: key.clone(),
            attestation_sig,
            ctr: None,
            vendor,
            record_id: None,
            certificate_chain,
            created: None,
            attestation_alg: reported_alg,
            attestation_payload_version: info_obj
                .get("attestationPayloadVersion")
                .and_then(|v| v.as_u64())
                .map(|u| u as u32),
            trust_profile: options.trust_profile.clone(),
            additional_trusted_roots_der: options.additional_trusted_roots_der.clone(),
        };

        let verification = verify_device_attestation(&inputs, self.revocation_manager.as_deref());

        if options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Device {} verification result: ok={} reason={:?}",
                id, verification.ok, verification.reason
            );
        }

        let last_sync = info_obj
            .get("slac")
            .and_then(|v| v.get("valid_from"))
            .and_then(|v| v.as_u64());
        let counter = info_obj
            .get("counter")
            .and_then(value_as_u64_integral)
            .unwrap_or(0);
        let sync_required = info_obj
            .get("sync_required")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mut current_info = (*self.info).clone();
        current_info.key = key;
        current_info.meta.insert("alg".to_string(), serde_json::Value::String(device_alg));
        current_info.firmware = info_obj
            .get("firmware")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.signature = info_obj
            .get("signature")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.custom_heartbeat_url = info_obj
            .get("custom_heartbeat_url")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.attestation_dac_der = info_obj
            .get("attestation_dac_der")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.attestation_manufacturer_der = info_obj
            .get("attestation_manufacturer_der")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.attestation_intermediate_der = info_obj
            .get("attestation_intermediate_der")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.attestation_root_fingerprint = info_obj
            .get("attestation_root_fingerprint")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.heartbeat_slac_der = info_obj
            .get("heartbeat_slac_der")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.heartbeat_der = info_obj
            .get("heartbeat_der")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.heartbeat_intermediate_der = info_obj
            .get("heartbeat_intermediate_der")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        current_info.heartbeat_root_fingerprint = info_obj
            .get("heartbeat_root_fingerprint")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        // As the JS/Swift/Kotlin SDKs: the device reports this in info (proto3 omits
        // false). It gates the telemetry upload in sync_heartbeat and is sent to /heartbeat.
        current_info.network_participation_enabled = info_obj
            .get("network_participation_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        current_info.verified = verification.ok;
        current_info.last_sync = last_sync;
        current_info.counter = counter;
        current_info.sync_required = sync_required;

        let verified_device = self.with_info(Arc::new(current_info));

        if verified_device.info.verified && options.connect_lifecycle_sync {
            let sdk = LukuidSdk::with_options(options);
            let last_sync_val = verified_device.info.last_sync.unwrap_or(0);

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            if now - last_sync_val > 24 * 3600 || verified_device.info.sync_required {
                // Verification stands on its own, but a failed sync is never silent.
                if let Err(e) = verified_device.sync_heartbeat(&sdk).await {
                    eprintln!(
                        "[lukuid-sdk] Heartbeat sync failed for {}: {}",
                        verified_device.info.id, e
                    );
                }
            }
        }

        Ok(verified_device)
    }

    pub async fn action(&self, key: &str, opts: Value) -> Result<(), DeviceError> {
        let id = Uuid::new_v4().to_string();
        let (tx, _rx) = oneshot::channel();
        self.cmd_tx
            .send((id, key.to_string(), opts, tx))
            .await
            .map_err(|_| DeviceError::Closed)?;
        Ok(())
    }

    pub async fn sync_heartbeat(
        &self,
        sdk: &LukuidSdk,
    ) -> Result<HeartbeatSyncResult, DeviceError> {
        if sdk.options.debug_logging {
            eprintln!("[lukuid-sdk] Heartbeat sync starting for {}", self.info.id);
        }

        // 1. Push telemetry first. the telemetry command reserves a device counter, and the API
        // claims it when it accepts the batch; the heartbeat counter reserved next is then
        // higher and still accepted. (The reverse order made every accepted batch reject
        // the heartbeat as a replay.) The batch goes to /participate only: the device signs
        // it for that route, so a copy inside the heartbeat request is always rejected.
        if self.info.network_participation_enabled {
            let telemetry_resp = self
                .call("telemetry", json!({}))
                .await
                .unwrap_or(json!({ "data": [] }));

            let telemetry = telemetry_resp.get("data").cloned().unwrap_or(json!([]));
            let telemetry_signature = telemetry_resp
                .get("signature")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let telemetry_canonical_string = telemetry_resp
                .get("canonical_string")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            // the telemetry command reserves its own counter and signs it in the canonical string
            // (telemetry:{source}:{device_id}:{counter}:...); report that one.
            let telemetry_counter = telemetry_canonical_string
                .as_deref()
                .and_then(|c| c.split(':').nth(3))
                .and_then(|c| c.parse::<u64>().ok())
                .unwrap_or(0);
            let telemetry_chain_version = telemetry_resp
                .get("telemetry_chain_version")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32);
            let telemetry_chain_tail = telemetry_resp
                .get("telemetry_chain_tail")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            if sdk.options.debug_logging {
                let telemetry_count = telemetry.as_array().map(|items| items.len()).unwrap_or(0);
                eprintln!(
                    "[lukuid-sdk] Heartbeat sync fetched telemetry for {} ({} entries)",
                    self.info.id, telemetry_count
                );
            }

            // An empty batch is not posted (as the JS, Swift and Kotlin SDKs): the device
            // signs no batch then, so the API could only reject it.
            let has_rows = telemetry.as_array().map(|rows| !rows.is_empty()).unwrap_or(false);
            // The heartbeat continues either way (telemetry is best effort), but a
            // rejected batch is reported rather than discarded silently.
            if has_rows {
                if let Err(error) = sdk
                    .telemetry(
                        None, // Always default API
                        &self.info.id,
                        telemetry_counter,
                        telemetry.clone(),
                        telemetry_signature.as_deref(),
                        telemetry_canonical_string.as_deref(),
                        telemetry_chain_version,
                        telemetry_chain_tail.as_deref(),
                    )
                    .await
                {
                    if sdk.options.debug_logging {
                        eprintln!(
                            "[lukuid-sdk] Heartbeat sync telemetry upload failed for {}: {}",
                            self.info.id, error
                        );
                    }
                }
            }
        }

        // 2. Generate Heartbeat CSR
        let generate_response =
            self.call("generate_heartbeat", json!({}))
                .await
                .map_err(|error| {
                    DeviceError::Protocol(format!("generate_heartbeat failed: {}", error))
                })?;

        if sdk.options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Heartbeat sync received generate_heartbeat response for {} body={}",
                self.info.id, generate_response
            );
        }

        let signature = required_string_field(&generate_response, "signature")?;
        let csr = required_string_field(&generate_response, "csr")?;
        let attestation = assemble_attestation_chain_from_info(&self.info).unwrap_or_else(|| {
            generate_response
                .get("attestation")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        });
        let counter = generate_response
            .get("counter")
            .and_then(value_as_u64_integral)
            .ok_or_else(|| {
                DeviceError::Protocol("Heartbeat field 'counter' is missing".to_string())
            })?;


        let previous_state = serde_json::json!({
            "last_sync_bucket": generate_response.get("last_sync_bucket"),
            "last_timestamp": generate_response.get("latest_timestamp"),
            "current_timestamp": generate_response.get("current_timestamp"),
            "last_intermediate_serial": generate_response.get("last_intermediate_serial"),
            "last_slac_serial": generate_response.get("last_slac_serial")
        });

        let source = serde_json::json!({
            "platform": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "version": env!("CARGO_PKG_VERSION"),
            "integration": "native-sdk"
        });

        let api_url = resolve_heartbeat_api_url(
            self.info.custom_heartbeat_url.as_deref(),
            &sdk.options.api_url,
        );

        // generate_heartbeat signs the firmware version too, so the API needs it to
        // verify the possession proof. Ask the device when info has not been loaded.
        let firmware = match self.info.firmware.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
            Some(firmware) => Some(firmware.to_string()),
            None => self
                .call("info", json!({}))
                .await
                .ok()
                .and_then(|info| info.get("firmware").and_then(|v| v.as_str()).map(str::to_string)),
        };

        if sdk.options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Heartbeat sync generated request for {} and will call {}",
                self.info.id, api_url
            );
        }

        // The algorithm the device signed into its heartbeat request (Algorithm Binding);
        // firmware from before the rule reports none and signs the legacy form.
        let heartbeat_alg = generate_response
            .get("alg")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);

        let heartbeat_payload = sdk
            .heartbeat_with_api_url_and_alg(
                &api_url,
                &self.info.id,
                &self.info.key,
                &signature,
                &csr,
                &attestation,
                self.info.attestation_root_fingerprint.as_deref(),
                counter,
                previous_state,
                source,
                self.info.network_participation_enabled,
                None,
                firmware.as_deref(),
                heartbeat_alg.as_deref(),
            )
            .await
            .map_err(|error| {
                DeviceError::Protocol(format!("Heartbeat API request failed: {}", error))
            })?;

        if sdk.options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Heartbeat sync received API payload for {}",
                self.info.id
            );
        }

        let apply_payload = json!({
            "slac_der": required_string_field(&heartbeat_payload, "slac_der")?,
            "heartbeat_der": required_string_field(&heartbeat_payload, "heartbeat_der")?,
            "intermediate_der": required_string_field(&heartbeat_payload, "intermediate_der")?,
            "signature": required_string_field(&heartbeat_payload, "signature")?,
            "timestamp": required_i64_field(&heartbeat_payload, "timestamp")?
        });

        let apply_response = self.call("set_heartbeat", apply_payload).await?;

        if sdk.options.debug_logging {
            eprintln!(
                "[lukuid-sdk] Heartbeat sync applied set_heartbeat for {}",
                self.info.id
            );
        }

        Ok(HeartbeatSyncResult {
            api_url,
            generate_response,
            heartbeat_payload,
            apply_response,
        })
    }

    pub async fn attest_attachment(
        &self,
        record_id: &str,
        checksum: &str,
        mime: &str,
        title: &str,
    ) -> Result<Value, DeviceError> {
        let opts = json!({
            "parent_record_id": record_id,
            "checksum": checksum,
            "mime": mime,
            "title": title,
            "type": "attachment"
        });

        self.call("attest", opts).await
    }

    pub async fn attest_location(
        &self,
        record_id: &str,
        lat: f64,
        lng: f64,
    ) -> Result<Value, DeviceError> {
        let opts = json!({
            "parent_record_id": record_id,
            "lat": lat,
            "lng": lng,
            "type": "location"
        });

        self.call("attest", opts).await
    }

    pub async fn attest_custody(
        &self,
        record_id: &str,
        event: &str,
        status: &str,
        context_ref: Option<&str>,
    ) -> Result<Value, DeviceError> {
        let mut opts = json!({
            "parent_record_id": record_id,
            "event": event,
            "status": status,
            "type": "custody"
        });
        if let Some(context_ref) = context_ref.filter(|value| !value.trim().is_empty()) {
            opts["context_ref"] = Value::String(context_ref.to_string());
        }

        self.call("attest", opts).await
    }

    /// Asks the device for one signed record now and returns it once it is stored on the
    /// device and checked (canonical string, signature with the record `alg`, nonce = `token`). The
    /// Animal Reader waits up to 60 s for a tag (keepalive frames hold the inactivity
    /// timeout open); the Environment card records at once. Another capture running on
    /// the device fails with `CommandFailed("capture_in_progress")`.
    pub async fn capture(&self, token: Option<&str>) -> Result<crate::capture::CaptureResult, DeviceError> {
        if let Some(token) = token {
            if !crate::capture::is_valid_challenge_token(token) {
                return Err(DeviceError::CommandFailed("invalid_token".to_string()));
            }
        }
        let (device_id, public_key) = if self.info.key.is_empty() || self.info.id.is_empty() {
            let info = self.call("info", json!({})).await?;
            (
                info.get("id").and_then(Value::as_str).unwrap_or_default().to_string(),
                info.get("key").or_else(|| info.get("public_key")).and_then(Value::as_str).unwrap_or_default().to_string(),
            )
        } else {
            (self.info.id.clone(), self.info.key.clone())
        };
        let opts = match token {
            Some(token) => json!({ "token": token }),
            None => json!({}),
        };
        let reply = self.call("capture", opts).await?;
        crate::capture::verify_capture_reply(&reply, &device_id, &public_key, token).map_err(DeviceError::Verification)
    }

    /// Requests this connected hardware device to sign an archive's `manifest_hash`
    /// (64 lowercase hex chars = SHA-256 of `manifest.json`) over the domain-separated
    /// `LUKUID-ARCHIVE-SEAL-V1` canonical payload. Fails closed on untrusted time,
    /// clock skew > ±15 s, or invalid cryptographic signature.
    pub async fn seal_archive(
        &self,
        manifest_hash: &str,
        created_at_utc: Option<i64>,
    ) -> Result<crate::archive_seals::DeviceArchiveSeal, DeviceError> {
        if manifest_hash.len() != 64
            || !manifest_hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(DeviceError::Protocol(
                "manifest_hash must be 64 lowercase hexadecimal characters".into(),
            ));
        }
        let mut payload = json!({ "manifest_hash": manifest_hash });
        if let Some(ts) = created_at_utc {
            if ts < 0 {
                return Err(DeviceError::Protocol(
                    "created_at_utc must be non-negative".into(),
                ));
            }
            if ts > 0 {
                payload["created_at_utc"] = json!(ts);
            }
        }
        let resp = self
            .call_with_timeout("seal_archive", payload, Duration::from_secs(DEFAULT_RPC_TIMEOUT_SEC))
            .await?;
        let device_id = resp
            .get("device_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DeviceError::Protocol("seal_archive response missing device_id".into()))?
            .to_string();
        let alg_name = resp
            .get("alg")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DeviceError::Protocol("seal_archive response missing alg".into()))?
            .to_string();
        let public_key = resp
            .get("public_key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                DeviceError::Protocol("seal_archive response missing public_key".into())
            })?
            .to_string();
        let signature = resp
            .get("signature")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DeviceError::Protocol("seal_archive response missing signature".into()))?
            .to_string();
        let seal_ts = resp
            .get("created_at_utc")
            .and_then(Value::as_i64)
            .filter(|ts| *ts >= 0)
            .ok_or_else(|| {
                DeviceError::Protocol("seal_archive response missing created_at_utc".into())
            })?;
        if let Some(expected_ts) = created_at_utc.filter(|ts| *ts > 0) {
            if seal_ts != expected_ts {
                return Err(DeviceError::Verification(format!(
                    "seal_archive returned timestamp {seal_ts}, expected {expected_ts}"
                )));
            }
        }

        let alg = crate::algorithms::SignatureAlgorithm::from_name(&alg_name).ok_or_else(|| {
            DeviceError::Verification(format!("Unsupported device seal algorithm {alg_name:?}"))
        })?;
        let pk_raw = alg.decode_public_key_b64(&public_key).ok_or_else(|| {
            DeviceError::Verification("Invalid device seal public_key length or encoding".into())
        })?;
        let derived_id = crate::algorithms::device_id_for_public_key(&pk_raw).ok_or_else(|| {
            DeviceError::Verification("Failed to derive device_id from public_key".into())
        })?;
        if derived_id != device_id {
            return Err(DeviceError::Verification(format!(
                "seal_archive device_id {device_id} does not match public key ({derived_id})"
            )));
        }
        let canonical = crate::archive_seals::canonical_payload(manifest_hash, seal_ts);
        if !alg.verify_b64(&public_key, &canonical, &signature) {
            return Err(DeviceError::Verification(
                "seal_archive returned an invalid cryptographic signature".into(),
            ));
        }

        Ok(crate::archive_seals::DeviceArchiveSeal {
            alg: alg_name,
            created_at_utc: seal_ts,
            device_id,
            public_key,
            signature,
            attestation_dac_der: None,
            attestation_manufacturer_der: None,
            attestation_intermediate_der: None,
            attestation_root_fingerprint: None,
        })
    }

    pub async fn call(&self, key: &str, opts: Value) -> Result<Value, DeviceError> {
        self.call_with_timeout(key, opts, Duration::from_secs(self.command_timeout))
            .await
    }

    pub async fn call_with_timeout(
        &self,
        key: &str,
        opts: Value,
        timeout_duration: Duration,
    ) -> Result<Value, DeviceError> {
        let _guard = self.cmd_mutex.lock().await;

        if self.debug_logging {
            eprintln!(
                "[lukuid-sdk] Device call start target={} action={} opts={}",
                log_device_target(&self.info),
                key,
                opts
            );
        }

        let id = Uuid::new_v4().to_string();
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send((id.clone(), key.to_string(), opts, tx))
            .await
            .map_err(|_| DeviceError::Closed)?;

        // Inactivity timeout: a long streamed reply (for example a full-history
        // export) is allowed as long as frames keep arriving.
        let mut rx = rx;
        let mut wait = timeout_duration;
        let outcome = loop {
            match timeout(wait, &mut rx).await {
                Ok(result) => break Ok(result),
                Err(elapsed) => {
                    let idle = {
                        let map = self.pending_cmds.lock().unwrap_or_else(|e| e.into_inner());
                        map.get(&id).map(|p| p.last_activity.elapsed())
                    };
                    match idle {
                        Some(idle) if idle < timeout_duration => wait = timeout_duration - idle,
                        _ => break Err(elapsed),
                    }
                }
            }
        };

        match outcome {
            Ok(Ok(res)) => {
                if self.debug_logging {
                    match &res {
                        Ok(value) => eprintln!(
                            "[lukuid-sdk] Device call success target={} action={} body={}",
                            log_device_target(&self.info),
                            key,
                            value
                        ),
                        Err(error) => eprintln!(
                            "[lukuid-sdk] Device call error target={} action={} error={}",
                            log_device_target(&self.info),
                            key,
                            error
                        ),
                    }
                }
                res
            }
            Ok(Err(_)) => {
                if self.debug_logging {
                    eprintln!(
                        "[lukuid-sdk] Device call channel closed target={} action={}",
                        log_device_target(&self.info),
                        key
                    );
                }
                Err(DeviceError::Closed)
            }
            Err(_) => {
                let mut map = self.pending_cmds.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&id);
                if self.debug_logging {
                    eprintln!(
                        "[lukuid-sdk] Device call timeout target={} action={} id={}",
                        log_device_target(&self.info),
                        key,
                        id
                    );
                }
                Err(DeviceError::Timeout)
            }
        }
    }

    pub async fn send(&self, data: &[u8]) -> Result<(), DeviceError> {
        let (tx, rx) = oneshot::channel();
        self.raw_tx
            .send((data.to_vec(), tx))
            .await
            .map_err(|_| DeviceError::Closed)?;

        rx.await
            .map_err(|_| DeviceError::Closed)?
            .map_err(DeviceError::Transport)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DeviceEventPayload> {
        self.event_tx.subscribe()
    }

    /// Closes the connection and returns once the transport has closed it (or
    /// after 10 s), so an immediate reconnect does not race the old link.
    pub async fn close(&self) {
        let (done_tx, done_rx) = oneshot::channel();
        if self.close_tx.send(done_tx).await.is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(10), done_rx).await;
        }
    }
}

fn process_frame(
    frame: Value,
    pending: &Arc<Mutex<HashMap<String, PendingCommand>>>,
    events: &broadcast::Sender<DeviceEventPayload>,
    debug_logging: bool,
) {
    if debug_logging {
        eprintln!("[lukuid-sdk] Decoded device frame {}", frame);
    }

    let obj = match frame.as_object() {
        Some(o) => o,
        None => return,
    };

    let action = match obj.get("action").and_then(|v| v.as_str()) {
        Some(a) => a,
        None => return,
    };

    let is_response = obj.contains_key("ok")
        || obj.contains_key("success")
        || obj.contains_key("error")
        || obj.contains_key("err");

    if is_response {
        let mut pending_cb = None;
        let has_more = obj
            .get("has_more")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        {
            let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());

            // 1. A reply that echoes a request_id belongs to that request only. One
            // whose request_id is not pending (a late reply to a timed-out call, or a
            // reply to a request this session did not send) is dropped, never handed
            // to another pending call of the same action.
            let request_id = obj
                .get("request_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
            let mut match_id = match &request_id {
                Some(rid) => map.contains_key(rid).then(|| rid.clone()),
                None => obj
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|id| map.contains_key(*id))
                    .map(|s| s.to_string()),
            };

            // 2. Firmware that predates request_id: match by action.
            if match_id.is_none() && request_id.is_none() {
                for (id, p) in map.iter() {
                    if p.action == action {
                        match_id = Some(id.clone());
                        break;
                    }
                }
            }
            if match_id.is_none() && debug_logging {
                eprintln!("[lukuid-sdk] Dropped reply action={} request_id={:?}: no pending request", action, request_id);
            }

            let mut lost_frame: Option<(CommandCallback, String)> = None;
            if let Some(id) = match_id.clone() {
                let frame_seq = obj.get("frame_seq").and_then(value_as_u64_integral);
                let seq_result = map
                    .get_mut(&id)
                    .map(|p| check_frame_seq(&mut p.last_frame_seq, frame_seq))
                    .unwrap_or(Ok(()));
                if let Err(msg) = seq_result {
                    // Fail closed: an incomplete reply is never returned as success.
                    if let Some(p) = map.remove(&id) {
                        lost_frame = Some((p.callback, msg));
                    }
                    match_id = None;
                }
            }
            if let Some((cb, msg)) = lost_frame {
                if debug_logging {
                    eprintln!("[lukuid-sdk] {} (action={})", msg, action);
                }
                let _ = cb.send(Err(DeviceError::CommandFailed(msg)));
            }

            if let Some(id) = match_id {
                let ok = obj.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);

                if !ok {
                    // On error, immediately remove and resolve
                    if let Some(p) = map.remove(&id) {
                        pending_cb = Some((
                            p.callback,
                            p.accumulated_data,
                            p.accumulated_batches,
                            p.accumulated_full_records,
                            p.accumulated_export_entries,
                            false,
                        ));
                    }
                } else if has_more {
                    // Accumulate data and keep pending
                    if let Some(p) = map.get_mut(&id) {
                        p.last_activity = std::time::Instant::now();
                        let mut chunk_count = 0;
                        if let Some(data_arr) = obj.get("data").and_then(|v| v.as_array()) {
                            chunk_count += data_arr.len();
                            p.accumulated_data.extend(data_arr.clone());
                        }
                        if let Some(batches) = obj
                            .get("record_batches")
                            .and_then(|v| v.get("batches"))
                            .and_then(|v| v.as_array())
                        {
                            if chunk_count == 0 {
                                chunk_count += batches.len();
                            }
                            p.accumulated_batches.extend(batches.clone());
                        }
                        if let Some(export) = obj
                            .get("historical_export")
                            .and_then(|v| v.get("entries"))
                            .and_then(|v| v.as_array())
                        {
                            if chunk_count == 0 {
                                chunk_count += export.len();
                            }
                            p.accumulated_export_entries.extend(export.clone());
                        }
                        if let Some(full) = obj.get("full_record_response") {
                            chunk_count += 1;
                            p.accumulated_full_records.push(full.clone());
                        }

                        // Local emission for progress
                        let mut progress_map = HashMap::new();
                        progress_map.insert("action".to_string(), Value::String(p.action.clone()));
                        let total = p
                            .accumulated_data
                            .len()
                            .max(p.accumulated_batches.len())
                            .max(p.accumulated_full_records.len())
                            .max(p.accumulated_export_entries.len());
                        progress_map.insert(
                            "total_accumulated".to_string(),
                            Value::Number(serde_json::Number::from(total)),
                        );
                        progress_map.insert(
                            "chunk_size".to_string(),
                            Value::Number(serde_json::Number::from(chunk_count)),
                        );

                        let _ = events.send(DeviceEventPayload {
                            key: "fetch_progress".to_string(),
                            data: progress_map,
                        });
                    }
                } else {
                    // Final chunk, remove from pending
                    if let Some(mut p) = map.remove(&id) {
                        if let Some(data_arr) = obj.get("data").and_then(|v| v.as_array()) {
                            p.accumulated_data.extend(data_arr.clone());
                        }
                        if let Some(batches) = obj
                            .get("record_batches")
                            .and_then(|v| v.get("batches"))
                            .and_then(|v| v.as_array())
                        {
                            p.accumulated_batches.extend(batches.clone());
                        }
                        if let Some(export) = obj
                            .get("historical_export")
                            .and_then(|v| v.get("entries"))
                            .and_then(|v| v.as_array())
                        {
                            p.accumulated_export_entries.extend(export.clone());
                        }
                        if let Some(full) = obj.get("full_record_response") {
                            p.accumulated_full_records.push(full.clone());
                        }
                        pending_cb = Some((
                            p.callback,
                            p.accumulated_data,
                            p.accumulated_batches,
                            p.accumulated_full_records,
                            p.accumulated_export_entries,
                            true,
                        ));
                    }
                }
            }
        }

        if let Some((cb, accum, accum_batches, accum_full, accum_export, ok)) = pending_cb {
            if ok {
                let mut final_obj = obj.clone();
                // If we accumulated arrays, or the response originally had a "data" array, return the merged array.
                // Otherwise, return the raw object if it wasn't a list-based fetch.
                if !accum.is_empty()
                    || (obj.contains_key("data") && obj.get("data").unwrap().is_array())
                {
                    final_obj.insert("data".to_string(), Value::Array(accum));
                }

                if !accum_batches.is_empty() || obj.contains_key("record_batches") {
                    let mut rb = serde_json::Map::new();
                    rb.insert("batches".to_string(), Value::Array(accum_batches));
                    final_obj.insert("record_batches".to_string(), Value::Object(rb));
                }

                if !accum_export.is_empty() || obj.contains_key("historical_export") {
                    let mut export_obj = serde_json::Map::new();
                    export_obj.insert("entries".to_string(), Value::Array(accum_export));
                    final_obj.insert("historical_export".to_string(), Value::Object(export_obj));
                }

                if !accum_full.is_empty() {
                    final_obj.insert("records".to_string(), Value::Array(accum_full));
                }

                let _ = cb.send(Ok(Value::Object(final_obj)));
            } else {
                let err_msg = obj
                    .get("err")
                    .and_then(|v| v.get("msg"))
                    .and_then(|v| v.as_str())
                    .or_else(|| obj.get("error").and_then(|v| v.as_str()))
                    .or_else(|| obj.get("message").and_then(|v| v.as_str()))
                    .or_else(|| obj.get("error_code").and_then(|v| v.as_str()))
                    .unwrap_or("Unknown error")
                    .to_string();
                let _ = cb.send(Err(DeviceError::CommandFailed(err_msg)));
            }
        }
    } else {
        // Event
        let data_map = match obj.get("data").and_then(|v| v.as_object()) {
            Some(o) => o.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            None => HashMap::new(),
        };

        let payload = DeviceEventPayload {
            key: action.to_string(),
            data: data_map,
        };
        let _ = events.send(payload);
    }
}

/// Asks every eligible connected LukuID device to hardware-attest `manifest_raw`:
/// 1. Originating devices (whose public key appears in `archive_device_pks`) are queried first.
/// 2. Additional connected co-witness devices are included ONLY when they share the archive's
///    `attestation_root_fingerprint` (preventing cross-PKI dev/prod leakage) and carry a DAC chain.
/// 3. The first responding device establishes the trusted `created_at_utc`; remaining devices are
///    queried in parallel with that shared timestamp (enforced within ±15 s on-device).
/// 4. Co-witness devices attach their DAC chain so offline verifiers can authenticate them.
pub async fn seal_archive_with_connected_devices(
    manifest_raw: &[u8],
    archive_root_fingerprint: Option<&str>,
    archive_device_pks: &[String],
    connected_devices: &[Arc<Device>],
) -> Vec<crate::archive_seals::DeviceArchiveSeal> {
    use futures::future::join_all;
    use std::collections::HashSet;

    if connected_devices.is_empty() {
        return Vec::new();
    }
    let manifest_hash = crate::archive_seals::manifest_hash(manifest_raw);
    let origin_pks: HashSet<&str> = archive_device_pks.iter().map(String::as_str).collect();
    let expected_root = archive_root_fingerprint.map(|s| s.trim().to_ascii_lowercase());

    let mut ordered: Vec<(Arc<Device>, bool)> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    // Originating devices first.
    for dev in connected_devices {
        let is_origin = !dev.info.key.is_empty() && origin_pks.contains(dev.info.key.as_str());
        if is_origin && seen_ids.insert(dev.info.id.clone()) {
            ordered.push((dev.clone(), true));
        }
    }
    // Same-root co-witness devices second (must have a DAC chain to be verifiable offline).
    for dev in connected_devices {
        if !seen_ids.contains(&dev.info.id) {
            let has_dac = dev
                .info
                .attestation_dac_der
                .as_deref()
                .is_some_and(|s| !s.is_empty());
            if !has_dac {
                continue;
            }
            let same_root = match (&expected_root, dev.info.attestation_root_fingerprint.as_deref())
            {
                (Some(expected), Some(actual)) => actual.trim().to_ascii_lowercase() == *expected,
                (None, _) => true,
                (Some(_), None) => false,
            };
            if same_root && seen_ids.insert(dev.info.id.clone()) {
                ordered.push((dev.clone(), false));
            }
        }
    }

    if ordered.is_empty() {
        return Vec::new();
    }

    let attach_witness_dac =
        |seal: &mut crate::archive_seals::DeviceArchiveSeal, dev: &Device, is_origin: bool| {
            if !is_origin {
                seal.attestation_dac_der = dev.info.attestation_dac_der.clone();
                seal.attestation_manufacturer_der = dev.info.attestation_manufacturer_der.clone();
                seal.attestation_intermediate_der = dev.info.attestation_intermediate_der.clone();
                seal.attestation_root_fingerprint = dev.info.attestation_root_fingerprint.clone();
            }
        };

    // Establish shared trusted timestamp from the first device that succeeds.
    let mut results = Vec::new();
    let mut shared_ts: Option<i64> = None;
    let mut remaining_start = ordered.len();

    for (idx, (dev, is_origin)) in ordered.iter().enumerate() {
        match dev.seal_archive(&manifest_hash, None).await {
            Ok(mut seal) => {
                shared_ts = Some(seal.created_at_utc);
                attach_witness_dac(&mut seal, dev, *is_origin);
                results.push(seal);
                remaining_start = idx + 1;
                break;
            }
            Err(err) => {
                log::warn!("Device {} skipped archive sealing: {err}", dev.info.id);
            }
        }
    }

    if let Some(ts) = shared_ts {
        if remaining_start < ordered.len() {
            let futs = ordered[remaining_start..].iter().map(|(dev, is_origin)| {
                let dev = dev.clone();
                let is_origin = *is_origin;
                let hash = manifest_hash.clone();
                async move {
                    match dev.seal_archive(&hash, Some(ts)).await {
                        Ok(mut seal) => {
                            if !is_origin {
                                seal.attestation_dac_der = dev.info.attestation_dac_der.clone();
                                seal.attestation_manufacturer_der =
                                    dev.info.attestation_manufacturer_der.clone();
                                seal.attestation_intermediate_der =
                                    dev.info.attestation_intermediate_der.clone();
                                seal.attestation_root_fingerprint =
                                    dev.info.attestation_root_fingerprint.clone();
                            }
                            Some(seal)
                        }
                        Err(err) => {
                            log::warn!("Co-witness device {} skipped archive sealing: {err}", dev.info.id);
                            None
                        }
                    }
                }
            });
            for maybe_seal in join_all(futs).await {
                if let Some(seal) = maybe_seal {
                    results.push(seal);
                }
            }
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::{resolve_heartbeat_api_url, value_as_u64_integral};
    use serde_json::json;

    #[test]
    fn parses_integral_float_counter_values() {
        assert_eq!(value_as_u64_integral(&json!(42.0)), Some(42));
        assert_eq!(value_as_u64_integral(&json!(42)), Some(42));
        assert_eq!(value_as_u64_integral(&json!(42.5)), None);
    }

    #[test]
    fn prefers_device_custom_heartbeat_url() {
        let resolved = resolve_heartbeat_api_url(
            Some(" https://factory-heartbeat.example.com/custom/ "),
            "https://api.lukuid.com",
        );

        assert_eq!(resolved, "https://factory-heartbeat.example.com/custom");
    }

    #[test]
    fn falls_back_to_default_heartbeat_url() {
        let resolved = resolve_heartbeat_api_url(Some("   "), "https://api.lukuid.com/");

        assert_eq!(resolved, "https://api.lukuid.com");
    }
}
