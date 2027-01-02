// SPDX-License-Identifier: Apache-2.0
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use crate::algorithms::{self, registry_names, SignatureAlgorithm, SignatureSigner};
#[cfg(test)]
use crate::mldsa;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Cursor;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zip::write::FileOptions;
use zip::{ZipArchive, ZipWriter};

/// Genesis record (dotluku "Genesis Anchoring"): a native record is the Genesis Record iff
/// its previous_signature equals base64(SHA-256(raw public_key)) (any registry algorithm),
/// whatever its ctr. Every link is the base64 of 32 bytes, so genesis is never detected by
/// length. genesis_hash, when present, must equal that anchor. The key survives DAC reissue.
fn genesis_record_issue(
    previous_signature: &str,
    genesis_hash: &str,
    public_key_b64: &str,
    device_id: &str,
) -> Option<VerificationIssue> {
    let mismatch = |message: String| VerificationIssue {
        code: "GENESIS_HASH_MISMATCH".to_string(),
        message,
        criticality: Criticality::Critical,
    };
    let Some(anchor) = algorithms::genesis_anchor(public_key_b64) else {
        if genesis_hash.is_empty() {
            return None;
        }
        return Some(mismatch(format!(
            "Genesis record for device {} cannot be anchored: device public key missing or not a key of a registry signature algorithm.",
            device_id
        )));
    };
    if previous_signature == anchor {
        if !genesis_hash.is_empty() && genesis_hash != previous_signature {
            return Some(mismatch(format!(
                "Genesis record for device {} has genesis_hash that does not match previous_signature.",
                device_id
            )));
        }
        return None;
    }
    if !genesis_hash.is_empty() && genesis_hash != anchor {
        return Some(mismatch(format!(
            "Record for device {} carries a genesis_hash that does not match the SHA-256 of its public key.",
            device_id
        )));
    }
    None
}

/// dotluku "Algorithm Binding": a record (or `verification` record) whose `version` string is
/// "M.m" or "M.m.p" with (M, m) >= (1, 1) carries `alg` inside its signed canonical string.
/// An absent, earlier, non-string or unparseable `version` is the legacy form without it.
pub fn record_binds_alg(record: &Value) -> bool {
    let Some(version) = record.get("version").and_then(Value::as_str) else {
        return false;
    };
    let parts: Vec<&str> = version.split('.').collect();
    if !(2..=3).contains(&parts.len()) || parts.iter().any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    match (parts[0].parse::<u64>(), parts[1].parse::<u64>()) {
        (Ok(major), Ok(minor)) => (major, minor) >= (1, 1),
        _ => false,
    }
}

/// The only algorithm a legacy-form (unbound) signature may use: it existed before Algorithm Binding.
const LEGACY_FORM_ALG: SignatureAlgorithm = SignatureAlgorithm::MlDsa65;

/// dotluku "Signature Algorithms": a device-signed record (or envelope) declares its `alg`,
/// which must be in the registry, and its key and signature must have that algorithm's sizes;
/// `identity.alg`, if present, must equal it. Otherwise (or for a record that still carries the
/// removed detached dac_signature/heartbeat_signature) it is RECORD_ALG_UNSUPPORTED.
fn record_alg_issues(record: &Value, public_key_b64: &str, context: &str) -> Vec<VerificationIssue> {
    let mut reasons = Vec::new();
    // A missing alg fails closed like an unknown one.
    let record_alg = record.get("alg");
    let alg = record_alg.and_then(Value::as_str).and_then(SignatureAlgorithm::from_name);
    if alg.is_none() {
        match record_alg {
            None => reasons.push("alg is missing".to_string()),
            Some(value) => reasons.push(format!("alg {value} is not in the signature algorithm registry ({})", registry_names())),
        }
    }
    let identity = record.get("identity");
    if let Some(identity_alg) = identity.and_then(|i| i.get("alg")) {
        if Some(identity_alg) != record_alg {
            reasons.push(format!("identity alg {identity_alg} does not match the record alg"));
        }
    }
    if let Some(alg) = alg {
        if alg != LEGACY_FORM_ALG && !record_binds_alg(record) {
            reasons.push(format!(
                "record version {} predates Algorithm Binding (its canonical string does not sign alg), which is accepted only for {}",
                record.get("version").map(Value::to_string).unwrap_or_else(|| "(absent)".to_string()),
                LEGACY_FORM_ALG
            ));
        }
        if alg.decode_public_key_b64(public_key_b64).is_none() {
            reasons.push(format!("public_key is not a {}-byte {alg} key", alg.public_key_bytes()));
        }
        if let Some(sig) = record.get("signature").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            if alg.decode_signature_b64(sig).is_none() {
                reasons.push(format!("signature is not a {}-byte {alg} signature", alg.signature_bytes()));
            }
        }
    }
    for field in ["dac_signature", "heartbeat_signature"] {
        if identity.and_then(|i| i.get(field)).is_some() || record.get(field).is_some() {
            reasons.push(format!("carries removed detached {field}"));
        }
    }
    if record.get("attestation_dac_signature").is_some() {
        reasons.push("carries removed detached attestation_dac_signature".to_string());
    }
    if reasons.is_empty() {
        return Vec::new();
    }
    vec![VerificationIssue {
        code: "RECORD_ALG_UNSUPPORTED".to_string(),
        message: format!(
            "Record{} does not match its declared signature algorithm: {}.",
            context,
            reasons.join("; ")
        ),
        criticality: Criticality::Critical,
    }]
}

pub const LUKU_MIMETYPE: &str = "application/vnd.lukuid.package+zip";
const SUPPORTED_ARCHIVE_VERSIONS: &[&str] = &["1.0.0", "1.0"];

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LukuManifest {
    pub r#type: String,
    pub version: String,
    pub created_at_utc: u64,
    pub description: String,
    pub blocks_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_continuity_gap_seconds: Option<u64>,
    #[serde(flatten, default)]
    pub extra: HashMap<String, Value>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LukuBlock {
    pub block_id: u32,
    pub timestamp_utc: u64,
    #[serde(default)]
    pub previous_block_hash: Option<String>,
    pub device: LukuDeviceIdentity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_dac_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_manufacturer_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_intermediate_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_root_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_slac_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_intermediate_der: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_root_fingerprint: Option<String>,
    /// Removed from the format: records bind DAC/SLAC through the Identity Binding Suffix.
    /// Never emitted; a legacy block that carries it is rejected (`RECORD_ALG_UNSUPPORTED`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation_dac_signature: Option<String>,
    /// Removed from the format; see `attestation_dac_signature`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_signature: Option<String>,
    pub batch: Vec<Value>,
    #[serde(default)]
    pub batch_hash: String,
    #[serde(default)]
    pub block_canonical_string: String,
    #[serde(default)]
    pub block_hash: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LukuDeviceIdentity {
    pub device_id: String,
    pub public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct VerificationIssue {
    pub code: String,
    pub message: String,
    pub criticality: Criticality,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct VerificationRecordResult {
    pub response_disclosure_state: String,
    pub assurance_level: String,
    pub collector_attestation_verified: Option<bool>,
    pub external_identity_verified: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Criticality {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct LukuPolicy {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native_continuity_gap_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct LukuExportOptions {
    pub policy: Option<LukuPolicy>,
    /// Optional pre-signed hardware device seals (`type: "device"` in `seals.json`).
    pub device_seals: Vec<crate::archive_seals::DeviceArchiveSeal>,
    /// Optional explicit list of `self` seal algorithms (defaults to all 5 NIST algorithms).
    pub self_seal_algs: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct LukuVerifyOptions {
    pub allow_untrusted_roots: bool,
    pub skip_certificate_temporal_checks: bool,
    pub trusted_external_fingerprints: Vec<String>,
    pub trust_profile: String,
    pub policy: Option<LukuPolicy>,
    pub require_continuity: bool,
    pub attachments: Option<HashMap<String, Vec<u8>>>,
    pub revocation_manager: Option<Arc<crate::revocation::RevocationManager>>,
    /// Caller-pinned extra registry-algorithm root certificates (DER) trusted in addition to the
    /// built-in LukuID root, e.g. a throwaway test PKI. Empty by default; chains to these
    /// roots are verified exactly like chains to the built-in root.
    pub additional_trusted_roots_der: Vec<Vec<u8>>,
}

impl Default for LukuVerifyOptions {
    fn default() -> Self {
        Self {
            allow_untrusted_roots: false,
            skip_certificate_temporal_checks: false,
            trusted_external_fingerprints: Vec::new(),
            trust_profile: std::env::var("LUKUID_TRUST_PROFILE")
                .unwrap_or_else(|_| "prod".to_string()),
            policy: None,
            require_continuity: false,
            attachments: None,
            revocation_manager: None,
            additional_trusted_roots_der: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct LukuFile {
    pub manifest: LukuManifest,
    pub manifest_sig: String,
    pub seals_raw: Option<String>,
    pub blocks: Vec<LukuBlock>,
    pub attachments: HashMap<String, Vec<u8>>,
    pub path: Option<PathBuf>,
    manifest_raw: Option<String>,
    blocks_raw: Option<String>,
    mimetype_is_first: bool,
    mimetype_is_stored: bool,
}

/// Formatting kind for one canonical-string field, per LUKU.md's Canonical
/// Serialization Rules.
#[derive(Clone, Copy)]
enum CanonKind {
    Str,
    Bool,
    IntRaw,
    Float2,
    /// Geospatial coordinate exception per LUKU.md's Canonical Serialization
    /// Rules: `gps_lat`/`gps_lng` (environment) and `lat`/`lng` (location)
    /// MUST be formatted to exactly 6 decimal places, not the general
    /// 2-decimal float rule. This is the only field-name-based exception to
    /// the two-decimal rule.
    Float6,
    ArrayFloat2,
    ArrayStr,
}

impl LukuFile {
    pub fn from_parts(
        manifest: LukuManifest,
        manifest_sig: String,
        blocks: Vec<LukuBlock>,
        attachments: HashMap<String, Vec<u8>>,
        path: Option<PathBuf>,
    ) -> Self {
        let manifest_raw = serde_json::to_string_pretty(&manifest).ok();
        let seals_raw = manifest_raw.as_ref().and_then(|raw| {
            crate::archive_seals::create(raw.as_bytes(), manifest.created_at_utc as i64).ok()
        });
        let blocks_raw: String = blocks
            .iter()
            .map(|b| serde_json::to_string(b).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        Self {
            manifest,
            manifest_sig,
            seals_raw,
            blocks,
            attachments,
            path,
            manifest_raw,
            blocks_raw: Some(blocks_raw),
            mimetype_is_first: true,
            mimetype_is_stored: true,
        }
    }

    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let mut file = File::open(&path).map_err(|e| e.to_string())?;
        
        let mut magic = [0u8; 5];
        if file.read_exact(&mut magic).is_ok() {
            if &magic == b"%PDF-" {
                let mut data = Vec::new();
                std::io::copy(&mut file, &mut data).map_err(|e| e.to_string())?;
                let mut full_data = magic.to_vec();
                full_data.extend(data);
                return Self::open_bytes(&full_data);
            }
        }
        
        // Reset file pointer and pass to open_reader
        use std::io::Seek;
        file.seek(std::io::SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        Self::open_reader(file, Some(path.as_ref().to_path_buf()))
    }

    pub fn open_bytes(data: &[u8]) -> Result<Self, String> {
        if data.starts_with(b"%PDF-") {
            let doc = lopdf::Document::load_mem(data).map_err(|e| format!("Failed to load PDF: {}", e))?;
            
            // 1. Get the Catalog (Root)
            if let Ok(catalog) = doc.catalog() {
                // 2. Get the Names dictionary from the Catalog
                if let Ok(names_obj) = catalog.get(b"Names") {
                    if let Ok(names_dict) = doc.get_object(names_obj.as_reference().map_err(|e| e.to_string())?).and_then(|o| o.as_dict()) {
                        // 3. Get the EmbeddedFiles name tree
                        if let Ok(embedded_files_obj) = names_dict.get(b"EmbeddedFiles") {
                            let tree_node = doc.get_object(embedded_files_obj.as_reference().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                            
                            // 4. Traverse the Name Tree
                            if let Some(content) = find_evidence_in_tree(&doc, &tree_node) {
                                return Self::open_reader(Cursor::new(content), None);
                            }
                        }
                    }
                }
            }
            return Err("PDF does not contain an embedded 'evidence.luku' file".to_string());
        }
        Self::open_reader(Cursor::new(data), None)
    }

    fn open_reader<R: Read + std::io::Seek>(
        reader: R,
        path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let mut archive = ZipArchive::new(reader).map_err(|e| e.to_string())?;

        let mut seen_names = HashSet::new();
        for i in 0..archive.len() {
            let file = archive.by_index(i).map_err(|e| e.to_string())?;
            let name = file.name().to_string();
            if !is_safe_zip_entry_name(&name) {
                return Err(format!("Archive contains unsafe ZIP entry path: {}", name));
            }
            if !seen_names.insert(name.clone()) {
                return Err(format!("Archive contains duplicate ZIP entry: {}", name));
            }
        }

        let (mimetype_is_first, mimetype_is_stored) = match archive.by_index(0) {
            Ok(file0) => (
                file0.name() == "mimetype",
                file0.compression() == zip::CompressionMethod::Stored,
            ),
            Err(_) => (false, false),
        };

        let mut mimetype_file = archive
            .by_name("mimetype")
            .map_err(|_| "mimetype file missing")?;
        let mut mimetype = String::new();
        mimetype_file
            .read_to_string(&mut mimetype)
            .map_err(|e| e.to_string())?;
        if mimetype.trim() != LUKU_MIMETYPE {
            return Err(format!("Invalid mimetype: expected {}", LUKU_MIMETYPE));
        }
        drop(mimetype_file);

        let mut manifest_file = archive
            .by_name("manifest.json")
            .map_err(|_| "manifest.json missing")?;
        let mut manifest_content = String::new();
        manifest_file
            .read_to_string(&mut manifest_content)
            .map_err(|e| e.to_string())?;
        let manifest: LukuManifest =
            serde_json::from_str(&manifest_content).map_err(|e| e.to_string())?;
        drop(manifest_file);

        let mut manifest_sig = String::new();
        if let Ok(mut sig_file) = archive.by_name("manifest.sig") {
            sig_file
                .read_to_string(&mut manifest_sig)
                .map_err(|e| e.to_string())?;
        }
        let mut seals_raw = None;
        if let Ok(mut seals_file) = archive.by_name("seals.json") {
            let mut content = String::new();
            seals_file.read_to_string(&mut content).map_err(|e| e.to_string())?;
            seals_raw = Some(content);
        }

        let mut blocks_file = archive
            .by_name("blocks.jsonl")
            .map_err(|_| "blocks.jsonl missing")?;
        let mut blocks_content = String::new();
        blocks_file
            .read_to_string(&mut blocks_content)
            .map_err(|e| e.to_string())?;
        let blocks: Vec<LukuBlock> = blocks_content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        drop(blocks_file);

        let mut attachments = HashMap::new();
        for i in 0..archive.len() {
            let mut file = archive.by_index(i).map_err(|e| e.to_string())?;
            if file.name().starts_with("attachments/") && !file.is_dir() {
                let mut content = Vec::new();
                file.read_to_end(&mut content).map_err(|e| e.to_string())?;
                let hash = file.name().split('/').last().unwrap_or("").to_string();
                attachments.insert(hash, content);
            }
        }

        Ok(Self {
            manifest,
            manifest_sig,
            seals_raw,
            blocks,
            attachments,
            path,
            manifest_raw: Some(manifest_content),
            blocks_raw: Some(blocks_content),
            mimetype_is_first,
            mimetype_is_stored,
        })
    }

    fn exporter_public_key(&self) -> Option<&str> {
        self.manifest
            .extra
            .get("exporter_public_key")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    }

    fn exporter_alg(&self) -> Option<&str> {
        self.manifest.extra.get("exporter_alg").and_then(Value::as_str)
    }

    /// dotluku "manifest.sig": `exporter_alg` must be a registry algorithm, is required with
    /// `exporter_public_key`, and the key must have that algorithm's length.
    fn exporter_key_problem(&self) -> Option<String> {
        let declared = self.manifest.extra.get("exporter_alg");
        let alg = declared.and_then(Value::as_str).and_then(SignatureAlgorithm::from_name);
        if let (Some(value), None) = (declared, alg) {
            return Some(format!(
                "manifest.json exporter_alg {value} is not in the signature algorithm registry ({}); manifest.sig cannot be verified.",
                registry_names()
            ));
        }
        let key = self.exporter_public_key()?;
        let Some(alg) = alg else {
            return Some("manifest.json publishes exporter_public_key without exporter_alg; manifest.sig cannot be verified.".to_string());
        };
        alg.decode_public_key_b64(key).is_none().then(|| {
            format!(
                "manifest.json exporter_public_key is not a raw {}-byte {alg} key; manifest.sig cannot be verified.",
                alg.public_key_bytes()
            )
        })
    }

    /// Verification of a base64 signature with a base64 raw public key using the declared
    /// registry algorithm `alg`; false for an algorithm outside the registry.
    fn verify_detached_signature(
        alg: &str,
        public_key_b64: &str,
        payload: &[u8],
        signature_b64: &str,
    ) -> bool {
        algorithms::verify_b64(alg, public_key_b64, payload, signature_b64)
    }

    /// Identity Binding Suffix (dotluku "Signature Algorithm Profile"):
    /// `{identity.dac_serial}:{identity.slac_serial}:{identity.last_sync_utc}`, each absent
    /// value an empty component.
    fn identity_binding_suffix(record: &Value) -> [String; 3] {
        let identity = record.get("identity");
        [
            Self::format_canonical_field(identity.and_then(|i| i.get("dac_serial")), CanonKind::Str),
            Self::format_canonical_field(identity.and_then(|i| i.get("slac_serial")), CanonKind::Str),
            // last_sync_utc 0 means "never synced" (protobuf default) and is an empty component.
            Self::format_canonical_field(
                identity
                    .and_then(|i| i.get("last_sync_utc"))
                    .filter(|v| v.as_i64() != Some(0) && v.as_str() != Some("0")),
                CanonKind::IntRaw,
            ),
        ]
    }

    /// Formats one field's JSON value per its CanonKind. Returns the empty
    /// string when the field is absent or null (per "No Silent Numeric
    /// Defaults" — never defaults a missing numeric field to `0`).
    fn format_canonical_field(value: Option<&Value>, kind: CanonKind) -> String {
        let Some(value) = value else {
            return String::new();
        };
        if value.is_null() {
            return String::new();
        }
        match kind {
            CanonKind::Str => value.as_str().unwrap_or("").to_string(),
            CanonKind::Bool => value
                .as_bool()
                .map(|b| if b { "true" } else { "false" }.to_string())
                .unwrap_or_default(),
            CanonKind::IntRaw => {
                if let Some(i) = value.as_i64() {
                    i.to_string()
                } else if let Some(u) = value.as_u64() {
                    u.to_string()
                } else if let Some(f) = value.as_f64() {
                    format!("{}", f as i64)
                } else {
                    String::new()
                }
            }
            CanonKind::Float2 => value
                .as_f64()
                .map(|f| format!("{:.2}", f))
                .unwrap_or_default(),
            CanonKind::Float6 => value
                .as_f64()
                .map(|f| format!("{:.6}", f))
                .unwrap_or_default(),
            CanonKind::ArrayFloat2 => value
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|v| v.as_f64().map(|f| format!("{:.2}", f)).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default(),
            CanonKind::ArrayStr => value
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|v| v.as_str().unwrap_or("").to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default(),
        }
    }

    /// Recomputes the expected `canonical_string` for one of the six `.luku`
    /// record types directly from its structured fields, per LUKU.md's Field
    /// Order rule: a fixed structural prefix, then that type's (or scan
    /// profile's) content fields, then a fixed structural suffix.
    ///
    /// The content-field list below is written in whatever order is
    /// convenient, then explicitly `.sort_by(...)` at runtime by field name —
    /// so this stays correct even if a future edit appends a field out of
    /// alphabetical order, and even if the input payload's own key order
    /// differs. Never trust "looks alphabetical" from source order alone.
    ///
    /// Returns `None` when the record type (or, for `scan`, the `profile`) is
    /// not recognized — callers should treat that as "cannot verify this
    /// record's canonical field order", not as "matches".
    /// Recomputes a record's canonical string from its own fields (`None` for a record
    /// type or scan profile this verifier does not know).
    /// LUKU.md "Firmware Binding": a device-signed record without a signed firmware version was
    /// made by firmware from before the rule. It still verifies; this warning says so.
    fn firmware_missing_issue(record: &Value, record_type: &str, location: &str) -> Option<VerificationIssue> {
        let source = match record_type {
            "scan" | "environment" | "biometric" => record.get("payload"),
            "attachment" | "location" | "custody" => Some(record),
            _ => return None,
        };
        let firmware = source.and_then(|s| s.get("firmware")).and_then(Value::as_str).unwrap_or("");
        firmware.is_empty().then(|| VerificationIssue {
            code: "RECORD_FIRMWARE_MISSING".to_string(),
            message: format!("Record type {record_type}{location} does not carry a signed firmware version."),
            criticality: Criticality::Warning,
        })
    }

    /// `environment`, `attachment`, `location` and `custody` carry `firmware` as the last
    /// structural-prefix field (LUKU.md). Records made before devices signed it have no
    /// `firmware` and keep the older layout without the slot (`RECORD_FIRMWARE_MISSING` warning);
    /// the signature covers the stored string, so the slot cannot be stripped from a record that
    /// was signed with it.
    fn push_firmware_slot(parts: &mut Vec<String>, source: Option<&Value>) {
        if let Some(firmware) = source
            .and_then(|s| s.get("firmware"))
            .and_then(Value::as_str)
            .filter(|f| !f.is_empty())
        {
            parts.push(firmware.to_string());
        }
    }

    /// Algorithm Binding: a record of version 1.1 or later signs its `alg` right after
    /// `public_key`; an earlier record has no such component (LUKU.md).
    fn push_bound_alg(parts: &mut Vec<String>, record: &Value) {
        if record_binds_alg(record) {
            parts.push(record.get("alg").and_then(Value::as_str).unwrap_or("").to_string());
        }
    }

    /// The `alg` a `collector_attestation` payload ends with (Algorithm Binding), or `None` for a
    /// verification record from before the rule.
    fn collector_bound_alg(record: &Value) -> Option<&str> {
        record_binds_alg(record).then(|| {
            record
                .get("collector_attestation")
                .and_then(|c| c.get("alg"))
                .and_then(Value::as_str)
                .unwrap_or("")
        })
    }

    pub fn recompute_canonical_string(record: &Value, device_id: &str, public_key: &str) -> Option<String> {
        Self::expected_canonical_string(record, device_id, public_key)
    }

    fn expected_canonical_string(record: &Value, device_id: &str, public_key: &str) -> Option<String> {
        let record_type = record.get("type").and_then(Value::as_str)?;
        let payload = record.get("payload");
        let mut parts: Vec<String> = Vec::new();

        match record_type {
            "scan" => {
                let profile = payload
                    .and_then(|p| p.get("profile"))
                    .and_then(Value::as_str)?;
                let mut content: Vec<(&str, String)> = match profile {
                    "animal" => vec![
                        (
                            "protocol",
                            Self::format_canonical_field(payload.and_then(|p| p.get("protocol")), CanonKind::Str),
                        ),
                        (
                            "scan_version",
                            Self::format_canonical_field(payload.and_then(|p| p.get("scan_version")), CanonKind::Str),
                        ),
                        (
                            "tag_id",
                            Self::format_canonical_field(payload.and_then(|p| p.get("tag_id")), CanonKind::Str),
                        ),
                        (
                            "temperature_c",
                            Self::format_canonical_field(payload.and_then(|p| p.get("temperature_c")), CanonKind::Float2),
                        ),
                    ],
                    "access" => vec![
                        (
                            "asset_id",
                            Self::format_canonical_field(payload.and_then(|p| p.get("asset_id")), CanonKind::Str),
                        ),
                        (
                            "credential_id",
                            Self::format_canonical_field(payload.and_then(|p| p.get("credential_id")), CanonKind::Str),
                        ),
                        (
                            "credential_type",
                            Self::format_canonical_field(payload.and_then(|p| p.get("credential_type")), CanonKind::Str),
                        ),
                        (
                            "protocol",
                            Self::format_canonical_field(payload.and_then(|p| p.get("protocol")), CanonKind::Str),
                        ),
                        (
                            "result",
                            Self::format_canonical_field(payload.and_then(|p| p.get("result")), CanonKind::Str),
                        ),
                    ],
                    _ => return None,
                };
                content.sort_by(|a, b| a.0.cmp(b.0));

                parts.push(device_id.to_string());
                parts.push(public_key.to_string());
                Self::push_bound_alg(&mut parts, record);
                parts.push("scan".to_string());
                parts.push(record.get("id").and_then(Value::as_str).unwrap_or("").to_string());
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("ctr")), CanonKind::IntRaw));
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("timestamp_utc")), CanonKind::IntRaw));
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("uptime_us")), CanonKind::IntRaw));
                parts.push(profile.to_string());
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("nonce")), CanonKind::Str));
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("firmware")), CanonKind::Str));
                parts.extend(content.into_iter().map(|(_, v)| v));
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("metrics")), CanonKind::ArrayFloat2));
                parts.push(record.get("previous_signature").and_then(Value::as_str).unwrap_or("").to_string());
            }
            "environment" => {
                let accel = payload.and_then(|p| p.get("accel_g"));
                let mut content: Vec<(&str, String)> = vec![
                    ("accel_g_x", Self::format_canonical_field(accel.and_then(|a| a.get("x")), CanonKind::Float2)),
                    ("accel_g_y", Self::format_canonical_field(accel.and_then(|a| a.get("y")), CanonKind::Float2)),
                    ("accel_g_z", Self::format_canonical_field(accel.and_then(|a| a.get("z")), CanonKind::Float2)),
                    (
                        "battery_percent",
                        Self::format_canonical_field(payload.and_then(|p| p.get("battery_percent")), CanonKind::IntRaw),
                    ),
                    (
                        "gps_accuracy_m",
                        Self::format_canonical_field(payload.and_then(|p| p.get("gps_accuracy_m")), CanonKind::Float2),
                    ),
                    (
                        "gps_altitude_m",
                        Self::format_canonical_field(payload.and_then(|p| p.get("gps_altitude_m")), CanonKind::Float2),
                    ),
                    (
                        "gps_fix_quality",
                        Self::format_canonical_field(payload.and_then(|p| p.get("gps_fix_quality")), CanonKind::IntRaw),
                    ),
                    (
                        "gps_heading_deg",
                        Self::format_canonical_field(payload.and_then(|p| p.get("gps_heading_deg")), CanonKind::Float2),
                    ),
                    ("gps_lat", Self::format_canonical_field(payload.and_then(|p| p.get("gps_lat")), CanonKind::Float6)),
                    ("gps_lng", Self::format_canonical_field(payload.and_then(|p| p.get("gps_lng")), CanonKind::Float6)),
                    (
                        "gps_satellites",
                        Self::format_canonical_field(payload.and_then(|p| p.get("gps_satellites")), CanonKind::IntRaw),
                    ),
                    (
                        "gps_speed_mps",
                        Self::format_canonical_field(payload.and_then(|p| p.get("gps_speed_mps")), CanonKind::Float2),
                    ),
                    (
                        "humidity_pct",
                        Self::format_canonical_field(payload.and_then(|p| p.get("humidity_pct")), CanonKind::Float2),
                    ),
                    ("lux", Self::format_canonical_field(payload.and_then(|p| p.get("lux")), CanonKind::Float2)),
                    (
                        "mobile_cell_id",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_cell_id")), CanonKind::Str),
                    ),
                    (
                        "mobile_lac",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_lac")), CanonKind::Str),
                    ),
                    (
                        "mobile_mcc",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_mcc")), CanonKind::Str),
                    ),
                    (
                        "mobile_mnc",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_mnc")), CanonKind::Str),
                    ),
                    (
                        "mobile_network",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_network")), CanonKind::Str),
                    ),
                    (
                        "mobile_operator",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_operator")), CanonKind::Str),
                    ),
                    (
                        "mobile_radio",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_radio")), CanonKind::Str),
                    ),
                    (
                        "mobile_roaming",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_roaming")), CanonKind::Bool),
                    ),
                    (
                        "mobile_rsrp_dbm",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_rsrp_dbm")), CanonKind::IntRaw),
                    ),
                    (
                        "mobile_rsrq_db",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_rsrq_db")), CanonKind::Float2),
                    ),
                    (
                        "mobile_rssi_dbm",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_rssi_dbm")), CanonKind::IntRaw),
                    ),
                    (
                        "mobile_sinr_db",
                        Self::format_canonical_field(payload.and_then(|p| p.get("mobile_sinr_db")), CanonKind::Float2),
                    ),
                    (
                        "pressure_hpa",
                        Self::format_canonical_field(payload.and_then(|p| p.get("pressure_hpa")), CanonKind::Float2),
                    ),
                    ("tamper", Self::format_canonical_field(payload.and_then(|p| p.get("tamper")), CanonKind::Bool)),
                    ("temp_c", Self::format_canonical_field(payload.and_then(|p| p.get("temp_c")), CanonKind::Float2)),
                    (
                        "vbus_present",
                        Self::format_canonical_field(payload.and_then(|p| p.get("vbus_present")), CanonKind::Bool),
                    ),
                    (
                        "voc_index",
                        Self::format_canonical_field(payload.and_then(|p| p.get("voc_index")), CanonKind::IntRaw),
                    ),
                    (
                        "voc_raw",
                        Self::format_canonical_field(payload.and_then(|p| p.get("voc_raw")), CanonKind::IntRaw),
                    ),
                ];
                if let Some(initial_temp) = payload.and_then(|p| p.get("initial_temp_c")) {
                    content.push((
                        "initial_temp_c",
                        Self::format_canonical_field(Some(initial_temp), CanonKind::Float2),
                    ));
                }
                // A host challenge token is a content field only when the record carries one.
                if let Some(nonce) = payload
                    .and_then(|p| p.get("nonce"))
                    .and_then(Value::as_str)
                    .filter(|n| !n.is_empty())
                {
                    content.push(("nonce", nonce.to_string()));
                }
                content.sort_by(|a, b| a.0.cmp(b.0));

                parts.push(device_id.to_string());
                parts.push(public_key.to_string());
                Self::push_bound_alg(&mut parts, record);
                parts.push("environment".to_string());
                parts.push(record.get("id").and_then(Value::as_str).unwrap_or("").to_string());
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("ctr")), CanonKind::IntRaw));
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("timestamp_utc")), CanonKind::IntRaw));
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("uptime_us")), CanonKind::IntRaw));
                Self::push_firmware_slot(&mut parts, payload);
                parts.extend(content.into_iter().map(|(_, v)| v));
                parts.push(record.get("previous_signature").and_then(Value::as_str).unwrap_or("").to_string());
            }
            "biometric" => {
                let mut content: Vec<(&str, String)> = vec![
                    ("checks", Self::format_canonical_field(payload.and_then(|p| p.get("checks")), CanonKind::ArrayStr)),
                    (
                        "confidence",
                        Self::format_canonical_field(payload.and_then(|p| p.get("confidence")), CanonKind::Float2),
                    ),
                    ("match", Self::format_canonical_field(payload.and_then(|p| p.get("match")), CanonKind::Bool)),
                    (
                        "metrics",
                        Self::format_canonical_field(payload.and_then(|p| p.get("metrics")), CanonKind::ArrayFloat2),
                    ),
                    ("modality", Self::format_canonical_field(payload.and_then(|p| p.get("modality")), CanonKind::Str)),
                    (
                        "template_id_hash",
                        Self::format_canonical_field(payload.and_then(|p| p.get("template_id_hash")), CanonKind::Str),
                    ),
                ];
                content.sort_by(|a, b| a.0.cmp(b.0));

                let event_id = record
                    .get("id")
                    .and_then(Value::as_str)
                    .or_else(|| payload.and_then(|p| p.get("id")).and_then(Value::as_str))
                    .unwrap_or("");

                parts.push(device_id.to_string());
                parts.push(public_key.to_string());
                Self::push_bound_alg(&mut parts, record);
                parts.push("biometric".to_string());
                parts.push(event_id.to_string());
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("ctr")), CanonKind::IntRaw));
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("timestamp_utc")), CanonKind::IntRaw));
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("uptime_us")), CanonKind::IntRaw));
                parts.push(Self::format_canonical_field(payload.and_then(|p| p.get("firmware")), CanonKind::Str));
                parts.extend(content.into_iter().map(|(_, v)| v));
                parts.push(record.get("previous_signature").and_then(Value::as_str).unwrap_or("").to_string());
            }
            "attachment" => {
                let mut content: Vec<(&str, String)> = vec![
                    ("checksum", Self::format_canonical_field(record.get("checksum"), CanonKind::Str)),
                    ("merkle_root", Self::format_canonical_field(record.get("merkle_root"), CanonKind::Str)),
                    ("mime", Self::format_canonical_field(record.get("mime"), CanonKind::Str)),
                    ("title", Self::format_canonical_field(record.get("title"), CanonKind::Str)),
                ];
                content.sort_by(|a, b| a.0.cmp(b.0));

                let parent_signature = record.get("parent_signature").and_then(Value::as_str).unwrap_or("");
                let external_signature = record
                    .get("external_identity")
                    .and_then(|e| e.get("signature"))
                    .and_then(Value::as_str)
                    .unwrap_or("");

                parts.push(parent_signature.to_string());
                parts.push(device_id.to_string());
                parts.push(public_key.to_string());
                Self::push_bound_alg(&mut parts, record);
                parts.push("attachment".to_string());
                parts.push(record.get("id").and_then(Value::as_str).unwrap_or("").to_string());
                parts.push(record.get("parent_id").and_then(Value::as_str).unwrap_or("").to_string());
                parts.push(Self::format_canonical_field(record.get("timestamp_utc"), CanonKind::IntRaw));
                Self::push_firmware_slot(&mut parts, Some(record));
                parts.extend(content.into_iter().map(|(_, v)| v));
                parts.push(external_signature.to_string());
            }
            "location" => {
                let mut content: Vec<(&str, String)> = vec![
                    ("lat", Self::format_canonical_field(record.get("lat"), CanonKind::Float6)),
                    ("lng", Self::format_canonical_field(record.get("lng"), CanonKind::Float6)),
                ];
                content.sort_by(|a, b| a.0.cmp(b.0));

                let parent_signature = record.get("parent_signature").and_then(Value::as_str).unwrap_or("");
                let external_signature = record
                    .get("external_identity")
                    .and_then(|e| e.get("signature"))
                    .and_then(Value::as_str)
                    .unwrap_or("");

                parts.push(parent_signature.to_string());
                parts.push(device_id.to_string());
                parts.push(public_key.to_string());
                Self::push_bound_alg(&mut parts, record);
                parts.push("location".to_string());
                parts.push(record.get("parent_id").and_then(Value::as_str).unwrap_or("").to_string());
                parts.push(Self::format_canonical_field(record.get("timestamp_utc"), CanonKind::IntRaw));
                Self::push_firmware_slot(&mut parts, Some(record));
                parts.extend(content.into_iter().map(|(_, v)| v));
                parts.push(external_signature.to_string());
            }
            "custody" => {
                let mut content: Vec<(&str, String)> = vec![
                    (
                        "context_ref",
                        Self::format_canonical_field(payload.and_then(|p| p.get("context_ref")), CanonKind::Str),
                    ),
                    ("event", Self::format_canonical_field(payload.and_then(|p| p.get("event")), CanonKind::Str)),
                    ("status", Self::format_canonical_field(payload.and_then(|p| p.get("status")), CanonKind::Str)),
                ];
                content.sort_by(|a, b| a.0.cmp(b.0));

                let parent_signature = record.get("parent_signature").and_then(Value::as_str).unwrap_or("");
                let external_signature = record
                    .get("external_identity")
                    .and_then(|e| e.get("signature"))
                    .and_then(Value::as_str)
                    .unwrap_or("");

                parts.push(parent_signature.to_string());
                parts.push(device_id.to_string());
                parts.push(public_key.to_string());
                Self::push_bound_alg(&mut parts, record);
                parts.push("custody".to_string());
                parts.push(record.get("id").and_then(Value::as_str).unwrap_or("").to_string());
                parts.push(record.get("parent_id").and_then(Value::as_str).unwrap_or("").to_string());
                parts.push(Self::format_canonical_field(record.get("timestamp_utc"), CanonKind::IntRaw));
                Self::push_firmware_slot(&mut parts, Some(record));
                parts.extend(content.into_iter().map(|(_, v)| v));
                parts.push(external_signature.to_string());
            }
            "verification" => {
                // The collector payload (with its bound alg), or the endorser payload (unchanged).
                if let Some(signer) = record.get("collector_attestation").and_then(|c| c.get("device_id")).and_then(Value::as_str) {
                    return Some(Self::verification_payload(record, signer, Self::collector_bound_alg(record)));
                }
                let endorser = record.get("external_identity").and_then(|e| e.get("endorser_id")).and_then(Value::as_str).unwrap_or("");
                return Some(Self::verification_payload(record, endorser, None));
            }
            _ => return None,
        }

        parts.extend(Self::identity_binding_suffix(record));
        Some(parts.join(":"))
    }

    fn is_aux_record_type(record_type: &str) -> bool {
        matches!(record_type, "attachment" | "location" | "custody")
    }

    /// The fixed verification payload ending in `signer_id`; a collector payload of a version
    /// 1.1+ record also ends in the collector `alg` (`bound_alg`).
    fn verification_payload(record: &Value, signer_id: &str, bound_alg: Option<&str>) -> String {
        let response = record.get("response");
        let subject = record.get("subject");
        let mut parts = vec![
            response.and_then(|v| v.get("checksum")).and_then(Value::as_str).unwrap_or("").to_string(),
            record.get("scheme").and_then(Value::as_str).unwrap_or("").to_string(),
            record.get("provider").and_then(Value::as_str).unwrap_or("").to_string(),
            Self::format_canonical_field(record.get("checked_at_utc"), CanonKind::IntRaw),
            record.get("status").and_then(Value::as_str).unwrap_or("").to_string(),
            record.get("result_code").and_then(Value::as_str).unwrap_or("").to_string(),
            subject.and_then(|v| v.get("type")).and_then(Value::as_str).unwrap_or("").to_string(),
            subject.and_then(|v| v.get("identifier")).and_then(Value::as_str).unwrap_or("").to_string(),
            subject.and_then(|v| v.get("commitment")).and_then(Value::as_str).unwrap_or("").to_string(),
            Self::format_canonical_field(record.get("valid_from_utc"), CanonKind::IntRaw),
            Self::format_canonical_field(record.get("valid_until_utc"), CanonKind::IntRaw),
            signer_id.to_string(),
        ];
        if let Some(alg) = bound_alg {
            parts.push(alg.to_string());
        }
        parts.join(":")
    }

    pub fn evaluate_verification_record(
        record: &Value,
        attachments: &HashMap<String, Vec<u8>>,
        block_device_id: &str,
        block_public_key: &str,
        options: &LukuVerifyOptions,
    ) -> (VerificationRecordResult, Vec<VerificationIssue>) {
        let mut issues = Vec::new();
        let response = record.get("response");
        let checksum = response.and_then(|v| v.get("checksum")).and_then(Value::as_str).unwrap_or("");
        let size = response.and_then(|v| v.get("size_bytes")).and_then(Value::as_u64);
        let mime = response.and_then(|v| v.get("mime")).and_then(Value::as_str).unwrap_or("");
        let format = response.and_then(|v| v.get("format")).and_then(Value::as_str).unwrap_or("");
        let checksum_valid = checksum.len() == 64 && checksum.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
        let record_id = record.get("id").and_then(Value::as_str).unwrap_or("unknown");
        let status = record.get("status").and_then(Value::as_str).unwrap_or("");
        if !["verified", "not_verified", "not_found", "mismatch", "expired", "revoked", "unavailable", "unsupported", "indeterminate"].contains(&status) {
            issues.push(VerificationIssue { code: "RECORD_VERIFICATION_STATUS_INVALID".into(), message: format!("verification record {record_id} has an unrecognized status."), criticality: Criticality::Critical });
        }
        if !checksum_valid {
            issues.push(VerificationIssue { code: "RECORD_VERIFICATION_RESPONSE_CHECKSUM_MISSING".into(), message: format!("verification record {record_id} has an invalid response.checksum."), criticality: Criticality::Critical });
        }
        if size.is_none() || mime.is_empty() {
            issues.push(VerificationIssue { code: "RECORD_VERIFICATION_RESPONSE_METADATA_MISSING".into(), message: format!("verification record {record_id} is missing response.size_bytes or response.mime."), criticality: Criticality::Critical });
        }
        let mut disclosure = "undisclosed";
        let mut content: Option<&Vec<u8>> = None;
        if checksum_valid {
            content = attachments.get(checksum);
        }
        if let Some(bytes) = content {
            let mut hasher = Sha256::new();
            hasher.update(bytes);
            let actual = format!("{:x}", hasher.finalize());
            if actual != checksum {
                disclosure = "disclosed_mismatch";
                issues.push(VerificationIssue { code: "RECORD_VERIFICATION_RESPONSE_DISCLOSED_MISMATCH".into(), message: format!("verification record {record_id} disclosed bytes do not match response.checksum."), criticality: Criticality::Critical });
            } else {
                disclosure = "disclosed";
                if size != Some(bytes.len() as u64) {
                    issues.push(VerificationIssue { code: "RECORD_VERIFICATION_RESPONSE_SIZE_MISMATCH".into(), message: format!("verification record {record_id} response.size_bytes differs from disclosed bytes."), criticality: Criticality::Critical });
                }
            }
        }
        if disclosure != "disclosed" && response.and_then(|v| v.get("data")).is_some() {
            issues.push(VerificationIssue { code: "RECORD_VERIFICATION_RESPONSE_DATA_WITHOUT_DISCLOSURE".into(), message: format!("verification record {record_id} has response.data without disclosed original bytes."), criticality: Criticality::Critical });
        }

        let signed_formats = ["jwt", "jws", "sd-jwt", "cose", "cose_sign1", "cbor", "mdoc", "xml", "xmldsig", "cms", "pkcs7", "protobuf", "opaque", "eudi_wallet"];
        let unsupported = signed_formats.contains(&format.to_ascii_lowercase().as_str());
        if unsupported {
            issues.push(VerificationIssue { code: "RECORD_VERIFICATION_PROVIDER_FORMAT_UNSUPPORTED".into(), message: format!("verification record {record_id} provider format {format} has no native verifier in this SDK."), criticality: Criticality::Warning });
        }
        let mut external_verified = None;
        if !unsupported {
            if let Some(ext) = record.get("external_identity") {
                let endorser = ext.get("endorser_id").and_then(Value::as_str).unwrap_or("");
                let chain: Vec<String> = ext.get("cert_chain_der").and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
                let inputs = crate::attestation::ExternalIdentityInputs {
                    endorser_id: endorser.to_string(),
                    root_fingerprint: ext.get("root_fingerprint").and_then(Value::as_str).unwrap_or("").to_string(),
                    cert_chain_der: chain,
                    signature: ext.get("signature").and_then(Value::as_str).unwrap_or("").to_string(),
                    expected_payload: Self::verification_payload(record, endorser, None),
                    trusted_fingerprints: options.trusted_external_fingerprints.clone(),
                };
                let checked = crate::attestation::verify_external_identity(&inputs, options.revocation_manager.as_deref());
                external_verified = Some(checked.ok);
                if !checked.ok {
                    issues.push(VerificationIssue { code: "EXTERNAL_IDENTITY_VERIFICATION_FAILED".into(), message: format!("External identity verification failed for verification record {record_id}: {}", checked.reason.unwrap_or_default()), criticality: Criticality::Critical });
                }
            }
        }

        let mut collector_verified = None;
        if let Some(ca) = record.get("collector_attestation") {
            let sig = ca.get("signature").and_then(Value::as_str).unwrap_or("");
            let alg = ca.get("alg").and_then(Value::as_str).unwrap_or("");
            let signer = ca.get("device_id").and_then(Value::as_str).unwrap_or("");
            let canonical = Self::verification_payload(record, signer, Self::collector_bound_alg(record));
            let registry_alg = SignatureAlgorithm::from_name(alg);
            if registry_alg.is_none() {
                issues.push(VerificationIssue { code: "RECORD_ALG_UNSUPPORTED".into(), message: format!("verification record {record_id} collector_attestation uses {alg}, which is not in the signature algorithm registry ({}).", registry_names()), criticality: Criticality::Critical });
            }
            // Algorithm Binding: a legacy (pre-1.1) collector payload does not sign its alg.
            let legacy_form_rejected = registry_alg.is_some_and(|a| a != LEGACY_FORM_ALG) && !record_binds_alg(record);
            if legacy_form_rejected {
                issues.push(VerificationIssue { code: "RECORD_ALG_UNSUPPORTED".into(), message: format!("verification record {record_id} collector_attestation uses {alg} in a payload from before Algorithm Binding (record version below 1.1), which is accepted only for {LEGACY_FORM_ALG}."), criticality: Criticality::Critical });
            }
            let verified = !legacy_form_rejected
                && sig == record.get("signature").and_then(Value::as_str).unwrap_or("")
                && alg == record.get("alg").and_then(Value::as_str).unwrap_or("")
                && signer == block_device_id
                && algorithms::verify_b64(alg, block_public_key, canonical.as_bytes(), sig);
            collector_verified = Some(verified);
            if !verified {
                issues.push(VerificationIssue { code: "RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID".into(), message: format!("verification record {record_id} collector signature could not be authenticated."), criticality: Criticality::Critical });
            }
        } else if record.get("signature").is_some() || record.get("alg").is_some() {
            issues.push(VerificationIssue { code: "RECORD_VERIFICATION_COLLECTOR_ATTESTATION_SIGNATURE_MISMATCH".into(), message: format!("verification record {record_id} has top-level signature fields without collector_attestation."), criticality: Criticality::Critical });
        }

        let authority_verified = external_verified == Some(true);
        let assurance = if !checksum_valid { "unverifiable" }
            else if authority_verified && collector_verified == Some(true) { "authority_verified_and_collector_attested" }
            else if authority_verified { "authority_verified" }
            else if unsupported { "unsupported" } else { "recorded" };
        (VerificationRecordResult {
            response_disclosure_state: disclosure.to_string(), assurance_level: assurance.to_string(),
            collector_attestation_verified: collector_verified, external_identity_verified: external_verified,
        }, issues)
    }

    fn record_timestamp_utc(record: &Value) -> Option<u64> {
        record
            .get("payload")
            .and_then(|value| value.get("timestamp_utc"))
            .and_then(Value::as_u64)
            .or_else(|| record.get("timestamp_utc").and_then(Value::as_u64))
            .or_else(|| record.get("timestamp").and_then(Value::as_u64))
    }

    fn record_signature(record: &Value) -> Option<&str> {
        record.get("signature").and_then(Value::as_str)
    }

    fn record_previous_signature(record: &Value) -> Option<&str> {
        record.get("previous_signature").and_then(Value::as_str)
    }

    fn manifest_policy(manifest: &LukuManifest) -> Option<LukuPolicy> {
        if let Some(policy) = manifest.extra.get("policy").and_then(Value::as_object) {
            let name = policy
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let native_continuity_gap_seconds = policy
                .get("native_continuity_gap_seconds")
                .and_then(Value::as_u64);
            return Some(LukuPolicy {
                name,
                native_continuity_gap_seconds,
            });
        }

        if let Some(threshold) = manifest.native_continuity_gap_seconds {
            return Some(LukuPolicy {
                name: String::new(),
                native_continuity_gap_seconds: Some(threshold),
            });
        }

        None
    }

    fn apply_export_options(
        manifest: &mut LukuManifest,
        options: &LukuExportOptions,
    ) -> Result<(), String> {
        if let Some(policy) = &options.policy {
            let policy_value = serde_json::to_value(policy).map_err(|e| e.to_string())?;
            manifest.extra.insert("policy".to_string(), policy_value);
            if let Some(threshold) = policy.native_continuity_gap_seconds {
                manifest.native_continuity_gap_seconds = Some(threshold);
                // DO NOT add to extra if it's already a top-level field in LukuManifest
            }
        }
        Ok(())
    }

    fn first_record_timestamp_utc(records: &[Value]) -> u64 {
        records
            .iter()
            .filter_map(Self::record_timestamp_utc)
            .next()
            .unwrap_or(0)
    }

    fn build_blocks_for_export(
        records: Vec<Value>,
        device: &LukuDeviceIdentity,
        policy: Option<&LukuPolicy>,
    ) -> Vec<LukuBlock> {
        let native_gap_threshold_seconds =
            policy.and_then(|value| value.native_continuity_gap_seconds);
        let mut blocks = Vec::new();
        let mut previous_block_hash: Option<String> = None;
        let mut current_batch: Vec<Value> = Vec::new();
        let mut last_signature: Option<String> = None;
        let mut last_native_timestamp_utc: Option<u64> = None;

        for record in records {
            let record_type = record
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let is_aux = Self::is_aux_record_type(record_type);
            let is_non_chain_advancing = is_aux || record_type == "verification";
            let timestamp_utc = Self::record_timestamp_utc(&record);

            let mut should_split = false;
            if !is_non_chain_advancing {
                if let (Some(last_sig), Some(previous_signature)) = (
                    last_signature.as_deref(),
                    Self::record_previous_signature(&record),
                ) {
                    // Signature Digest Link: the link is base64(SHA-256(raw previous signature)).
                    if !previous_signature.is_empty()
                        && algorithms::signature_digest_link(last_sig).as_deref() != Some(previous_signature)
                    {
                        should_split = true;
                    }
                }

                if !should_split {
                    if let (Some(threshold), Some(last_timestamp), Some(current_timestamp)) = (
                        native_gap_threshold_seconds,
                        last_native_timestamp_utc,
                        timestamp_utc,
                    ) {
                        if current_timestamp > last_timestamp
                            && current_timestamp - last_timestamp > threshold
                        {
                            should_split = true;
                        }
                    }
                }
            }

            if should_split && !current_batch.is_empty() {
                let block = Self::build_block_from_records(
                    blocks.len() as u32,
                    Self::first_record_timestamp_utc(&current_batch),
                    previous_block_hash.clone(),
                    device,
                    current_batch,
                    None,
                );
                previous_block_hash = Some(block.block_hash.clone());
                blocks.push(block);
                current_batch = Vec::new();
                last_signature = None;
                last_native_timestamp_utc = None;
            }

            current_batch.push(record);

            if !is_non_chain_advancing {
                if let Some(signature) = Self::record_signature(current_batch.last().unwrap()) {
                    if !signature.is_empty() {
                        last_signature = Some(signature.to_string());
                    }
                }
                if let Some(current_timestamp) = timestamp_utc {
                    last_native_timestamp_utc = Some(current_timestamp);
                }
            }
        }

        if !current_batch.is_empty() {
            let block = Self::build_block_from_records(
                blocks.len() as u32,
                Self::first_record_timestamp_utc(&current_batch),
                previous_block_hash,
                device,
                current_batch,
                None,
            );
            blocks.push(block);
        }

        blocks
    }

    fn batch_hash(batch: &[Value]) -> String {
        let joined = batch
            .iter()
            .map(|record| {
                record.get("signature").and_then(Value::as_str).filter(|s| !s.is_empty())
                    .or_else(|| {
                        if record.get("type").and_then(Value::as_str) == Some("verification") {
                            record.get("response").and_then(|r| r.get("checksum")).and_then(Value::as_str)
                        } else { None }
                    }).unwrap_or("").to_string()
            })
            .collect::<Vec<_>>()
            .join(":");
        let mut hasher = Sha256::new();
        hasher.update(joined.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    fn block_canonical_string(
        block_id: u32,
        timestamp_utc: u64,
        previous_block_hash: Option<&str>,
        device: &LukuDeviceIdentity,
        attestation_root_fingerprint: Option<&str>,
        heartbeat_root_fingerprint: Option<&str>,
        batch_hash: &str,
    ) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}:{}:{}",
            block_id,
            timestamp_utc,
            previous_block_hash.unwrap_or(""),
            device.device_id,
            device.public_key,
            attestation_root_fingerprint.unwrap_or(""),
            heartbeat_root_fingerprint.unwrap_or(""),
            batch_hash
        )
    }

    fn block_hash(block_canonical_string: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(block_canonical_string.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    fn recompute_block_fields(block: &LukuBlock) -> (String, String, String) {
        let batch_hash = Self::batch_hash(&block.batch);
        let block_canonical_string = Self::block_canonical_string(
            block.block_id,
            block.timestamp_utc,
            block.previous_block_hash.as_deref(),
            &block.device,
            block.attestation_root_fingerprint.as_deref(),
            block.heartbeat_root_fingerprint.as_deref(),
            &batch_hash,
        );
        let block_hash = Self::block_hash(&block_canonical_string);
        (batch_hash, block_canonical_string, block_hash)
    }

    fn debug_logging_enabled() -> bool {
        std::env::var_os("LUKUID_SDK_DEBUG").is_some()
            || std::env::var_os("LUKUID_FACTORY_SDK_DEBUG").is_some()
    }

    fn debug_log(message: impl AsRef<str>) {
        if Self::debug_logging_enabled() {
            eprintln!("[lukuid-sdk:luku] {}", message.as_ref());
        }
    }

    fn push_issue(
        issues: &mut Vec<VerificationIssue>,
        debug_logging: bool,
        context: Option<&str>,
        issue: VerificationIssue,
    ) {
        if debug_logging {
            match context {
                Some(value) => Self::debug_log(format!(
                    "{value} issue={} criticality={:?} message={}",
                    issue.code, issue.criticality, issue.message
                )),
                None => Self::debug_log(format!(
                    "issue={} criticality={:?} message={}",
                    issue.code, issue.criticality, issue.message
                )),
            }
        }
        issues.push(issue);
    }

    fn debug_record_id(record: &Value) -> String {
        for key in [
            "id",
            "scan_id",
            "event_id",
            "custody_id",
            "attachment_id",
            "location_id",
            "parent_id",
            "parent_record_id",
        ] {
            if let Some(value) = record.get(key).and_then(Value::as_str) {
                return value.to_string();
            }
            if let Some(value) = record
                .get("payload")
                .and_then(|payload| payload.get(key))
                .and_then(Value::as_str)
            {
                return value.to_string();
            }
        }
        "-".to_string()
    }

    fn debug_block_context(block_index: usize, block: &LukuBlock) -> String {
        format!(
            "block[{block_index}] id={} device={} records={} prev_hash={} block_hash={}",
            block.block_id,
            block.device.device_id,
            block.batch.len(),
            block.previous_block_hash.as_deref().unwrap_or("-"),
            if block.block_hash.is_empty() {
                "-"
            } else {
                block.block_hash.as_str()
            }
        )
    }

    fn debug_record_context(
        block_index: usize,
        record_index: usize,
        record: &Value,
        block: &LukuBlock,
    ) -> String {
        let payload = record.get("payload");
        let device_id = record
            .get("device_id")
            .and_then(Value::as_str)
            .unwrap_or(block.device.device_id.as_str());
        let record_type = record
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let ctr = payload
            .and_then(|value| value.get("ctr"))
            .and_then(Value::as_u64);
        let timestamp = payload
            .and_then(|value| value.get("timestamp_utc"))
            .and_then(Value::as_u64)
            .or_else(|| record.get("timestamp_utc").and_then(Value::as_u64));

        format!(
            "block[{block_index}] record[{record_index}] type={} id={} device={} ctr={} timestamp_utc={}",
            record_type,
            Self::debug_record_id(record),
            device_id,
            ctr.map(|value| value.to_string())
                .unwrap_or_else(|| "-".to_string()),
            timestamp
                .map(|value| value.to_string())
                .unwrap_or_else(|| "-".to_string())
        )
    }

    pub fn verify_file(&self, options: LukuVerifyOptions) -> Vec<VerificationIssue> {
        self.verify(options)
    }

    pub fn verify_envelope(
        envelope: &serde_json::Value,
        options: LukuVerifyOptions,
    ) -> Vec<VerificationIssue> {
        let debug_logging = Self::debug_logging_enabled();
        let mut issues = Vec::new();

        let device = envelope.get("device");
        let device_id_opt = envelope
            .get("device_id")
            .and_then(|v| v.as_str())
            .or_else(|| {
                device
                    .and_then(|d| d.get("device_id"))
                    .and_then(|v| v.as_str())
            });

        let public_key_opt = envelope
            .get("public_key")
            .and_then(|v| v.as_str())
            .or_else(|| {
                device
                    .and_then(|d| d.get("public_key"))
                    .and_then(|v| v.as_str())
            });

        let vendor_opt = envelope
            .get("vendor")
            .and_then(|v| v.as_str())
            .or_else(|| {
                device
                    .and_then(|d| d.get("vendor"))
                    .and_then(|v| v.as_str())
            });

        let device_id = device_id_opt.unwrap_or("");
        let public_key = public_key_opt.unwrap_or("");
        let vendor = vendor_opt.map(String::from);

        if vendor.is_none() {
            issues.push(VerificationIssue {
                code: "DEVICE_VENDOR_MISSING".to_string(),
                message: format!("Device vendor is missing for device {}.", device_id),
                criticality: Criticality::Critical,
            });
        }

        let r#type = envelope
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let is_aux_record = matches!(r#type, "attachment" | "location" | "custody");
        let payload = envelope.get("payload");
        let ctr = payload.and_then(|p| p.get("ctr")).and_then(|v| v.as_u64());
        let timestamp = payload
            .and_then(|p| p.get("timestamp_utc"))
            .and_then(|v| v.as_u64())
            .or_else(|| envelope.get("timestamp_utc").and_then(|v| v.as_u64()));
        let sig = envelope
            .get("signature")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let prev_record_sig = envelope
            .get("previous_signature")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let canonical = envelope
            .get("canonical_string")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let genesis_hash = payload
            .and_then(|p| p.get("genesis_hash"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        if device_id.is_empty() || public_key.is_empty() {
            Self::push_issue(
                &mut issues,
                debug_logging,
                None,
                VerificationIssue {
                    code: "DEVICE_IDENTITY_MISSING".to_string(),
                    message: "Envelope is missing device_id or public_key.".to_string(),
                    criticality: Criticality::Critical,
                },
            );
        }

        if !is_aux_record {
            if let Some(current_ctr) = ctr {
                if current_ctr == 0 && !genesis_hash.is_empty() && prev_record_sig != genesis_hash {
                    Self::push_issue(&mut issues, debug_logging, None, VerificationIssue {
                        code: "GENESIS_HASH_MISMATCH".to_string(),
                        message: format!("Genesis record (ctr=0) for device {} has previous_signature that does not match genesis_hash.", device_id),
                        criticality: Criticality::Critical,
                    });
                }
            }
        }

        if !is_aux_record {
            if let Some(issue) = genesis_record_issue(prev_record_sig, genesis_hash, public_key, device_id) {
                Self::push_issue(&mut issues, debug_logging, None, issue);
            }
        }

        fn pem_from_der_string(value: Option<&str>) -> Option<String> {
            let encoded = value?.trim();
            if encoded.is_empty() {
                return None;
            }
            let decoded = BASE64.decode(encoded).ok()?;
            let b64 = BASE64.encode(decoded);
            let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                pem.push_str(std::str::from_utf8(chunk).ok()?);
                pem.push('\n');
            }
            pem.push_str("-----END CERTIFICATE-----\n");
            Some(pem)
        }

        for issue in record_alg_issues(envelope, public_key, "") {
            Self::push_issue(&mut issues, debug_logging, None, issue);
        }
        if !options.allow_untrusted_roots {
            let identity = envelope.get("identity");
            let dac_serial = identity
                .and_then(|i| i.get("dac_serial"))
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty());
            let slac_serial = identity
                .and_then(|i| i.get("slac_serial"))
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty());

            let dac_der = envelope
                .get("attestation_dac_der")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    identity
                        .and_then(|i| i.get("dac_der"))
                        .and_then(|v| v.as_str())
                })
                .or_else(|| {
                    identity
                        .and_then(|i| i.get("attestation_dac_der"))
                        .and_then(|v| v.as_str())
                });

            let man_der = envelope
                .get("attestation_manufacturer_der")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    identity
                        .and_then(|i| i.get("attestation_manufacturer_der"))
                        .and_then(|v| v.as_str())
                });

            let int_der = envelope
                .get("attestation_intermediate_der")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    identity
                        .and_then(|i| i.get("attestation_intermediate_der"))
                        .and_then(|v| v.as_str())
                });

            let mut attestation_chain = String::new();
            if let Some(pem) = pem_from_der_string(dac_der) {
                attestation_chain.push_str(&pem);
            }
            if let Some(pem) = pem_from_der_string(man_der) {
                attestation_chain.push_str(&pem);
            }
            if let Some(pem) = pem_from_der_string(int_der) {
                attestation_chain.push_str(&pem);
            }

            if attestation_chain.is_empty() {
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    None,
                    VerificationIssue {
                        code: "ATTESTATION_CHAIN_MISSING".to_string(),
                        message: format!("Missing DAC attestation chain for device {}.", device_id),
                        criticality: Criticality::Warning,
                    },
                );
                if dac_serial.is_none() {
                    Self::push_issue(
                        &mut issues,
                        debug_logging,
                        None,
                        VerificationIssue {
                            code: "ATTESTATION_FAILED".to_string(),
                            message: format!(
                                "Device {} failed DAC attestation: identity.dac_serial missing",
                                device_id
                            ),
                            criticality: Criticality::Critical,
                        },
                    );
                }
            } else {
                let result = crate::attestation::verify_dac_binding_for_alg(
                    &crate::attestation::IdentityBindingInputs {
                        public_key: public_key.to_string(),
                        bound_serial: dac_serial.map(String::from),
                        vendor: vendor.clone(),
                        certificate_chain: attestation_chain.clone(),
                        created: None,
                        trust_profile: options.trust_profile.clone(),
                        additional_trusted_roots_der: options.additional_trusted_roots_der.clone(),
                    },
                    envelope.get("alg").and_then(Value::as_str),
                    options.revocation_manager.as_deref(),
                );
                if !result.ok {
                    Self::push_issue(
                        &mut issues,
                        debug_logging,
                        None,
                        VerificationIssue {
                            code: "ATTESTATION_FAILED".to_string(),
                            message: format!(
                                "Device {} failed DAC attestation: {}",
                                device_id,
                                result.reason.unwrap_or_default()
                            ),
                            criticality: Criticality::Critical,
                        },
                    );
                }
            }

            let slac_der = envelope
                .get("heartbeat_slac_der")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    identity
                        .and_then(|i| i.get("hb_slac_der"))
                        .and_then(|v| v.as_str())
                })
                .or_else(|| {
                    identity
                        .and_then(|i| i.get("heartbeat_slac_der"))
                        .and_then(|v| v.as_str())
                });
            let hb_man_der = envelope
                .get("heartbeat_der")
                .and_then(|v| v.as_str())
                .or_else(|| identity.and_then(|i| i.get("hb_der")).and_then(|v| v.as_str()))
                .or_else(|| {
                    identity
                        .and_then(|i| i.get("heartbeat_der"))
                        .and_then(|v| v.as_str())
                });
            let hb_int_der = envelope
                .get("heartbeat_intermediate_der")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    identity
                        .and_then(|i| i.get("hb_intermediate_der"))
                        .and_then(|v| v.as_str())
                })
                .or_else(|| {
                    identity
                        .and_then(|i| i.get("heartbeat_intermediate_der"))
                        .and_then(|v| v.as_str())
                });

            let mut slac_chain = String::new();
            if let Some(pem) = pem_from_der_string(slac_der) {
                slac_chain.push_str(&pem);
            }
            if !slac_chain.is_empty() {
                if let Some(pem) = pem_from_der_string(hb_man_der) {
                    slac_chain.push_str(&pem);
                }
                if let Some(pem) = pem_from_der_string(hb_int_der) {
                    slac_chain.push_str(&pem);
                }
            }

            let heartbeat_failure = |reason: String| VerificationIssue {
                code: "HEARTBEAT_VERIFICATION_FAILED".to_string(),
                message: format!("Device {} failed SLAC (heartbeat) verification: {}", device_id, reason),
                criticality: Criticality::Critical,
            };

            if slac_chain.is_empty() {
                if slac_serial.is_some() {
                    Self::push_issue(
                        &mut issues,
                        debug_logging,
                        None,
                        VerificationIssue {
                            code: "HEARTBEAT_CHAIN_MISSING".to_string(),
                            message: format!("Missing SLAC heartbeat chain for device {}.", device_id),
                            criticality: Criticality::Warning,
                        },
                    );
                }
            } else {
                let last_sync_utc = identity
                    .and_then(|i| i.get("last_sync_utc"))
                    .and_then(|v| v.as_i64())
                    .or_else(|| envelope.get("last_sync_utc").and_then(|v| v.as_i64()));
                let result = crate::attestation::verify_slac_binding_for_alg(
                    &crate::attestation::IdentityBindingInputs {
                        public_key: public_key.to_string(),
                        bound_serial: slac_serial.map(String::from),
                        vendor: None,
                        certificate_chain: slac_chain.clone(),
                        created: if options.skip_certificate_temporal_checks {
                            None
                        } else {
                            timestamp.map(|t| t as i64)
                        },
                        trust_profile: options.trust_profile.clone(),
                        additional_trusted_roots_der: options.additional_trusted_roots_der.clone(),
                    },
                    envelope.get("alg").and_then(Value::as_str),
                    options.revocation_manager.as_deref(),
                );
                if !result.ok {
                    Self::push_issue(&mut issues, debug_logging, None, heartbeat_failure(result.reason.unwrap_or_default()));
                } else if last_sync_utc.unwrap_or_default() <= 0 {
                    Self::push_issue(
                        &mut issues,
                        debug_logging,
                        None,
                        heartbeat_failure("Missing trusted heartbeat timestamp".to_string()),
                    );
                } else if let (Some(record_ts), Some(last_sync_utc)) = (timestamp, last_sync_utc) {
                    if last_sync_utc as u64 > record_ts {
                        Self::push_issue(
                            &mut issues,
                            debug_logging,
                            None,
                            VerificationIssue {
                                code: "LAST_SYNC_AFTER_RECORD".to_string(),
                                message: format!(
                                    "Device {} reports last_sync_utc {} after record timestamp {}.",
                                    device_id, last_sync_utc, record_ts
                                ),
                                criticality: Criticality::Critical,
                            },
                        );
                    }
                }
            }
        }

        if canonical.is_empty() {
            Self::push_issue(
                &mut issues,
                debug_logging,
                None,
                VerificationIssue {
                    code: "RECORD_CANONICAL_MISSING".to_string(),
                    message: format!(
                        "Record type {} does not include a canonical_string.",
                        r#type
                    ),
                    criticality: Criticality::Critical,
                },
            );
        } else if sig.is_empty() {
            Self::push_issue(
                &mut issues,
                debug_logging,
                None,
                VerificationIssue {
                    code: "RECORD_SIGNATURE_MISSING".to_string(),
                    message: format!("Record type {} is missing a signature.", r#type),
                    criticality: Criticality::Critical,
                },
            );
        } else if !public_key.is_empty() {
            let alg = envelope.get("alg").and_then(Value::as_str).unwrap_or("");
            let is_valid = Self::verify_detached_signature(alg, public_key, canonical.as_bytes(), sig);
            if !is_valid {
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    None,
                    VerificationIssue {
                        code: "RECORD_SIGNATURE_INVALID".to_string(),
                        message: format!("Invalid signature for record type {}.", r#type),
                        criticality: Criticality::Critical,
                    },
                );
            }
        }

        // Always independently recompute the canonical string from the
        // envelope's own structured fields (sorting content fields
        // alphabetically at runtime) and compare it to the stored
        // canonical_string, rather than trusting that the stored string was
        // itself correctly ordered. This catches a payload whose fields were
        // tampered with independently of canonical_string/signature, and a
        // producer that got the field order wrong.
        if let Some(issue) = Self::firmware_missing_issue(envelope, r#type, "") {
            Self::push_issue(&mut issues, debug_logging, None, issue);
        }
        if !canonical.is_empty() {
            match Self::expected_canonical_string(envelope, device_id, public_key) {
                Some(expected) if expected != canonical => {
                    Self::push_issue(
                        &mut issues,
                        debug_logging,
                        None,
                        VerificationIssue {
                            code: "RECORD_CANONICAL_MISMATCH".to_string(),
                            message: format!(
                                "Recomputed canonical string for record type {} does not match the stored canonical_string.",
                                r#type
                            ),
                            criticality: Criticality::Critical,
                        },
                    );
                }
                None => {
                    let profile = payload.and_then(|p| p.get("profile")).and_then(|v| v.as_str());
                    Self::push_issue(
                        &mut issues,
                        debug_logging,
                        None,
                        VerificationIssue {
                            code: "RECORD_SCHEMA_UNRECOGNIZED".to_string(),
                            message: format!(
                                "Record type {} has an unknown schema or scan profile {:?}; cannot verify canonical field order.",
                                r#type, profile
                            ),
                            criticality: Criticality::Critical,
                        },
                    );
                }
                _ => {}
            }
        }

        if r#type == "attachment" {
            if let Some(checksum) = envelope.get("checksum").and_then(|v| v.as_str()) {
                if !checksum.is_empty() {
                    if let Some(attachments) = &options.attachments {
                        if let Some(content) = attachments.get(checksum) {
                            let mut hasher = Sha256::new();
                            hasher.update(content);
                            let actual_hash = format!("{:x}", hasher.finalize());
                            if actual_hash != checksum {
                                Self::push_issue(
                                    &mut issues,
                                    debug_logging,
                                    None,
                                    VerificationIssue {
                                        code: "ATTACHMENT_CORRUPT".to_string(),
                                        message: format!(
                                            "Attachment with hash {} is corrupt (actual hash {}).",
                                            checksum, actual_hash
                                        ),
                                        criticality: Criticality::Critical,
                                    },
                                );
                            }
                        } else {
                            Self::push_issue(&mut issues, debug_logging, None, VerificationIssue {
                                code: "ATTACHMENT_MISSING".to_string(),
                                message: format!("Attachment with hash {} is missing from provided attachments.", checksum),
                                criticality: Criticality::Critical,
                            });
                        }
                    }
                }
            }
        }

        if let Some(external_identity) = envelope.get("external_identity") {
            if is_aux_record {
                let expected_payload = match r#type {
                    "attachment" => {
                        let checksum = envelope
                            .get("checksum")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let merkle_root = envelope
                            .get("merkle_root")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let endorser_id = external_identity
                            .get("endorser_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        Some(format!("{}:{}:{}", checksum, merkle_root, endorser_id))
                    }
                    "location" => {
                        let lat = envelope.get("lat").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let lng = envelope.get("lng").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let endorser_id = external_identity
                            .get("endorser_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        Some(format!("{}:{}:{}", lat, lng, endorser_id))
                    }
                    "custody" => {
                        let payload_obj = envelope.get("payload");
                        let event = payload_obj
                            .and_then(|p| p.get("event"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let status = payload_obj
                            .and_then(|p| p.get("status"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let context_ref = payload_obj
                            .and_then(|p| p.get("context_ref"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let endorser_id = external_identity
                            .get("endorser_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        Some(format!(
                            "{}:{}:{}:{}",
                            event, status, context_ref, endorser_id
                        ))
                    }
                    _ => None,
                };
                let endorser_id = external_identity
                    .get("endorser_id")
                    .and_then(|v| v.as_str());
                let root_fingerprint = external_identity
                    .get("root_fingerprint")
                    .and_then(|v| v.as_str());
                let ext_signature = external_identity.get("signature").and_then(|v| v.as_str());
                let cert_chain_der: Option<Vec<String>> =
                    external_identity.get("cert_chain_der").and_then(|v| {
                        let arr = v.as_array()?;
                        let mut vec = Vec::new();
                        for item in arr {
                            vec.push(item.as_str()?.to_string());
                        }
                        Some(vec)
                    });

                if let (Some(expected), Some(endorser), Some(root_fp), Some(sig), Some(chain)) = (
                    expected_payload,
                    endorser_id,
                    root_fingerprint,
                    ext_signature,
                    cert_chain_der,
                ) {
                    let inputs = crate::attestation::ExternalIdentityInputs {
                        endorser_id: endorser.to_string(),
                        root_fingerprint: root_fp.to_string(),
                        cert_chain_der: chain,
                        signature: sig.to_string(),
                        expected_payload: expected,
                        trusted_fingerprints: options.trusted_external_fingerprints.clone(),
                    };
                    let result = crate::attestation::verify_external_identity(&inputs, None);
                    if !result.ok {
                        Self::push_issue(
                            &mut issues,
                            debug_logging,
                            None,
                            VerificationIssue {
                                code: "EXTERNAL_IDENTITY_VERIFICATION_FAILED".to_string(),
                                message: format!(
                                    "External identity verification failed: {}",
                                    result.reason.unwrap_or_default()
                                ),
                                criticality: Criticality::Critical,
                            },
                        );
                    }
                }
            }
        }

        issues
    }

    pub fn verify(&self, options: LukuVerifyOptions) -> Vec<VerificationIssue> {
        self.verify_with_seal_report(options).0
    }

    pub fn verify_with_seal_report(
        &self,
        options: LukuVerifyOptions,
    ) -> (Vec<VerificationIssue>, crate::archive_seals::ArchiveSealReport) {
        let debug_logging = Self::debug_logging_enabled();
        let mut issues = Vec::new();
        let mut block_dac_ok: Vec<bool> = vec![false; self.blocks.len()];
        let mut block_dac_failed: Vec<bool> = vec![false; self.blocks.len()];
        let mut block_algs: Vec<Option<String>> = vec![None; self.blocks.len()];

        if !SUPPORTED_ARCHIVE_VERSIONS.contains(&self.manifest.version.as_str()) {
            Self::push_issue(
                &mut issues,
                debug_logging,
                Some("archive"),
                VerificationIssue {
                    code: "MANIFEST_VERSION_UNSUPPORTED".to_string(),
                    message: format!(
                        "Archive manifest version {} is not supported.",
                        self.manifest.version
                    ),
                    criticality: Criticality::Critical,
                },
            );
        }
        if debug_logging {
            let archive_path = self
                .path
                .as_ref()
                .map(|value| value.display().to_string())
                .unwrap_or_else(|| "<memory>".to_string());
            Self::debug_log(format!(
                "verify start path={} manifest_version={} blocks={} attachments={} allow_untrusted_roots={} skip_certificate_temporal_checks={} trusted_external_fingerprints={}",
                archive_path,
                self.manifest.version,
                self.blocks.len(),
                self.attachments.len(),
                options.allow_untrusted_roots,
                options.skip_certificate_temporal_checks,
                options.trusted_external_fingerprints.len()
            ));
        }

        // 0. Verify archive shape and manifest signature
        if self.manifest_sig.trim().is_empty() {
            Self::push_issue(
                &mut issues,
                debug_logging,
                Some("archive"),
                VerificationIssue {
                    code: "MANIFEST_SIGNATURE_MISSING".to_string(),
                    message: "The manifest.sig file is empty or missing.".to_string(),
                    criticality: Criticality::Critical,
                },
            );
        } else if let Some(message) = self.exporter_key_problem() {
            Self::push_issue(&mut issues, debug_logging, Some("archive"), VerificationIssue {
                code: "RECORD_ALG_UNSUPPORTED".to_string(),
                message,
                criticality: Criticality::Critical,
            });
        } else if let (Some(public_key), Some(alg)) = (self.exporter_public_key(), self.exporter_alg()) {
            if let Some(manifest_raw) = &self.manifest_raw {
                if !Self::verify_detached_signature(
                    alg,
                    public_key,
                    manifest_raw.as_bytes(),
                    &self.manifest_sig,
                ) {
                    Self::push_issue(
                        &mut issues,
                        debug_logging,
                        Some("archive"),
                        VerificationIssue {
                            code: "MANIFEST_SIGNATURE_INVALID".to_string(),
                            message:
                                "The manifest signature does not verify against the exporter key."
                                    .to_string(),
                            criticality: Criticality::Critical,
                        },
                    );
                }
            }
        } else {
            Self::push_issue(&mut issues, debug_logging, Some("archive"), VerificationIssue {
                code: "EXPORTER_KEY_MISSING".to_string(),
                message:
                    "Archive does not publish an exporter_public_key; manifest/block signatures cannot be checked offline."
                        .to_string(),
                criticality: Criticality::Warning,
            });
        }

        // 1. Check blocks_hash and archive structure
        if !self.mimetype_is_first {
            Self::push_issue(
                &mut issues,
                debug_logging,
                Some("archive"),
                VerificationIssue {
                    code: "MIMETYPE_NOT_FIRST".to_string(),
                    message: "The mimetype entry is not the first ZIP entry.".to_string(),
                    criticality: Criticality::Critical,
                },
            );
        } else if !self.mimetype_is_stored {
            Self::push_issue(
                &mut issues,
                debug_logging,
                Some("archive"),
                VerificationIssue {
                    code: "MIMETYPE_COMPRESSED".to_string(),
                    message: "The mimetype entry must be stored uncompressed.".to_string(),
                    criticality: Criticality::Critical,
                },
            );
        }

        if let Some(blocks_raw) = &self.blocks_raw {
            let mut hasher = Sha256::new();
            hasher.update(blocks_raw.as_bytes());
            let hash = format!("{:x}", hasher.finalize());
            if hash != self.manifest.blocks_hash {
                if debug_logging {
                    Self::debug_log(format!(
                        "archive blocks_hash expected={} actual={}",
                        self.manifest.blocks_hash, hash
                    ));
                }
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    Some("archive"),
                    VerificationIssue {
                        code: "BLOCKS_HASH_MISMATCH".to_string(),
                        message: "The blocks.jsonl file hash does not match the manifest."
                            .to_string(),
                        criticality: Criticality::Critical,
                    },
                );
            }
        } else {
            Self::push_issue(
                &mut issues,
                debug_logging,
                Some("archive"),
                VerificationIssue {
                    code: "BLOCKS_FILE_MISSING".to_string(),
                    message: "The blocks.jsonl file is missing or not loaded.".to_string(),
                    criticality: Criticality::Critical,
                },
            );
        }

        // 2. Verify block chain and hashes
        let mut prev_hash: Option<String> = None;
        for (i, block) in self.blocks.iter().enumerate() {
            let block_context = Self::debug_block_context(i, block);
            if debug_logging {
                Self::debug_log(format!("{block_context} verifying"));
            }
            if block.block_id != i as u32 {
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    Some(block_context.as_str()),
                    VerificationIssue {
                        code: "BLOCK_ID_MISMATCH".to_string(),
                        message: format!("Block {} has incorrect block_id {}.", i, block.block_id),
                        criticality: Criticality::Critical,
                    },
                );
            }

            if block.previous_block_hash != prev_hash {
                if debug_logging {
                    Self::debug_log(format!(
                        "{block_context} previous_hash expected={} actual={}",
                        prev_hash.as_deref().unwrap_or("-"),
                        block.previous_block_hash.as_deref().unwrap_or("-")
                    ));
                }
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    Some(block_context.as_str()),
                    VerificationIssue {
                        code: "BLOCK_CHAIN_BROKEN".to_string(),
                        message: format!("Block {} previous hash link is broken.", i),
                        criticality: Criticality::Critical,
                    },
                );
            }

            let (expected_batch_hash, expected_block_canonical_string, expected_block_hash) =
                Self::recompute_block_fields(block);

            if block.batch_hash != expected_batch_hash {
                if debug_logging {
                    Self::debug_log(format!(
                        "{block_context} batch_hash expected={} actual={}",
                        expected_batch_hash, block.batch_hash
                    ));
                }
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    Some(block_context.as_str()),
                    VerificationIssue {
                        code: "BLOCK_BATCH_HASH_INVALID".to_string(),
                        message: format!(
                            "Block {} batch_hash does not match ordered record signatures.",
                            i
                        ),
                        criticality: Criticality::Critical,
                    },
                );
            }

            if block.block_canonical_string != expected_block_canonical_string {
                if debug_logging {
                    Self::debug_log(format!(
                        "{block_context} canonical expected={} actual={}",
                        expected_block_canonical_string, block.block_canonical_string
                    ));
                }
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    Some(block_context.as_str()),
                    VerificationIssue {
                        code: "BLOCK_CANONICAL_MISMATCH".to_string(),
                        message: format!(
                            "Block {} canonical string does not match recomputed content.",
                            i
                        ),
                        criticality: Criticality::Critical,
                    },
                );
            }

            if block.block_hash.is_empty() {
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    Some(block_context.as_str()),
                    VerificationIssue {
                        code: "BLOCK_HASH_MISSING".to_string(),
                        message: format!("Block {} is missing block_hash.", i),
                        criticality: Criticality::Critical,
                    },
                );
            } else if block.block_hash != expected_block_hash {
                if debug_logging {
                    Self::debug_log(format!(
                        "{block_context} block_hash expected={} actual={}",
                        expected_block_hash, block.block_hash
                    ));
                }
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    Some(block_context.as_str()),
                    VerificationIssue {
                        code: "BLOCK_HASH_INVALID".to_string(),
                        message: format!(
                            "Block {} block_hash does not match canonical content.",
                            i
                        ),
                        criticality: Criticality::Critical,
                    },
                );
            }

            if block.attestation_dac_signature.is_some() || block.heartbeat_signature.is_some() {
                Self::push_issue(
                    &mut issues,
                    debug_logging,
                    Some(block_context.as_str()),
                    VerificationIssue {
                        code: "RECORD_ALG_UNSUPPORTED".to_string(),
                        message: format!(
                            "Block {} carries the removed detached attestation_dac_signature/heartbeat_signature (legacy evidence).",
                            i
                        ),
                        criticality: Criticality::Critical,
                    },
                );
            }

            prev_hash = Some(block.block_hash.clone());
        }

        // Helper to map DER base64 to PEM
        fn pem_from_der_string(value: Option<&String>) -> Option<String> {
            let encoded = value?.trim();
            if encoded.is_empty() {
                return None;
            }
            let decoded = BASE64.decode(encoded).ok()?;
            let b64 = BASE64.encode(decoded);
            let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
            for chunk in b64.as_bytes().chunks(64) {
                pem.push_str(std::str::from_utf8(chunk).ok()?);
                pem.push('\n');
            }
            pem.push_str("-----END CERTIFICATE-----\n");
            Some(pem)
        }

        // 3. Verify record chain and signatures
        let mut last_ctrs: HashMap<String, u64> = HashMap::new();
        let mut last_times: HashMap<String, u64> = HashMap::new();
        let mut last_continuity_times: HashMap<String, HashMap<String, u64>> = HashMap::new();
        let mut has_seen_device: HashMap<String, bool> = HashMap::new();
        let mut record_ids = HashSet::new();

        let policy = options
            .policy
            .clone()
            .or_else(|| Self::manifest_policy(&self.manifest));
        let continuity_types: HashSet<&str> = ["environment"].iter().cloned().collect();

        for block in &self.blocks {
            for record in &block.batch {
                for key in ["id", "scan_id", "event_id", "attachment_id", "custody_id"] {
                    if let Some(value) = record.get(key).and_then(|v| v.as_str()) {
                        record_ids.insert(value.to_string());
                    }
                }
            }
        }

        for (block_index, block) in self.blocks.iter().enumerate() {
            let mut last_sigs: HashMap<String, String> = HashMap::new();

            // Build block-level certificate chains
            let mut block_dac_chain = String::new();
            if let Some(pem) = pem_from_der_string(block.attestation_dac_der.as_ref()) {
                block_dac_chain.push_str(&pem);
            }
            if let Some(pem) = pem_from_der_string(block.attestation_manufacturer_der.as_ref()) {
                block_dac_chain.push_str(&pem);
            }
            if let Some(pem) = pem_from_der_string(block.attestation_intermediate_der.as_ref()) {
                block_dac_chain.push_str(&pem);
            }

            let mut block_slac_chain = String::new();
            if let Some(pem) = pem_from_der_string(block.heartbeat_slac_der.as_ref()) {
                block_slac_chain.push_str(&pem);
            }
            if let Some(pem) = pem_from_der_string(block.heartbeat_der.as_ref()) {
                block_slac_chain.push_str(&pem);
            }
            if let Some(pem) = pem_from_der_string(block.heartbeat_intermediate_der.as_ref()) {
                block_slac_chain.push_str(&pem);
            }

            if debug_logging {
                Self::debug_log(format!(
                    "{} attestation_chain_certs={} heartbeat_chain_certs={}",
                    Self::debug_block_context(block_index, block),
                    block_dac_chain.matches("BEGIN CERTIFICATE").count(),
                    block_slac_chain.matches("BEGIN CERTIFICATE").count()
                ));
            }

            for (record_index, record) in block.batch.iter().enumerate() {
                let device_id = record
                    .get("device_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(block.device.device_id.as_str());
                let public_key = record
                    .get("public_key")
                    .and_then(|v| v.as_str())
                    .unwrap_or(block.device.public_key.as_str());
                let vendor = record
                    .get("vendor")
                    .and_then(|v| v.as_str())
                    .map(String::from)
                    .or_else(|| block.device.vendor.clone());

                if vendor.is_none() {
                    Self::push_issue(
                        &mut issues,
                        debug_logging,
                        Some("record"),
                        VerificationIssue {
                            code: "DEVICE_VENDOR_MISSING".to_string(),
                            message: format!("Device vendor is missing for device {} at block {}.", device_id, block_index),
                            criticality: Criticality::Critical,
                        },
                    );
                }
                let r#type = record
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let is_aux_record = matches!(r#type, "attachment" | "location" | "custody");
                let is_verification_record = r#type == "verification";
                let is_non_chain_advancing = is_aux_record || is_verification_record;
                let skips_device_signature = is_verification_record && record.get("collector_attestation").is_none();
                let is_compat_attachment = record
                    .get("_compat_nested_attachment")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let payload = record.get("payload");
                let ctr = payload.and_then(|p| p.get("ctr")).and_then(|v| v.as_u64());
                let timestamp = payload
                    .and_then(|p| p.get("timestamp_utc"))
                    .and_then(|v| v.as_u64())
                    .or_else(|| record.get("timestamp_utc").and_then(|v| v.as_u64()));
                let sig = record
                    .get("signature")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let prev_record_sig = record
                    .get("previous_signature")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let canonical = record
                    .get("canonical_string")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let genesis_hash = payload
                    .and_then(|p| p.get("genesis_hash"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let record_context =
                    Self::debug_record_context(block_index, record_index, record, block);

                if debug_logging {
                    Self::debug_log(format!(
                        "{record_context} verifying sig_len={} prev_sig_len={} canonical_len={} aux={} compat_attachment={}",
                        sig.len(),
                        prev_record_sig.len(),
                        canonical.len(),
                        is_aux_record,
                        is_compat_attachment
                    ));
                }

                if !skips_device_signature {
                    for issue in record_alg_issues(record, public_key, &format!(" type {} on device {}", r#type, device_id)) {
                        Self::push_issue(&mut issues, debug_logging, Some(record_context.as_str()), issue);
                    }
                }

                if !device_id.is_empty() {
                    // Check if this is the first time we see this device
                    let is_first = !is_non_chain_advancing && !has_seen_device.contains_key(device_id);
                    if is_first {
                        has_seen_device.insert(device_id.to_string(), true);

                        // If it's the first record in the archive, we only report GENESIS_HASH_MISMATCH
                        // if we know it's supposed to be the genesis record (ctr == 0).
                        // Otherwise, it's a "Floating Anchor" for a history slice.
                        if let Some(current_ctr) = ctr {
                            if current_ctr == 0
                                && !genesis_hash.is_empty()
                                && prev_record_sig != genesis_hash
                            {
                                Self::push_issue(&mut issues, debug_logging, Some(record_context.as_str()), VerificationIssue {
                                    code: "GENESIS_HASH_MISMATCH".to_string(),
                                    message: format!("Genesis record (ctr=0) for device {} has previous_signature that does not match genesis_hash.", device_id),
                                    criticality: Criticality::Critical,
                                });
                            }
                        }
                    }

                    if !is_non_chain_advancing {
                        if let Some(issue) = genesis_record_issue(prev_record_sig, genesis_hash, public_key, device_id) {
                            Self::push_issue(&mut issues, debug_logging, Some(record_context.as_str()), issue);
                        }
                    }

                    // Chain verification
                    if !is_non_chain_advancing {
                        if let Some(last_sig) = last_sigs.get(device_id) {
                            // Signature Digest Link: previous_signature must equal
                            // base64(SHA-256(raw decoded signature of the preceding record)).
                            if algorithms::signature_digest_link(last_sig).as_deref() != Some(prev_record_sig) {
                                if debug_logging {
                                    Self::debug_log(format!(
                                        "{record_context} previous_signature expected={} actual={}",
                                        last_sig, prev_record_sig
                                    ));
                                }
                                Self::push_issue(
                                    &mut issues,
                                    debug_logging,
                                    Some(record_context.as_str()),
                                    VerificationIssue {
                                        code: "RECORD_CHAIN_BROKEN".to_string(),
                                        message: format!(
                                            "Record chain broken for device {} at record type {}.",
                                            device_id, r#type
                                        ),
                                        criticality: Criticality::Critical,
                                    },
                                );
                            }
                        }
                    }

                    if !is_non_chain_advancing {
                        if let Some(last_ctr) = last_ctrs.get(device_id) {
                            if let Some(current_ctr) = ctr {
                                if current_ctr <= *last_ctr {
                                    Self::push_issue(
                                        &mut issues,
                                        debug_logging,
                                        Some(record_context.as_str()),
                                        VerificationIssue {
                                            code: "COUNTER_REGRESSION".to_string(),
                                            message: format!(
                                            "Counter regression detected for device {} ({} -> {}).",
                                            device_id, last_ctr, current_ctr
                                        ),
                                            criticality: Criticality::Critical,
                                        },
                                    );
                                }
                            }
                        }
                    }

                    if !is_non_chain_advancing {
                        if let Some(last_time) = last_times.get(device_id) {
                            if let Some(current_time) = timestamp {
                                if current_time < *last_time {
                                    Self::push_issue(
                                        &mut issues,
                                        debug_logging,
                                        Some(record_context.as_str()),
                                        VerificationIssue {
                                            code: "TIME_REGRESSION".to_string(),
                                            message: format!(
                                                "Time travel detected for device {} ({} -> {}).",
                                                device_id, last_time, current_time
                                            ),
                                            criticality: Criticality::Critical,
                                        },
                                    );
                                }
                            }
                        }

                        if options.require_continuity && continuity_types.contains(r#type) {
                            if let Some(threshold) = policy
                                .as_ref()
                                .and_then(|p| p.native_continuity_gap_seconds)
                            {
                                let device_continuity = last_continuity_times
                                    .entry(device_id.to_string())
                                    .or_insert_with(HashMap::new);
                                if let Some(last_env_time) = device_continuity.get(r#type) {
                                    if let Some(timestamp) = timestamp {
                                        let gap = timestamp - last_env_time;
                                        if gap > threshold {
                                            Self::push_issue(&mut issues, debug_logging, Some(record_context.as_str()), VerificationIssue {
                                                code: "CONTINUITY_GAP_EXCEEDED".to_string(),
                                                message: format!("Continuity gap of {}s exceeded for device {} type {} (threshold {}s).", gap, device_id, r#type, threshold),
                                                criticality: Criticality::Critical,
                                            });
                                        }
                                    }
                                }
                                if let Some(timestamp) = timestamp {
                                    device_continuity.insert(r#type.to_string(), timestamp);
                                }
                            }
                        }
                    }

                    // Attestation Verification
                    if !options.allow_untrusted_roots {
                        use crate::attestation::{verify_dac_binding_for_alg, IdentityBindingInputs};

                        let mut dac_chain = block_dac_chain.clone();
                        // Support record-level certificates if they exist (identity.dac_der, etc)
                        if let Some(identity) = record.get("identity") {
                            if let Some(dac_der) = identity.get("dac_der").and_then(|v| v.as_str())
                            {
                                dac_chain.clear();
                                if let Some(pem) = pem_from_der_string(Some(&dac_der.to_string())) {
                                    dac_chain.push_str(&pem);
                                }
                                if let Some(m_der) = identity
                                    .get("attestation_manufacturer_der")
                                    .and_then(|v| v.as_str())
                                {
                                    if let Some(pem) = pem_from_der_string(Some(&m_der.to_string()))
                                    {
                                        dac_chain.push_str(&pem);
                                    }
                                }
                                if let Some(i_der) = identity
                                    .get("attestation_intermediate_der")
                                    .and_then(|v| v.as_str())
                                {
                                    if let Some(pem) = pem_from_der_string(Some(&i_der.to_string()))
                                    {
                                        dac_chain.push_str(&pem);
                                    }
                                }
                            }
                        }

                        let dac_serial = record
                            .get("identity")
                            .and_then(|i| i.get("dac_serial"))
                            .and_then(|v| v.as_str())
                            .filter(|v| !v.is_empty());

                        if dac_chain.is_empty() {
                            block_dac_failed[block_index] = true;
                            Self::push_issue(
                                &mut issues,
                                debug_logging,
                                Some(record_context.as_str()),
                                VerificationIssue {
                                    code: "ATTESTATION_CHAIN_MISSING".to_string(),
                                    message: format!(
                                        "Missing DAC attestation chain for device {}.",
                                        device_id
                                    ),
                                    criticality: Criticality::Warning,
                                },
                            );
                            if !is_aux_record && !is_verification_record && dac_serial.is_none() {
                                Self::push_issue(
                                    &mut issues,
                                    debug_logging,
                                    Some(record_context.as_str()),
                                    VerificationIssue {
                                        code: "ATTESTATION_FAILED".to_string(),
                                        message: format!(
                                            "Device {} failed DAC attestation: identity.dac_serial missing",
                                            device_id
                                        ),
                                        criticality: Criticality::Critical,
                                    },
                                );
                            }
                        } else if (!is_aux_record && !is_verification_record) || dac_serial.is_some() {
                            let inputs = IdentityBindingInputs {
                                public_key: public_key.to_string(),
                                bound_serial: dac_serial.map(String::from),
                                vendor: vendor.clone(),
                                certificate_chain: dac_chain,
                                created: None,
                                trust_profile: options.trust_profile.clone(),
                                additional_trusted_roots_der: options.additional_trusted_roots_der.clone(),
                            };

                            let record_alg = record.get("alg").and_then(Value::as_str);
                            if block_algs[block_index].is_none() {
                                block_algs[block_index] = record_alg.map(String::from);
                            }
                            let result = verify_dac_binding_for_alg(&inputs, record_alg, options.revocation_manager.as_deref());
                            if result.ok {
                                block_dac_ok[block_index] = true;
                            } else {
                                block_dac_failed[block_index] = true;
                                if debug_logging {
                                    Self::debug_log(format!(
                                        "{record_context} attestation_check certs={} reason={}",
                                        inputs.certificate_chain.matches("BEGIN CERTIFICATE").count(),
                                        result.reason.clone().unwrap_or_default()
                                    ));
                                }
                                Self::push_issue(
                                    &mut issues,
                                    debug_logging,
                                    Some(record_context.as_str()),
                                    VerificationIssue {
                                        code: "ATTESTATION_FAILED".to_string(),
                                        message: format!(
                                            "Device {} failed DAC attestation: {}",
                                            device_id,
                                            result.reason.unwrap_or_default()
                                        ),
                                        criticality: Criticality::Critical,
                                    },
                                );
                            }
                        }
                    }

                    // Heartbeat (SLAC) Verification
                    if !options.allow_untrusted_roots {
                        use crate::attestation::{verify_slac_binding_for_alg, IdentityBindingInputs};

                        let mut slac_chain = block_slac_chain.clone();
                        // Support record-level certificates if they exist
                        if let Some(identity) = record.get("identity") {
                            if let Some(slac_der) = identity.get("slac_der").and_then(|v| v.as_str())
                            {
                                slac_chain.clear();
                                if let Some(pem) = pem_from_der_string(Some(&slac_der.to_string())) {
                                    slac_chain.push_str(&pem);
                                }
                                if let Some(h_der) = identity
                                    .get("heartbeat_der")
                                    .and_then(|v| v.as_str())
                                {
                                    if let Some(pem) = pem_from_der_string(Some(&h_der.to_string()))
                                    {
                                        slac_chain.push_str(&pem);
                                    }
                                }
                                if let Some(i_der) = identity
                                    .get("heartbeat_intermediate_der")
                                    .and_then(|v| v.as_str())
                                {
                                    if let Some(pem) = pem_from_der_string(Some(&i_der.to_string()))
                                    {
                                        slac_chain.push_str(&pem);
                                    }
                                }
                            }
                        }

                        let slac_serial = record
                            .get("identity")
                            .and_then(|i| i.get("slac_serial"))
                            .and_then(|v| v.as_str())
                            .filter(|v| !v.is_empty());

                        let last_sync_utc = record
                            .get("identity")
                            .and_then(|i| i.get("last_sync_utc"))
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);

                        let heartbeat_failure = |reason: String| VerificationIssue {
                            code: "HEARTBEAT_VERIFICATION_FAILED".to_string(),
                            message: format!(
                                "Device {} failed SLAC heartbeat verification: {}",
                                device_id, reason
                            ),
                            criticality: Criticality::Critical,
                        };

                        if slac_chain.is_empty() {
                            if slac_serial.is_some() {
                                Self::push_issue(
                                    &mut issues,
                                    debug_logging,
                                    Some(record_context.as_str()),
                                    VerificationIssue {
                                        code: "HEARTBEAT_CHAIN_MISSING".to_string(),
                                        message: format!(
                                            "Missing SLAC heartbeat chain for device {}.",
                                            device_id
                                        ),
                                        criticality: Criticality::Warning,
                                    },
                                );
                            }
                        } else if slac_serial.is_some() || (!is_aux_record && !is_verification_record) {
                            let inputs = IdentityBindingInputs {
                                public_key: public_key.to_string(),
                                bound_serial: slac_serial.map(String::from),
                                vendor: None,
                                certificate_chain: slac_chain,
                                created: None,
                                trust_profile: options.trust_profile.clone(),
                                additional_trusted_roots_der: options.additional_trusted_roots_der.clone(),
                            };

                            let result = verify_slac_binding_for_alg(&inputs, record.get("alg").and_then(Value::as_str), options.revocation_manager.as_deref());
                            if !result.ok {
                                if debug_logging {
                                    Self::debug_log(format!(
                                        "{record_context} heartbeat_check reason={}",
                                        result.reason.clone().unwrap_or_default()
                                    ));
                                }
                                Self::push_issue(
                                    &mut issues,
                                    debug_logging,
                                    Some(record_context.as_str()),
                                    heartbeat_failure(result.reason.unwrap_or_default()),
                                );
                            } else if !is_aux_record && !is_verification_record && last_sync_utc <= 0 {
                                Self::push_issue(
                                    &mut issues,
                                    debug_logging,
                                    Some(record_context.as_str()),
                                    heartbeat_failure("Missing trusted heartbeat timestamp".to_string()),
                                );
                            }
                        }
                    }

                    // 3.1 External Identity Verification
                    fn verify_ext(
                        record_or_attachment: &Value,
                        r#type: &str,
                        options: &LukuVerifyOptions,
                        debug_logging: bool,
                        context: &str,
                        issues: &mut Vec<VerificationIssue>,
                    ) {
                        if let Some(ext_id) = record_or_attachment.get("external_identity") {
                            if !matches!(r#type, "attachment" | "location" | "custody" | "verification") {
                                LukuFile::push_issue(
                                    issues,
                                    debug_logging,
                                    Some(context),
                                    VerificationIssue {
                                        code: "EXTERNAL_IDENTITY_UNSUPPORTED_RECORD_TYPE"
                                            .to_string(),
                                        message: format!(
                                            "Record type {} must not carry external_identity.",
                                            r#type
                                        ),
                                        criticality: Criticality::Critical,
                                    },
                                );
                                return;
                            }
                            use crate::attestation::{
                                verify_external_identity, ExternalIdentityInputs,
                            };

                            let endorser_id = ext_id
                                .get("endorser_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let root_fingerprint = ext_id
                                .get("root_fingerprint")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let signature = ext_id
                                .get("signature")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let cert_chain_der: Vec<String> = ext_id
                                .get("cert_chain_der")
                                .and_then(|v| v.as_array())
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                        .collect()
                                })
                                .unwrap_or_default();

                            let expected_payload = match r#type {
                                "attachment" => {
                                    let checksum = record_or_attachment
                                        .get("checksum")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    let merkle = record_or_attachment
                                        .get("merkle_root")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    format!("{}:{}:{}", checksum, merkle, endorser_id)
                                }
                                "location" => {
                                    let lat = record_or_attachment
                                        .get("lat")
                                        .and_then(|v| v.as_f64())
                                        .unwrap_or(0.0);
                                    let lng = record_or_attachment
                                        .get("lng")
                                        .and_then(|v| v.as_f64())
                                        .unwrap_or(0.0);
                                    format!("{}:{}:{}", lat, lng, endorser_id)
                                }
                                "custody" => {
                                    let event = record_or_attachment
                                        .get("payload")
                                        .and_then(|v| v.get("event"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    let status = record_or_attachment
                                        .get("payload")
                                        .and_then(|v| v.get("status"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    let context_ref = record_or_attachment
                                        .get("payload")
                                        .and_then(|v| v.get("context_ref"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    format!("{}:{}:{}:{}", event, status, context_ref, endorser_id)
                                }
                                "verification" => LukuFile::verification_payload(record_or_attachment, endorser_id, None),
                                _ => {
                                    let checksum = record_or_attachment
                                        .get("checksum")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("");
                                    format!("{}:{}", checksum, endorser_id)
                                }
                            };

                            let inputs = ExternalIdentityInputs {
                                endorser_id: endorser_id.to_string(),
                                root_fingerprint: root_fingerprint.to_string(),
                                cert_chain_der,
                                signature: signature.to_string(),
                                expected_payload,
                                trusted_fingerprints: options.trusted_external_fingerprints.clone(),
                            };

                            let result = verify_external_identity(&inputs, None);
                            if !result.ok {
                                LukuFile::push_issue(
                                    issues,
                                    debug_logging,
                                    Some(context),
                                    VerificationIssue {
                                        code: "EXTERNAL_IDENTITY_VERIFICATION_FAILED".to_string(),
                                        message: format!(
                                            "External identity verification failed: {}",
                                            result.reason.unwrap_or_default()
                                        ),
                                        criticality: Criticality::Critical,
                                    },
                                );
                            }
                        }
                    }

                    if !is_verification_record {
                        verify_ext(
                            record,
                            r#type,
                            &options,
                            debug_logging,
                            record_context.as_str(),
                            &mut issues,
                        );
                    }
                    if is_verification_record {
                        let (_, verification_issues) = Self::evaluate_verification_record(
                            record, &self.attachments, &block.device.device_id,
                            &block.device.public_key, &options,
                        );
                        issues.extend(verification_issues);
                    }

                    if let Some(attachments) = record.get("attachments").and_then(|v| v.as_array())
                    {
                        for (attachment_index, attachment) in attachments.iter().enumerate() {
                            let attachment_context =
                                format!("{record_context} attachment[{attachment_index}]");
                            verify_ext(
                                attachment,
                                "attachment",
                                &options,
                                debug_logging,
                                attachment_context.as_str(),
                                &mut issues,
                            );
                        }
                    }

                    if !is_non_chain_advancing {
                        if let Some(last_sync_utc) = record
                            .get("identity")
                            .and_then(|i| i.get("last_sync_utc"))
                            .and_then(|v| v.as_i64())
                        {
                            if let Some(current_time) = timestamp {
                                if last_sync_utc.is_positive()
                                    && last_sync_utc as u64 > current_time
                                {
                                    Self::push_issue(&mut issues, debug_logging, Some(record_context.as_str()), VerificationIssue {
                                        code: "LAST_SYNC_AFTER_RECORD".to_string(),
                                        message: format!(
                                            "Device {} reports last_sync_utc {} after record timestamp {}.",
                                            device_id, last_sync_utc, current_time
                                        ),
                                        criticality: Criticality::Critical,
                                    });
                                }
                            }
                        }
                    }

                    // Signature verification
                    if !skips_device_signature && !sig.is_empty() && !canonical.is_empty() {
                        // The record's declared registry algorithm over the exact stored canonical
                        // string; an unknown alg, or a key or signature of another length, never verifies.
                        let alg = record.get("alg").and_then(Value::as_str).unwrap_or("");
                        if !Self::verify_detached_signature(alg, public_key, canonical.as_bytes(), sig) {
                            if debug_logging {
                                Self::debug_log(format!(
                                    "{record_context} record_verify failed sig_len={} public_key_len={}",
                                    sig.len(),
                                    public_key.len()
                                ));
                            }
                            Self::push_issue(&mut issues, debug_logging, Some(record_context.as_str()), VerificationIssue {
                                code: "RECORD_SIGNATURE_INVALID".to_string(),
                                message: format!("Invalid signature for record type {} on device {}.", r#type, device_id),
                                criticality: Criticality::Critical,
                            });
                        }
                    } else if !skips_device_signature && canonical.is_empty() {
                        Self::push_issue(
                            &mut issues,
                            debug_logging,
                            Some(record_context.as_str()),
                            VerificationIssue {
                                code: "RECORD_CANONICAL_MISSING".to_string(),
                                message: format!(
                                "Record type {} on device {} does not include a canonical_string.",
                                r#type, device_id
                            ),
                                criticality: if is_compat_attachment {
                                    Criticality::Warning
                                } else {
                                    Criticality::Critical
                                },
                            },
                        );
                    } else if sig.is_empty() {
                        Self::push_issue(
                            &mut issues,
                            debug_logging,
                            Some(record_context.as_str()),
                            VerificationIssue {
                                code: "RECORD_SIGNATURE_MISSING".to_string(),
                                message: format!(
                                    "Record type {} on device {} is missing a signature.",
                                    r#type, device_id
                                ),
                                criticality: if is_compat_attachment {
                                    Criticality::Warning
                                } else {
                                    Criticality::Critical
                                },
                            },
                        );
                    }

                    // Always independently recompute the canonical string from the
                    // record's own structured fields (sorting content fields
                    // alphabetically at runtime) and compare it to the stored
                    // canonical_string, rather than trusting that the stored string
                    // was itself correctly ordered.
                    if let Some(issue) = Self::firmware_missing_issue(record, r#type, &format!(" on device {device_id}")) {
                        Self::push_issue(&mut issues, debug_logging, Some(record_context.as_str()), issue);
                    }
                    if !canonical.is_empty() {
                        match Self::expected_canonical_string(record, device_id, public_key) {
                            Some(expected) if expected != canonical => {
                                Self::push_issue(&mut issues, debug_logging, Some(record_context.as_str()), VerificationIssue {
                                    code: "RECORD_CANONICAL_MISMATCH".to_string(),
                                    message: format!(
                                        "Recomputed canonical string for record type {} on device {} does not match the stored canonical_string.",
                                        r#type, device_id
                                    ),
                                    criticality: Criticality::Critical,
                                });
                            }
                None => {
                                let profile = payload.and_then(|p| p.get("profile")).and_then(|v| v.as_str());
                                Self::push_issue(&mut issues, debug_logging, Some(record_context.as_str()), VerificationIssue {
                                    code: "RECORD_SCHEMA_UNRECOGNIZED".to_string(),
                                    message: format!(
                                        "Record type {} on device {} has an unknown schema or scan profile {:?}; cannot verify canonical field order.",
                                        r#type, device_id, profile
                                    ),
                                    criticality: Criticality::Critical,
                                });
                            }
                            _ => {}
                        }
                    }

                    if !is_non_chain_advancing && !sig.is_empty() {
                        last_sigs.insert(device_id.to_string(), sig.to_string());
                    }
                    if !is_non_chain_advancing {
                        if let Some(c) = ctr {
                            last_ctrs.insert(device_id.to_string(), c);
                        }
                    }
                    if !is_non_chain_advancing {
                        if let Some(t) = timestamp {
                            last_times.insert(device_id.to_string(), t);
                        }
                    }
                }

                if matches!(r#type, "attachment" | "location" | "custody" | "verification") {
                    // `parent_id` is the DOTLUKU field name; `parent_record_id` is what the
                    // device protocol decoder emits.
                    if let Some(parent_record_id) = record
                        .get("parent_id")
                        .or_else(|| record.get("parent_record_id"))
                        .and_then(|v| v.as_str())
                    {
                        if !parent_record_id.is_empty() && !record_ids.contains(parent_record_id) {
                            Self::push_issue(
                                &mut issues,
                                debug_logging,
                                Some(record_context.as_str()),
                                VerificationIssue {
                                    code: "PARENT_RECORD_MISSING".to_string(),
                                    message: format!(
                                        "Record type {} references missing parent {}.",
                                        r#type, parent_record_id
                                    ),
                                    criticality: Criticality::Critical,
                                },
                            );
                        }
                    }
                }

                // Attachment specific checks
                if r#type == "attachment" {
                    let checksum = record
                        .get("checksum")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !checksum.is_empty() {
                        if !self.attachments.contains_key(checksum) {
                            Self::push_issue(
                                &mut issues,
                                debug_logging,
                                Some(record_context.as_str()),
                                VerificationIssue {
                                    code: "ATTACHMENT_MISSING".to_string(),
                                    message: format!(
                                        "Attachment with hash {} is missing from archive.",
                                        checksum
                                    ),
                                    criticality: Criticality::Critical,
                                },
                            );
                        } else {
                            let content = &self.attachments[checksum];
                            let mut hasher = Sha256::new();
                            hasher.update(content);
                            let actual_hash = format!("{:x}", hasher.finalize());
                            if actual_hash != checksum {
                                if debug_logging {
                                    Self::debug_log(format!(
                                        "{record_context} attachment_hash expected={} actual={}",
                                        checksum, actual_hash
                                    ));
                                }
                                Self::push_issue(
                                    &mut issues,
                                    debug_logging,
                                    Some(record_context.as_str()),
                                    VerificationIssue {
                                        code: "ATTACHMENT_CORRUPT".to_string(),
                                        message: format!(
                                            "Attachment with hash {} is corrupt (actual hash {}).",
                                            checksum, actual_hash
                                        ),
                                        criticality: Criticality::Critical,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        if let Some(expected_policy) = options.policy.as_ref() {
            let manifest_policy = Self::manifest_policy(&self.manifest);
            match manifest_policy.as_ref() {
                None => {
                    Self::push_issue(
                        &mut issues,
                        debug_logging,
                        Some("archive"),
                        VerificationIssue {
                            code: "POLICY_MISSING".to_string(),
                            message: format!(
                                "Archive does not declare the expected continuity policy '{}'.",
                                expected_policy.name
                            ),
                            criticality: Criticality::Warning,
                        },
                    );
                }
                Some(actual_policy) => {
                    if !expected_policy.name.trim().is_empty()
                        && !actual_policy.name.trim().is_empty()
                        && actual_policy.name != expected_policy.name
                    {
                        Self::push_issue(
                            &mut issues,
                            debug_logging,
                            Some("archive"),
                            VerificationIssue {
                                code: "POLICY_NAME_MISMATCH".to_string(),
                                message: format!(
                                    "Archive policy name '{}' does not match expected policy '{}'.",
                                    actual_policy.name, expected_policy.name
                                ),
                                criticality: Criticality::Warning,
                            },
                        );
                    }

                    if actual_policy.native_continuity_gap_seconds
                        != expected_policy.native_continuity_gap_seconds
                    {
                        Self::push_issue(
                            &mut issues,
                            debug_logging,
                            Some("archive"),
                            VerificationIssue {
                                code: "POLICY_THRESHOLD_MISMATCH".to_string(),
                                message: format!(
                                    "Archive continuity threshold {:?} does not match expected threshold {:?}.",
                                    actual_policy.native_continuity_gap_seconds,
                                    expected_policy.native_continuity_gap_seconds
                                ),
                                criticality: Criticality::Warning,
                            },
                        );
                    }
                }
            }
        }

        if let Some(threshold) = policy
            .as_ref()
            .and_then(|p| p.native_continuity_gap_seconds)
        {
            for (block_index, block) in self.blocks.iter().enumerate() {
                let mut last_native_timestamp_utc: Option<u64> = None;
                for (record_index, record) in block.batch.iter().enumerate() {
                    let record_type = record
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    if Self::is_aux_record_type(record_type) || record_type == "verification" {
                        continue;
                    }

                    if let Some(timestamp_utc) = Self::record_timestamp_utc(record) {
                        if let Some(previous_timestamp_utc) = last_native_timestamp_utc {
                            if timestamp_utc > previous_timestamp_utc
                                && timestamp_utc - previous_timestamp_utc > threshold
                            {
                                let record_context = Self::debug_record_context(
                                    block_index,
                                    record_index,
                                    record,
                                    block,
                                );
                                Self::push_issue(
                                    &mut issues,
                                    debug_logging,
                                    Some(record_context.as_str()),
                                    VerificationIssue {
                                        code: "POLICY_NATIVE_TIME_GAP_UNSPLIT".to_string(),
                                        message: format!(
                                            "Native time gap of {} seconds exceeds expected policy threshold {} within block {}.",
                                            timestamp_utc - previous_timestamp_utc,
                                            threshold,
                                            block_index
                                        ),
                                        criticality: Criticality::Warning,
                                    },
                                );
                            }
                        }
                        last_native_timestamp_utc = Some(timestamp_utc);
                    }
                }
            }
        }

        let verified_blocks: Vec<crate::archive_seals::VerifiedBlockIdentity> = self
            .blocks
            .iter()
            .enumerate()
            .map(|(idx, block)| crate::archive_seals::VerifiedBlockIdentity {
                device_id: block.device.device_id.clone(),
                public_key: block.device.public_key.clone(),
                alg: block_algs[idx].clone(),
                dac_verified: !options.allow_untrusted_roots
                    && block_dac_ok[idx]
                    && !block_dac_failed[idx],
            })
            .collect();
        let (seal_report, seal_issues) = crate::archive_seals::verify_with_context(
            self.seals_raw.as_deref(),
            self.manifest_raw.as_deref().unwrap_or("").as_bytes(),
            &verified_blocks,
            Some(&options),
        );
        // Prepend archive-level seal issues so ordering matches prior verify() behavior.
        let mut all_issues = seal_issues;
        all_issues.extend(issues);

        if debug_logging {
            let critical = all_issues
                .iter()
                .filter(|issue| issue.criticality == Criticality::Critical)
                .count();
            let warning = all_issues
                .iter()
                .filter(|issue| issue.criticality == Criticality::Warning)
                .count();
            let info = all_issues
                .iter()
                .filter(|issue| issue.criticality == Criticality::Info)
                .count();
            Self::debug_log(format!(
                "verify complete issues={} critical={} warning={} info={} seal_strength={:?}",
                all_issues.len(),
                critical,
                warning,
                info,
                seal_report.strength
            ));
        }

        (all_issues, seal_report)
    }

    pub fn add_attachment(&mut self, content: Vec<u8>) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&content);
        let hash = format!("{:x}", hasher.finalize());
        self.attachments.insert(hash.clone(), content);
        hash
    }

    pub fn build_block_from_records(
        block_id: u32,
        timestamp_utc: u64,
        previous_block_hash: Option<String>,
        default_device: &LukuDeviceIdentity,
        batch: Vec<Value>,
        common_certs: Option<&HashMap<String, String>>,
    ) -> LukuBlock {
        fn common_record_value(
            records: &[Value],
            extractor: impl Fn(&Value) -> Option<String>,
        ) -> Option<String> {
            let mut values = records.iter().filter_map(extractor);
            let first = values.next()?;
            if values.all(|value| value == first) {
                Some(first)
            } else {
                None
            }
        }

        let device = batch
            .iter()
            .find_map(|record| record.get("device").and_then(Value::as_object))
            .map(|device| LukuDeviceIdentity {
                device_id: device
                    .get("device_id")
                    .and_then(Value::as_str)
                    .unwrap_or(default_device.device_id.as_str())
                    .to_string(),
                public_key: device
                    .get("public_key")
                    .and_then(Value::as_str)
                    .unwrap_or(default_device.public_key.as_str())
                    .to_string(),
                vendor: device
                    .get("vendor")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .or_else(|| default_device.vendor.clone()),
            })
            .unwrap_or_else(|| default_device.clone());

        let attestation_root_fingerprint = common_record_value(&batch, |record| {
            record
                .get("identity")
                .and_then(|identity| identity.get("attestation_root_fingerprint"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            common_certs
                .and_then(|c| c.get("attestation_root_fingerprint"))
                .cloned()
        });

        let heartbeat_root_fingerprint = common_record_value(&batch, |record| {
            record
                .get("identity")
                .and_then(|identity| identity.get("heartbeat_root_fingerprint"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            common_certs
                .and_then(|c| c.get("heartbeat_root_fingerprint"))
                .cloned()
        });

        let batch_hash = Self::batch_hash(&batch);
        let block_canonical_string = Self::block_canonical_string(
            block_id,
            timestamp_utc,
            previous_block_hash.as_deref(),
            &device,
            attestation_root_fingerprint.as_deref(),
            heartbeat_root_fingerprint.as_deref(),
            &batch_hash,
        );
        let block_hash = Self::block_hash(&block_canonical_string);

        LukuBlock {
            block_id,
            timestamp_utc,
            previous_block_hash,
            device,
            attestation_dac_der: common_record_value(&batch, |record| {
                record
                    .get("identity")
                    .and_then(|identity| identity.get("dac_der"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .or_else(|| common_certs.and_then(|c| c.get("dac_der")).cloned()),
            attestation_manufacturer_der: common_record_value(&batch, |record| {
                record
                    .get("identity")
                    .and_then(|identity| identity.get("attestation_manufacturer_der"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .or_else(|| {
                common_certs
                    .and_then(|c| c.get("attestation_manufacturer_der"))
                    .cloned()
            }),
            attestation_intermediate_der: common_record_value(&batch, |record| {
                record
                    .get("identity")
                    .and_then(|identity| identity.get("attestation_intermediate_der"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .or_else(|| {
                common_certs
                    .and_then(|c| c.get("attestation_intermediate_der"))
                    .cloned()
            }),
            attestation_root_fingerprint,
            heartbeat_slac_der: common_record_value(&batch, |record| {
                record
                    .get("identity")
                    .and_then(|identity| identity.get("slac_der"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .or_else(|| common_certs.and_then(|c| c.get("slac_der")).cloned()),
            heartbeat_der: common_record_value(&batch, |record| {
                record
                    .get("identity")
                    .and_then(|identity| identity.get("heartbeat_der"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .or_else(|| common_certs.and_then(|c| c.get("heartbeat_der")).cloned()),
            heartbeat_intermediate_der: common_record_value(&batch, |record| {
                record
                    .get("identity")
                    .and_then(|identity| identity.get("heartbeat_intermediate_der"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .or_else(|| {
                common_certs
                    .and_then(|c| c.get("heartbeat_intermediate_der"))
                    .cloned()
            }),
            heartbeat_root_fingerprint,
            // Removed from the format (dotluku "Identity Binding Suffix"); never emitted.
            attestation_dac_signature: None,
            heartbeat_signature: None,
            batch,
            batch_hash,
            block_canonical_string,
            block_hash,
        }
    }

    /// Sets `exporter_alg` / `exporter_public_key` from the exporter key for a fresh export, unless
    /// the caller supplied them in `manifest_extra` (the caller's explicit values are kept, as
    /// before; a value that does not match the key makes the archive fail verification).
    fn default_exporter_key(manifest: &mut LukuManifest, exporter_key: &(impl SignatureSigner + ?Sized)) {
        manifest
            .extra
            .entry("exporter_alg".to_string())
            .or_insert_with(|| Value::String(exporter_key.signature_algorithm().name().to_string()));
        manifest
            .extra
            .entry("exporter_public_key".to_string())
            .or_insert_with(|| Value::String(BASE64.encode(exporter_key.public_key_bytes())));
    }

    /// Sets `exporter_alg` / `exporter_public_key` from the exporter key (dotluku "manifest.sig");
    /// used when an existing archive is re-signed (append, merge).
    fn apply_exporter_key(manifest: &mut LukuManifest, exporter_key: &(impl SignatureSigner + ?Sized)) {
        manifest.extra.insert(
            "exporter_alg".to_string(),
            Value::String(exporter_key.signature_algorithm().name().to_string()),
        );
        manifest.extra.insert(
            "exporter_public_key".to_string(),
            Value::String(BASE64.encode(exporter_key.public_key_bytes())),
        );
    }

    /// Signs the exact manifest bytes with the exporter key and checks the signature before it
    /// is published.
    fn sign_manifest(exporter_key: &(impl SignatureSigner + ?Sized), manifest_json: &str) -> Result<String, String> {
        let alg = exporter_key.signature_algorithm();
        let signature = exporter_key.sign_message(manifest_json.as_bytes());
        if !alg.verify(&exporter_key.public_key_bytes(), manifest_json.as_bytes(), &signature) {
            return Err("The exporter key does not produce a verifiable manifest signature".to_string());
        }
        Ok(BASE64.encode(signature))
    }

    pub fn export_blocks_with_manifest<P: AsRef<Path>>(
        path: P,
        mut blocks: Vec<LukuBlock>,
        attachments: HashMap<String, Vec<u8>>,
        description: String,
        manifest_extra: HashMap<String, Value>,
        exporter_key: &(impl SignatureSigner + ?Sized),
        options: LukuExportOptions,
    ) -> Result<(), String> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut manifest = LukuManifest {
            r#type: "LukuArchive".to_string(),
            version: "1.0.0".to_string(),
            created_at_utc: timestamp,
            description,
            blocks_hash: String::new(),
            native_continuity_gap_seconds: None,
            extra: manifest_extra,
        };

        Self::apply_export_options(&mut manifest, &options)?;

        // Always the signer's own key and algorithm; caller-provided values are never trusted.
        Self::default_exporter_key(&mut manifest, exporter_key);

        let mut prev_hash = None;
        for (index, block) in blocks.iter_mut().enumerate() {
            block.block_id = index as u32;
            block.previous_block_hash = prev_hash.clone();
            if block.timestamp_utc == 0 {
                block.timestamp_utc = timestamp;
            }
            let (batch_hash, block_canonical_string, block_hash) =
                Self::recompute_block_fields(block);
            block.batch_hash = batch_hash;
            block.block_canonical_string = block_canonical_string;
            block.block_hash = block_hash;
            prev_hash = Some(block.block_hash.clone());
        }

        let blocks_content: String = blocks
            .iter()
            .map(|b| serde_json::to_string(b).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";

        let mut hasher = Sha256::new();
        hasher.update(blocks_content.as_bytes());
        manifest.blocks_hash = format!("{:x}", hasher.finalize());

        let manifest_json = serde_json::to_string_pretty(&manifest).unwrap();
        let manifest_sig = Self::sign_manifest(exporter_key, &manifest_json)?;
        let seals_raw = crate::archive_seals::create_with_options(
            manifest_json.as_bytes(),
            timestamp as i64,
            options.self_seal_algs.as_deref(),
            &options.device_seals,
        )?;

        let luku = Self {
            manifest,
            manifest_sig,
            seals_raw: Some(seals_raw),
            blocks,
            attachments,
            path: None,
            manifest_raw: Some(manifest_json),
            blocks_raw: Some(blocks_content),
            mimetype_is_first: true,
            mimetype_is_stored: true,
        };

        luku.save_to(path)
    }

    /// Async export that prepares `manifest.json`, asks connected LukuID device(s) (originating
    /// devices + same-root witnesses) to hardware-attest the `manifest_hash` via `seal_archive`,
    /// emits all 5 NIST self seals plus verified device seals, and writes the `.luku` file.
    pub async fn export_blocks_with_manifest_and_devices<P: AsRef<Path>>(
        path: P,
        mut blocks: Vec<LukuBlock>,
        attachments: HashMap<String, Vec<u8>>,
        description: String,
        manifest_extra: HashMap<String, Value>,
        exporter_key: &(impl SignatureSigner + ?Sized),
        mut options: LukuExportOptions,
        connected_devices: &[Arc<crate::device::Device>],
    ) -> Result<Vec<crate::archive_seals::DeviceArchiveSeal>, String> {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut manifest = LukuManifest {
            r#type: "LukuArchive".to_string(),
            version: "1.0.0".to_string(),
            created_at_utc: timestamp,
            description,
            blocks_hash: String::new(),
            native_continuity_gap_seconds: None,
            extra: manifest_extra,
        };

        Self::apply_export_options(&mut manifest, &options)?;
        Self::default_exporter_key(&mut manifest, exporter_key);

        let mut prev_hash = None;
        for (index, block) in blocks.iter_mut().enumerate() {
            block.block_id = index as u32;
            block.previous_block_hash = prev_hash.clone();
            if block.timestamp_utc == 0 {
                block.timestamp_utc = timestamp;
            }
            let (batch_hash, block_canonical_string, block_hash) =
                Self::recompute_block_fields(block);
            block.batch_hash = batch_hash;
            block.block_canonical_string = block_canonical_string;
            block.block_hash = block_hash;
            prev_hash = Some(block.block_hash.clone());
        }

        let blocks_content: String = blocks
            .iter()
            .map(|b| serde_json::to_string(b).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";

        let mut hasher = Sha256::new();
        hasher.update(blocks_content.as_bytes());
        manifest.blocks_hash = format!("{:x}", hasher.finalize());

        let manifest_json = serde_json::to_string_pretty(&manifest).unwrap();
        let manifest_sig = Self::sign_manifest(exporter_key, &manifest_json)?;

        if !connected_devices.is_empty() {
            let archive_pks: Vec<String> = blocks
                .iter()
                .map(|b| b.device.public_key.clone())
                .filter(|pk| !pk.is_empty())
                .collect();
            let archive_root_fp = blocks
                .iter()
                .find_map(|b| b.attestation_root_fingerprint.as_deref())
                .filter(|s| !s.is_empty());
            let mut gathered = crate::device::seal_archive_with_connected_devices(
                manifest_json.as_bytes(),
                archive_root_fp,
                &archive_pks,
                connected_devices,
            )
            .await;
            options.device_seals.append(&mut gathered);
        }

        let seals_raw = crate::archive_seals::create_with_options(
            manifest_json.as_bytes(),
            timestamp as i64,
            options.self_seal_algs.as_deref(),
            &options.device_seals,
        )?;

        let luku = Self {
            manifest,
            manifest_sig,
            seals_raw: Some(seals_raw),
            blocks,
            attachments,
            path: None,
            manifest_raw: Some(manifest_json),
            blocks_raw: Some(blocks_content),
            mimetype_is_first: true,
            mimetype_is_stored: true,
        };

        luku.save_to(path)?;
        Ok(options.device_seals)
    }

    pub fn export<P: AsRef<Path>>(
        records: Vec<Value>,
        path: P,
        device: LukuDeviceIdentity,
        attachments: HashMap<String, Vec<u8>>,
        exporter_key: &(impl SignatureSigner + ?Sized),
        options: LukuExportOptions,
    ) -> Result<(), String> {
        Self::export_with_identity(records, path, device, attachments, exporter_key, options)
    }

    pub fn export_with_identity<P: AsRef<Path>>(
        records: Vec<Value>,
        path: P,
        device: LukuDeviceIdentity,
        attachments: HashMap<String, Vec<u8>>,
        exporter_key: &(impl SignatureSigner + ?Sized),
        options: LukuExportOptions,
    ) -> Result<(), String> {
        let record_count = records.len();
        let blocks = Self::build_blocks_for_export(records, &device, options.policy.as_ref());

        Self::export_blocks_with_manifest(
            path,
            blocks,
            attachments,
            format!("Exported {} records", record_count),
            HashMap::new(),
            exporter_key,
            options,
        )
    }

    pub fn append(
        &mut self,
        records: Vec<Value>,
        device: LukuDeviceIdentity,
        exporter_key: &(impl SignatureSigner + ?Sized),
    ) -> Result<(), String> {
        // Create a new block
        let last_block = self.blocks.last();
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let block_id = self.blocks.len() as u32;
        let new_block = Self::build_block_from_records(
            block_id,
            timestamp,
            last_block.map(|b| b.block_hash.clone()),
            &device,
            records,
            None,
        );

        self.blocks.push(new_block);

        // Update manifest
        let blocks_content: String = self
            .blocks
            .iter()
            .map(|b| serde_json::to_string(b).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";

        let mut hasher = Sha256::new();
        hasher.update(blocks_content.as_bytes());
        self.manifest.blocks_hash = format!("{:x}", hasher.finalize());
        self.manifest.created_at_utc = timestamp;
        Self::apply_exporter_key(&mut self.manifest, exporter_key);

        let manifest_json = serde_json::to_string_pretty(&self.manifest).unwrap();
        self.manifest_sig = Self::sign_manifest(exporter_key, &manifest_json)?;
        self.seals_raw = Some(crate::archive_seals::create(manifest_json.as_bytes(), timestamp as i64)?);
        self.manifest_raw = Some(manifest_json);
        self.blocks_raw = Some(blocks_content);

        if let Some(path) = &self.path {
            self.save_to(path)?;
        }

        Ok(())
    }

    pub fn append_verification_record(
        &mut self,
        mut record: Value,
        response_bytes: Option<Vec<u8>>,
        device: LukuDeviceIdentity,
        exporter_key: &(impl SignatureSigner + ?Sized),
    ) -> Result<(), String> {
        if record.get("type").and_then(Value::as_str) != Some("verification") {
            return Err("record.type must be 'verification'".into());
        }
        let response = record.get_mut("response").and_then(Value::as_object_mut)
            .ok_or("verification record response must be an object")?;
        let checksum = response.get("checksum").and_then(Value::as_str).ok_or("response.checksum is required")?.to_string();
        let size = response.get("size_bytes").and_then(Value::as_u64).ok_or("response.size_bytes must be a nonnegative integer")?;
        if checksum.len() != 64 || checksum.bytes().any(|b| !b.is_ascii_hexdigit() || b.is_ascii_uppercase()) {
            return Err("response.checksum must be lowercase SHA-256 hex".into());
        }
        if let Some(bytes) = response_bytes {
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let actual = format!("{:x}", hasher.finalize());
            if actual != checksum || bytes.len() as u64 != size {
                return Err("exact response bytes do not match response.checksum/size_bytes".into());
            }
            self.attachments.insert(checksum.clone(), bytes);
            response.insert("attachment_path".into(), Value::String(format!("attachments/{}/{}/{}", &checksum[..2], &checksum[2..4], checksum)));
        } else if response.get("data").is_some() {
            return Err("response.data requires disclosed original response bytes".into());
        }
        self.append(vec![record], device, exporter_key)
    }

    pub fn merge(
        &mut self,
        other: LukuFile,
        exporter_key: &(impl SignatureSigner + ?Sized),
    ) -> Result<(), String> {
        for mut block in other.blocks {
            block.block_id = self.blocks.len() as u32;
            block.previous_block_hash = self.blocks.last().map(|b| b.block_hash.clone());
            let (batch_hash, block_canonical_string, block_hash) =
                Self::recompute_block_fields(&block);
            block.batch_hash = batch_hash;
            block.block_canonical_string = block_canonical_string;
            block.block_hash = block_hash;

            self.blocks.push(block);
        }

        for (hash, content) in other.attachments {
            self.attachments.insert(hash, content);
        }

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let blocks_content: String = self
            .blocks
            .iter()
            .map(|b| serde_json::to_string(b).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";

        let mut hasher = Sha256::new();
        hasher.update(blocks_content.as_bytes());
        self.manifest.blocks_hash = format!("{:x}", hasher.finalize());
        self.manifest.created_at_utc = timestamp;
        Self::apply_exporter_key(&mut self.manifest, exporter_key);

        let manifest_json = serde_json::to_string_pretty(&self.manifest).unwrap();
        self.manifest_sig = Self::sign_manifest(exporter_key, &manifest_json)?;
        self.seals_raw = Some(crate::archive_seals::create(manifest_json.as_bytes(), timestamp as i64)?);
        self.manifest_raw = Some(manifest_json);
        self.blocks_raw = Some(blocks_content);

        if let Some(path) = &self.path {
            self.save_to(path)?;
        }

        Ok(())
    }

    pub fn save_to<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let seals_raw = self.seals_raw.as_ref().ok_or("seals.json missing: archive has not been sealed")?;
        let manifest_raw = self.manifest_raw.as_ref().ok_or("manifest.json bytes missing")?;
        if crate::archive_seals::verify(Some(seals_raw), manifest_raw.as_bytes())
            .iter().any(|issue| issue.criticality == Criticality::Critical) {
            return Err("seals.json does not contain a valid archive self seal".into());
        }
        let file = File::create(&path).map_err(|e| e.to_string())?;
        let mut zip = ZipWriter::new(file);

        let options =
            FileOptions::<()>::default().compression_method(zip::CompressionMethod::Stored);

        zip.start_file("mimetype", options)
            .map_err(|e| e.to_string())?;
        zip.write_all(LUKU_MIMETYPE.as_bytes())
            .map_err(|e| e.to_string())?;

        let blocks_content = self.blocks_raw.clone().unwrap_or_else(|| {
            self.blocks
                .iter()
                .map(|b| serde_json::to_string(b).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
                + "\n"
        });

        zip.start_file(
            "blocks.jsonl",
            FileOptions::<()>::default().compression_method(zip::CompressionMethod::Deflated),
        )
        .map_err(|e| e.to_string())?;
        zip.write_all(blocks_content.as_bytes())
            .map_err(|e| e.to_string())?;

        zip.start_file(
            "manifest.json",
            FileOptions::<()>::default().compression_method(zip::CompressionMethod::Deflated),
        )
        .map_err(|e| e.to_string())?;
        let manifest_json = self
            .manifest_raw
            .clone()
            .unwrap_or_else(|| serde_json::to_string_pretty(&self.manifest).unwrap());
        zip.write_all(manifest_json.as_bytes())
            .map_err(|e| e.to_string())?;

        zip.start_file(
            "manifest.sig",
            FileOptions::<()>::default().compression_method(zip::CompressionMethod::Deflated),
        )
        .map_err(|e| e.to_string())?;
        zip.write_all(self.manifest_sig.as_bytes())
            .map_err(|e| e.to_string())?;

        zip.start_file(
            "seals.json",
            FileOptions::<()>::default().compression_method(zip::CompressionMethod::Deflated),
        ).map_err(|e| e.to_string())?;
        zip.write_all(seals_raw.as_bytes()).map_err(|e| e.to_string())?;

        for (hash, content) in &self.attachments {
            let dir1 = if hash.len() >= 2 { &hash[0..2] } else { "00" };
            let dir2 = if hash.len() >= 4 { &hash[2..4] } else { "00" };
            let path = format!("attachments/{}/{}/{}", dir1, dir2, hash);
            zip.start_file(
                path,
                FileOptions::<()>::default().compression_method(zip::CompressionMethod::Deflated),
            )
            .map_err(|e| e.to_string())?;
            zip.write_all(content).map_err(|e| e.to_string())?;
        }

        zip.finish().map_err(|e| e.to_string())?;
        Ok(())
    }
}

fn find_evidence_in_tree(doc: &lopdf::Document, node: &lopdf::Object) -> Option<Vec<u8>> {
    let dict = node.as_dict().ok()?;

    if let Ok(names_array) = dict.get(b"Names") {
        let array = names_array.as_array().ok()?;
        for i in (0..array.len()).step_by(2) {
            if let Ok(name_bytes) = array[i].as_str() {
                if name_bytes == b"evidence.luku" {
                    let file_spec_ref = array[i + 1].as_reference().ok()?;
                    if let Ok(spec) = doc.get_object(file_spec_ref).and_then(|o| o.as_dict()) {
                        if let Ok(ef_obj) = spec.get(b"EF") {
                            if let Ok(ef_dict) = doc.get_object(ef_obj.as_reference().ok()?).and_then(|o| o.as_dict()) {
                                if let Ok(stream_obj) = ef_dict.get(b"F") {
                                    if let Ok(stream) = doc.get_object(stream_obj.as_reference().ok()?).and_then(|o| o.as_stream()) {
                                        return stream.decompressed_content().ok();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    } else if let Ok(kids_array) = dict.get(b"Kids") {
        if let Ok(kids) = kids_array.as_array() {
            for kid_ref in kids {
                if let Ok(kid_node) = doc.get_object(kid_ref.as_reference().ok()?) {
                    if let Some(content) = find_evidence_in_tree(doc, &kid_node) {
                        return Some(content);
                    }
                }
            }
        }
    }

    None
}

fn is_safe_zip_entry_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') || name.contains('\\') {
        return false;
    }
    name.split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    #[test]
    fn test_export_and_open() {
        let temp_dir = std::env::temp_dir().join("lukuid_tests");
        fs::create_dir_all(&temp_dir).unwrap();
        let luku_path = temp_dir.join("test.luku");

        let signing_key = mldsa::signing_key_from_seed(&[7u8; 32]);

        let records = vec![json!({
            "type": "scan",
            "alg": "ML-DSA-65",
            "signature": mldsa::sign_b64(&signing_key, b"can1"),
            "canonical_string": "can1",
            "payload": {
                "ctr": 1,
                "timestamp_utc": 1000,
                "profile": "animal",
                "firmware": "v1.0.0"
            }
        })];

        let identity = LukuDeviceIdentity {
            device_id: "LUK-TEST".to_string(),
            public_key: mldsa::public_key_b64(&signing_key),
            vendor: Some("lukuid".to_string()),
        };

        LukuFile::export(
            records,
            &luku_path,
            identity,
            HashMap::new(),
            &signing_key,
            LukuExportOptions::default(),
        )
        .unwrap();

        let luku = LukuFile::open(&luku_path).unwrap();
        assert_eq!(luku.manifest.version, "1.0.0");
        assert_eq!(luku.blocks.len(), 1);
        assert_eq!(luku.blocks[0].batch.len(), 1);

        let issues = luku.verify(LukuVerifyOptions {
            allow_untrusted_roots: true,
            skip_certificate_temporal_checks: true,
            trusted_external_fingerprints: vec![],
            trust_profile: "dev".to_string(),
            policy: None,
            require_continuity: false,
            attachments: None,
            revocation_manager: None,
            additional_trusted_roots_der: Vec::new(),
        });

        assert!(
            issues.iter().all(|issue| {
                issue.code == "BLOCK_HASH_MISSING"
                    || issue.code == "MANIFEST_SIGNATURE_MISSING"
                    || issue.code == "RECORD_SIGNATURE_INVALID"
                    || issue.code == "RECORD_CANONICAL_MISMATCH"
            }),
            "unexpected issues: {:?}",
            issues
        );
    }

    #[test]
    fn test_build_block_uses_common_certs_fallback() {
        let identity = LukuDeviceIdentity {
            device_id: "LUK-TEST".to_string(),
            public_key: BASE64.encode([0u8; 32]),
            vendor: None,
        };

        let records = vec![json!({
            "type": "scan",
            "signature": "sig1",
            "canonical_string": "can1",
            "payload": {
                "ctr": 1,
                "timestamp_utc": 1000,
                "profile": "animal"
            }
        })];

        let mut common_certs = HashMap::new();
        common_certs.insert("dac_der".to_string(), "mock_dac_der".to_string());
        common_certs.insert(
            "attestation_root_fingerprint".to_string(),
            "mock_fingerprint".to_string(),
        );

        let block = LukuFile::build_block_from_records(
            0,
            1000,
            None,
            &identity,
            records,
            Some(&common_certs),
        );

        assert_eq!(block.attestation_dac_der, Some("mock_dac_der".to_string()));
        assert_eq!(
            block.attestation_root_fingerprint,
            Some("mock_fingerprint".to_string())
        );
    }
}
