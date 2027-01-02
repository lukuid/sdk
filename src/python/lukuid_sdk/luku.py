# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import io
import json
import os
import time
import zipfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from . import archive_seals

from .algorithms import (
    DEFAULT_SIGNATURE_ALG,
    SELF_TEST_KNOWN_ANSWERS,
    SIGNATURE_ALGORITHMS,
    decode_public_key,
    known_answer_material,
    signature_algorithm,
)
from .attestation import (
    DeviceAttestationInputs,
    ExternalIdentityInputs,
    HeartbeatAttestationInputs,
    b64decode_strict,
    generate_signer,
    genesis_anchor,
    pem_from_der_string,
    private_key_alg,
    public_key_base64_from_private_key_pem,
    sign_detached,
    signature_digest_link,
    verify_detached_signature,
    verify_device_attestation,
    verify_heartbeat_attestation,
    verify_external_identity,
)

LUKU_MIMETYPE = "application/vnd.lukuid.package+zip"
SUPPORTED_ARCHIVE_VERSIONS = {"1.0.0", "1.0"}


class Criticality(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


@dataclass(slots=True)
class VerificationIssue:
    code: str
    message: str
    criticality: Criticality


from .revocation import RevocationManager


@dataclass(slots=True)
class LukuVerifyOptions:
    allow_untrusted_roots: bool = False
    skip_certificate_temporal_checks: bool = False
    trusted_external_fingerprints: list[str] = field(default_factory=list)
    trust_profile: str = field(default_factory=lambda: os.environ.get("LUKUID_TRUST_PROFILE", "prod"))
    policy: LukuPolicy | None = None
    require_continuity: bool = False
    attachments: dict[str, bytes] | None = None
    revocation_manager: RevocationManager | None = None


@dataclass(slots=True)
class LukuPolicy:
    name: str
    native_continuity_gap_seconds: int | None = None


@dataclass(slots=True)
class LukuExportOptions:
    policy: LukuPolicy | None = None
    device_seals: list[dict[str, Any]] = field(default_factory=list)
    self_seal_algs: list[str] | None = None


@dataclass(slots=True)
class LukuItemResult:
    type: str
    verified: bool
    payload: dict[str, Any]
    errors: list[str] | None = None
    verification: dict[str, Any] | None = None


@dataclass(slots=True)
class LukuParseResult:
    verified: bool
    items: list[LukuItemResult]
    issues: list[VerificationIssue]
    seal_report: archive_seals.ArchiveSealReport | None = None


@dataclass(slots=True)
class SelfTestResult:
    alg: str
    operation: str
    passed: bool
    id: str


@dataclass(slots=True)
class LukuSigner:
    """The exporter's signing key for `manifest.sig`: a PKCS#8 PEM private key of a Signature
    Algorithm Registry algorithm. `alg` is derived from the key; a given `alg` must match it.
    Exports publish `exporter_alg` = `alg` and `exporter_public_key` = `public_key_base64`."""
    private_key_pem: str
    public_key_base64: str
    alg: str | None = None

    def __post_init__(self) -> None:
        key_alg = private_key_alg(self.private_key_pem)
        if self.alg is None:
            self.alg = key_alg
        elif self.alg != key_alg:
            raise ValueError(f"LukuSigner alg {self.alg!r} does not match its {key_alg} private key")

    @classmethod
    def generate(cls, alg: str = DEFAULT_SIGNATURE_ALG) -> "LukuSigner":
        """A fresh exporter key of `alg` (default: the registry default)."""
        private_key_pem, public_key_base64 = generate_signer(alg)
        return cls(private_key_pem=private_key_pem, public_key_base64=public_key_base64)

    @classmethod
    def from_private_key_pem(cls, private_key_pem: str) -> "LukuSigner":
        return cls(
            private_key_pem=private_key_pem,
            public_key_base64=public_key_base64_from_private_key_pem(private_key_pem),
        )


@dataclass(slots=True)
class LukuManifest:
    type: str
    version: str
    created_at_utc: int
    description: str
    blocks_hash: str
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_json(cls, value: dict[str, Any]) -> "LukuManifest":
        extra = dict(value)
        for key in ["type", "version", "created_at_utc", "description", "blocks_hash"]:
            extra.pop(key, None)
        return cls(
            type=str(value.get("type", "")),
            version=str(value.get("version", "")),
            created_at_utc=_uint64(value.get("created_at_utc")) or 0,
            description=str(value.get("description", "")),
            blocks_hash=str(value.get("blocks_hash", "")),
            extra=extra,
        )

    def json_object(self) -> dict[str, Any]:
        data = dict(self.extra)
        data.update(
            {
                "type": self.type,
                "version": self.version,
                "created_at_utc": self.created_at_utc,
                "description": self.description,
                "blocks_hash": self.blocks_hash,
            }
        )
        return data


@dataclass(slots=True)
class LukuDeviceIdentity:
    device_id: str
    public_key: str
    vendor: str | None = None

    @classmethod
    def from_json(cls, value: dict[str, Any]) -> "LukuDeviceIdentity":
        vendor_val = value.get("vendor")
        return cls(
            device_id=str(value.get("device_id", "")),
            public_key=str(value.get("public_key", "")),
            vendor=str(vendor_val) if vendor_val else None,
        )

    def json_object(self) -> dict[str, Any]:
        obj = {"device_id": self.device_id, "public_key": self.public_key}
        if self.vendor:
            obj["vendor"] = self.vendor
        return obj


@dataclass(slots=True)
class LukuBlock:
    block_id: int
    timestamp_utc: int
    previous_block_hash: str | None
    device: LukuDeviceIdentity
    batch: list[dict[str, Any]]
    batch_hash: str = ""
    block_canonical_string: str = ""
    block_hash: str = ""
    attestation_dac_der: str | None = None
    attestation_manufacturer_der: str | None = None
    attestation_intermediate_der: str | None = None
    attestation_root_fingerprint: str | None = None
    heartbeat_slac_der: str | None = None
    heartbeat_der: str | None = None
    heartbeat_intermediate_der: str | None = None
    heartbeat_root_fingerprint: str | None = None
    attestation_dac_signature: str | None = None
    heartbeat_signature: str | None = None

    @classmethod
    def from_json(cls, value: dict[str, Any]) -> "LukuBlock":
        return cls(
            block_id=_uint64(value.get("block_id")) or 0,
            timestamp_utc=_uint64(value.get("timestamp_utc")) or 0,
            previous_block_hash=value.get("previous_block_hash"),
            device=LukuDeviceIdentity.from_json(value.get("device") or {}),
            batch=copy.deepcopy(value.get("batch") or []),
            batch_hash=str(value.get("batch_hash", "")),
            block_canonical_string=str(value.get("block_canonical_string", "")),
            block_hash=str(value.get("block_hash", "")),
            attestation_dac_der=value.get("attestation_dac_der"),
            attestation_manufacturer_der=value.get("attestation_manufacturer_der"),
            attestation_intermediate_der=value.get("attestation_intermediate_der"),
            attestation_root_fingerprint=value.get("attestation_root_fingerprint"),
            heartbeat_slac_der=value.get("heartbeat_slac_der"),
            heartbeat_der=value.get("heartbeat_der"),
            heartbeat_intermediate_der=value.get("heartbeat_intermediate_der"),
            heartbeat_root_fingerprint=value.get("heartbeat_root_fingerprint"),
            attestation_dac_signature=value.get("attestation_dac_signature"),
            heartbeat_signature=value.get("heartbeat_signature"),
        )

    def json_object(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "block_id": self.block_id,
            "timestamp_utc": self.timestamp_utc,
            "device": self.device.json_object(),
            "batch": self.batch,
            "batch_hash": self.batch_hash,
            "block_canonical_string": self.block_canonical_string,
            "block_hash": self.block_hash,
        }
        if self.previous_block_hash is not None:
            data["previous_block_hash"] = self.previous_block_hash
        if self.attestation_dac_der is not None:
            data["attestation_dac_der"] = self.attestation_dac_der
        if self.attestation_manufacturer_der is not None:
            data["attestation_manufacturer_der"] = self.attestation_manufacturer_der
        if self.attestation_intermediate_der is not None:
            data["attestation_intermediate_der"] = self.attestation_intermediate_der
        if self.attestation_root_fingerprint is not None:
            data["attestation_root_fingerprint"] = self.attestation_root_fingerprint
        if self.heartbeat_slac_der is not None:
            data["heartbeat_slac_der"] = self.heartbeat_slac_der
        if self.heartbeat_der is not None:
            data["heartbeat_der"] = self.heartbeat_der
        if self.heartbeat_intermediate_der is not None:
            data["heartbeat_intermediate_der"] = self.heartbeat_intermediate_der
        if self.heartbeat_root_fingerprint:
            data["heartbeat_root_fingerprint"] = self.heartbeat_root_fingerprint
        if self.attestation_dac_signature:
            data["attestation_dac_signature"] = self.attestation_dac_signature
        if self.heartbeat_signature:
            data["heartbeat_signature"] = self.heartbeat_signature
        return data



class LukuArchive:
    def __init__(
        self,
        manifest: LukuManifest,
        manifest_sig: str,
        blocks: list[LukuBlock],
        attachments: dict[str, bytes],
        manifest_raw: str,
        blocks_raw: str,
        seals_raw: str | None = None,
    ) -> None:
        self.manifest = manifest
        self.manifest_sig = manifest_sig
        self.blocks = blocks
        self.attachments = attachments
        self._manifest_raw = manifest_raw
        self._blocks_raw = blocks_raw
        self.seals_raw = seals_raw

    def add_attachment(self, content: bytes) -> str:
        checksum = _sha256_hex(content)
        self.attachments[checksum] = content
        return checksum

    def save_to_bytes(self) -> bytes:
        if self.seals_raw is None or any(level == "critical" for _, _, level in archive_seals.verify(
                self.seals_raw, self._manifest_raw.encode("utf-8"))):
            raise ValueError("seals.json does not contain a valid archive self seal")
        current_blocks_raw = self._serialized_blocks()
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(
                zipfile.ZipInfo("mimetype"),
                LUKU_MIMETYPE.encode("utf-8"),
                compress_type=zipfile.ZIP_STORED,
            )
            archive.writestr("blocks.jsonl", current_blocks_raw.encode("utf-8"), compress_type=zipfile.ZIP_DEFLATED)
            archive.writestr("manifest.json", self._manifest_raw.encode("utf-8"), compress_type=zipfile.ZIP_DEFLATED)
            archive.writestr("manifest.sig", self.manifest_sig.encode("utf-8"), compress_type=zipfile.ZIP_DEFLATED)
            archive.writestr("seals.json", self.seals_raw.encode("utf-8"), compress_type=zipfile.ZIP_DEFLATED)
            for checksum, content in self.attachments.items():
                dir1 = checksum[:2] or "00"
                dir2 = checksum[2:4] or "00"
                archive.writestr(f"attachments/{dir1}/{dir2}/{checksum}", content, compress_type=zipfile.ZIP_DEFLATED)
        return buffer.getvalue()

    def append(
        self,
        records: list[dict[str, Any]],
        device: LukuDeviceIdentity,
        signer: LukuSigner,
    ) -> None:
        block = LukuFile.build_block_from_records(
            block_id=len(self.blocks),
            timestamp_utc=int(time.time()),
            previous_block_hash=self.blocks[-1].block_hash if self.blocks else None,
            default_device=device,
            batch=records,
            common_certs=None,
        )
        self.blocks.append(block)
        self._refresh_manifest_signature(signer)

    def append_verification_record(
        self,
        record: dict[str, Any],
        device: LukuDeviceIdentity,
        signer: LukuSigner,
        response_bytes: bytes | None = None,
    ) -> None:
        """Append a verification record after export and refresh archive commitments.

        response_bytes, when supplied, must be the exact original provider bytes.
        """
        if record.get("type") != "verification":
            raise ValueError("record.type must be 'verification'")
        response = record.get("response")
        if not isinstance(response, dict):
            raise ValueError("verification record response must be an object")
        checksum = response.get("checksum")
        size_bytes = response.get("size_bytes")
        if not isinstance(checksum, str) or len(checksum) != 64 or any(c not in "0123456789abcdef" for c in checksum):
            raise ValueError("verification response.checksum must be lowercase SHA-256 hex")
        if not isinstance(size_bytes, int) or isinstance(size_bytes, bool) or size_bytes < 0:
            raise ValueError("verification response.size_bytes must be a nonnegative integer")
        if response_bytes is None:
            if "data" in response:
                raise ValueError("response.data requires disclosed original response bytes")
        else:
            if _sha256_hex(response_bytes) != checksum or len(response_bytes) != size_bytes:
                raise ValueError("exact response bytes do not match response.checksum/size_bytes")
            self.attachments[checksum] = response_bytes
            response["attachment_path"] = f"attachments/{checksum[:2]}/{checksum[2:4]}/{checksum}"
        self.append([record], device, signer)

    def merge(self, other: "LukuArchive", signer: LukuSigner) -> None:
        for incoming in other.blocks:
            normalized = copy.deepcopy(incoming)
            normalized.block_id = len(self.blocks)
            normalized.previous_block_hash = self.blocks[-1].block_hash if self.blocks else None
            fields = _recompute_block_fields(normalized)
            normalized.batch_hash = fields["batch_hash"]
            normalized.block_canonical_string = fields["block_canonical_string"]
            normalized.block_hash = fields["block_hash"]
            self.blocks.append(normalized)
        self.attachments.update(other.attachments)
        self._refresh_manifest_signature(signer)

    def verify_file(self, options: LukuVerifyOptions | None = None) -> list[VerificationIssue]:
        return self.verify(options)

    def verify(self, options: LukuVerifyOptions | None = None) -> list[VerificationIssue]:
        return self.verify_with_seal_report(options)[0]

    def verify_with_seal_report(
        self, options: LukuVerifyOptions | None = None
    ) -> tuple[list[VerificationIssue], archive_seals.ArchiveSealReport]:
        options = options or LukuVerifyOptions()
        issues: list[VerificationIssue] = []
        block_dac_ok: list[bool] = [False] * len(self.blocks)
        block_dac_failed: list[bool] = [False] * len(self.blocks)
        block_algs: list[str | None] = [None] * len(self.blocks)

        exporter_public_key = self.manifest.extra.get("exporter_public_key")
        exporter_alg = self.manifest.extra.get("exporter_alg")
        exporter_entry = signature_algorithm(exporter_alg)
        exporter_alg_unsupported = True
        if exporter_alg is not None and exporter_entry is None:
            issues.append(_issue("RECORD_ALG_UNSUPPORTED", f"manifest.json exporter_alg {exporter_alg!r} is not in the signature algorithm registry; manifest.sig cannot be verified.", Criticality.CRITICAL))
        elif exporter_public_key and exporter_entry is None:
            issues.append(_issue("RECORD_ALG_UNSUPPORTED", "manifest.json publishes exporter_public_key without exporter_alg; manifest.sig cannot be verified.", Criticality.CRITICAL))
        elif exporter_public_key and decode_public_key(exporter_entry, exporter_public_key) is None:
            issues.append(_issue("RECORD_ALG_UNSUPPORTED", f"manifest.json exporter_public_key is not a raw {exporter_entry.public_key_bytes}-byte {exporter_entry.name} key; manifest.sig cannot be verified.", Criticality.CRITICAL))
        else:
            exporter_alg_unsupported = False
        if not self.manifest_sig.strip():
            issues.append(_issue("MANIFEST_SIGNATURE_MISSING", "The manifest.sig file is empty or missing.", Criticality.CRITICAL))
        elif not exporter_public_key:
            issues.append(_issue("EXPORTER_KEY_MISSING", "Archive does not publish an exporter_public_key; manifest/block signatures cannot be checked offline.", Criticality.WARNING))
        elif exporter_alg_unsupported:
            pass
        elif not verify_detached_signature(str(exporter_public_key), self._manifest_raw.encode("utf-8"), self.manifest_sig, exporter_entry.name):
            issues.append(_issue("MANIFEST_SIGNATURE_INVALID", "The manifest signature does not verify against the exporter key.", Criticality.CRITICAL))

        if _sha256_hex(self._blocks_raw.encode("utf-8")) != self.manifest.blocks_hash:
            issues.append(_issue("BLOCKS_HASH_MISMATCH", "The blocks.jsonl file hash does not match the manifest.", Criticality.CRITICAL))
        if self.manifest.version not in SUPPORTED_ARCHIVE_VERSIONS:
            issues.append(_issue("MANIFEST_VERSION_UNSUPPORTED", f"Archive manifest version {self.manifest.version} is not supported.", Criticality.CRITICAL))

        previous_block_hash: str | None = None
        for index, block in enumerate(self.blocks):
            if block.block_id != index:
                issues.append(_issue("BLOCK_ID_MISMATCH", f"Block {index} has incorrect block_id {block.block_id}.", Criticality.CRITICAL))
            if block.previous_block_hash != previous_block_hash:
                issues.append(_issue("BLOCK_CHAIN_BROKEN", f"Block {index} previous hash link is broken.", Criticality.CRITICAL))
            fields = _recompute_block_fields(block)
            if block.batch_hash != fields["batch_hash"]:
                issues.append(_issue("BLOCK_BATCH_HASH_INVALID", f"Block {index} batch_hash does not match ordered record signatures.", Criticality.CRITICAL))
            if block.block_canonical_string != fields["block_canonical_string"]:
                issues.append(_issue("BLOCK_CANONICAL_MISMATCH", f"Block {index} canonical string does not match recomputed content.", Criticality.CRITICAL))
            if not block.block_hash:
                issues.append(_issue("BLOCK_HASH_MISSING", f"Block {index} is missing block_hash.", Criticality.CRITICAL))
            elif block.block_hash != fields["block_hash"]:
                issues.append(_issue("BLOCK_HASH_INVALID", f"Block {index} block_hash does not match canonical content.", Criticality.CRITICAL))
            previous_block_hash = block.block_hash

        record_ids: set[str] = set()
        for block in self.blocks:
            for record in block.batch:
                for key in ["id"]:
                    value = record.get(key)
                    if isinstance(value, str) and value:
                        record_ids.add(value)

        last_counters: dict[str, int] = {}
        last_times: dict[str, int] = {}
        last_continuity_times: dict[str, dict[str, int]] = {}
        seen_devices: set[str] = set()
        policy = options.policy or _manifest_policy(self.manifest.json_object())
        continuity_types = {"environment"}

        for index, block in enumerate(self.blocks):
            # Signature Digest Link of the last native record per device (None when undecodable).
            last_links: dict[str, str | None] = {}
            if block.attestation_dac_signature or block.heartbeat_signature:
                issues.append(_issue("RECORD_ALG_UNSUPPORTED", f"Block {index} carries a legacy detached attestation_dac_signature/heartbeat_signature; records bind their identity in the record signature.", Criticality.CRITICAL))
            block_dac_chain = "".join(
                entry
                for entry in [
                    pem_from_der_string(block.attestation_dac_der),
                    pem_from_der_string(block.attestation_manufacturer_der),
                    pem_from_der_string(block.attestation_intermediate_der),
                ]
                if entry
            )

            for record in block.batch:
                record_type = str(record.get("type", "unknown"))
                is_aux = record_type in {"attachment", "location", "custody"}
                is_verification = record_type == "verification"
                skips_device_signature = is_verification and not bool(record.get("collector_attestation"))
                is_non_chain_advancing = is_aux or is_verification
                is_compat_attachment = bool(record.get("_compat_nested_attachment"))
                payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
                device_id = str(record.get("device_id") or block.device.device_id)
                public_key = str(record.get("public_key") or block.device.public_key)
                vendor_val = record.get("vendor")
                vendor = str(vendor_val) if vendor_val else block.device.vendor

                if not vendor:
                    issues.append(_issue("DEVICE_VENDOR_MISSING", f"Device vendor is missing for device {device_id} at block {index}.", Criticality.CRITICAL))
                signature = str(record.get("signature", ""))
                previous_signature = str(record.get("previous_signature", ""))
                canonical_string = str(record.get("canonical_string", ""))
                timestamp = _uint64(payload.get("timestamp_utc")) or _uint64(record.get("timestamp_utc"))
                counter = _uint64(payload.get("ctr"))
                genesis_hash = str(payload.get("genesis_hash", ""))

                is_first_for_device = False
                if not is_non_chain_advancing and device_id not in seen_devices:
                    seen_devices.add(device_id)
                    is_first_for_device = True
                    if counter == 0 and genesis_hash and previous_signature != genesis_hash:
                        issues.append(_issue("GENESIS_HASH_MISMATCH", f"Genesis record (ctr=0) for device {device_id} has previous_signature that does not match genesis_hash.", Criticality.CRITICAL))

                if not is_non_chain_advancing:
                    genesis_issue = _genesis_record_issue(previous_signature, genesis_hash, public_key, device_id, is_first_for_device)
                    if genesis_issue:
                        issues.append(genesis_issue)

                if not is_non_chain_advancing:
                    if device_id in last_links and previous_signature != last_links[device_id]:
                        issues.append(_issue("RECORD_CHAIN_BROKEN", f"Record chain broken for device {device_id} at record type {record_type}: previous_signature is not the SHA-256 digest link of the preceding record's signature.", Criticality.CRITICAL))
                    if device_id in last_counters and counter is not None and counter <= last_counters[device_id]:
                        issues.append(_issue("COUNTER_REGRESSION", f"Counter regression detected for device {device_id} ({last_counters[device_id]} -> {counter}).", Criticality.CRITICAL))
                    if device_id in last_times and timestamp is not None and timestamp < last_times[device_id]:
                        issues.append(_issue("TIME_REGRESSION", f"Time travel detected for device {device_id} ({last_times[device_id]} -> {timestamp}).", Criticality.CRITICAL))

                if options.require_continuity and record_type in continuity_types and policy and policy.native_continuity_gap_seconds is not None:
                    device_continuity = last_continuity_times.setdefault(device_id, {})
                    last_env_time = device_continuity.get(record_type)
                    if last_env_time is not None and timestamp is not None:
                        gap = timestamp - last_env_time
                        if gap > policy.native_continuity_gap_seconds:
                            issues.append(_issue("CONTINUITY_GAP_EXCEEDED", f"Continuity gap of {gap}s exceeded for device {device_id} type {record_type} (threshold {policy.native_continuity_gap_seconds}s).", Criticality.CRITICAL))
                    if timestamp is not None:
                        device_continuity[record_type] = timestamp

                identity = record.get("identity") if isinstance(record.get("identity"), dict) else {}
                alg_issues: list[VerificationIssue] = []
                if not is_verification:
                    if signature or not is_compat_attachment:
                        alg_issues = _record_alg_issues(record, identity, record_type, public_key, f" on device {device_id}")
                        issues.extend(alg_issues)

                    attestation_chain = block_dac_chain
                    if identity.get("dac_der"):
                        attestation_chain = "".join(
                            entry
                            for entry in [
                                pem_from_der_string(identity.get("dac_der")),
                                pem_from_der_string(identity.get("attestation_manufacturer_der")),
                                pem_from_der_string(identity.get("attestation_intermediate_der")),
                            ]
                            if entry
                        )
                    heartbeat_chain = "".join(
                        entry
                        for entry in [
                            pem_from_der_string(str(identity.get("slac_der") or block.heartbeat_slac_der or "")),
                            pem_from_der_string(str(identity.get("heartbeat_der") or block.heartbeat_der or "")),
                            pem_from_der_string(str(identity.get("heartbeat_intermediate_der") or block.heartbeat_intermediate_der or "")),
                        ]
                        if entry
                    )
                    if block_algs[index] is None and isinstance(record.get("alg"), str):
                        block_algs[index] = record["alg"]
                    id_issues = _device_identity_issues(
                        device_id=device_id,
                        public_key=public_key,
                        alg=record.get("alg"),
                        vendor=vendor,
                        identity=identity,
                        attestation_chain=attestation_chain,
                        heartbeat_chain=heartbeat_chain,
                        timestamp=timestamp,
                        requires_attestation=not is_aux,
                        heartbeat_created=None,
                        options=options,
                    )
                    if not options.allow_untrusted_roots:
                        had_dac_err = any(
                            i.code in ("ATTESTATION_FAILED", "ATTESTATION_CHAIN_MISSING", "RECORD_ALG_UNSUPPORTED")
                            for i in id_issues
                        )
                        if had_dac_err:
                            block_dac_failed[index] = True
                        elif not is_aux or identity.get("dac_serial"):
                            block_dac_ok[index] = True
                    issues.extend(id_issues)

                if skips_device_signature:
                    pass
                elif not canonical_string:
                    issues.append(_issue("RECORD_CANONICAL_MISSING", f"Record type {record_type} on device {device_id} does not include a canonical_string.", Criticality.WARNING if is_compat_attachment else Criticality.CRITICAL))
                elif not signature:
                    issues.append(_issue("RECORD_SIGNATURE_MISSING", f"Record type {record_type} on device {device_id} is missing a signature.", Criticality.WARNING if is_compat_attachment else Criticality.CRITICAL))
                else:
                    verify_target = canonical_string
                    if not is_compat_attachment:
                        # Never trust the stored field ordering: independently
                        # rebuild the canonical string from the record's own
                        # structured fields (content fields re-sorted
                        # alphabetically at runtime, per LUKU.md's Field Order
                        # rule) and require it to match what was actually
                        # signed, rather than assuming canonical_string is
                        # already correctly ordered.
                        firmware_issue = _firmware_missing_issue(record, record_type, f" on device {device_id}")
                        if firmware_issue:
                            issues.append(firmware_issue)
                        recomputed_canonical = _recompute_record_canonical_string(record, record_type, device_id, public_key)
                        if recomputed_canonical is None:
                            issues.append(_issue(
                                "RECORD_SCHEMA_UNRECOGNIZED",
                                f"Record type {record_type} on device {device_id} has an unrecognized type/profile; its canonical_string could not be independently reconstructed and checked against its own payload.",
                                Criticality.CRITICAL,
                            ))
                        elif recomputed_canonical != canonical_string:
                            issues.append(_issue(
                                "RECORD_CANONICAL_MISMATCH",
                                f"Record type {record_type} on device {device_id} has a stored canonical_string that does not match the value independently recomputed from its own payload fields under the alphabetical Field Order rule.",
                                Criticality.CRITICAL,
                            ))
                        else:
                            verify_target = recomputed_canonical
                    # A record whose alg, key or signature does not match the registry is rejected
                    # (RECORD_ALG_UNSUPPORTED above); there is no fallback verification path.
                    if not alg_issues and not verify_detached_signature(public_key, verify_target.encode("utf-8"), signature, record.get("alg")):
                        issues.append(_issue("RECORD_SIGNATURE_INVALID", f"Invalid signature for record type {record_type} on device {device_id}.", Criticality.CRITICAL))

                if not is_non_chain_advancing and signature:
                    last_links[device_id] = signature_digest_link(signature)
                if not is_non_chain_advancing and counter is not None:
                    last_counters[device_id] = counter
                if not is_non_chain_advancing and timestamp is not None:
                    last_times[device_id] = timestamp

                parent_record_id = record.get("parent_id") or record.get("parent_record_id")
                if is_non_chain_advancing and isinstance(parent_record_id, str) and parent_record_id and parent_record_id not in record_ids:
                    issues.append(_issue("PARENT_RECORD_MISSING", f"Record type {record_type} references missing parent {parent_record_id}.", Criticality.CRITICAL))

                if record_type == "attachment":
                    checksum = record.get("checksum")
                    if isinstance(checksum, str) and checksum:
                        content = self.attachments.get(checksum)
                        if content is None:
                            issues.append(_issue("ATTACHMENT_MISSING", f"Attachment with hash {checksum} is missing from archive.", Criticality.CRITICAL))
                        elif _sha256_hex(content) != checksum:
                            issues.append(_issue("ATTACHMENT_CORRUPT", f"Attachment with hash {checksum} is corrupt (actual hash {_sha256_hex(content)}).", Criticality.CRITICAL))

                external_identity = record.get("external_identity") if isinstance(record.get("external_identity"), dict) else {}
                if external_identity and not is_aux and not is_verification:
                    issues.append(_issue("EXTERNAL_IDENTITY_UNSUPPORTED_RECORD_TYPE", f"Record type {record_type} must not carry external_identity.", Criticality.CRITICAL))

                if is_aux:
                    expected_payload = _expected_external_identity_payload(record, record_type)
                    endorser_id = external_identity.get("endorser_id")
                    root_fingerprint = external_identity.get("root_fingerprint")
                    cert_chain_der = external_identity.get("cert_chain_der")
                    external_signature = external_identity.get("signature")
                    if (
                        expected_payload is not None
                        and isinstance(endorser_id, str)
                        and endorser_id
                        and isinstance(root_fingerprint, str)
                        and root_fingerprint
                        and isinstance(cert_chain_der, list)
                        and cert_chain_der
                        and all(isinstance(item, str) and item for item in cert_chain_der)
                        and isinstance(external_signature, str)
                        and external_signature
                    ):
                        result = verify_external_identity(
                            ExternalIdentityInputs(
                                endorser_id=endorser_id,
                                root_fingerprint=root_fingerprint,
                                cert_chain_der=cert_chain_der,
                                signature=external_signature,
                                expected_payload=expected_payload,
                                trusted_fingerprints=options.trusted_external_fingerprints,
                            ),
                            revocation_manager=options.revocation_manager
                        )
                        if not result.ok:
                            issues.append(_issue("EXTERNAL_IDENTITY_VERIFICATION_FAILED", f"External identity verification failed: {result.reason}", Criticality.CRITICAL))

                if is_verification:
                    verification_result, verification_issues = _evaluate_verification_record(
                        record, self.attachments, device_id, public_key, options.trusted_external_fingerprints,
                        options.revocation_manager,
                    )
                    issues.extend(verification_issues)

        if options.policy is not None:
            actual_policy = _manifest_policy(self.manifest.extra)
            if actual_policy is None:
                issues.append(_issue("POLICY_MISSING", f"Archive does not declare the expected continuity policy '{options.policy.name}'.", Criticality.WARNING))
            else:
                if options.policy.name.strip() and actual_policy.name.strip() and actual_policy.name != options.policy.name:
                    issues.append(_issue("POLICY_NAME_MISMATCH", f"Archive policy name '{actual_policy.name}' does not match expected policy '{options.policy.name}'.", Criticality.WARNING))
                if actual_policy.native_continuity_gap_seconds != options.policy.native_continuity_gap_seconds:
                    issues.append(_issue("POLICY_THRESHOLD_MISMATCH", f"Archive continuity threshold {actual_policy.native_continuity_gap_seconds} does not match expected threshold {options.policy.native_continuity_gap_seconds}.", Criticality.WARNING))

            threshold = options.policy.native_continuity_gap_seconds
            if threshold is not None:
                for block_index, block in enumerate(self.blocks):
                    last_native_timestamp: int | None = None
                    for record in block.batch:
                        record_type = str(record.get("type", "unknown"))
                        if _is_aux_record_type(record_type):
                            continue
                        timestamp = _record_timestamp(record)
                        if timestamp is None:
                            continue
                        if last_native_timestamp is not None and timestamp > last_native_timestamp and (timestamp - last_native_timestamp) > threshold:
                            issues.append(_issue("POLICY_NATIVE_TIME_GAP_UNSPLIT", f"Native time gap of {timestamp - last_native_timestamp} seconds exceeds expected policy threshold {threshold} within block {block_index}.", Criticality.WARNING))
                        last_native_timestamp = timestamp

        verified_blocks = [
            archive_seals.VerifiedBlockIdentity(
                device_id=b.device.device_id,
                public_key=b.device.public_key,
                alg=block_algs[idx],
                dac_verified=(not options.allow_untrusted_roots and block_dac_ok[idx] and not block_dac_failed[idx]),
            )
            for idx, b in enumerate(self.blocks)
        ]
        seal_report, raw_seal_issues = archive_seals.verify_with_context(
            self.seals_raw,
            self._manifest_raw.encode("utf-8"),
            verified_blocks,
            options,
        )
        seal_issues = [_issue(code, message, Criticality(criticality)) for code, message, criticality in raw_seal_issues]
        return seal_issues + issues, seal_report

    def _refresh_manifest_signature(self, signer: LukuSigner) -> None:
        timestamp = int(time.time())
        self._blocks_raw = self._serialized_blocks()
        self.manifest.blocks_hash = _sha256_hex(self._blocks_raw.encode("utf-8"))
        self.manifest.created_at_utc = timestamp
        _apply_exporter_key(self.manifest.extra, signer)
        self._manifest_raw = _serialize_json(self.manifest.json_object(), pretty=True)
        self.manifest_sig = sign_detached(signer.private_key_pem, self._manifest_raw.encode("utf-8"))
        self.seals_raw = archive_seals.create(self._manifest_raw.encode("utf-8"), timestamp)

    def _serialized_blocks(self) -> str:
        return "".join(f"{_serialize_json(block.json_object(), pretty=False)}\n" for block in self.blocks)


class LukuFile:
    @staticmethod
    def verify_file(data: bytes, options: LukuVerifyOptions | None = None) -> list[VerificationIssue]:
        return LukuFile.open_bytes(data).verify(options)

    @staticmethod
    def verify_envelope(envelope: dict[str, Any], options: LukuVerifyOptions | None = None) -> list[VerificationIssue]:
        options = options or LukuVerifyOptions()
        issues: list[VerificationIssue] = []

        record_type = str(envelope.get("type", "unknown"))
        if record_type == "verification":
            _, verification_issues = _evaluate_verification_record(
                envelope,
                options.attachments or {},
                str(envelope.get("device_id", "")),
                str(envelope.get("public_key", "")),
                options.trusted_external_fingerprints,
                options.revocation_manager,
            )
            return verification_issues
        is_aux = _is_aux_record_type(record_type)
        payload = envelope.get("payload") if isinstance(envelope.get("payload"), dict) else {}
        
        device = envelope.get("device") if isinstance(envelope.get("device"), dict) else {}
        device_id = str(envelope.get("device_id") or device.get("device_id") or "")
        public_key = str(envelope.get("public_key") or device.get("public_key") or "")
        vendor_val = envelope.get("vendor") or device.get("vendor")
        vendor = str(vendor_val) if vendor_val else None

        if not vendor:
            issues.append(_issue("DEVICE_VENDOR_MISSING", f"Device vendor is missing for device {device_id}.", Criticality.CRITICAL))
        signature = str(envelope.get("signature", ""))
        canonical_string = str(envelope.get("canonical_string", ""))
        timestamp = _uint64(payload.get("timestamp_utc")) or _uint64(envelope.get("timestamp_utc"))
        counter = _record_counter(envelope)
        genesis_hash = str(payload.get("genesis_hash", ""))
        previous_signature = str(envelope.get("previous_signature", ""))

        if not device_id or not public_key:
            issues.append(_issue("DEVICE_IDENTITY_MISSING", "Envelope is missing device_id or public_key.", Criticality.CRITICAL))

        if not is_aux and counter == 0 and genesis_hash and previous_signature and previous_signature != genesis_hash:
            issues.append(_issue("GENESIS_HASH_MISMATCH", f"Genesis record (ctr=0) for device {device_id or 'unknown'} has previous_signature that does not match genesis_hash.", Criticality.CRITICAL))

        identity = envelope.get("identity") if isinstance(envelope.get("identity"), dict) else {}

        if not is_aux:
            genesis_issue = _genesis_record_issue(previous_signature, genesis_hash, public_key, device_id or "unknown", True)
            if genesis_issue:
                issues.append(genesis_issue)

        alg_issues = _record_alg_issues(envelope, identity, record_type, public_key, "")
        issues.extend(alg_issues)

        dac = str(envelope.get("attestation_dac_der") or identity.get("dac_der") or identity.get("attestation_dac_der") or "")
        man = str(envelope.get("attestation_manufacturer_der") or identity.get("attestation_manufacturer_der") or "")
        int_cert = str(envelope.get("attestation_intermediate_der") or identity.get("attestation_intermediate_der") or "")
        attestation_chain = ""
        if dac:
            attestation_chain = "".join(
                entry
                for entry in [
                    pem_from_der_string(dac),
                    pem_from_der_string(man),
                    pem_from_der_string(int_cert),
                ]
                if entry
            )

        slac = str(envelope.get("heartbeat_slac_der") or identity.get("hb_slac_der") or identity.get("heartbeat_slac_der") or "")
        hb_man = str(envelope.get("heartbeat_der") or identity.get("hb_der") or identity.get("heartbeat_der") or "")
        hb_int = str(envelope.get("heartbeat_intermediate_der") or identity.get("hb_intermediate_der") or identity.get("heartbeat_intermediate_der") or "")
        slac_chain = ""
        if slac:
            slac_chain = "".join(
                entry
                for entry in [
                    pem_from_der_string(slac),
                    pem_from_der_string(hb_man),
                    pem_from_der_string(hb_int),
                ]
                if entry
            )

        # A record envelope carries the trust material to verify its one record, so
        # every envelope type requires DAC attestation (dotluku "Record Envelope Projection").
        issues.extend(_device_identity_issues(
            device_id=device_id or "unknown",
            public_key=public_key,
            alg=envelope.get("alg"),
            vendor=vendor,
            identity=identity,
            attestation_chain=attestation_chain,
            heartbeat_chain=slac_chain,
            timestamp=timestamp,
            requires_attestation=True,
            heartbeat_created=None if options.skip_certificate_temporal_checks else timestamp,
            options=options,
        ))

        if not canonical_string:
            issues.append(_issue("RECORD_CANONICAL_MISSING", f"Record type {record_type} does not include a canonical_string.", Criticality.CRITICAL))
        elif not signature:
            issues.append(_issue("RECORD_SIGNATURE_MISSING", f"Record type {record_type} is missing a signature.", Criticality.CRITICAL))
        else:
            verify_target = canonical_string
            # Never trust the stored field ordering: independently rebuild
            # the canonical string from the envelope's own structured
            # fields (content fields re-sorted alphabetically at runtime)
            # and require it to match what was actually signed.
            firmware_issue = _firmware_missing_issue(envelope, record_type, "")
            if firmware_issue:
                issues.append(firmware_issue)
            recomputed_canonical = _recompute_record_canonical_string(envelope, record_type, device_id, public_key)
            if recomputed_canonical is None:
                issues.append(_issue(
                    "RECORD_SCHEMA_UNRECOGNIZED",
                    f"Record type {record_type} has an unrecognized type/profile; its canonical_string could not be independently reconstructed and checked against its own payload.",
                    Criticality.CRITICAL,
                ))
            elif recomputed_canonical != canonical_string:
                issues.append(_issue(
                    "RECORD_CANONICAL_MISMATCH",
                    f"Record type {record_type} has a stored canonical_string that does not match the value independently recomputed from its own payload fields under the alphabetical Field Order rule.",
                    Criticality.CRITICAL,
                ))
            else:
                verify_target = recomputed_canonical
            if public_key and not alg_issues and not verify_detached_signature(public_key, verify_target.encode("utf-8"), signature, envelope.get("alg")):
                issues.append(_issue("RECORD_SIGNATURE_INVALID", f"Invalid signature for record type {record_type}.", Criticality.CRITICAL))

        if record_type == "attachment":
            checksum = envelope.get("checksum")
            if isinstance(checksum, str) and checksum and options.attachments:
                content = options.attachments.get(checksum)
                if content is None:
                    issues.append(_issue("ATTACHMENT_MISSING", f"Attachment with hash {checksum} is missing from provided attachments.", Criticality.CRITICAL))
                elif _sha256_hex(content) != checksum:
                    issues.append(_issue("ATTACHMENT_CORRUPT", f"Attachment with hash {checksum} is corrupt (actual hash {_sha256_hex(content)}).", Criticality.CRITICAL))

        external_identity = envelope.get("external_identity") if isinstance(envelope.get("external_identity"), dict) else {}
        if external_identity and is_aux:
            expected_payload = _expected_external_identity_payload(envelope, record_type)
            endorser_id = external_identity.get("endorser_id")
            root_fingerprint = external_identity.get("root_fingerprint")
            cert_chain_der = external_identity.get("cert_chain_der")
            external_signature = external_identity.get("signature")
            if (
                expected_payload is not None
                and isinstance(endorser_id, str)
                and endorser_id
                and isinstance(root_fingerprint, str)
                and root_fingerprint
                and isinstance(cert_chain_der, list)
                and cert_chain_der
                and all(isinstance(item, str) and item for item in cert_chain_der)
                and isinstance(external_signature, str)
                and external_signature
            ):
                result = verify_external_identity(
                    ExternalIdentityInputs(
                        endorser_id=endorser_id,
                        root_fingerprint=root_fingerprint,
                        cert_chain_der=cert_chain_der,
                        signature=external_signature,
                        expected_payload=expected_payload,
                        trusted_fingerprints=options.trusted_external_fingerprints,
                    )
                )
                if not result.ok:
                    issues.append(_issue("EXTERNAL_IDENTITY_VERIFICATION_FAILED", f"External identity verification failed: {result.reason}", Criticality.CRITICAL))

        return issues

    @staticmethod
    def open(path: str | Path) -> LukuArchive:
        return LukuFile.open_bytes(Path(path).read_bytes())

    @staticmethod
    def open_bytes(data: bytes) -> LukuArchive:
        if data.startswith(b"%PDF-"):
            try:
                from pypdf import PdfReader
                reader = PdfReader(io.BytesIO(data))
                
                # Check for evidence.luku in attachments
                attachments = reader.attachments
                if "evidence.luku" in attachments:
                    data = attachments["evidence.luku"][0]
                else:
                    # Alternative: search embedded files via names dictionary
                    catalog = reader.trailer.get("/Root", {})
                    names = catalog.get("/Names", {})
                    embedded_files = names.get("/EmbeddedFiles", {})
                    
                    def find_in_tree(node):
                        if "/Names" in node:
                            names_list = node["/Names"]
                            for i in range(0, len(names_list), 2):
                                if names_list[i] == "evidence.luku":
                                    file_spec = names_list[i+1].get_object()
                                    ef = file_spec.get("/EF", {})
                                    f = ef.get("/F", {}).get_object()
                                    return f.get_data()
                        elif "/Kids" in node:
                            for kid in node["/Kids"]:
                                result = find_in_tree(kid.get_object())
                                if result:
                                    return result
                        return None
                    
                    extracted = find_in_tree(embedded_files)
                    if extracted:
                        data = extracted
                    else:
                        raise ValueError("PDF does not contain an embedded 'evidence.luku' file")
            except Exception as exc:
                if isinstance(exc, ValueError):
                    raise
                # Fallback to direct ZIP parsing if PDF parsing fails
                pass

        try:
            archive = zipfile.ZipFile(io.BytesIO(data), "r")
        except Exception as exc:
            raise ValueError(f"Failed to open .luku archive: {exc}") from exc

        seen_names: set[str] = set()
        for info in archive.infolist():
            name = info.filename
            if not _is_safe_zip_entry_name(name):
                raise ValueError(f"Archive contains unsafe ZIP entry path: {name}")
            if name in seen_names:
                raise ValueError(f"Archive contains duplicate ZIP entry: {name}")
            seen_names.add(name)

        try:
            mimetype = archive.read("mimetype").decode("utf-8").strip()
        except KeyError as exc:
            raise ValueError("mimetype file missing") from exc
        if mimetype != LUKU_MIMETYPE:
            raise ValueError(f"Invalid mimetype: expected {LUKU_MIMETYPE}")

        try:
            manifest_raw = archive.read("manifest.json").decode("utf-8")
        except KeyError as exc:
            raise ValueError("manifest.json missing from archive") from exc
        manifest_json = json.loads(manifest_raw)
        _validate_manifest_json(manifest_json)
        manifest = LukuManifest.from_json(manifest_json)

        try:
            blocks_raw = archive.read("blocks.jsonl").decode("utf-8")
        except KeyError as exc:
            raise ValueError("blocks.jsonl missing from archive") from exc
        blocks = [
            LukuBlock.from_json(json.loads(line))
            for line in blocks_raw.splitlines()
            if line.strip()
        ]

        try:
            manifest_sig = archive.read("manifest.sig").decode("utf-8")
        except KeyError:
            manifest_sig = ""

        try:
            seals_raw = archive.read("seals.json").decode("utf-8")
        except KeyError:
            seals_raw = None

        attachments: dict[str, bytes] = {}
        for name in archive.namelist():
            if name.startswith("attachments/") and not name.endswith("/"):
                attachments[Path(name).name] = archive.read(name)

        return LukuArchive(
            manifest=manifest,
            manifest_sig=manifest_sig,
            blocks=blocks,
            attachments=attachments,
            manifest_raw=manifest_raw,
            blocks_raw=blocks_raw,
            seals_raw=seals_raw,
        )

    @staticmethod
    def parse(path: str | Path) -> LukuParseResult:
        return LukuFile.parse_bytes(Path(path).read_bytes())

    @staticmethod
    def parse_bytes(data: bytes) -> LukuParseResult:
        archive = LukuFile.open_bytes(data)
        issues, seal_report = archive.verify_with_seal_report()
        verified = not any(issue.criticality == Criticality.CRITICAL for issue in issues)
        items = [
            LukuItemResult(
                type=str(record.get("type", "unknown")), verified=verified, payload=copy.deepcopy(record),
                verification=_evaluate_verification_record(
                    record, archive.attachments, block.device.device_id, block.device.public_key, [], None
                )[0] if record.get("type") == "verification" else None,
            )
            for block in archive.blocks
            for record in block.batch
        ]
        return LukuParseResult(verified=verified, items=items, issues=issues, seal_report=seal_report)

    @staticmethod
    def export(
        records: list[dict[str, Any]],
        device: LukuDeviceIdentity,
        attachments: dict[str, bytes],
        signer: LukuSigner,
        options: LukuExportOptions | None = None,
    ) -> LukuArchive:
        return LukuFile.export_with_identity(records, device, attachments, signer, options)

    @staticmethod
    def export_with_identity(
        records: list[dict[str, Any]],
        device: LukuDeviceIdentity,
        attachments: dict[str, bytes],
        signer: LukuSigner,
        options: LukuExportOptions | None = None,
    ) -> LukuArchive:
        blocks: list[LukuBlock] = []
        previous_block_hash: str | None = None
        native_gap_threshold = options.policy.native_continuity_gap_seconds if options and options.policy else None
        current_batch: list[dict[str, Any]] = []
        last_signature: str | None = None
        last_native_timestamp: int | None = None

        def flush_current_batch() -> None:
            nonlocal current_batch, previous_block_hash, last_signature, last_native_timestamp
            if not current_batch:
                return
            timestamp = next((_record_timestamp(record) for record in current_batch if _record_timestamp(record) is not None), 0) or 0
            block = LukuFile.build_block_from_records(
                block_id=len(blocks),
                timestamp_utc=timestamp,
                previous_block_hash=previous_block_hash,
                default_device=device,
                batch=current_batch,
                common_certs=None,
            )
            previous_block_hash = block.block_hash
            blocks.append(block)
            current_batch = []
            last_signature = None
            last_native_timestamp = None

        for record in records:
            record_type = str(record.get("type", "unknown"))
            is_aux = _is_aux_record_type(record_type)
            is_non_chain_advancing = is_aux or record_type == "verification"
            signature = record.get("signature")
            previous_signature = record.get("previous_signature")
            timestamp = _record_timestamp(record)

            should_split = False
            if not is_non_chain_advancing:
                if last_signature and isinstance(previous_signature, str) and previous_signature and previous_signature != signature_digest_link(last_signature):
                    should_split = True
                if not should_split and native_gap_threshold is not None and last_native_timestamp is not None and timestamp is not None and timestamp > last_native_timestamp and (timestamp - last_native_timestamp) > native_gap_threshold:
                    should_split = True

            if should_split:
                flush_current_batch()

            current_batch.append(record)

            if not is_non_chain_advancing:
                if isinstance(signature, str) and signature:
                    last_signature = signature
                if timestamp is not None:
                    last_native_timestamp = timestamp

        flush_current_batch()

        return LukuFile.export_blocks_with_manifest(
            blocks=blocks,
            attachments=attachments,
            description=f"Exported {len(records)} records",
            manifest_extra={},
            signer=signer,
            options=options,
        )

    @staticmethod
    def export_blocks_with_manifest(
        blocks: list[LukuBlock],
        attachments: dict[str, bytes],
        description: str,
        manifest_extra: dict[str, Any],
        signer: LukuSigner,
        options: LukuExportOptions | None = None,
    ) -> LukuArchive:
        timestamp = int(time.time())
        normalized_blocks: list[LukuBlock] = []
        previous_block_hash: str | None = None
        for index, block in enumerate(blocks):
            normalized = copy.deepcopy(block)
            normalized.block_id = index
            normalized.previous_block_hash = previous_block_hash
            if normalized.timestamp_utc == 0:
                normalized.timestamp_utc = timestamp
            fields = _recompute_block_fields(normalized)
            normalized.batch_hash = fields["batch_hash"]
            normalized.block_canonical_string = fields["block_canonical_string"]
            normalized.block_hash = fields["block_hash"]
            previous_block_hash = normalized.block_hash
            normalized_blocks.append(normalized)

        blocks_raw = "".join(f"{_serialize_json(block.json_object(), pretty=False)}\n" for block in normalized_blocks)
        extra = _apply_export_options(manifest_extra, options)
        _apply_exporter_key(extra, signer)
        manifest = LukuManifest(
            type="LukuArchive",
            version="1.0.0",
            created_at_utc=timestamp,
            description=description,
            blocks_hash=_sha256_hex(blocks_raw.encode("utf-8")),
            extra=extra,
        )
        manifest_raw = _serialize_json(manifest.json_object(), pretty=True)
        manifest_sig = sign_detached(signer.private_key_pem, manifest_raw.encode("utf-8"))
        seals_raw = archive_seals.create(
            manifest_raw.encode("utf-8"),
            timestamp,
            algs=options.self_seal_algs if options else None,
            device_seals=options.device_seals if options else None,
        )
        return LukuArchive(
            manifest=manifest,
            manifest_sig=manifest_sig,
            seals_raw=seals_raw,
            blocks=normalized_blocks,
            attachments=dict(attachments),
            manifest_raw=manifest_raw,
            blocks_raw=blocks_raw,
        )

    @staticmethod
    def build_block_from_records(
        block_id: int,
        timestamp_utc: int,
        previous_block_hash: str | None,
        default_device: LukuDeviceIdentity,
        batch: list[dict[str, Any]],
        common_certs: dict[str, str] | None,
    ) -> LukuBlock:
        normalized_batch = copy.deepcopy(batch)
        record_device = next(
            (record.get("device") for record in normalized_batch if isinstance(record.get("device"), dict)),
            None,
        ) or {}
        device = LukuDeviceIdentity(
            device_id=str(record_device.get("device_id", default_device.device_id)),
            public_key=str(record_device.get("public_key", default_device.public_key)),
            vendor=str(record_device["vendor"]) if record_device.get("vendor") else default_device.vendor,
        )

        def common_identity_value(key: str) -> str | None:
            values = [
                identity[key]
                for identity in (
                    record.get("identity") if isinstance(record.get("identity"), dict) else {}
                    for record in normalized_batch
                )
                if isinstance(identity.get(key), str)
            ]
            return values[0] if values and all(value == values[0] for value in values) else None

        block = LukuBlock(
            block_id=block_id,
            timestamp_utc=timestamp_utc,
            previous_block_hash=previous_block_hash,
            device=device,
            attestation_dac_der=common_identity_value("dac_der") or (common_certs or {}).get("dac_der"),
            attestation_manufacturer_der=common_identity_value("attestation_manufacturer_der") or (common_certs or {}).get("attestation_manufacturer_der"),
            attestation_intermediate_der=common_identity_value("attestation_intermediate_der") or (common_certs or {}).get("attestation_intermediate_der"),
            attestation_root_fingerprint=common_identity_value("attestation_root_fingerprint") or (common_certs or {}).get("attestation_root_fingerprint"),
            heartbeat_slac_der=common_identity_value("slac_der") or (common_certs or {}).get("slac_der"),
            heartbeat_der=common_identity_value("heartbeat_der") or (common_certs or {}).get("heartbeat_der"),
            heartbeat_intermediate_der=common_identity_value("heartbeat_intermediate_der") or (common_certs or {}).get("heartbeat_intermediate_der"),
            heartbeat_root_fingerprint=common_identity_value("heartbeat_root_fingerprint") or (common_certs or {}).get("heartbeat_root_fingerprint"),
            batch=normalized_batch,
        )
        fields = _recompute_block_fields(block)
        block.batch_hash = fields["batch_hash"]
        block.block_canonical_string = fields["block_canonical_string"]
        block.block_hash = fields["block_hash"]
        return block

    @staticmethod
    def self_test() -> list[SelfTestResult]:
        results = []

        # 1. SHA-256 (FIPS 180-4 "abc")
        try:
            digest = hashlib.sha256(b"abc").hexdigest()
            passed = digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            results.append(SelfTestResult(alg="SHA-256", operation="HASH", passed=passed, id="NIST-KAT-SHA256-01"))
        except Exception:
            results.append(SelfTestResult(alg="SHA-256", operation="HASH", passed=False, id="NIST-KAT-SHA256-01"))

        # 2. Known-answer test per Signature Algorithm Registry entry (SELF_TEST_KNOWN_ANSWERS,
        # same values as samples/algorithms/vectors.json): key pair from seed 0x00..0x1f and
        # the deterministic signature of `LUKUID-KAT-<alg>` must reproduce them, the signature
        # must verify, and a changed message or a flipped signature bit must be rejected. An
        # algorithm without a known answer fails.
        for alg in SIGNATURE_ALGORITHMS:
            ids = _self_test_ids(alg.name)
            try:
                known = SELF_TEST_KNOWN_ANSWERS[alg.name]
                message = f"LUKUID-KAT-{alg.name}".encode("utf-8")
                private_key = alg.generate(bytes(range(32)))
                public_key = private_key.public_key().public_bytes_raw()
                secret_key, signature = known_answer_material(alg, private_key, message)
                results.append(SelfTestResult(alg=alg.name, operation="KEYGEN", id=ids["KEYGEN"], passed=(
                    _sha256_hex(public_key) == known["public_key"] and _sha256_hex(secret_key) == known["secret_key"])))
                results.append(SelfTestResult(alg=alg.name, operation="SIGN", id=ids["SIGN"], passed=(
                    len(signature) == alg.signature_bytes and _sha256_hex(signature) == known["signature"])))
                results.append(SelfTestResult(alg=alg.name, operation="VERIFY", id=ids["VERIFY"],
                                              passed=alg.verify(public_key, signature, message)))
                results.append(SelfTestResult(alg=alg.name, operation="REJECT", id=ids["REJECT-MSG"],
                                              passed=not alg.verify(public_key, signature, message + b"!")))
                tampered = bytearray(signature)
                tampered[100] ^= 0x01
                results.append(SelfTestResult(alg=alg.name, operation="REJECT", id=ids["REJECT-SIG"],
                                              passed=not alg.verify(public_key, bytes(tampered), message)))
            except Exception:
                for operation, key in (("KEYGEN", "KEYGEN"), ("SIGN", "SIGN"), ("VERIFY", "VERIFY"),
                                       ("REJECT", "REJECT-MSG"), ("REJECT", "REJECT-SIG")):
                    results.append(SelfTestResult(alg=alg.name, operation=operation, passed=False, id=ids[key]))

        # 3. Seal-only NIST algorithms: FIPS 205 SLH-DSA KATs + FIPS 186-5 ES384.
        for name, known in archive_seals.SEAL_SELF_TEST_KNOWN_ANSWERS.items():
            tag = name.replace("-", "")
            try:
                spec = archive_seals.SEAL_ONLY_SPECS[name]
                seed = bytes(range(spec["seed_bytes"]))
                message = f"LUKUID-KAT-{name}".encode("utf-8")
                pk, sk, sig = archive_seals.slh_dsa_generate_and_sign(name, message, seed=seed, deterministic=True)
                results.append(SelfTestResult(alg=name, operation="KEYGEN", id=f"LUKUID-KAT-{tag}-KEYGEN-01", passed=(
                    _sha256_hex(pk) == known["public_key"] and _sha256_hex(sk) == known["secret_key"])))
                results.append(SelfTestResult(alg=name, operation="SIGN", id=f"LUKUID-KAT-{tag}-SIGN-01", passed=(
                    len(sig) == spec["signature_bytes"] and _sha256_hex(sig) == known["signature"])))
                results.append(SelfTestResult(alg=name, operation="VERIFY", id=f"LUKUID-KAT-{tag}-VERIFY-01",
                                              passed=archive_seals.slh_dsa_verify(name, pk, sig, message)))
                results.append(SelfTestResult(alg=name, operation="REJECT", id=f"LUKUID-KAT-{tag}-REJECT-MSG-01",
                                              passed=not archive_seals.slh_dsa_verify(name, pk, sig, message + b"!")))
                tampered = bytearray(sig)
                tampered[100] ^= 0x01
                results.append(SelfTestResult(alg=name, operation="REJECT", id=f"LUKUID-KAT-{tag}-REJECT-SIG-01",
                                              passed=not archive_seals.slh_dsa_verify(name, pk, bytes(tampered), message)))
            except Exception:
                for op, suf in (("KEYGEN", "KEYGEN-01"), ("SIGN", "SIGN-01"), ("VERIFY", "VERIFY-01"),
                                ("REJECT", "REJECT-MSG-01"), ("REJECT", "REJECT-SIG-01")):
                    results.append(SelfTestResult(alg=name, operation=op, passed=False, id=f"LUKUID-KAT-{tag}-{suf}"))

        try:
            msg = b"LUKUID-KAT-ES384"
            pk, sig = archive_seals.es384_generate_and_sign(msg)
            tampered = bytearray(sig)
            tampered[10] ^= 0x01
            results.append(SelfTestResult(alg="ES384", operation="SIGN", id="LUKUID-KAT-ES384-SIGN-01", passed=(len(pk) == 97 and len(sig) == 96)))
            results.append(SelfTestResult(alg="ES384", operation="VERIFY", id="LUKUID-KAT-ES384-VERIFY-01", passed=archive_seals.es384_verify(pk, sig, msg)))
            results.append(SelfTestResult(alg="ES384", operation="REJECT", id="LUKUID-KAT-ES384-REJECT-01", passed=(
                not archive_seals.es384_verify(pk, sig, msg + b"!") and not archive_seals.es384_verify(pk, bytes(tampered), msg)
            )))
        except Exception:
            for op, suf in (("SIGN", "SIGN-01"), ("VERIFY", "VERIFY-01"), ("REJECT", "REJECT-01")):
                results.append(SelfTestResult(alg="ES384", operation=op, passed=False, id=f"LUKUID-KAT-ES384-{suf}"))

        return results


def _self_test_ids(alg: str) -> dict[str, str]:
    """Self-test result ids `LUKUID-KAT-<ALG without dashes>-<step>-01`; the ML-DSA-65
    ids this SDK already reported (NIST-KAT-MLDSA-*) are kept unchanged."""
    tag = alg.replace("-", "")
    ids = {step: f"LUKUID-KAT-{tag}-{step}-01" for step in ("KEYGEN", "SIGN", "VERIFY", "REJECT-MSG", "REJECT-SIG")}
    if alg == "ML-DSA-65":
        ids.update({"SIGN": "NIST-KAT-MLDSA-SIGN-01", "VERIFY": "NIST-KAT-MLDSA-VERIFY-01", "REJECT-MSG": "NIST-KAT-MLDSA-REJECT-01"})
    return ids


def _recompute_block_fields(block: LukuBlock) -> dict[str, str]:
    batch_hash = _sha256_hex(":".join(
        str(record.get("signature") or (
            (record.get("response") or {}).get("checksum", "")
            if record.get("type") == "verification" else ""
        )) for record in block.batch
    ).encode("utf-8"))
    canonical = ":".join(
        [
            str(block.block_id),
            str(block.timestamp_utc),
            block.previous_block_hash or "",
            block.device.device_id,
            block.device.public_key,
            block.attestation_root_fingerprint or "",
            block.heartbeat_root_fingerprint or "",
            batch_hash,
        ]
    )
    return {
        "batch_hash": batch_hash,
        "block_canonical_string": canonical,
        "block_hash": _sha256_hex(canonical.encode("utf-8")),
    }


def _serialize_json(value: dict[str, Any], pretty: bool) -> str:
    if pretty:
        return json.dumps(value, indent=2, sort_keys=True)
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _issue(code: str, message: str, criticality: Criticality) -> VerificationIssue:
    return VerificationIssue(code=code, message=message, criticality=criticality)


def _genesis_record_issue(previous_signature: str, genesis_hash: str, public_key_b64: str | None, device_id: str, first_for_device: bool) -> VerificationIssue | None:
    """Genesis record (dotluku spec "Genesis Anchoring"): a native record is the
    Genesis Record iff its previous_signature equals base64(SHA-256(raw public key of
    any registry algorithm)) -- identified by that equality, never by length, because
    every digest link is 32 bytes. Its genesis_hash, when present, must equal it.
    The device's first record in the archive needs a valid key to be anchorable.
    The key survives DAC reissue."""
    anchor = genesis_anchor(public_key_b64)
    if anchor is None:
        if first_for_device:
            return _issue("GENESIS_HASH_MISMATCH", f"Genesis record for device {device_id} cannot be anchored: device public key missing or not a key of a registry signature algorithm ({', '.join(f'{alg.public_key_bytes}-byte {alg.name}' for alg in SIGNATURE_ALGORITHMS)}).", Criticality.CRITICAL)
        return None
    if previous_signature != anchor:
        return None
    if genesis_hash and genesis_hash != previous_signature:
        return _issue("GENESIS_HASH_MISMATCH", f"Genesis record for device {device_id} has genesis_hash that does not match previous_signature.", Criticality.CRITICAL)
    return None
    if len(previous) != 32 or base64.b64encode(previous).decode("ascii") != previous_signature:
        return None
    dac = b""
    if dac_der_b64:
        try:
            dac = base64.b64decode("".join(dac_der_b64.split()), validate=True)
        except (binascii.Error, ValueError):
            dac = b""
    if not dac:
        return _issue("GENESIS_HASH_MISMATCH", f"Genesis record for device {device_id} cannot be anchored: DAC certificate missing.", Criticality.CRITICAL)
    if hashlib.sha256(dac).digest() != previous:
        return _issue("GENESIS_HASH_MISMATCH", f"Genesis record for device {device_id} has previous_signature that does not match the SHA-256 of its DAC.", Criticality.CRITICAL)
    if genesis_hash and genesis_hash != previous_signature:
        return _issue("GENESIS_HASH_MISMATCH", f"Genesis record for device {device_id} has genesis_hash that does not match previous_signature.", Criticality.CRITICAL)
    return None


def _uint64(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return int(value) if value >= 0 and value.is_integer() else None
    return None


def _record_timestamp(record: dict[str, Any]) -> int | None:
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    return _uint64(payload.get("timestamp_utc")) or _uint64(record.get("timestamp_utc")) or _uint64(record.get("timestamp"))


def _record_counter(record: dict[str, Any]) -> int | None:
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    return _uint64(payload.get("ctr")) or _uint64(record.get("ctr"))


def _is_aux_record_type(record_type: str) -> bool:
    return record_type in {"attachment", "location", "custody"}


# Content-field lists below are deliberately NOT written in alphabetical
# order in source. Per dotluku/LUKU.md's Field Order rule, a record type's
# content fields (the segment between the fixed structural prefix and
# suffix) MUST be serialized in strict lexicographic order of their field
# names -- and that ordering is derived at runtime via sorted(), never
# assumed from how the list (or an incoming payload dict's own key order)
# happens to be written. This also means a payload whose keys were not
# parsed/produced in alphabetical order still canonicalizes correctly.
_SCAN_PROFILE_CONTENT_FIELDS: dict[str, list[str]] = {
    "animal": ["protocol", "scan_version", "tag_id", "temperature_c"],
    "access": ["result", "asset_id", "credential_type", "protocol", "credential_id"],
}

_ENVIRONMENT_CONTENT_FIELDS: list[str] = [
    "battery_percent", "vbus_present", "lux", "temp_c", "humidity_pct", "initial_temp_c", "pressure_hpa",
    "voc_raw", "voc_index", "tamper", "accel_g_x", "accel_g_y", "accel_g_z",
    "gps_lat", "gps_lng", "gps_accuracy_m", "gps_altitude_m", "gps_speed_mps", "gps_heading_deg",
    "gps_satellites", "gps_fix_quality", "mobile_network", "mobile_radio", "mobile_operator",
    "mobile_mcc", "mobile_mnc", "mobile_lac", "mobile_cell_id", "mobile_rssi_dbm", "mobile_rsrp_dbm",
    "mobile_rsrq_db", "mobile_sinr_db", "mobile_roaming",
]

_BIOMETRIC_CONTENT_FIELDS: list[str] = ["modality", "match", "confidence", "checks", "template_id_hash", "metrics"]

_ATTACHMENT_CONTENT_FIELDS: list[str] = ["mime", "title", "checksum", "merkle_root"]

_LOCATION_CONTENT_FIELDS: list[str] = ["lng", "lat"]

_CUSTODY_CONTENT_FIELDS: list[str] = ["event", "status", "context_ref"]

_NUMERIC_ARRAY_FIELDS = {"metrics"}
# LUKU.md: "gps_lat, gps_lng, lat, and lng MUST be formatted to exactly six
# decimal places" -- the only field-name-based exception to the two-decimal
# rule used for every other float field.
_FLOAT_PRECISION_OVERRIDES = {"gps_lat": 6, "gps_lng": 6, "lat": 6, "lng": 6}
_FLOAT_FIELDS = {
    "accel_g_x", "accel_g_y", "accel_g_z", "gps_accuracy_m", "gps_altitude_m",
    "gps_heading_deg", "gps_speed_mps", "humidity_pct", "initial_temp_c", "lux",
    "mobile_rsrq_db", "mobile_sinr_db", "pressure_hpa", "temp_c", "temperature_c"
}


def _canonical_scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return f"{value:.2f}"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        return ",".join(_canonical_scalar(item) for item in value)
    return str(value)


def _canonical_uint(value: Any) -> str:
    return str(value) if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else ""


def _canonical_numeric_array(value: Any) -> str:
    if not isinstance(value, list) or not value:
        return ""
    return ",".join(f"{float(item):.2f}" for item in value)


def _canonical_field(name: str, value: Any) -> str:
    if name in _NUMERIC_ARRAY_FIELDS:
        return _canonical_numeric_array(value)
    if name in _FLOAT_PRECISION_OVERRIDES and isinstance(value, (int, float)) and not isinstance(value, bool):
        return f"{float(value):.{_FLOAT_PRECISION_OVERRIDES[name]}f}"
    if name in _FLOAT_FIELDS and isinstance(value, (int, float)) and not isinstance(value, bool):
        return f"{float(value):.2f}"
    return _canonical_scalar(value)


def _canonical_content_string(fields: list[str], source: dict[str, Any]) -> str:
    # Always re-sort here -- `fields` is intentionally NOT pre-sorted in
    # source, and `source` (a parsed payload dict) is never trusted to
    # have been produced with alphabetically-ordered keys either.
    return ":".join(_canonical_field(name, source.get(name)) for name in sorted(fields))


def _firmware_missing_issue(record: dict[str, Any], record_type: str, location: str) -> VerificationIssue | None:
    """LUKU.md "Firmware Binding": a device-signed record without a signed firmware version
    was made by firmware from before the rule. It still verifies; this warning says so.
    """
    if record_type in ("scan", "environment", "biometric"):
        source = record.get("payload") if isinstance(record.get("payload"), dict) else {}
    elif record_type in ("attachment", "location", "custody"):
        source = record
    else:
        return None
    firmware = source.get("firmware")
    if isinstance(firmware, str) and firmware:
        return None
    return _issue(
        "RECORD_FIRMWARE_MISSING",
        f"Record type {record_type}{location} does not carry a signed firmware version.",
        Criticality.WARNING,
    )


def _firmware_slot(source: dict[str, Any]) -> list[str]:
    """`environment`, `attachment`, `location` and `custody` carry `firmware` as the last
    structural-prefix field (LUKU.md). Records made before devices signed it have no
    `firmware` and keep the older layout without the slot (`RECORD_FIRMWARE_MISSING` warning);
    the signature covers the stored string, so the slot cannot be stripped from a record that
    was signed with it.
    """
    firmware = source.get("firmware")
    return [firmware] if isinstance(firmware, str) and firmware else []


def _identity_binding_suffix(record: dict[str, Any]) -> list[str]:
    """Identity Binding Suffix (dotluku "Signature Algorithm Profile"): every device-signed
    canonical string ends with :{identity.dac_serial}:{identity.slac_serial}:{identity.last_sync_utc},
    taken from the record's own `identity` object; an absent value is an empty component."""
    identity = record.get("identity") if isinstance(record.get("identity"), dict) else {}
    dac_serial = identity.get("dac_serial")
    slac_serial = identity.get("slac_serial")
    return [
        dac_serial if isinstance(dac_serial, str) else "",
        slac_serial if isinstance(slac_serial, str) else "",
        # last_sync_utc 0 means "never synced" (protobuf default) and is an empty component.
        _canonical_uint(identity.get("last_sync_utc")) if identity.get("last_sync_utc") not in (0, "0") else "",
    ]


_LEGACY_DETACHED_SIGNATURE_FIELDS = ("dac_signature", "heartbeat_signature", "attestation_dac_signature", "attestation_signature", "signature")


# dotluku "Algorithm Binding": records of version 1.1 or later sign their `alg` right after
# the device public key; earlier (or absent/unparseable) versions are the legacy form, which
# existed only for ML-DSA-65.
ALG_BINDING_MIN_VERSION = (1, 1)
LEGACY_FORM_ALG = "ML-DSA-65"


def _alg_bound(version: Any) -> bool:
    """True when a record `version` ("M.m" or "M.m.p", strings only) is 1.1 or later: its
    canonical string carries `alg`. Absent, earlier or unparseable versions are the legacy form."""
    if not isinstance(version, str):
        return False
    parts = version.split(".")
    if len(parts) not in (2, 3) or not all(part.isdigit() and part.isascii() for part in parts):
        return False
    return (int(parts[0]), int(parts[1])) >= ALG_BINDING_MIN_VERSION


def _alg_component(record: dict[str, Any]) -> list[str]:
    """The `alg` structural-prefix component for the new form, nothing for the legacy form."""
    return [str(record.get("alg") or "")] if _alg_bound(record.get("version")) else []


def _record_alg_issues(
    record: dict[str, Any],
    identity: dict[str, Any],
    record_type: str,
    public_key: str,
    location: str,
) -> list[VerificationIssue]:
    """dotluku "Signature Algorithms": a device-signed record declares its `alg`, which must
    be in the registry; `identity.alg`, when present, must equal it; its public_key and
    signature must have that algorithm's sizes, and it carries no legacy detached
    dac_signature/heartbeat_signature. Anything else (e.g. legacy Ed25519 evidence) is
    rejected with RECORD_ALG_UNSUPPORTED and never verified through a fallback."""
    reasons = []
    alg = record.get("alg")
    entry = signature_algorithm(alg)
    if entry is None:
        reasons.append("does not declare alg" if alg is None else f"declares alg {alg!r}, which is not in the signature algorithm registry")
    if entry is not None and not _alg_bound(record.get("version")) and alg != LEGACY_FORM_ALG:
        reasons.append(f"has record version {record.get('version')!r}, whose legacy canonical form does not sign alg and is accepted only for {LEGACY_FORM_ALG}, not {alg!r}")
    identity_alg = identity.get("alg")
    if identity_alg is not None and identity_alg != alg:
        reasons.append(f"declares identity.alg {identity_alg!r}, which does not match the record alg {alg!r}")
    if entry is not None:
        if decode_public_key(entry, public_key) is None:
            reasons.append(f"has a public_key that is not a {entry.public_key_bytes}-byte {entry.name} key")
        signature = record.get("signature")
        raw_signature = b64decode_strict(signature)
        if signature and raw_signature is not None and len(raw_signature) != entry.signature_bytes:
            reasons.append(f"has a signature of {len(raw_signature)} bytes, not a {entry.signature_bytes}-byte {entry.name} signature")
    legacy = [f"identity.{name}" for name in _LEGACY_DETACHED_SIGNATURE_FIELDS if identity.get(name)]
    legacy += [name for name in ("attestation_dac_signature", "heartbeat_signature") if record.get(name)]
    if legacy:
        reasons.append(f"carries removed detached signature field(s) {', '.join(legacy)}")
    if not reasons:
        return []
    return [_issue(
        "RECORD_ALG_UNSUPPORTED",
        f"Record type {record_type}{location} {'; '.join(reasons)}.",
        Criticality.CRITICAL,
    )]


def _device_identity_issues(
    *,
    device_id: str,
    public_key: str,
    alg: Any,
    vendor: str | None,
    identity: dict[str, Any],
    attestation_chain: str,
    heartbeat_chain: str,
    timestamp: int | None,
    requires_attestation: bool,
    heartbeat_created: int | None,
    options: LukuVerifyOptions,
) -> list[VerificationIssue]:
    """DAC and SLAC binding of a device-signed record (dotluku "Identity Binding Suffix").
    The record signature covers identity.dac_serial/slac_serial/last_sync_utc; this checks
    that the DAC and SLAC chains are valid registry-algorithm chains whose leaf key algorithm
    is the record's `alg` and whose leaf keys and serials equal the record's public_key and
    bound serials. A record alg outside the registry is already RECORD_ALG_UNSUPPORTED; the
    chains are then checked with their own leaf algorithm."""
    issues: list[VerificationIssue] = []
    entry = signature_algorithm(alg)
    record_alg = entry.name if entry is not None else None
    dac_serial = identity.get("dac_serial") if isinstance(identity.get("dac_serial"), str) else ""
    slac_serial = identity.get("slac_serial") if isinstance(identity.get("slac_serial"), str) else ""
    last_sync_utc = _uint64(identity.get("last_sync_utc"))

    if not attestation_chain:
        if not options.allow_untrusted_roots:
            issues.append(_issue("ATTESTATION_CHAIN_MISSING", f"Missing DAC attestation chain for device {device_id}.", Criticality.WARNING))
            if requires_attestation:
                issues.append(_issue("ATTESTATION_FAILED", f"Device {device_id} failed DAC attestation: DAC certificate chain missing", Criticality.CRITICAL))
    elif requires_attestation or dac_serial:
        result = verify_device_attestation(
            DeviceAttestationInputs(
                id=device_id,
                key=public_key,
                dac_serial=dac_serial,
                vendor=vendor,
                certificate_chain=attestation_chain,
                trust_profile=options.trust_profile,
                allow_untrusted_roots=options.allow_untrusted_roots,
                alg=record_alg,
            ),
            revocation_manager=options.revocation_manager,
        )
        if not result.ok:
            if result.alg_unsupported:
                issues.append(_issue("RECORD_ALG_UNSUPPORTED", f"Device {device_id} DAC chain does not match the registry or the record alg: {result.reason}", Criticality.CRITICAL))
            issues.append(_issue("ATTESTATION_FAILED", f"Device {device_id} failed DAC attestation: {result.reason}", Criticality.CRITICAL))

    heartbeat_bound = bool(slac_serial) or last_sync_utc is not None
    if not heartbeat_chain:
        if heartbeat_bound and not options.allow_untrusted_roots:
            issues.append(_issue("HEARTBEAT_CHAIN_MISSING", f"Missing SLAC heartbeat chain for device {device_id}.", Criticality.WARNING))
    elif requires_attestation or heartbeat_bound:
        if not last_sync_utc:
            issues.append(_issue("HEARTBEAT_VERIFICATION_FAILED", f"Device {device_id} failed SLAC heartbeat verification: Missing trusted heartbeat timestamp", Criticality.CRITICAL))
        elif timestamp is not None and last_sync_utc > timestamp:
            issues.append(_issue("LAST_SYNC_AFTER_RECORD", f"Device {device_id} reports last_sync_utc {last_sync_utc} after record timestamp {timestamp}.", Criticality.CRITICAL))
        else:
            result = verify_heartbeat_attestation(
                HeartbeatAttestationInputs(
                    id=device_id,
                    key=public_key,
                    slac_serial=slac_serial,
                    certificate_chain=heartbeat_chain,
                    created=heartbeat_created,
                    trust_profile=options.trust_profile,
                    allow_untrusted_roots=options.allow_untrusted_roots,
                    alg=record_alg,
                ),
                revocation_manager=options.revocation_manager,
            )
            if not result.ok:
                if result.alg_unsupported:
                    issues.append(_issue("RECORD_ALG_UNSUPPORTED", f"Device {device_id} SLAC chain does not match the registry or the record alg: {result.reason}", Criticality.CRITICAL))
                issues.append(_issue("HEARTBEAT_VERIFICATION_FAILED", f"Device {device_id} failed SLAC heartbeat verification: {result.reason}", Criticality.CRITICAL))
    return issues


def _recompute_record_canonical_string(
    record: dict[str, Any],
    record_type: str,
    device_id: str,
    public_key: str,
) -> str | None:
    """Rebuild a record's canonical_string from its own structured fields,
    per dotluku/LUKU.md's Field Order rule, instead of trusting whatever
    ordering the stored canonical_string field happens to already have.
    Returns None when the record type/profile is not recognized (e.g. a
    future/unknown scan profile), in which case the caller cannot verify
    conformance and should fall back to a warning rather than a hard
    mismatch.
    """
    payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}

    if record_type == "scan":
        profile = payload.get("profile")
        profile_fields = _SCAN_PROFILE_CONTENT_FIELDS.get(profile) if isinstance(profile, str) else None
        if profile_fields is None:
            return None
        return ":".join([
            device_id,
            public_key,
            *_alg_component(record),
            "scan",
            str(record.get("id", "")),
            _canonical_scalar(payload.get("ctr")),
            _canonical_scalar(payload.get("timestamp_utc")),
            _canonical_scalar(payload.get("uptime_us")),
            _canonical_scalar(profile),
            _canonical_scalar(payload.get("nonce")),
            _canonical_scalar(payload.get("firmware")),
            _canonical_content_string(profile_fields, payload),
            _canonical_numeric_array(payload.get("metrics")),
            str(record.get("previous_signature", "")),
            *_identity_binding_suffix(record),
        ])

    if record_type == "environment":
        accel = payload.get("accel_g") if isinstance(payload.get("accel_g"), dict) else {}
        content_source = dict(payload)
        content_source["accel_g_x"] = payload.get("accel_g_x") if payload.get("accel_g_x") is not None else accel.get("x")
        content_source["accel_g_y"] = payload.get("accel_g_y") if payload.get("accel_g_y") is not None else accel.get("y")
        content_source["accel_g_z"] = payload.get("accel_g_z") if payload.get("accel_g_z") is not None else accel.get("z")
        fields = list(_ENVIRONMENT_CONTENT_FIELDS)
        # A host challenge token is a content field only when the record carries one.
        if isinstance(payload.get("nonce"), str) and payload.get("nonce"):
            fields.append("nonce")
        return ":".join([
            device_id,
            public_key,
            *_alg_component(record),
            "environment",
            str(record.get("id", "")),
            _canonical_scalar(payload.get("ctr")),
            _canonical_scalar(payload.get("timestamp_utc")),
            _canonical_scalar(payload.get("uptime_us")),
            *_firmware_slot(payload),
            _canonical_content_string(fields, content_source),
            str(record.get("previous_signature", "")),
            *_identity_binding_suffix(record),
        ])

    if record_type == "biometric":
        return ":".join([
            device_id,
            public_key,
            *_alg_component(record),
            "biometric",
            str(record.get("id") or payload.get("id") or ""),
            _canonical_scalar(payload.get("ctr")),
            _canonical_scalar(payload.get("timestamp_utc")),
            _canonical_scalar(payload.get("uptime_us")),
            _canonical_scalar(payload.get("firmware")),
            _canonical_content_string(_BIOMETRIC_CONTENT_FIELDS, payload),
            str(record.get("previous_signature", "")),
            *_identity_binding_suffix(record),
        ])

    external_identity = record.get("external_identity") if isinstance(record.get("external_identity"), dict) else {}
    external_signature = str(external_identity.get("signature") or "")

    if record_type == "attachment":
        return ":".join([
            str(record.get("parent_signature") or ""),
            device_id,
            public_key,
            *_alg_component(record),
            "attachment",
            str(record.get("id", "")),
            str(record.get("parent_id") or record.get("parent_record_id") or ""),
            _canonical_scalar(record.get("timestamp_utc")),
            *_firmware_slot(record),
            _canonical_content_string(_ATTACHMENT_CONTENT_FIELDS, record),
            external_signature,
            *_identity_binding_suffix(record),
        ])

    if record_type == "location":
        return ":".join([
            str(record.get("parent_signature") or ""),
            device_id,
            public_key,
            *_alg_component(record),
            "location",
            str(record.get("parent_id") or record.get("parent_record_id") or ""),
            _canonical_scalar(record.get("timestamp_utc")),
            *_firmware_slot(record),
            _canonical_content_string(_LOCATION_CONTENT_FIELDS, record),
            external_signature,
            *_identity_binding_suffix(record),
        ])

    if record_type == "custody":
        return ":".join([
            str(record.get("parent_signature") or ""),
            device_id,
            public_key,
            *_alg_component(record),
            "custody",
            str(record.get("id", "")),
            str(record.get("parent_id") or record.get("parent_record_id") or ""),
            _canonical_scalar(record.get("timestamp_utc")),
            *_firmware_slot(record),
            _canonical_content_string(_CUSTODY_CONTENT_FIELDS, payload),
            external_signature,
            *_identity_binding_suffix(record),
        ])

    if record_type == "verification":
        response = record.get("response") if isinstance(record.get("response"), dict) else {}
        subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
        collector = record.get("collector_attestation") if isinstance(record.get("collector_attestation"), dict) else {}
        external = record.get("external_identity") if isinstance(record.get("external_identity"), dict) else {}
        signer_id = collector.get("device_id") or external.get("endorser_id") or ""
        return ":".join([
            str(response.get("checksum") or ""), str(record.get("scheme") or ""),
            str(record.get("provider") or ""), _canonical_uint(record.get("checked_at_utc")),
            str(record.get("status") or ""), str(record.get("result_code") or ""),
            str(subject.get("type") or ""), str(subject.get("identifier") or ""),
            str(subject.get("commitment") or ""), _canonical_uint(record.get("valid_from_utc")),
            _canonical_uint(record.get("valid_until_utc")), str(signer_id),
            *([str(collector.get("alg") or "")] if collector and _alg_bound(record.get("version")) else []),
        ])

    return None


def _manifest_policy(extra: dict[str, Any]) -> LukuPolicy | None:
    policy = extra.get("policy")
    if isinstance(policy, dict):
        return LukuPolicy(
            name=str(policy.get("name", "")),
            native_continuity_gap_seconds=_uint64(policy.get("native_continuity_gap_seconds")),
        )

    legacy_threshold = _uint64(extra.get("native_continuity_gap_seconds"))
    if legacy_threshold is not None:
        return LukuPolicy(name="", native_continuity_gap_seconds=legacy_threshold)
    return None


def _expected_external_identity_payload(record: dict[str, Any], record_type: str) -> str | None:
    external_identity = record.get("external_identity")
    if not isinstance(external_identity, dict):
        return None
    endorser_id = external_identity.get("endorser_id")
    if not isinstance(endorser_id, str) or not endorser_id:
        return None

    if record_type == "attachment":
        checksum = record.get("checksum")
        merkle_root = record.get("merkle_root", "")
        return f"{checksum if isinstance(checksum, str) else ''}:{merkle_root if isinstance(merkle_root, str) else ''}:{endorser_id}"
    if record_type == "location":
        lat = record.get("lat")
        lng = record.get("lng")
        # No Silent Numeric Defaults: an absent lat/lng must serialize as
        # "", not 0 -- (0, 0) is a real coordinate, so defaulting would make
        # "not reported" indistinguishable from "reported as exactly zero".
        lat_str = f"{float(lat):.6f}" if isinstance(lat, (int, float)) and not isinstance(lat, bool) else ""
        lng_str = f"{float(lng):.6f}" if isinstance(lng, (int, float)) and not isinstance(lng, bool) else ""
        return f"{lat_str}:{lng_str}:{endorser_id}"
    if record_type == "custody":
        payload = record.get("payload") if isinstance(record.get("payload"), dict) else {}
        event = payload.get("event")
        status = payload.get("status")
        context_ref = payload.get("context_ref")
        # Alphabetical per LUKU.md: context_ref, event, status.
        return f"{context_ref if isinstance(context_ref, str) else ''}:{event if isinstance(event, str) else ''}:{status if isinstance(status, str) else ''}:{endorser_id}"
    if record_type == "verification":
        response = record.get("response") if isinstance(record.get("response"), dict) else {}
        subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
        fields = [
            str(response.get("checksum") or ""), str(record.get("scheme") or ""),
            str(record.get("provider") or ""), _canonical_uint(record.get("checked_at_utc")),
            str(record.get("status") or ""), str(record.get("result_code") or ""),
            str(subject.get("type") or ""), str(subject.get("identifier") or ""),
            str(subject.get("commitment") or ""), _canonical_uint(record.get("valid_from_utc")),
            _canonical_uint(record.get("valid_until_utc")), endorser_id,
        ]
        return ":".join(fields)
    return None


_VERIFICATION_STATUSES = {
    "verified", "not_verified", "not_found", "mismatch", "expired", "revoked",
    "unavailable", "unsupported", "indeterminate",
}
_SIGNED_PROVIDER_FORMATS = {
    "jwt", "jws", "sd-jwt", "cose", "cose_sign1", "cbor", "mdoc", "xml",
    "xmldsig", "cms", "pkcs7", "protobuf", "opaque", "eudi_wallet",
}


def _evaluate_verification_record(
    record: dict[str, Any],
    attachments: dict[str, bytes],
    block_device_id: str,
    block_public_key: str,
    trusted_external_fingerprints: list[str],
    revocation_manager: RevocationManager | None,
) -> tuple[dict[str, Any], list[VerificationIssue]]:
    """Validate archive binding and expose response disclosure/assurance independently."""
    issues: list[VerificationIssue] = []
    response = record.get("response") if isinstance(record.get("response"), dict) else {}
    checksum = response.get("checksum") if isinstance(response.get("checksum"), str) else ""
    checksum_valid = len(checksum) == 64 and all(c in "0123456789abcdef" for c in checksum)
    size = response.get("size_bytes")
    mime = response.get("mime")
    fmt = response.get("format") if isinstance(response.get("format"), str) else ""
    status = record.get("status")
    record_id = str(record.get("id") or "unknown")

    if status not in _VERIFICATION_STATUSES:
        issues.append(_issue("RECORD_VERIFICATION_STATUS_INVALID", f"verification record {record_id} has an unrecognized status.", Criticality.CRITICAL))
    if not isinstance(record.get("scheme"), str) or not record.get("scheme"):
        issues.append(_issue("RECORD_VERIFICATION_FIELD_MISSING", f"verification record {record_id} is missing scheme.", Criticality.CRITICAL))
    if not isinstance(record.get("provider"), str) or not record.get("provider"):
        issues.append(_issue("RECORD_VERIFICATION_FIELD_MISSING", f"verification record {record_id} is missing provider.", Criticality.CRITICAL))
    if not isinstance(record.get("checked_at_utc"), int) or isinstance(record.get("checked_at_utc"), bool) or record["checked_at_utc"] < 0:
        issues.append(_issue("RECORD_VERIFICATION_FIELD_MISSING", f"verification record {record_id} has invalid checked_at_utc.", Criticality.CRITICAL))
    if not checksum_valid:
        issues.append(_issue("RECORD_VERIFICATION_RESPONSE_CHECKSUM_MISSING", f"verification record {record_id} is missing a well-formed response.checksum.", Criticality.CRITICAL))
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        issues.append(_issue("RECORD_VERIFICATION_RESPONSE_SIZE_MISSING", f"verification record {record_id} is missing response.size_bytes.", Criticality.CRITICAL))
    if not isinstance(mime, str) or not mime:
        issues.append(_issue("RECORD_VERIFICATION_RESPONSE_MIME_MISSING", f"verification record {record_id} is missing response.mime.", Criticality.CRITICAL))

    raw_bytes: bytes | None = None
    data: Any = None
    disclosure = "undisclosed"
    content = attachments.get(checksum) if checksum_valid else None
    if content is not None:
        if _sha256_hex(content) != checksum:
            disclosure = "disclosed_mismatch"
            issues.append(_issue("RECORD_VERIFICATION_RESPONSE_DISCLOSED_MISMATCH", f"verification record {record_id} attachment bytes do not match response.checksum.", Criticality.CRITICAL))
        else:
            raw_bytes = content
            disclosure = "disclosed"
            if isinstance(size, int) and len(content) != size:
                issues.append(_issue("RECORD_VERIFICATION_RESPONSE_SIZE_MISMATCH", f"verification record {record_id} disclosed response length does not match response.size_bytes.", Criticality.CRITICAL))
            if (mime or "").lower().find("json") >= 0 or fmt.lower() == "json":
                try:
                    data = json.loads(content)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    data = None
    if disclosure != "disclosed" and response.get("data") is not None:
        issues.append(_issue("RECORD_VERIFICATION_RESPONSE_DATA_WITHOUT_DISCLOSURE", f"verification record {record_id} has response.data without disclosed original bytes.", Criticality.CRITICAL))

    native_verified: bool | None = None
    ext_verified: bool | None = None
    unsupported_format = fmt.lower() in _SIGNED_PROVIDER_FORMATS
    if unsupported_format:
        issues.append(_issue("RECORD_VERIFICATION_PROVIDER_FORMAT_UNSUPPORTED", f"verification record {record_id} uses unsupported native response format '{fmt}'.", Criticality.WARNING))
    external = record.get("external_identity") if isinstance(record.get("external_identity"), dict) else {}
    if external and not unsupported_format:
        payload = _expected_external_identity_payload(record, "verification")
        chain = external.get("cert_chain_der")
        if payload and isinstance(chain, list) and all(isinstance(value, str) and value for value in chain):
            check = verify_external_identity(ExternalIdentityInputs(
                endorser_id=str(external.get("endorser_id") or ""),
                root_fingerprint=str(external.get("root_fingerprint") or ""),
                cert_chain_der=chain,
                signature=str(external.get("signature") or ""),
                expected_payload=payload,
                trusted_fingerprints=trusted_external_fingerprints,
            ), revocation_manager=revocation_manager)
            ext_verified = check.ok
            if not check.ok:
                issues.append(_issue("EXTERNAL_IDENTITY_VERIFICATION_FAILED", f"External identity verification failed for verification record {record_id}: {check.reason}", Criticality.CRITICAL))

    collector = record.get("collector_attestation") if isinstance(record.get("collector_attestation"), dict) else None
    collector_verified: bool | None = None
    if collector:
        ca_signature = str(collector.get("signature") or "")
        ca_alg = str(collector.get("alg") or "")
        if ca_signature != record.get("signature") or ca_alg != record.get("alg"):
            issues.append(_issue("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_SIGNATURE_MISMATCH", f"verification record {record_id} collector signature/algorithm differs from top-level fields.", Criticality.CRITICAL))
        ca_device_id = str(collector.get("device_id") or "")
        canonical = _recompute_record_canonical_string(record, "verification", block_device_id, block_public_key)
        if not _alg_bound(record.get("version")) and ca_alg != LEGACY_FORM_ALG:
            collector_verified = False
            issues.append(_issue("RECORD_ALG_UNSUPPORTED", f"verification record {record_id} has version {record.get('version')!r}, whose legacy collector payload does not sign alg and is accepted only for {LEGACY_FORM_ALG}, not {ca_alg!r}.", Criticality.CRITICAL))
        elif signature_algorithm(ca_alg) is None or ca_device_id != block_device_id or not canonical or not block_public_key:
            collector_verified = False
            issues.append(_issue("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID", f"verification record {record_id} collector key cannot be established for offline verification.", Criticality.CRITICAL))
        else:
            collector_verified = verify_detached_signature(block_public_key, canonical.encode("utf-8"), ca_signature, ca_alg)
            if not collector_verified:
                issues.append(_issue("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID", f"verification record {record_id} collector signature is invalid.", Criticality.CRITICAL))
    elif record.get("signature") or record.get("alg"):
        issues.append(_issue("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_SIGNATURE_MISMATCH", f"verification record {record_id} has device signature fields without collector_attestation.", Criticality.CRITICAL))

    authority_verified = native_verified is True or ext_verified is True
    assurance = ("unverifiable" if not checksum_valid else
                 "authority_verified_and_collector_attested" if authority_verified and collector_verified is True else
                 "authority_verified" if authority_verified else
                 "unsupported" if unsupported_format else "recorded")
    result = {
        "id": record.get("id"), "parent_id": record.get("parent_id"),
        "scheme": record.get("scheme"), "provider": record.get("provider"),
        "status": status, "result_code": record.get("result_code"),
        "checked_at_utc": record.get("checked_at_utc"),
        "valid_from_utc": record.get("valid_from_utc"), "valid_until_utc": record.get("valid_until_utc"),
        "response": {"checksum": checksum, "size_bytes": size, "mime": mime, "format": fmt,
                     "disclosure_state": disclosure, "raw_bytes": raw_bytes, "data": data},
        "assurance_level": assurance, "collector_attestation_present": collector is not None,
        "collector_attestation_verified": collector_verified, "external_identity_present": bool(external),
        "external_identity_verified": ext_verified, "native_signature_verified": native_verified,
    }
    return result, issues


def _is_safe_zip_entry_name(name: str) -> bool:
    if not name or name.startswith(("/", "\\")) or "\\" in name:
        return False
    parts = name.split("/")
    return all(part and part not in {".", ".."} for part in parts)


def _validate_manifest_json(value: Any) -> None:
    if not isinstance(value, dict):
        raise ValueError("manifest.json must be a JSON object")
    if value.get("type") != "LukuArchive":
        raise ValueError('manifest.json field type must be "LukuArchive"')
    if not isinstance(value.get("version"), str) or not value["version"]:
        raise ValueError("manifest.json field version must be a non-empty string")
    if not isinstance(value.get("created_at_utc"), int):
        raise ValueError("manifest.json field created_at_utc must be an integer")
    if not isinstance(value.get("description"), str):
        raise ValueError("manifest.json field description must be a string")
    if not isinstance(value.get("blocks_hash"), str) or not value["blocks_hash"]:
        raise ValueError("manifest.json field blocks_hash must be a non-empty string")


def _apply_exporter_key(manifest_extra: dict[str, Any], signer: LukuSigner) -> None:
    """Sets exporter_alg / exporter_public_key from the signer, always overwriting any
    caller-provided values so the manifest always describes the key that signs it."""
    manifest_extra["exporter_public_key"] = signer.public_key_base64
    manifest_extra["exporter_alg"] = signer.alg


def _apply_export_options(manifest_extra: dict[str, Any], options: LukuExportOptions | None) -> dict[str, Any]:
    extra = dict(manifest_extra)
    if options and options.policy:
        policy = {"name": options.policy.name}
        if options.policy.native_continuity_gap_seconds is not None:
            policy["native_continuity_gap_seconds"] = options.policy.native_continuity_gap_seconds
            extra["native_continuity_gap_seconds"] = options.policy.native_continuity_gap_seconds
        extra["policy"] = policy
    return extra
