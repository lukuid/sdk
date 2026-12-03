# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
import io
import json
import unittest
import zipfile
from pathlib import Path

from lukuid_sdk import (
    Criticality,
    LUKU_MIMETYPE,
    LukuDeviceIdentity,
    LukuFile,
    LukuSigner,
    LukuVerifyOptions,
)
from lukuid_sdk.luku import LukuExportOptions, LukuPolicy

from _mldsa_pki import DeviceKey, MlDsaTestPki, digest_link, export_archive, genesis_link, pinned_test_root, sign_record


class LukuArchiveTests(unittest.TestCase):
    @staticmethod
    def create_test_signer() -> LukuSigner:
        return LukuSigner.generate()

    @staticmethod
    def sign_canonical(signer: LukuSigner, canonical: str) -> str:
        from lukuid_sdk.attestation import sign_detached

        return sign_detached(signer.private_key_pem, canonical.encode("utf-8"))

    @staticmethod
    def build_test_options() -> LukuVerifyOptions:
        return LukuVerifyOptions(
            allow_untrusted_roots=True,
            skip_certificate_temporal_checks=True,
            trusted_external_fingerprints=[],
            trust_profile="dev",
        )

    @staticmethod
    def sample_path(name: str) -> Path:
        start = Path(__file__).resolve()
        for root in start.parents:
            for version in ("1.0.0", "1.0"):
                candidate = root / "samples" / "dotluku" / "dev" / version / name
                if candidate.exists():
                    return candidate
        raise FileNotFoundError(f"Missing sample archive {name} while searching ancestors of {start}")

    @staticmethod
    def current_sample_path(name: str) -> Path:
        # Current-format real exports under the test PKI (samples/dotluku/test/1.1.0/README.md).
        start = Path(__file__).resolve()
        for root in start.parents:
            candidate = root / "samples" / "dotluku" / "test" / "1.1.0" / name
            if candidate.exists():
                return candidate
        raise FileNotFoundError(f"Missing current sample archive {name} while searching ancestors of {start}")

    @staticmethod
    def current_sample_options(**overrides) -> LukuVerifyOptions:
        options = dict(allow_untrusted_roots=True, skip_certificate_temporal_checks=True, trusted_external_fingerprints=[], trust_profile="test")
        options.update(overrides)
        return LukuVerifyOptions(**options)

    @classmethod
    def sign_in_place(cls, signer: LukuSigner, record: dict, device_id: str) -> str:
        # Signs the record over the canonical string recomputed from its own fields (LUKU.md Field Order rule).
        from lukuid_sdk.luku import _recompute_record_canonical_string

        record.setdefault("alg", "ML-DSA-65")
        canonical = _recompute_record_canonical_string(record, record["type"], device_id, signer.public_key_base64)
        record["canonical_string"] = canonical
        record["signature"] = cls.sign_canonical(signer, canonical)
        return record["signature"]

    @staticmethod
    def animal_scan(record_id: str, device_id: str, public_key: str) -> dict:
        return {"type": "scan", "id": record_id, "device_id": device_id, "public_key": public_key, "vendor": "LUKUID", "previous_signature": "genesis_fake",
                "payload": {"ctr": 1, "timestamp_utc": 1000, "uptime_us": 1000000, "profile": "animal", "firmware": "v1.0.0", "protocol": "FDX-B",
                            "scan_version": "1.0", "tag_id": "999000000000001", "genesis_hash": "genesis_fake"}}

    @staticmethod
    def external_identity_fixture() -> dict[str, object]:
        start = Path(__file__).resolve()
        for root in start.parents:
            candidate = root / "samples" / "external_identity" / "dev" / "self_signed_ed25519.json"
            if candidate.exists():
                return json.loads(candidate.read_text(encoding="utf-8"))
        raise FileNotFoundError(f"Missing external identity fixture while searching ancestors of {start}")

    def create_valid_export(self, device_id: str):
        signer = self.create_test_signer()
        identity = LukuDeviceIdentity(device_id=device_id, public_key=signer.public_key_base64, vendor="LUKUID")
        public_key = signer.public_key_base64

        p1 = {"ctr": 1, "timestamp_utc": 1000, "profile": "animal", "protocol": "FDX-B", "scan_version": "v1.0", "tag_id": "982000000000001", "temperature_c": 38.5, "genesis_hash": "genesis_fake"}
        c1 = f"{device_id}:{public_key}:scan:1:1:1000::animal:::FDX-B:v1.0:982000000000001:38.50::genesis_fake:::"
        sig1 = self.sign_canonical(signer, c1)
        link1 = digest_link(sig1)

        p2 = {"ctr": 2, "timestamp_utc": 1005, "profile": "animal", "protocol": "FDX-B", "scan_version": "v1.0", "tag_id": "982000000000002", "temperature_c": 38.6, "genesis_hash": "genesis_fake"}
        c2 = f"{device_id}:{public_key}:scan:2:2:1005::animal:::FDX-B:v1.0:982000000000002:38.60::{link1}:::"
        sig2 = self.sign_canonical(signer, c2)
        link2 = digest_link(sig2)

        p3 = {"ctr": 3, "timestamp_utc": 1010, "profile": "animal", "protocol": "FDX-B", "scan_version": "v1.0", "tag_id": "982000000000003", "temperature_c": 38.7, "genesis_hash": "genesis_fake"}
        c3 = f"{device_id}:{public_key}:scan:3:3:1010::animal:::FDX-B:v1.0:982000000000003:38.70::{link2}:::"
        sig3 = self.sign_canonical(signer, c3)

        records = [
            {
                "id": "1",
                "type": "scan",
                "alg": "ML-DSA-65",
                "signature": sig1,
                "previous_signature": "genesis_fake",
                "canonical_string": c1,
                "payload": p1,
            },
            {
                "id": "2",
                "type": "scan",
                "alg": "ML-DSA-65",
                "signature": sig2,
                "previous_signature": link1,
                "canonical_string": c2,
                "payload": p2,
            },
            {
                "id": "3",
                "type": "scan",
                "alg": "ML-DSA-65",
                "signature": sig3,
                "previous_signature": link2,
                "canonical_string": c3,
                "payload": p3,
            },
        ]

        exported = LukuFile.export_with_identity(records, identity, {}, signer)
        reopened = LukuFile.open_bytes(exported.save_to_bytes())
        return reopened, signer

    @staticmethod
    def has_issue(issues, *codes) -> bool:
        return any(issue.code in codes for issue in issues)

    def test_exports_and_reopens_archives(self):
        signer = self.create_test_signer()
        identity = LukuDeviceIdentity(device_id="LUK-TEST", public_key=signer.public_key_base64, vendor="LUKUID")
        exported = LukuFile.export(
            [
                {
                    "type": "scan",
                    "signature": self.sign_canonical(signer, "can1"),
                    "previous_signature": "genesis_fake",
                    "canonical_string": "can1",
                    "payload": {"ctr": 1, "timestamp_utc": 1000},
                }
            ],
            identity,
            {},
            signer,
        )
        reopened = LukuFile.open_bytes(exported.save_to_bytes())
        self.assertEqual(reopened.manifest.version, "1.0.0")
        self.assertEqual(len(reopened.blocks), 1)
        self.assertEqual(len(reopened.blocks[0].batch), 1)

    def test_preserves_temporal_continuity_manifest_metadata(self):
        signer = self.create_test_signer()
        identity = LukuDeviceIdentity(device_id="LUK-META", public_key=signer.public_key_base64, vendor="LUKUID")
        canonical = "manifest-extra-scan"
        block = LukuFile.build_block_from_records(
            block_id=0,
            timestamp_utc=1000,
            previous_block_hash=None,
            default_device=identity,
            batch=[{
                "type": "scan",
                "signature": self.sign_canonical(signer, canonical),
                "previous_signature": "genesis_fake",
                "canonical_string": canonical,
                "payload": {"ctr": 1, "timestamp_utc": 1000, "genesis_hash": "genesis_fake"},
            }],
            common_certs=None,
        )

        exported = LukuFile.export_blocks_with_manifest(
            [block],
            {},
            "Manifest extra parity",
            {
                "native_continuity_gap_seconds": 600,
                "lukuid_block_reasons": [{
                    "block_id": 0,
                    "code": "archive_start",
                    "label": "Block start",
                    "detail_code": None,
                    "detail_label": None,
                }],
            },
            signer,
        )
        reopened = LukuFile.open_bytes(exported.save_to_bytes())
        self.assertEqual(reopened.manifest.extra.get("native_continuity_gap_seconds"), 600)
        self.assertEqual(
            reopened.manifest.extra.get("lukuid_block_reasons"),
            [{
                "block_id": 0,
                "code": "archive_start",
                "label": "Block start",
                "detail_code": None,
                "detail_label": None,
            }],
        )

    def test_builds_block_fallback_cert_fields(self):
        identity = LukuDeviceIdentity(device_id="LUK-TEST", public_key=bytes(32).hex())
        block = LukuFile.build_block_from_records(
            block_id=0,
            timestamp_utc=1000,
            previous_block_hash=None,
            default_device=identity,
            batch=[{"type": "scan", "signature": "sig1", "canonical_string": "can1", "payload": {"ctr": 1, "timestamp_utc": 1000}}],
            common_certs={"dac_der": "mock_dac_der", "attestation_root_fingerprint": "mock_fingerprint"},
        )
        self.assertEqual(block.attestation_dac_der, "mock_dac_der")
        self.assertEqual(block.attestation_root_fingerprint, "mock_fingerprint")

    def test_verifies_a_valid_archive(self):
        archive, _ = self.create_valid_export("LUK-VALID")
        issues = archive.verify(self.build_test_options())
        self.assertFalse(any(issue.criticality == Criticality.CRITICAL for issue in issues))

    def test_requires_native_continuity_when_requested(self):
        signer = self.create_test_signer()
        identity = LukuDeviceIdentity(device_id="LUK-CONT", public_key=signer.public_key_base64, vendor="LUKUID")
        env1_signature = self.sign_canonical(signer, "env-1")
        archive = LukuFile.export_with_identity(
            [
                {
                    "type": "environment",
                    "alg": "ML-DSA-65",
                    "signature": env1_signature,
                    "previous_signature": "genesis_fake",
                    "canonical_string": "env-1",
                    "payload": {"ctr": 1, "timestamp_utc": 1000, "genesis_hash": "genesis_fake"},
                },
                {
                    "type": "environment",
                    "alg": "ML-DSA-65",
                    "signature": self.sign_canonical(signer, "env-2"),
                    "previous_signature": digest_link(env1_signature),
                    "canonical_string": "env-2",
                    "payload": {"ctr": 2, "timestamp_utc": 2000, "genesis_hash": "genesis_fake"},
                },
            ],
            identity,
            {},
            signer,
            LukuExportOptions(policy=LukuPolicy(name="environment", native_continuity_gap_seconds=600)),
        )
        issues = archive.verify(
            LukuVerifyOptions(
                allow_untrusted_roots=True,
                skip_certificate_temporal_checks=True,
                trust_profile="dev",
                require_continuity=True,
            )
        )
        self.assertTrue(self.has_issue(issues, "CONTINUITY_GAP_EXCEEDED"))

    def test_rejects_untrusted_external_identity_endorsements(self):
        fixture = self.external_identity_fixture()
        signer = self.create_test_signer()
        identity = LukuDeviceIdentity(device_id="LUK-EXT", public_key=signer.public_key_base64, vendor="LUKUID")
        canonical = "attachment-ext"
        archive = LukuFile.export_with_identity(
            [{
                "type": "attachment",
                "id": "ATT-EXT-1",
                "signature": self.sign_canonical(signer, canonical),
                "previous_signature": "",
                "canonical_string": canonical,
                "checksum": fixture["checksum"],
                "external_identity": {
                    "endorser_id": fixture["endorser_id"],
                    "root_fingerprint": fixture["root_fingerprint"],
                    "cert_chain_der": fixture["cert_chain_der"],
                    "signature": fixture["signature"],
                },
            }],
            identity,
            {str(fixture["checksum"]): str(fixture["attachment_utf8"]).encode("utf-8")},
            signer,
        )

        trusted = archive.verify(
            LukuVerifyOptions(
                allow_untrusted_roots=True,
                skip_certificate_temporal_checks=True,
                trust_profile="dev",
                trusted_external_fingerprints=[str(fixture["root_fingerprint"])],
            )
        )
        self.assertFalse(self.has_issue(trusted, "EXTERNAL_IDENTITY_VERIFICATION_FAILED"))

        untrusted = archive.verify(
            LukuVerifyOptions(
                allow_untrusted_roots=True,
                skip_certificate_temporal_checks=True,
                trust_profile="dev",
                trusted_external_fingerprints=[],
            )
        )
        self.assertTrue(self.has_issue(untrusted, "EXTERNAL_IDENTITY_VERIFICATION_FAILED"))

    def test_detects_record_deletion(self):
        archive, _ = self.create_valid_export("LUK-DEL")
        archive.blocks[0].batch.pop(1)
        self.assertTrue(self.has_issue(archive.verify(self.build_test_options()), "RECORD_CHAIN_BROKEN"))

    def test_detects_record_injection(self):
        archive, _ = self.create_valid_export("LUK-INJ")
        archive.blocks[0].batch.insert(1, {"type": "scan", "signature": "fake_sig", "previous_signature": "doesnt_matter", "payload": {"ctr": 2, "timestamp_utc": 1002}})
        self.assertTrue(self.has_issue(archive.verify(self.build_test_options()), "RECORD_CHAIN_BROKEN", "RECORD_SIGNATURE_INVALID"))

    def test_detects_time_regression(self):
        archive, _ = self.create_valid_export("LUK-TIME")
        archive.blocks[0].batch[1]["payload"]["timestamp_utc"] = 999
        self.assertTrue(self.has_issue(archive.verify(self.build_test_options()), "TIME_REGRESSION"))

    def test_detects_counter_regression(self):
        archive, _ = self.create_valid_export("LUK-CTR")
        archive.blocks[0].batch[1]["payload"]["ctr"] = 1
        self.assertTrue(self.has_issue(archive.verify(self.build_test_options()), "COUNTER_REGRESSION"))

    def test_detects_export_tampering(self):
        archive, _ = self.create_valid_export("LUK-EXP")
        archive.blocks[0].block_id = 999
        tampered = LukuFile.open_bytes(archive.save_to_bytes())
        self.assertTrue(self.has_issue(tampered.verify(self.build_test_options()), "BLOCKS_HASH_MISMATCH"))

    def test_detects_attachment_corruption(self):
        archive, _ = self.create_valid_export("LUK-ATT")
        checksum = archive.add_attachment(b"valid_data")
        archive.blocks[0].batch.append({"type": "attachment", "checksum": checksum, "payload": {"ctr": 3}})
        archive.attachments[checksum] = b"tampered_data"
        self.assertTrue(self.has_issue(archive.verify(self.build_test_options()), "ATTACHMENT_CORRUPT"))

    def test_keeps_attested_attachments_out_of_the_native_chain(self):
        signer = self.create_test_signer()
        device_id = "LUK-ATTEST"
        attachment_bytes = b"desktop-added-attachment"
        checksum = hashlib.sha256(attachment_bytes).hexdigest()
        pk = signer.public_key_base64
        scan = self.animal_scan("SCAN-ATTEST-1", device_id, pk)
        scan_sig = self.sign_in_place(signer, scan, device_id)
        attachment = {"type": "attachment", "id": "ATT-ATTEST-1", "parent_record_id": "SCAN-ATTEST-1", "parent_id": "SCAN-ATTEST-1", "device_id": device_id, "public_key": pk, "vendor": "LUKUID", "parent_signature": digest_link(scan_sig), "timestamp_utc": 1001, "checksum": checksum, "mime": "text/plain", "title": "Desktop Note"}
        self.sign_in_place(signer, attachment, device_id)
        environment = {"type": "environment", "id": "ENV-ATTEST-1", "device_id": device_id, "public_key": pk, "vendor": "LUKUID", "previous_signature": digest_link(scan_sig), "payload": {"ctr": 2, "timestamp_utc": 1002}}
        self.sign_in_place(signer, environment, device_id)
        block = LukuFile.build_block_from_records(
            block_id=0,
            timestamp_utc=1003,
            previous_block_hash=None,
            default_device=LukuDeviceIdentity(device_id=device_id, public_key=pk, vendor="LUKUID"),
            batch=[scan, attachment, environment],
            common_certs=None,
        )
        exported = LukuFile.export_blocks_with_manifest([block], {checksum: attachment_bytes}, "Attested attachment export", {}, signer)
        reopened = LukuFile.open_bytes(exported.save_to_bytes())
        issues = reopened.verify(self.build_test_options())
        self.assertFalse(any(issue.criticality == Criticality.CRITICAL for issue in issues))
        self.assertFalse(self.has_issue(issues, "RECORD_CHAIN_BROKEN"))

    def test_keeps_attested_custody_records_out_of_the_native_chain(self):
        signer = self.create_test_signer()
        device_id = "LUK-CUSTODY"
        pk = signer.public_key_base64
        scan = self.animal_scan("SCAN-CUSTODY-1", device_id, pk)
        scan_sig = self.sign_in_place(signer, scan, device_id)
        custody = {"type": "custody", "id": "CUSTODY-1", "parent_record_id": "SCAN-CUSTODY-1", "parent_id": "SCAN-CUSTODY-1", "device_id": device_id, "public_key": pk, "vendor": "LUKUID", "parent_signature": digest_link(scan_sig), "timestamp_utc": 1001, "payload": {"event": "handoff", "status": "received", "context_ref": "shipment-123"}}
        self.sign_in_place(signer, custody, device_id)
        environment = {"type": "environment", "id": "ENV-CUSTODY-1", "device_id": device_id, "public_key": pk, "vendor": "LUKUID", "previous_signature": digest_link(scan_sig), "payload": {"ctr": 2, "timestamp_utc": 1002}}
        self.sign_in_place(signer, environment, device_id)
        block = LukuFile.build_block_from_records(
            block_id=0,
            timestamp_utc=1003,
            previous_block_hash=None,
            default_device=LukuDeviceIdentity(device_id=device_id, public_key=pk, vendor="LUKUID"),
            batch=[scan, custody, environment],
            common_certs=None,
        )
        exported = LukuFile.export_blocks_with_manifest([block], {}, "Attested custody export", {}, signer)
        reopened = LukuFile.open_bytes(exported.save_to_bytes())
        issues = reopened.verify(self.build_test_options())
        self.assertFalse(any(issue.criticality == Criticality.CRITICAL for issue in issues))
        self.assertFalse(self.has_issue(issues, "RECORD_CHAIN_BROKEN"))

    def test_fails_strict_attestation_when_the_chain_is_fake(self):
        archive, _ = self.create_valid_export("LUK-STRICT")
        archive.blocks[0].attestation_dac_der = b"fake_der_data".hex()
        issues = archive.verify(LukuVerifyOptions(allow_untrusted_roots=False, skip_certificate_temporal_checks=True, trust_profile="dev"))
        self.assertTrue(self.has_issue(issues, "ATTESTATION_FAILED", "ATTESTATION_CHAIN_MISSING"))

    def test_rejects_structurally_invalid_archives(self):
        with self.assertRaises(Exception):
            LukuFile.open_bytes(b"just random garbage bytes")

        wrong_mime = io.BytesIO()
        with zipfile.ZipFile(wrong_mime, "w") as archive:
            archive.writestr("mimetype", b"application/pdf", compress_type=zipfile.ZIP_STORED)
        with self.assertRaisesRegex(Exception, "Invalid mimetype"):
            LukuFile.open_bytes(wrong_mime.getvalue())

        missing_manifest = io.BytesIO()
        with zipfile.ZipFile(missing_manifest, "w") as archive:
            archive.writestr("mimetype", LUKU_MIMETYPE.encode("utf-8"), compress_type=zipfile.ZIP_STORED)
        with self.assertRaisesRegex(Exception, "manifest.json missing"):
            LukuFile.open_bytes(missing_manifest.getvalue())

    @staticmethod
    def build_mldsa_two_block_archive(profile_unit: str = "lukuid-test"):
        """A trusted ML-DSA-65 archive under a throwaway PKI: three chained native records in
        block 0 and one later record in block 1 (whose previous_signature is a floating anchor)."""
        pki = MlDsaTestPki(profile_unit)
        device = DeviceKey()
        identity, certs = pki.bind(device)
        records = []
        previous = genesis_link(device)
        for ctr in (1, 2, 3, 4):
            record = {"type": "environment", "id": f"ENV-{ctr}", "previous_signature": previous, "identity": dict(identity),
                      "payload": {"ctr": ctr, "timestamp_utc": 1770823456 + ctr, "uptime_us": ctr, "firmware": "v1.0.0", "temp_c": 20.0 + ctr}}
            previous = digest_link(sign_record(device, record))
            records.append(record)
        first = export_archive(device, records[:3], certs)
        second = export_archive(device, records[3:], certs)
        first.merge(second, device.exporter())
        return pki, LukuFile.open_bytes(first.save_to_bytes()).save_to_bytes()

    def test_mutates_real_sample_archives_in_memory(self):
        pki, sample_bytes = self.build_mldsa_two_block_archive()
        options = LukuVerifyOptions(allow_untrusted_roots=False, skip_certificate_temporal_checks=True, trust_profile="test")

        def verify(archive):
            with pinned_test_root(pki):
                return archive.verify(options)

        original = LukuFile.open_bytes(sample_bytes)
        self.assertEqual(len(original.blocks), 2)
        self.assertFalse(any(issue.criticality == Criticality.CRITICAL for issue in verify(original)), verify(original))

        invalid_signature = LukuFile.open_bytes(sample_bytes)
        invalid_signature.blocks[0].batch[0]["signature"] = "not_base64_data!!!"
        self.assertTrue(self.has_issue(verify(invalid_signature), "RECORD_SIGNATURE_INVALID", "ATTESTATION_FAILED"))

        mutated_canonical = LukuFile.open_bytes(sample_bytes)
        mutated_canonical.blocks[0].batch[0]["canonical_string"] += "X"
        self.assertTrue(self.has_issue(verify(mutated_canonical), "RECORD_SIGNATURE_INVALID"))

        broken_chain = LukuFile.open_bytes(sample_bytes)
        broken_chain.blocks[0].batch[1]["previous_signature"] = "broken_link"
        self.assertTrue(self.has_issue(verify(broken_chain), "RECORD_CHAIN_BROKEN"))

        floating_anchor = LukuFile.open_bytes(sample_bytes)
        floating_anchor.blocks[1].batch[0]["previous_signature"] = "floating_anchor_test"
        self.assertFalse(self.has_issue(verify(floating_anchor), "RECORD_CHAIN_BROKEN"))

        regressed_counter = LukuFile.open_bytes(sample_bytes)
        regressed_counter.blocks[0].batch[1]["payload"]["ctr"] = 0
        self.assertTrue(self.has_issue(verify(regressed_counter), "COUNTER_REGRESSION"))

    def test_digest_link_is_compared_to_the_hash_of_the_raw_signature(self):
        pki, sample_bytes = self.build_mldsa_two_block_archive()
        options = LukuVerifyOptions(allow_untrusted_roots=False, skip_certificate_temporal_checks=True, trust_profile="test")
        archive = LukuFile.open_bytes(sample_bytes)
        batch = archive.blocks[0].batch
        self.assertEqual(batch[1]["previous_signature"], digest_link(batch[0]["signature"]))
        # The full base64 signature text (the pre-ML-DSA link form) is not a valid link.
        batch[1]["previous_signature"] = batch[0]["signature"]
        with pinned_test_root(pki):
            issues = archive.verify(options)
        self.assertTrue(self.has_issue(issues, "RECORD_CHAIN_BROKEN"))

    def test_verifies_the_shipped_sample_directory(self):
        # The committed samples are legacy Ed25519 evidence: every one is rejected, never verified.
        for name in ("first-passable-verification-sample.luku", "signature-mismatch.luku", "invalid-chain.luku"):
            for options in (self.current_sample_options(), self.current_sample_options(allow_untrusted_roots=False)):
                issues = LukuFile.open(self.current_sample_path(name)).verify(options)
                self.assertTrue(self.has_issue(issues, "RECORD_ALG_UNSUPPORTED"), name)
                self.assertFalse(self.has_issue(issues, "RECORD_SIGNATURE_INVALID"), name)
        for name in ("first-passable-verification-sample.luku", "signature-mismatch.luku", "invalid-chain.luku", "chain-tampered.luku"):
            issues = LukuFile.open(self.sample_path(name)).verify(self.build_test_options())
            self.assertTrue(self.has_issue(issues, "RECORD_ALG_UNSUPPORTED"), name)

        # A test-PKI archive passes its own profile and is rejected by dev and prod.
        pki, data = self.build_mldsa_two_block_archive("lukuid-test")
        passable = LukuFile.open_bytes(data)
        with pinned_test_root(pki):
            test_issues = passable.verify(LukuVerifyOptions(allow_untrusted_roots=False, skip_certificate_temporal_checks=True, trust_profile="test"))
            dev_issues = passable.verify(LukuVerifyOptions(allow_untrusted_roots=False, skip_certificate_temporal_checks=True, trust_profile="dev"))
            prod_issues = passable.verify(LukuVerifyOptions(allow_untrusted_roots=False, skip_certificate_temporal_checks=True, trust_profile="prod"))
        self.assertFalse(any(issue.criticality == Criticality.CRITICAL for issue in test_issues), test_issues)
        self.assertTrue(any(issue.code == "ATTESTATION_FAILED" and "trust profile" in issue.message for issue in dev_issues))
        self.assertTrue(any(issue.code == "ATTESTATION_FAILED" and "trust profile" in issue.message for issue in prod_issues))

if __name__ == "__main__":
    unittest.main()
