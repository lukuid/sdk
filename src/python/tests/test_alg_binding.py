# SPDX-License-Identifier: Apache-2.0
"""dotluku "Algorithm Binding": a record of version 1.1 or later signs its `alg` right after
the device public key; earlier or absent versions are the legacy form, accepted only for
ML-DSA-65. `collector_attestation` payloads follow the same rule on the verification record."""
import copy
import hashlib
import json
import unittest
import zipfile

from cryptography.hazmat.primitives import serialization

from _mldsa_pki import _issue, _name, b64, digest_link, genesis_link, serial_hex
from lukuid_sdk.algorithms import SIGNATURE_ALGORITHMS
from lukuid_sdk.luku import LukuDeviceIdentity, LukuFile, LukuSigner, LukuVerifyOptions, _alg_bound, _recompute_record_canonical_string
from test_signature_algorithms import MIXED, OPTIONS, AlgDeviceKey, MixedAlgSampleTests, MixedPki, _critical, _trusted_root

T = 1770823456
NOTE = b"alg-binding-attachment"
NATIVE_TYPES = ("environment", "scan", "biometric")


def der(cert) -> str:
    return b64(cert.public_bytes(serialization.Encoding.DER))


def _sign(device: AlgDeviceKey, record: dict, version: str | None) -> str:
    record["alg"] = device.alg
    if version is None:
        record.pop("version", None)
    else:
        record["version"] = version
    canonical = _recompute_record_canonical_string(record, record["type"], device.device_id, device.public_key_base64)
    record["canonical_string"] = canonical
    record["signature"] = device.sign(canonical.encode("utf-8"))
    return record["signature"]


def _records(device: AlgDeviceKey, identity: dict, version: str | None) -> list[dict]:
    """One record of every device-signed type: three native records chained by ctr, and
    attachment, location and custody records anchored to the first."""
    fw = "v1.0.0"
    natives = [
        {"type": "environment", "id": "ENV-1", "payload": {"ctr": 1, "timestamp_utc": T + 1, "uptime_us": 1, "firmware": fw, "temp_c": 20.5}},
        {"type": "scan", "id": "SCAN-1", "payload": {"ctr": 2, "timestamp_utc": T + 2, "uptime_us": 2, "firmware": fw, "profile": "animal",
                                                    "protocol": "FDX-B", "scan_version": "1.0.0", "tag_id": "981098109810981", "temperature_c": 38.5}},
        {"type": "biometric", "id": "BIO-1", "payload": {"ctr": 3, "timestamp_utc": T + 3, "uptime_us": 3, "firmware": fw, "modality": "fingerprint",
                                                        "match": True, "confidence": 0.98, "checks": "liveness", "template_id_hash": "ab" * 32}},
    ]
    previous = genesis_link(device)
    for record in natives:
        record["previous_signature"] = previous
        record["identity"] = dict(identity)
        previous = digest_link(_sign(device, record, version))
    link = digest_link(natives[0]["signature"])
    aux = [
        {"type": "attachment", "id": "ATT-1", "parent_id": "ENV-1", "parent_signature": link, "timestamp_utc": T + 4,
         "checksum": hashlib.sha256(NOTE).hexdigest(), "mime": "text/plain", "title": "Note", "firmware": fw},
        {"type": "location", "parent_id": "ENV-1", "parent_signature": link, "timestamp_utc": T + 5, "lat": 60.1699, "lng": 24.9384, "firmware": fw},
        {"type": "custody", "id": "CUS-1", "parent_id": "ENV-1", "parent_signature": link, "timestamp_utc": T + 6, "firmware": fw,
         "payload": {"event": "handoff", "status": "received", "context_ref": "shipment-1"}},
    ]
    for record in aux:
        _sign(device, record, version)
    return natives + aux


class AlgBindingArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = MixedPki()
        cls.devices = {alg.name: AlgDeviceKey(alg.name) for alg in SIGNATURE_ALGORITHMS}
        cls.signer = LukuSigner.generate("ML-DSA-65")

    def build(self, alg: str, version: str | None) -> tuple[list[dict], dict, AlgDeviceKey]:
        device = self.devices[alg]
        dac = _issue(_name("LukuID-Device", organization="LUKUID"), device.private_key.public_key(),
                     self.pki.manufacturer_name, self.pki.manufacturer_key, ca=False)
        slac = _issue(_name("LukuID-SLAC", organization="LUKUID"), device.private_key.public_key(),
                      self.pki.heartbeat_name, self.pki.heartbeat_key, ca=False)
        identity = {"dac_serial": serial_hex(dac.serial_number), "slac_serial": serial_hex(slac.serial_number), "last_sync_utc": T - 100}
        common = {"dac_der": der(dac), "attestation_manufacturer_der": der(self.pki.manufacturer),
                  "attestation_intermediate_der": der(self.pki.intermediate), "slac_der": der(slac),
                  "heartbeat_der": der(self.pki.heartbeat), "heartbeat_intermediate_der": der(self.pki.intermediate)}
        return _records(device, identity, version), common, device

    def codes(self, records: list[dict], common: dict, device: AlgDeviceKey) -> list[str]:
        identity = LukuDeviceIdentity(device_id=device.device_id, public_key=device.public_key_base64, vendor="LUKUID")
        block = LukuFile.build_block_from_records(0, 0, None, identity, records, common)
        exported = LukuFile.export_blocks_with_manifest([block], {hashlib.sha256(NOTE).hexdigest(): NOTE}, "Algorithm binding", {}, self.signer)
        with _trusted_root(self.pki.root_pem()):
            return _critical(LukuFile.open_bytes(exported.save_to_bytes()).verify(OPTIONS))

    def test_new_form_records_of_every_type_verify_and_sign_alg_after_public_key(self):
        for alg in self.devices:
            for version in ("1.1", "1.1.0"):
                with self.subTest(alg=alg, version=version):
                    records, common, device = self.build(alg, version)
                    self.assertEqual(self.codes(records, common, device), [])
                    self.assertEqual(sorted(r["type"] for r in records), ["attachment", "biometric", "custody", "environment", "location", "scan"])
                    for record in records:
                        prefix = f"{device.device_id}:{device.public_key_base64}:{alg}:{record['type']}:"
                        self.assertIn(prefix, record["canonical_string"], record["type"])
                        if record["type"] in NATIVE_TYPES:
                            self.assertTrue(record["canonical_string"].startswith(prefix), record["type"])

    def test_changed_alg_on_a_new_form_record_fails(self):
        records, common, device = self.build("ML-DSA-65", "1.1")
        for index, record in enumerate(records):
            with self.subTest(record["type"]):
                tampered = copy.deepcopy(records)
                tampered[index]["alg"] = "ML-DSA-87"
                codes = self.codes(tampered, common, device)
                self.assertIn("RECORD_CANONICAL_MISMATCH", codes)
                self.assertIn("RECORD_ALG_UNSUPPORTED", codes)

    def test_changed_alg_in_record_and_canonical_string_fails(self):
        records, common, device = self.build("ML-DSA-87", "1.1")
        tampered = copy.deepcopy(records)
        tampered[0]["alg"] = "ML-DSA-65"
        tampered[0]["canonical_string"] = tampered[0]["canonical_string"].replace(":ML-DSA-87:", ":ML-DSA-65:", 1)
        codes = self.codes(tampered, common, device)
        self.assertIn("RECORD_ALG_UNSUPPORTED", codes)
        self.assertNotIn("RECORD_CANONICAL_MISMATCH", codes)

    def test_flipping_version_to_legacy_fails(self):
        for alg, code in (("ML-DSA-65", "RECORD_CANONICAL_MISMATCH"), ("ML-DSA-87", "RECORD_ALG_UNSUPPORTED")):
            records, common, device = self.build(alg, "1.1")
            for index, record in enumerate(records):
                for legacy in ("1.0", None):
                    with self.subTest(alg=alg, type=record["type"], version=legacy):
                        tampered = copy.deepcopy(records)
                        if legacy is None:
                            del tampered[index]["version"]
                        else:
                            tampered[index]["version"] = legacy
                        self.assertIn(code, self.codes(tampered, common, device))

    def test_legacy_mldsa65_records_still_verify(self):
        for version in ("1.0", "1.0.0", None):
            with self.subTest(version=version):
                records, common, device = self.build("ML-DSA-65", version)
                for record in records:
                    self.assertNotIn(":ML-DSA-65:", record["canonical_string"])
                self.assertEqual(self.codes(records, common, device), [])

    def test_legacy_records_of_another_alg_are_unsupported(self):
        for version in ("1.0", "1.0.0", None):
            with self.subTest(version=version):
                records, common, device = self.build("ML-DSA-87", version)
                codes = self.codes(records, common, device)
                self.assertEqual(codes.count("RECORD_ALG_UNSUPPORTED"), len(records))
                self.assertNotIn("RECORD_SIGNATURE_INVALID", codes)
                self.assertNotIn("RECORD_CANONICAL_MISMATCH", codes)

    def test_legacy_envelope_of_another_alg_is_unsupported(self):
        for version, expected in (("1.1", []), ("1.0", ["RECORD_ALG_UNSUPPORTED"])):
            records, common, device = self.build("ML-DSA-87", version)
            envelope = {**records[0], "attestation_dac_der": common["dac_der"],
                        "attestation_manufacturer_der": common["attestation_manufacturer_der"],
                        "attestation_intermediate_der": common["attestation_intermediate_der"],
                        "heartbeat_slac_der": common["slac_der"], "heartbeat_der": common["heartbeat_der"],
                        "heartbeat_intermediate_der": common["heartbeat_intermediate_der"],
                        "device": {"vendor": "LUKUID", "device_id": device.device_id, "public_key": device.public_key_base64}}
            with _trusted_root(self.pki.root_pem()):
                codes = _critical(LukuFile.verify_envelope(envelope, OPTIONS))
            self.assertEqual(codes, expected, version)


class AlgBoundVersionTests(unittest.TestCase):
    def test_version_parsing(self):
        for version in ("1.1", "1.1.0", "1.2", "1.10", "2.0", "2.0.1"):
            self.assertTrue(_alg_bound(version), version)
        for version in (None, "", "1", "1.0", "1.0.9", "0.9", "1.x", "v1.1", "1.1.0.0", " 1.1", "1.1-rc", 1.1, 2, ["1", "1"]):
            self.assertFalse(_alg_bound(version), version)


def _verification_record(device: AlgDeviceKey, version: str | None, legacy_payload: bool = False) -> dict:
    """A verification record with a collector_attestation signed over the payload its
    `version` selects (or, with legacy_payload, over the payload without alg)."""
    record = {
        "type": "verification", "id": "VER-1", "parent_id": "ENV-1", "scheme": "eu.vat", "provider": "vies",
        "checked_at_utc": T, "status": "verified", "result_code": "VALID",
        "subject": {"type": "vat", "identifier": "FI12345678", "commitment": ""},
        "response": {"checksum": "ab" * 32, "size_bytes": 10, "mime": "application/json", "format": "json"},
        "device_id": device.device_id, "public_key": device.public_key_base64,
    }
    if version is not None:
        record["version"] = version
    collector = {"device_id": device.device_id, "alg": device.alg, "attested_at_utc": T + 1}
    record["collector_attestation"] = collector
    signing_view = {**record, "version": "1.0"} if legacy_payload else record
    canonical = _recompute_record_canonical_string(signing_view, "verification", device.device_id, device.public_key_base64)
    collector["signature"] = device.sign(canonical.encode("utf-8"))
    record["signature"], record["alg"] = collector["signature"], device.alg
    return record


class CollectorAttestationBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.devices = {alg.name: AlgDeviceKey(alg.name) for alg in SIGNATURE_ALGORITHMS}

    def codes(self, record):
        return _critical(LukuFile.verify_envelope(record, LukuVerifyOptions()))

    def test_new_form_payload_ends_with_alg_and_verifies(self):
        for alg, device in self.devices.items():
            record = _verification_record(device, "1.1")
            canonical = _recompute_record_canonical_string(record, "verification", device.device_id, device.public_key_base64)
            self.assertTrue(canonical.endswith(f":{device.device_id}:{alg}"), alg)
            self.assertEqual(self.codes(record), [], alg)

    def test_new_form_with_relabelled_or_unsigned_alg_fails(self):
        device = self.devices["ML-DSA-65"]
        unsigned = _verification_record(device, "1.1", legacy_payload=True)
        self.assertIn("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID", self.codes(unsigned))
        flipped = _verification_record(device, "1.1")
        flipped["version"] = "1.0"
        self.assertIn("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID", self.codes(flipped))

    def test_legacy_form_only_for_mldsa65(self):
        self.assertEqual(self.codes(_verification_record(self.devices["ML-DSA-65"], "1.0")), [])
        self.assertEqual(self.codes(_verification_record(self.devices["ML-DSA-65"], None)), [])
        for version in ("1.0", None):
            codes = self.codes(_verification_record(self.devices["ML-DSA-87"], version))
            self.assertIn("RECORD_ALG_UNSUPPORTED", codes, version)
            self.assertNotIn("RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID", codes, version)


class SharedMixedAlgSampleBindingTests(unittest.TestCase):
    """samples/dotluku/mixed-alg: the mixed sample is in the version 1.1 form, and its
    legacy-form ML-DSA-87 variant is rejected (see expected.json)."""

    expected = json.loads((MIXED / "expected.json").read_text())

    def verify(self, name):
        return MixedAlgSampleTests.verify(self, name)

    def test_mixed_sample_records_are_alg_bound(self):
        want = self.expected["mixed-algorithms.luku"]
        with zipfile.ZipFile(MIXED / "mixed-algorithms.luku") as archive:
            blocks = [json.loads(line) for line in archive.read("blocks.jsonl").decode().splitlines() if line.strip()]
        for block in blocks:
            prefix = f"{block['device']['device_id']}:{block['device']['public_key']}:"
            for record in block["batch"]:
                self.assertEqual(record["version"], want["record_version"])
                self.assertTrue(record["canonical_string"].startswith(f"{prefix}{record['alg']}:{record['type']}:"))
        self.assertEqual(_critical(self.verify("mixed-algorithms.luku")), want["critical_codes"])

    def test_legacy_87_sample_is_alg_unsupported(self):
        codes = _critical(self.verify("mixed-algorithms-legacy-87.luku"))
        for code in self.expected["mixed-algorithms-legacy-87.luku"]["critical_codes_include"]:
            self.assertIn(code, codes)
        self.assertNotIn("RECORD_SIGNATURE_INVALID", codes)


class RegistryUniqueSizeTests(unittest.TestCase):
    def test_no_two_algorithms_share_a_public_key_or_signature_size(self):
        public_key_sizes = [alg.public_key_bytes for alg in SIGNATURE_ALGORITHMS]
        signature_sizes = [alg.signature_bytes for alg in SIGNATURE_ALGORITHMS]
        self.assertEqual(len(public_key_sizes), len(set(public_key_sizes)))
        self.assertEqual(len(signature_sizes), len(set(signature_sizes)))


if __name__ == "__main__":
    unittest.main()
