"""Every device-signed record binds the firmware that signed it (dotluku "Firmware Binding").

The committed samples are legacy Ed25519 exports from the test-PKI Environment card and
Animal Reader: they are now rejected (RECORD_ALG_UNSUPPORTED). The firmware-binding rules are
exercised on equivalent ML-DSA-65 archives built under a throwaway test PKI.
"""
import hashlib
import unittest
from pathlib import Path

from _mldsa_pki import DeviceKey, MlDsaTestPki, digest_link, export_archive, genesis_link, pinned_test_root, sign_record
from lukuid_sdk.luku import Criticality, LukuFile, LukuVerifyOptions

SAMPLES_DIR = Path(__file__).resolve().parents[3] / "samples" / "dotluku" / "test" / "1.1.0"
SAMPLE_FILES = ["firmware-bound-environment.luku", "firmware-bound-reader.luku", "first-passable-verification-sample.luku"]
SAMPLES = ["environment", "reader"]
# Index of `firmware` in each type's canonical string (version 1.1 form: `alg` follows the
# public key), and whether it lives in `payload`.
SLOT = {
    "scan": (10, True),
    "environment": (8, True),
    "attachment": (8, False),
    "custody": (8, False),
    "location": (7, False),
}
T = 1770823456
NOTE = b"firmware-binding-attachment"


def holder(record):
    return record["payload"] if SLOT[record["type"]][1] else record


def set_slot(record, value):
    parts = record["canonical_string"].split(":")
    index = SLOT[record["type"]][0]
    if value is None:
        del parts[index]
    else:
        parts[index] = value
    record["canonical_string"] = ":".join(parts)


def _build(kind: str, firmware: str | None = "v1.0.0"):
    """One ML-DSA-65 archive: a native record (environment or scan) plus attachment,
    custody and location records anchored to it."""
    pki = MlDsaTestPki("lukuid-test")
    device = DeviceKey()
    identity, certs = pki.bind(device)
    fw = {"firmware": firmware} if firmware else {}
    if kind == "environment":
        native = {"type": "environment", "id": "ENV-1", "previous_signature": genesis_link(device), "identity": identity,
                  "payload": {"ctr": 1, "timestamp_utc": T, "uptime_us": 1000, "temp_c": 21.5, **fw}}
    else:
        native = {"type": "scan", "id": "SCAN-1", "previous_signature": genesis_link(device), "identity": identity,
                  "payload": {"ctr": 1, "timestamp_utc": T, "uptime_us": 1000, "profile": "animal", "protocol": "FDX-B",
                              "scan_version": "1.0.0", "tag_id": "981098109810981", "temperature_c": 38.5, **fw}}
    sign_record(device, native)
    link = digest_link(native["signature"])
    parent = native["id"]
    attachment = {"type": "attachment", "id": "ATT-1", "parent_id": parent, "parent_signature": link, "timestamp_utc": T + 1,
                  "checksum": hashlib.sha256(NOTE).hexdigest(), "mime": "text/plain", "title": "Note", **fw}
    custody = {"type": "custody", "id": "CUS-1", "parent_id": parent, "parent_signature": link, "timestamp_utc": T + 2,
               "payload": {"event": "handoff", "status": "received", "context_ref": "shipment-1"}, **fw}
    location = {"type": "location", "parent_id": parent, "parent_signature": link, "timestamp_utc": T + 3,
                "lat": 60.1699, "lng": 24.9384, **fw}
    for record in (attachment, custody, location):
        sign_record(device, record)
    archive = export_archive(device, [native, attachment, custody, location], certs,
                             {hashlib.sha256(NOTE).hexdigest(): NOTE})
    return pki, archive.save_to_bytes()


class FirmwareBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.built = {name: _build(name) for name in SAMPLES}

    def open(self, name):
        return LukuFile.open_bytes(self.built[name][1])

    def critical_codes(self, name, luku):
        with pinned_test_root(self.built[name][0]):
            issues = luku.verify(LukuVerifyOptions(trust_profile="test"))
        return [issue.code for issue in issues if issue.criticality == Criticality.CRITICAL]

    def tampered(self, name, index, edit):
        luku = self.open(name)
        edit(luku.blocks[0].batch[index])
        return self.critical_codes(name, luku)

    def test_legacy_ed25519_samples_are_rejected(self):
        for name in SAMPLE_FILES:
            issues = LukuFile.open_bytes((SAMPLES_DIR / name).read_bytes()).verify(LukuVerifyOptions(trust_profile="test"))
            self.assertTrue(any(i.code == "RECORD_ALG_UNSUPPORTED" and i.criticality == Criticality.CRITICAL for i in issues), name)
            self.assertFalse(any(i.code == "RECORD_SIGNATURE_INVALID" for i in issues), name)

    def test_samples_verify(self):
        for name in SAMPLES:
            self.assertEqual(self.critical_codes(name, self.open(name)), [], name)

    def test_every_record_signs_its_firmware_in_the_prefix(self):
        seen = []
        for name in SAMPLES:
            for record in self.open(name).blocks[0].batch:
                index = SLOT[record["type"]][0]
                self.assertEqual(holder(record)["firmware"], "v1.0.0", (name, record["type"]))
                self.assertEqual(record["canonical_string"].split(":")[index], "v1.0.0", (name, record["type"]))
                seen.append(record["type"])
        self.assertEqual(sorted(seen), ["attachment", "attachment", "custody", "custody", "environment", "location", "location", "scan"])

    def test_changed_or_removed_firmware_field_is_a_canonical_mismatch(self):
        for name in SAMPLES:
            for index in range(4):
                codes = self.tampered(name, index, lambda r: holder(r).__setitem__("firmware", "v9.9.9"))
                self.assertIn("RECORD_CANONICAL_MISMATCH", codes, (name, index))
                self.assertNotIn("RECORD_SIGNATURE_INVALID", codes, (name, index))
                codes = self.tampered(name, index, lambda r: holder(r).pop("firmware"))
                self.assertIn("RECORD_CANONICAL_MISMATCH", codes, (name, index, "removed"))

    def test_firmware_changed_in_the_signed_string_fails_the_signature(self):
        def edit(record):
            holder(record)["firmware"] = "v9.9.9"
            set_slot(record, "v9.9.9")

        for name in SAMPLES:
            for index in range(4):
                codes = self.tampered(name, index, edit)
                self.assertIn("RECORD_SIGNATURE_INVALID", codes, (name, index))
                self.assertNotIn("RECORD_CANONICAL_MISMATCH", codes, (name, index))

    def test_firmware_bound_record_cannot_pass_as_one_from_before_the_rule(self):
        def edit(record):
            holder(record).pop("firmware")
            set_slot(record, None)

        for name in SAMPLES:
            for index in range(4):
                if self.open(name).blocks[0].batch[index]["type"] == "scan":
                    continue  # scan has always had the slot
                codes = self.tampered(name, index, edit)
                self.assertIn("RECORD_SIGNATURE_INVALID", codes, (name, index))
                self.assertNotIn("RECORD_CANONICAL_MISMATCH", codes, (name, index))

    def test_records_from_before_firmware_binding_verify_with_a_warning(self):
        pki, data = _build("environment", firmware=None)
        with pinned_test_root(pki):
            issues = LukuFile.open_bytes(data).verify(LukuVerifyOptions(trust_profile="test"))
        self.assertFalse([i for i in issues if i.criticality == Criticality.CRITICAL])
        warned = [i for i in issues if i.code == "RECORD_FIRMWARE_MISSING"]
        self.assertTrue(warned)
        self.assertTrue(all(i.criticality == Criticality.WARNING for i in warned))
        for name in SAMPLES:
            with pinned_test_root(self.built[name][0]):
                issues = self.open(name).verify(LukuVerifyOptions(trust_profile="test"))
            self.assertFalse([i for i in issues if i.code == "RECORD_FIRMWARE_MISSING"], name)

    def test_stripped_firmware_is_flagged_as_missing(self):
        for name in SAMPLES:
            for index in range(4):
                luku = self.open(name)
                holder(luku.blocks[0].batch[index]).pop("firmware")
                with pinned_test_root(self.built[name][0]):
                    issues = luku.verify(LukuVerifyOptions(trust_profile="test"))
                self.assertTrue(any(i.code == "RECORD_FIRMWARE_MISSING" for i in issues), (name, index))


if __name__ == "__main__":
    unittest.main()
