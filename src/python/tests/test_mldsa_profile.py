# SPDX-License-Identifier: Apache-2.0
"""dotluku "Signature Algorithm Profile (ML-DSA-65)": digest links, genesis by equality,
Identity Binding Suffix, DAC/SLAC leaf binding, legacy rejection and manifest.sig."""
import base64
import hashlib
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from _mldsa_pki import (
    DeviceKey, MlDsaTestPki, digest_link, export_archive, genesis_link, pinned_test_root, serial_hex, sign_record,
)
from lukuid_sdk.luku import Criticality, LukuFile, LukuVerifyOptions

T = 1770823456
OPTIONS = LukuVerifyOptions(allow_untrusted_roots=False, skip_certificate_temporal_checks=True, trust_profile="dev")


def _chain(device: DeviceKey, identity: dict, count: int = 2) -> list[dict]:
    records, previous = [], genesis_link(device)
    for ctr in range(1, count + 1):
        record = {"type": "environment", "id": f"ENV-{ctr}", "previous_signature": previous, "identity": dict(identity),
                  "payload": {"ctr": ctr, "timestamp_utc": T + ctr, "uptime_us": ctr, "firmware": "v1.0.0", "temp_c": 20.5}}
        previous = digest_link(sign_record(device, record))
        records.append(record)
    return records


class MlDsaProfileTests(unittest.TestCase):
    def setUp(self):
        self.pki = MlDsaTestPki()
        self.device = DeviceKey()
        self.identity, self.certs = self.pki.bind(self.device)

    def verify(self, archive):
        with pinned_test_root(self.pki):
            return archive.verify(OPTIONS)

    def codes(self, archive):
        return [i.code for i in self.verify(archive) if i.criticality == Criticality.CRITICAL]

    def test_valid_archive_verifies_end_to_end(self):
        archive = export_archive(self.device, _chain(self.device, self.identity, 3), self.certs)
        self.assertEqual(self.verify(archive), [])
        manifest = json.loads(archive._manifest_raw)
        self.assertEqual(manifest["exporter_alg"], "ML-DSA-65")
        self.assertEqual(len(base64.b64decode(manifest["exporter_public_key"])), 1952)
        self.assertEqual(len(base64.b64decode(archive.manifest_sig, validate=True)), 3309)

    def test_identity_binding_suffix_is_the_canonical_tail(self):
        record = _chain(self.device, self.identity, 1)[0]
        tail = f":{genesis_link(self.device)}:{self.identity['dac_serial']}:{self.identity['slac_serial']}:{self.identity['last_sync_utc']}"
        self.assertTrue(record["canonical_string"].endswith(tail), record["canonical_string"][-120:])

    def test_serial_keeps_leading_zero_octet(self):
        dac = self.pki.issue_dac(self.device, serial=0x80AB)
        self.assertEqual(serial_hex(dac.serial_number), "0080ab")
        identity, certs = self.pki.bind(self.device, dac=dac)
        self.assertEqual(identity["dac_serial"], "0080ab")
        self.assertEqual(self.codes(export_archive(self.device, _chain(self.device, identity), certs)), [])

    def test_digest_link_chain_break(self):
        records = _chain(self.device, self.identity, 3)
        del records[1]
        self.assertIn("RECORD_CHAIN_BROKEN", self.codes(export_archive(self.device, records, self.certs)))

    def test_genesis_by_equality(self):
        records = _chain(self.device, self.identity, 1)
        records[0]["payload"]["genesis_hash"] = base64.b64encode(bytes(32)).decode()
        sign_record(self.device, records[0])
        self.assertIn("GENESIS_HASH_MISMATCH", self.codes(export_archive(self.device, records, self.certs)))
        records[0]["payload"]["genesis_hash"] = genesis_link(self.device)
        sign_record(self.device, records[0])
        self.assertEqual(self.codes(export_archive(self.device, records, self.certs)), [])

    def test_identity_suffix_tamper(self):
        for field, value in (("dac_serial", "01"), ("slac_serial", "02"), ("last_sync_utc", T - 5)):
            archive = export_archive(self.device, _chain(self.device, self.identity, 1), self.certs)
            archive.blocks[0].batch[0]["identity"][field] = value
            self.assertIn("RECORD_CANONICAL_MISMATCH", self.codes(archive), field)

    def test_dac_leaf_key_mismatch_is_attestation_failed(self):
        other = DeviceKey()
        identity, certs = self.pki.bind(self.device, dac=self.pki.issue_dac(other))
        codes = self.codes(export_archive(self.device, _chain(self.device, identity), certs))
        self.assertIn("ATTESTATION_FAILED", codes)
        self.assertNotIn("RECORD_SIGNATURE_INVALID", codes)

    def test_dac_serial_mismatch_is_attestation_failed(self):
        identity = dict(self.identity, dac_serial="00ff")
        issues = self.verify(export_archive(self.device, _chain(self.device, identity), self.certs))
        self.assertTrue(any(i.code == "ATTESTATION_FAILED" and "DAC leaf serial" in i.message for i in issues))

    def test_slac_leaf_key_mismatch_is_heartbeat_failed(self):
        identity, certs = self.pki.bind(self.device, slac=self.pki.issue_slac(DeviceKey()))
        self.assertIn("HEARTBEAT_VERIFICATION_FAILED", self.codes(export_archive(self.device, _chain(self.device, identity), certs)))

    def test_legacy_ed25519_record_is_alg_unsupported(self):
        key = ed25519.Ed25519PrivateKey.generate()
        public_key = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        canonical = f"LEGACY01:{public_key}:environment:ENV-1:1:{T}:1:v1.0.0"
        envelope = {"type": "environment", "id": "ENV-1", "alg": "ED25519", "canonical_string": canonical,
                    "signature": base64.b64encode(key.sign(canonical.encode())).decode(), "previous_signature": "",
                    "device": {"vendor": "LUKUID", "device_id": "LEGACY01", "public_key": public_key},
                    "payload": {"ctr": 1, "timestamp_utc": T, "uptime_us": 1, "firmware": "v1.0.0"}}
        codes = [i.code for i in LukuFile.verify_envelope(envelope, LukuVerifyOptions(allow_untrusted_roots=True, trust_profile="dev"))]
        self.assertIn("RECORD_ALG_UNSUPPORTED", codes)
        self.assertNotIn("RECORD_SIGNATURE_INVALID", codes)  # no legacy verification path at all

    def test_record_alg_must_be_mldsa65(self):
        records = _chain(self.device, self.identity, 1)
        records[0]["alg"] = "ED25519"
        self.assertIn("RECORD_ALG_UNSUPPORTED", self.codes(export_archive(self.device, records, self.certs)))

    def test_record_with_dac_signature_is_alg_unsupported(self):
        for field in ("dac_signature", "heartbeat_signature"):
            records = _chain(self.device, self.identity, 1)
            records[0]["identity"][field] = base64.b64encode(bytes(3309)).decode()
            self.assertIn("RECORD_ALG_UNSUPPORTED", self.codes(export_archive(self.device, records, self.certs)), field)

    def test_non_mldsa_dac_chain_is_alg_unsupported(self):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        import datetime
        key = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Legacy DAC")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(datetime.datetime(2020, 1, 1)).not_valid_after(datetime.datetime(2100, 1, 1))
                .sign(key, None))
        certs = dict(self.certs, attestation_dac_der=base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode())
        codes = self.codes(export_archive(self.device, _chain(self.device, self.identity), certs))
        self.assertIn("RECORD_ALG_UNSUPPORTED", codes)
        self.assertIn("ATTESTATION_FAILED", codes)

    def test_manifest_sig_tamper(self):
        archive = export_archive(self.device, _chain(self.device, self.identity), self.certs)
        raw = bytearray(base64.b64decode(archive.manifest_sig))
        raw[100] ^= 0x01
        archive.manifest_sig = base64.b64encode(bytes(raw)).decode()
        self.assertIn("MANIFEST_SIGNATURE_INVALID", self.codes(archive))

    def test_manifest_with_legacy_exporter_alg_is_rejected(self):
        archive = export_archive(self.device, _chain(self.device, self.identity), self.certs)
        manifest = json.loads(archive._manifest_raw)
        manifest["exporter_alg"] = "ED25519"
        archive._manifest_raw = json.dumps(manifest, indent=2, sort_keys=True)
        archive.manifest.extra["exporter_alg"] = "ED25519"
        self.assertIn("RECORD_ALG_UNSUPPORTED", self.codes(archive))

    def test_aux_records_without_identity_end_with_empty_suffix(self):
        records = _chain(self.device, self.identity, 1)
        note = b"note"
        attachment = {"type": "attachment", "id": "ATT-1", "parent_id": "ENV-1", "parent_signature": digest_link(records[0]["signature"]),
                      "timestamp_utc": T + 5, "firmware": "v1.0.0", "checksum": hashlib.sha256(note).hexdigest(), "mime": "text/plain", "title": "n"}
        sign_record(self.device, attachment)
        self.assertTrue(attachment["canonical_string"].endswith(":::"))
        archive = export_archive(self.device, records + [attachment], self.certs, {hashlib.sha256(note).hexdigest(): note})
        self.assertEqual(self.codes(archive), [])


if __name__ == "__main__":
    unittest.main()
