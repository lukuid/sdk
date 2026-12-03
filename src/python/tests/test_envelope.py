# SPDX-License-Identifier: Apache-2.0
import base64
import json
import unittest
from pathlib import Path
from lukuid_sdk import LukuFile, LukuVerifyOptions
from lukuid_sdk.luku import Criticality

from _mldsa_pki import DeviceKey, MlDsaTestPki, build_mldsa_envelope, pinned_test_root

def resolve_sample() -> Path:
    current = Path(__file__).parent.resolve()
    while True:
        candidate = current / "samples" / "envelopes" / "dev" / "1.0.0" / "valid_envelope.json"
        if candidate.exists():
            return candidate
        parent = current.parent
        if parent == current:
            break
        current = parent
    return Path(__file__).parent / ".." / ".." / ".." / "samples" / "envelopes" / "dev" / "1.0.0" / "valid_envelope.json"

def get_valid_envelope() -> dict:
    with open(resolve_sample(), "r") as f:
        return json.load(f)

def get_current_valid_envelope() -> dict:
    # A current-format real record envelope under the test PKI (samples/dotluku/test/1.1.0/README.md).
    for root in Path(__file__).resolve().parents:
        candidate = root / "samples" / "envelopes" / "test" / "1.1.0" / "valid_envelope.json"
        if candidate.exists():
            return json.loads(candidate.read_text(encoding="utf-8"))
    raise FileNotFoundError("Missing samples/envelopes/test/1.1.0/valid_envelope.json")


class TestEnvelope(unittest.TestCase):
    def setUp(self):
        self.pki = MlDsaTestPki()
        self.options = LukuVerifyOptions(allow_untrusted_roots=False, skip_certificate_temporal_checks=True, trust_profile="dev")

    def verify(self, envelope):
        with pinned_test_root(self.pki):
            return LukuFile.verify_envelope(envelope, self.options)

    def test_verify_envelope_valid(self):
        issues = self.verify(build_mldsa_envelope(self.pki))
        self.assertEqual(issues, [], f"Unexpected issues: {issues}")

    def test_legacy_ed25519_sample_envelopes_are_rejected(self):
        for envelope, profile in ((get_current_valid_envelope(), "test"), (get_valid_envelope(), "dev")):
            issues = LukuFile.verify_envelope(envelope, LukuVerifyOptions(
                allow_untrusted_roots=False,
                skip_certificate_temporal_checks=True,
                trust_profile=profile,
            ))
            self.assertTrue(any(i.code == "RECORD_ALG_UNSUPPORTED" and i.criticality == Criticality.CRITICAL for i in issues), issues)
            # Never verified through a legacy path.
            self.assertFalse(any(i.code == "RECORD_SIGNATURE_INVALID" for i in issues))

    def test_verify_envelope_key_mismatch(self):
        envelope = build_mldsa_envelope(self.pki)
        other = DeviceKey()
        envelope["device"]["public_key"] = other.public_key_base64
        envelope["signature"] = other.sign(envelope["canonical_string"].encode("utf-8"))

        issues = self.verify(envelope)
        self.assertTrue(any(i.code == "ATTESTATION_FAILED" for i in issues))
        self.assertTrue(any(i.code == "HEARTBEAT_VERIFICATION_FAILED" for i in issues))

    def test_verify_envelope_invalid_signature(self):
        envelope = build_mldsa_envelope(self.pki)
        envelope["signature"] = base64.b64encode(b"0" * 3309).decode("utf-8")
        issues = self.verify(envelope)
        self.assertTrue(any(i.code == "RECORD_SIGNATURE_INVALID" for i in issues))

    def test_verify_envelope_missing_identity(self):
        envelope = build_mldsa_envelope(self.pki)
        envelope.pop("device", None)
        envelope.pop("device_id", None)
        envelope.pop("public_key", None)
        issues = self.verify(envelope)
        self.assertTrue(any(i.code == "DEVICE_IDENTITY_MISSING" for i in issues))

    def test_verify_envelope_invalid_dac(self):
        envelope = build_mldsa_envelope(self.pki)
        envelope["attestation_intermediate_der"] = base64.b64encode(b"bad_cert").decode("utf-8")
        issues = self.verify(envelope)
        self.assertTrue(any(i.code == "ATTESTATION_FAILED" for i in issues))

    def test_verify_envelope_invalid_canonical_string(self):
        envelope = build_mldsa_envelope(self.pki)
        envelope["canonical_string"] = "tampered:canonical:string"
        issues = self.verify(envelope)
        self.assertTrue(any(i.code == "RECORD_SIGNATURE_INVALID" for i in issues))

    def test_envelope_with_detached_signature_fields_is_rejected(self):
        for field in ("attestation_dac_signature", "heartbeat_signature"):
            envelope = build_mldsa_envelope(self.pki)
            envelope[field] = base64.b64encode(b"\x01" * 3309).decode("ascii")
            self.assertIn("RECORD_ALG_UNSUPPORTED", [i.code for i in self.verify(envelope)], field)
        envelope = build_mldsa_envelope(self.pki)
        envelope["identity"]["dac_signature"] = base64.b64encode(b"\x01" * 3309).decode("ascii")
        self.assertIn("RECORD_ALG_UNSUPPORTED", [i.code for i in self.verify(envelope)])


if __name__ == "__main__":
    unittest.main()
