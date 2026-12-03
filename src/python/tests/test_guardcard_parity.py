# SPDX-License-Identifier: Apache-2.0
import json
import unittest
from pathlib import Path

from lukuid_sdk import LukuFile, LukuVerifyOptions

from _mldsa_pki import MlDsaTestPki, build_mldsa_envelope, pinned_test_root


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
    with open(resolve_sample(), "r", encoding="utf-8") as handle:
        return json.load(handle)


OPTIONS = LukuVerifyOptions(
    allow_untrusted_roots=False,
    skip_certificate_temporal_checks=True,
    trust_profile="dev"
)


class TestLukuIDEnvironmentParity(unittest.TestCase):
    def setUp(self):
        self.pki = MlDsaTestPki()

    def verify(self, envelope: dict):
        with pinned_test_root(self.pki):
            return LukuFile.verify_envelope(envelope, OPTIONS)

    def test_legacy_sample_with_detached_signatures_is_rejected(self):
        issues = LukuFile.verify_envelope(get_valid_envelope(), OPTIONS)
        self.assertTrue(any(i.code == "RECORD_ALG_UNSUPPORTED" for i in issues), issues)

    def test_missing_dac_chain_fails(self):
        envelope = build_mldsa_envelope(self.pki)
        for field in ("attestation_dac_der", "attestation_manufacturer_der", "attestation_intermediate_der"):
            envelope.pop(field)

        issues = self.verify(envelope)
        self.assertTrue(
            any(i.code == "ATTESTATION_FAILED" and "DAC certificate chain missing" in i.message for i in issues),
            f"Expected missing DAC chain failure, got: {issues}"
        )

    def test_unbound_dac_serial_fails(self):
        envelope = build_mldsa_envelope(self.pki)
        envelope["identity"].pop("dac_serial")

        issues = self.verify(envelope)
        self.assertTrue(
            any(i.code == "ATTESTATION_FAILED" and "DAC serial" in i.message for i in issues),
            f"Expected unbound DAC serial failure, got: {issues}"
        )

    def test_heartbeat_requires_trusted_heartbeat_timestamp(self):
        envelope = build_mldsa_envelope(self.pki)
        envelope["identity"].pop("last_sync_utc", None)
        envelope.pop("last_sync_utc", None)

        issues = self.verify(envelope)
        self.assertTrue(
            any(i.code == "HEARTBEAT_VERIFICATION_FAILED" and "Missing trusted heartbeat timestamp" in i.message for i in issues),
            f"Expected missing trusted heartbeat timestamp failure, got: {issues}"
        )

    def test_slac_serial_must_match_bound_serial(self):
        envelope = build_mldsa_envelope(self.pki)
        envelope["identity"]["slac_serial"] = "00ff"

        issues = self.verify(envelope)
        self.assertTrue(
            any(i.code == "HEARTBEAT_VERIFICATION_FAILED" and "SLAC leaf serial" in i.message for i in issues),
            f"Expected SLAC serial mismatch failure, got: {issues}"
        )

    def test_last_sync_cannot_be_after_record_timestamp(self):
        envelope = build_mldsa_envelope(self.pki)
        envelope["identity"]["last_sync_utc"] = envelope["payload"]["timestamp_utc"] + 1

        issues = self.verify(envelope)
        self.assertTrue(
            any(i.code == "LAST_SYNC_AFTER_RECORD" for i in issues),
            f"Expected LAST_SYNC_AFTER_RECORD, got: {issues}"
        )


if __name__ == "__main__":
    unittest.main()
