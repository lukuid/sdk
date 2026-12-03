# SPDX-License-Identifier: Apache-2.0
# Genesis record rule (dotluku "Genesis Anchoring"): a native record is the Genesis
# Record iff its previous_signature equals base64(SHA-256(raw 1952-byte ML-DSA-65
# public key)) -- by equality, never by length -- and genesis_hash, if present, must
# match it. Independent of the (reissuable) DAC.
import base64
import hashlib
import os
import unittest

from _mldsa_pki import DeviceKey, b64, genesis_link
from lukuid_sdk.luku import LukuDeviceIdentity, LukuFile, LukuVerifyOptions


def _random_b64(n: int) -> str:
    return base64.b64encode(os.urandom(n)).decode("ascii")


def _own(key_hash: str) -> str:
    return key_hash


def _genesis_issues(previous, genesis_hash=None, dac_b64=None, device=None, public_key=None):
    device = device or DeviceKey()
    key_hash = genesis_link(device)
    payload = {"ctr": 7, "timestamp_utc": 1000}
    if genesis_hash is not None:
        payload["genesis_hash"] = genesis_hash(key_hash)
    records = [{
        "type": "scan",
        "alg": "ML-DSA-65",
        "signature": device.sign(b"can1"),
        "previous_signature": previous(key_hash),
        "canonical_string": "can1",
        "payload": payload,
    }]
    identity = LukuDeviceIdentity(device_id="LUK-GENESIS", public_key=public_key or device.public_key_base64)
    archive = LukuFile.open_bytes(LukuFile.export_with_identity(records, identity, {}, device.exporter()).save_to_bytes())
    if dac_b64 is not None:
        archive.blocks[0].attestation_dac_der = dac_b64
    issues = archive.verify(LukuVerifyOptions(allow_untrusted_roots=False, trust_profile="dev"))
    return [i for i in issues if i.code == "GENESIS_HASH_MISMATCH"]


class TestGenesisRecord(unittest.TestCase):
    def test_accepts_genesis_anchored_to_public_key_with_genesis_hash(self):
        self.assertEqual(_genesis_issues(_own, _own), [])

    def test_accepts_genesis_anchored_to_public_key_without_genesis_hash(self):
        self.assertEqual(_genesis_issues(_own), [])

    def test_does_not_depend_on_the_dac(self):
        self.assertEqual(_genesis_issues(_own, _own, _random_b64(300)), [])

    def test_32_byte_previous_signature_not_matching_public_key_is_a_floating_anchor(self):
        # Every digest link is 32 bytes, so a non-matching 32-byte link is not a genesis claim.
        self.assertEqual(_genesis_issues(lambda _: _random_b64(32)), [])

    def test_rejects_genesis_hash_differing_from_previous_signature(self):
        issues = _genesis_issues(_own, lambda _: _random_b64(32))
        self.assertTrue(any("genesis_hash that does not match previous_signature" in i.message for i in issues))

    def test_digest_link_of_a_signature_is_not_genesis(self):
        link = b64(hashlib.sha256(os.urandom(3309)).digest())
        self.assertEqual(_genesis_issues(lambda _: link, lambda _: "genesis_fake"), [])

    def test_genesis_by_equality_uses_the_full_1952_byte_key(self):
        device = DeviceKey()
        # SHA-256 of a different (32-byte, Ed25519-sized) key is not this device's anchor.
        legacy_anchor = b64(hashlib.sha256(device.raw_public_key[:32]).digest())
        self.assertEqual(_genesis_issues(lambda _: legacy_anchor, device=device), [])
        self.assertEqual(_genesis_issues(_own, device=device), [])

    def test_first_record_with_a_non_mldsa_public_key_cannot_be_anchored(self):
        issues = _genesis_issues(_own, public_key=_random_b64(32))
        self.assertTrue(any("1952-byte ML-DSA-65" in i.message for i in issues))


if __name__ == "__main__":
    unittest.main()
