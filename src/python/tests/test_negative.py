# SPDX-License-Identifier: Apache-2.0
import unittest
import base64
from pathlib import Path
from _mldsa_pki import DeviceKey
from lukuid_sdk.luku import LukuFile, LukuVerifyOptions, LukuDeviceIdentity

class TestNegativeTampering(unittest.TestCase):
    def samples_dir(self):
        current = Path(__file__).parent
        while not (current / "samples").exists():
            if current.parent == current:
                break
            current = current.parent
        return current / "samples" / "dotluku" / "dev" / "1.0.0"

    def create_valid_export(self, device_id: str) -> LukuFile:
        signer = DeviceKey()
        public_key_b64 = signer.public_key_base64
        
        device = LukuDeviceIdentity(device_id=device_id, public_key=public_key_b64)
        
        records = [
            {
                "type": "scan",
                "alg": "ML-DSA-65",
                "signature": signer.sign(b"can1"),
                "previous_signature": "genesis_fake",
                "canonical_string": "can1",
                "payload": {
                    "ctr": 1,
                    "timestamp_utc": 1000,
                    "genesis_hash": "genesis_fake"
                }
            }
        ]
        
        archive = LukuFile.export_with_identity(records, device, {}, signer.exporter())
        return LukuFile.open_bytes(archive.save_to_bytes())

    def get_test_options(self):
        return LukuVerifyOptions(allow_untrusted_roots=False, trust_profile="dev")

    def test_fails_when_attestation_signature_is_tampered(self):
        archive = self.create_valid_export("LUK-TAMPER-1")
        
        # Tamper with signature in the first block's first record
        record = archive.blocks[0].batch[0]
        original_sig = record["signature"]
        
        # Deterministically alter the first character so the signature remains valid base64 
        # but fails cryptographic verification.
        new_char = 'B' if original_sig[0] == 'A' else 'A'
        record["signature"] = new_char + original_sig[1:]
        
        issues = archive.verify(self.get_test_options())
        self.assertTrue(any(i.code in ["RECORD_SIGNATURE_INVALID", "ATTESTATION_FAILED"] for i in issues))

    def test_fails_when_blocks_hash_is_tampered(self):
        archive = self.create_valid_export("LUK-TAMPER-2")
        
        # Tamper with blocks_hash in manifest
        archive.manifest.blocks_hash = "0" * 64
        
        options = LukuVerifyOptions()
        issues = archive.verify(options)
        self.assertTrue(any(i.code == "BLOCKS_HASH_MISMATCH" for i in issues))

    def test_fails_when_root_fingerprint_is_tampered(self):
        archive = self.create_valid_export("LUK-TAMPER-3")
        
        archive.blocks[0].attestation_root_fingerprint = "0" * 64
        
        issues = archive.verify(self.get_test_options())
        self.assertTrue(any(i.code in ["ATTESTATION_FAILED", "BLOCK_HASH_INVALID"] for i in issues))

    def test_fails_when_attestation_dac_cert_is_tampered(self):
        archive = self.create_valid_export("LUK-TAMPER-4")
        archive.blocks[0].attestation_dac_der = base64.b64encode(b"fake_der_data").decode('utf-8')
        
        issues = archive.verify(self.get_test_options())
        self.assertTrue(any(i.code in ["ATTESTATION_FAILED", "ATTESTATION_CHAIN_MISSING"] for i in issues))

    def test_fails_when_attestation_intermediate_cert_is_tampered(self):
        archive = self.create_valid_export("LUK-TAMPER-5")
        archive.blocks[0].attestation_intermediate_der = base64.b64encode(b"fake_der_data").decode('utf-8')
        
        issues = archive.verify(self.get_test_options())
        self.assertTrue(any(i.code in ["ATTESTATION_FAILED", "ATTESTATION_CHAIN_MISSING"] for i in issues))

    def test_fails_with_tampered_chain(self):
        sample_path = self.samples_dir() / "chain-tampered.luku"
        if not sample_path.exists():
            self.skipTest("Sample file not found")
            
        archive = LukuFile.open(sample_path)
        issues = archive.verify(self.get_test_options())
        self.assertTrue(any(i.code in ["ATTESTATION_FAILED", "BLOCKS_HASH_MISMATCH"] for i in issues))
        # The committed sample is legacy Ed25519 evidence: rejected, never verified.
        self.assertTrue(any(i.code == "RECORD_ALG_UNSUPPORTED" for i in issues))

if __name__ == "__main__":
    unittest.main()
