"""Real ML-DSA-65 export from an Animal Reader provisioned against a throwaway local PKI."""
import base64
import hashlib
import json
import unittest
import zipfile
from pathlib import Path

from lukuid_sdk.luku import LukuFile, LukuVerifyOptions

SAMPLE_DIR = Path(__file__).resolve().parents[3] / "samples" / "dotluku" / "local-mldsa"
ARCHIVE = SAMPLE_DIR / "animalreader-scans-attest.luku"


def _root_fingerprint() -> str:
    pem = (SAMPLE_DIR / "local-test-root.crt.pem").read_text()
    der = base64.b64decode("".join(l for l in pem.splitlines() if not l.startswith("-----")))
    return hashlib.sha256(der).hexdigest()


class HardwareMlDsaSampleTest(unittest.TestCase):
    def test_verifies_against_its_root(self) -> None:
        # allow_untrusted_roots skips only root pinning; the anchor is checked explicitly below.
        issues = LukuFile.verify_file(ARCHIVE.read_bytes(), LukuVerifyOptions(allow_untrusted_roots=True, trust_profile="test", require_continuity=True))
        self.assertEqual([i.code for i in issues], [])
        blocks = [json.loads(l) for l in zipfile.ZipFile(ARCHIVE).read("blocks.jsonl").decode().splitlines() if l.strip()]
        fp = _root_fingerprint()
        for block in blocks:
            self.assertEqual(block["attestation_root_fingerprint"], fp)
            self.assertEqual(block["heartbeat_root_fingerprint"], fp)

    def test_fails_with_pinned_roots_only(self) -> None:
        issues = LukuFile.verify_file(ARCHIVE.read_bytes(), LukuVerifyOptions(trust_profile="test"))
        self.assertIn("ATTESTATION_FAILED", {i.code for i in issues})


if __name__ == "__main__":
    unittest.main()
