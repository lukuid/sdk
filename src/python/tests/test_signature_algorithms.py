# SPDX-License-Identifier: Apache-2.0
"""dotluku "Signature Algorithms": the registry, the shared vectors and known answers
(samples/algorithms), a mixed-algorithm archive built in-test, and the shared
mixed-algorithm sample (samples/dotluku/mixed-alg)."""
import base64
import contextlib
import json
import os
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization

from _mldsa_pki import DeviceKey, _issue, _name, b64, digest_link, genesis_link, serial_hex, sign_record
from lukuid_sdk import archive_seals, attestation
from lukuid_sdk.algorithms import (
    DEFAULT_SIGNATURE_ALG,
    SELF_TEST_KNOWN_ANSWERS,
    SIGNATURE_ALGORITHMS,
    decode_public_key,
    decode_signature,
    signature_algorithm,
    signature_algorithm_by_oid,
    verify_signature,
)
from lukuid_sdk.attestation import DeviceAttestationInputs, pem_from_der_string, verify_device_attestation
from lukuid_sdk.luku import Criticality, LukuDeviceIdentity, LukuFile, LukuSigner, LukuVerifyOptions

SAMPLES = Path(__file__).resolve().parents[3] / "samples"
REGISTRY = json.loads((SAMPLES / "algorithms" / "registry.json").read_text())
VECTORS = json.loads((SAMPLES / "algorithms" / "vectors.json").read_text())
MIXED = SAMPLES / "dotluku" / "mixed-alg"
T = 1770823456
OPTIONS = LukuVerifyOptions(skip_certificate_temporal_checks=True, trust_profile="dev")


def _critical(issues):
    return [issue.code for issue in issues if issue.criticality == Criticality.CRITICAL]


@contextlib.contextmanager
def _trusted_root(root_pem: str):
    """Trusts `root_pem` in place of the pinned LukuID root for the duration (tests only)."""
    attestation._cert_validation_cache.clear()
    try:
        with mock.patch.object(attestation, "TRUSTED_ROOT_CERTS_PEM", [root_pem]):
            yield
    finally:
        attestation._cert_validation_cache.clear()


class RegistryTests(unittest.TestCase):
    def test_registry_matches_registry_json(self):
        self.assertEqual(DEFAULT_SIGNATURE_ALG, REGISTRY["default"])
        self.assertEqual(
            [(a.name, a.oid, a.public_key_bytes, a.signature_bytes) for a in SIGNATURE_ALGORITHMS],
            [(a["name"], a["oid"], a["public_key_bytes"], a["signature_bytes"]) for a in REGISTRY["algorithms"]],
        )
        self.assertEqual({a.name: a.secret_key_bytes for a in SIGNATURE_ALGORITHMS}, {"ML-DSA-65": 4032, "ML-DSA-87": 4896})
        for alg in SIGNATURE_ALGORITHMS:
            self.assertIs(signature_algorithm(alg.name), alg)
            self.assertIs(signature_algorithm_by_oid(alg.oid), alg)
            # The registry entry's SPKI encoding is what OpenSSL produces for that algorithm.
            key = alg.generate()
            self.assertEqual(
                key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
                alg.spki_der(key.public_key().public_bytes_raw()),
            )
        self.assertIsNone(signature_algorithm("ml-dsa-65"))
        self.assertIsNone(signature_algorithm("ML-DSA-44"))
        self.assertIsNone(signature_algorithm(None))

    def test_vectors(self):
        for vector in VECTORS["vectors"]:
            with self.subTest(vector["name"]):
                message = vector["message"].encode("utf-8")
                expect = vector["expect"]
                ok = verify_signature(vector["alg"], vector["public_key"], vector["signature"], message)
                self.assertEqual(ok, expect == "valid")
                if expect == "unsupported":
                    self.assertIsNone(signature_algorithm(vector["alg"]))
                elif expect == "malformed":
                    self.assertTrue(decode_public_key(vector["alg"], vector["public_key"]) is None
                                    or decode_signature(vector["alg"], vector["signature"]) is None)
                else:
                    self.assertIsNotNone(decode_public_key(vector["alg"], vector["public_key"]))
                    self.assertIsNotNone(decode_signature(vector["alg"], vector["signature"]))
                if "seed_hex" in vector:
                    key = signature_algorithm(vector["alg"]).generate(bytes.fromhex(vector["seed_hex"]))
                    self.assertEqual(b64(key.public_key().public_bytes_raw()), vector["public_key"])

    def test_known_answers_match_vectors_and_self_test(self):
        expected = {
            entry["alg"]: {"public_key": entry["public_key_sha256"], "secret_key": entry["secret_key_sha256"],
                           "signature": entry["deterministic_signature_sha256"]}
            for entry in VECTORS["known_answers"]
        }
        self.assertEqual(SELF_TEST_KNOWN_ANSWERS, expected)
        for entry in VECTORS["known_answers"]:
            self.assertEqual(entry["seed_hex"], bytes(range(32)).hex())
            self.assertEqual(entry["message"], f"LUKUID-KAT-{entry['alg']}")
        results = LukuFile.self_test()
        self.assertTrue(all(result.passed for result in results), [r for r in results if not r.passed])
        for alg in SIGNATURE_ALGORITHMS:
            ops = [result.operation for result in results if result.alg == alg.name]
            self.assertEqual(ops, ["KEYGEN", "SIGN", "VERIFY", "REJECT", "REJECT"])
        self.assertIn("LUKUID-KAT-MLDSA87-KEYGEN-01", {result.id for result in results})

    def test_algorithm_without_known_answer_fails_self_test(self):
        with mock.patch.dict(SELF_TEST_KNOWN_ANSWERS, clear=False):
            del SELF_TEST_KNOWN_ANSWERS["ML-DSA-87"]
            results = [r for r in LukuFile.self_test() if r.alg == "ML-DSA-87"]
        self.assertEqual(len(results), 5)
        self.assertFalse(any(result.passed for result in results))


class AlgDeviceKey(DeviceKey):
    def __init__(self, alg: str) -> None:
        self.alg = alg
        self.private_key = signature_algorithm(alg).generate()
        self.raw_public_key = self.private_key.public_key().public_bytes_raw()
        self.public_key_base64 = b64(self.raw_public_key)
        self.device_id = self.raw_public_key[:4].hex().upper()


class MixedPki:
    """root ML-DSA-65 -> intermediate ML-DSA-87 (OU lukuid-dev) -> authorities ML-DSA-65 -> devices."""

    def __init__(self) -> None:
        self.root_key = signature_algorithm("ML-DSA-65").generate()
        root_name = _name("Mixed Test Root", organization="LukuID")
        self.root = _issue(root_name, self.root_key.public_key(), root_name, self.root_key, ca=True)
        intermediate_key = signature_algorithm("ML-DSA-87").generate()
        intermediate_name = _name("Mixed Test Intermediate", organization="LukuID", unit="lukuid-dev")
        self.intermediate = _issue(intermediate_name, intermediate_key.public_key(), root_name, self.root_key, ca=True)
        self.manufacturer_key = signature_algorithm("ML-DSA-65").generate()
        self.manufacturer_name = _name("Mixed Test Manufacturer", organization="LukuID")
        self.manufacturer = _issue(self.manufacturer_name, self.manufacturer_key.public_key(), intermediate_name, intermediate_key, ca=True)
        self.heartbeat_key = signature_algorithm("ML-DSA-65").generate()
        self.heartbeat_name = _name("Mixed Test Heartbeat", organization="LukuID")
        self.heartbeat = _issue(self.heartbeat_name, self.heartbeat_key.public_key(), intermediate_name, intermediate_key, ca=True)

    def root_pem(self) -> str:
        return self.root.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def block(self, block_id: int, device: AlgDeviceKey, count: int = 3):
        dac = _issue(_name("LukuID-Device", organization="LUKUID"), device.private_key.public_key(),
                     self.manufacturer_name, self.manufacturer_key, ca=False)
        slac = _issue(_name("LukuID-SLAC", organization="LUKUID"), device.private_key.public_key(),
                      self.heartbeat_name, self.heartbeat_key, ca=False)
        identity = {"dac_serial": serial_hex(dac.serial_number), "slac_serial": serial_hex(slac.serial_number), "last_sync_utc": T - 100}
        records, previous = [], genesis_link(device)
        for ctr in range(1, count + 1):
            record = {"type": "environment", "id": f"ENV-{device.device_id}-{ctr}", "alg": device.alg,
                      "previous_signature": previous, "identity": dict(identity),
                      "payload": {"ctr": ctr, "timestamp_utc": T + ctr, "uptime_us": ctr, "firmware": "v1.0.0", "temp_c": 20.5}}
            previous = digest_link(sign_record(device, record))
            records.append(record)
        der = lambda cert: b64(cert.public_bytes(serialization.Encoding.DER))  # noqa: E731
        common = {"dac_der": der(dac), "attestation_manufacturer_der": der(self.manufacturer),
                  "attestation_intermediate_der": der(self.intermediate), "slac_der": der(slac),
                  "heartbeat_der": der(self.heartbeat), "heartbeat_intermediate_der": der(self.intermediate)}
        identity_obj = LukuDeviceIdentity(device_id=device.device_id, public_key=device.public_key_base64, vendor="LUKUID")
        return LukuFile.build_block_from_records(block_id, 0, None, identity_obj, records, common), dac


class MixedArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pki = MixedPki()
        cls.device65 = AlgDeviceKey("ML-DSA-65")
        cls.device87 = AlgDeviceKey("ML-DSA-87")
        cls.block0, cls.dac65 = cls.pki.block(0, cls.device65)
        cls.block1, cls.dac87 = cls.pki.block(1, cls.device87)
        cls.signer = LukuSigner.generate("ML-DSA-87")

    def archive(self, blocks=None, manifest_extra=None):
        exported = LukuFile.export_blocks_with_manifest(
            blocks or [self.block0, self.block1], {}, "Mixed algorithms", manifest_extra or {}, self.signer)
        return LukuFile.open_bytes(exported.save_to_bytes())

    def codes(self, archive):
        with _trusted_root(self.pki.root_pem()):
            return _critical(archive.verify(OPTIONS))

    def test_signer_alg_comes_from_its_key(self):
        self.assertEqual(self.signer.alg, "ML-DSA-87")
        self.assertEqual(LukuSigner.generate().alg, DEFAULT_SIGNATURE_ALG)
        self.assertEqual(LukuSigner(self.signer.private_key_pem, self.signer.public_key_base64).alg, "ML-DSA-87")
        with self.assertRaises(ValueError):
            LukuSigner(self.signer.private_key_pem, self.signer.public_key_base64, alg="ML-DSA-65")

    def test_mixed_archive_verifies(self):
        archive = self.archive()
        self.assertEqual(self.codes(archive), [])
        manifest = json.loads(archive._manifest_raw)
        self.assertEqual(manifest["exporter_alg"], "ML-DSA-87")
        self.assertEqual(len(base64.b64decode(manifest["exporter_public_key"])), 2592)
        self.assertEqual(len(base64.b64decode(archive.manifest_sig)), 4627)
        self.assertEqual([seal["alg"] for seal in json.loads(archive.seals_raw)["seals"]], list(archive_seals.DEFAULT_SELF_SEAL_ALGORITHMS))
        self.assertEqual([block.batch[0]["alg"] for block in archive.blocks], ["ML-DSA-65", "ML-DSA-87"])
        # Only the throwaway root anchors it.
        self.assertIn("ATTESTATION_FAILED", _critical(archive.verify(OPTIONS)))

    def test_export_overwrites_caller_exporter_fields(self):
        other = LukuSigner.generate("ML-DSA-65")
        archive = self.archive(manifest_extra={"exporter_alg": "ML-DSA-65", "exporter_public_key": other.public_key_base64})
        manifest = json.loads(archive._manifest_raw)
        self.assertEqual(manifest["exporter_alg"], "ML-DSA-87")
        self.assertEqual(manifest["exporter_public_key"], self.signer.public_key_base64)
        self.assertEqual(self.codes(archive), [])

    def test_merge_publishes_the_new_signer(self):
        archive = self.archive([self.block0])
        archive.merge(self.archive([self.block1]), LukuSigner.generate("ML-DSA-65"))
        self.assertEqual(json.loads(archive._manifest_raw)["exporter_alg"], "ML-DSA-65")
        self.assertEqual(self.codes(archive), [])

    def test_record_alg_must_match_dac_key_alg(self):
        archive = self.archive()
        archive.blocks[1].batch[0]["alg"] = "ML-DSA-65"
        self.assertIn("RECORD_ALG_UNSUPPORTED", self.codes(archive))
        archive.blocks[1].batch[0]["alg"] = "ML-DSA-44"
        self.assertIn("RECORD_ALG_UNSUPPORTED", self.codes(archive))

    def test_dac_leaf_alg_must_equal_declared_alg(self):
        chain = "".join(pem_from_der_string(b64(cert.public_bytes(serialization.Encoding.DER)))
                        for cert in (self.dac87, self.pki.manufacturer, self.pki.intermediate))
        inputs = dict(id=self.device87.device_id, key=self.device87.public_key_base64,
                      dac_serial=serial_hex(self.dac87.serial_number), certificate_chain=chain, trust_profile="dev")
        with _trusted_root(self.pki.root_pem()):
            self.assertTrue(verify_device_attestation(DeviceAttestationInputs(**inputs, alg="ML-DSA-87")).ok)
            self.assertTrue(verify_device_attestation(DeviceAttestationInputs(**inputs)).ok)
            wrong = verify_device_attestation(DeviceAttestationInputs(**inputs, alg="ML-DSA-65"))
            self.assertFalse(wrong.ok)
            self.assertTrue(wrong.alg_unsupported)

    def test_certificate_is_checked_with_its_issuer_key_alg(self):
        parse = lambda cert: attestation._parse_registry_certificate(cert.public_bytes(serialization.Encoding.DER))  # noqa: E731
        root, intermediate, manufacturer = parse(self.pki.root), parse(self.pki.intermediate), parse(self.pki.manufacturer)
        self.assertEqual((root.alg.name, intermediate.alg.name, manufacturer.alg.name), ("ML-DSA-65", "ML-DSA-87", "ML-DSA-65"))
        self.assertEqual((intermediate.signature_alg.name, manufacturer.signature_alg.name), ("ML-DSA-65", "ML-DSA-87"))
        self.assertTrue(attestation._certificate_signed_by(intermediate, root))
        self.assertTrue(attestation._certificate_signed_by(manufacturer, intermediate))
        # signatureAlgorithm (ML-DSA-65) is not the would-be issuer's key algorithm (ML-DSA-87).
        self.assertFalse(attestation._certificate_signed_by(intermediate, intermediate))
        self.assertFalse(attestation._certificate_signed_by(manufacturer, root))

    def _set_manifest(self, archive, mutate):
        manifest = json.loads(archive._manifest_raw)
        mutate(manifest)
        mutate(archive.manifest.extra)
        archive._manifest_raw = json.dumps(manifest, indent=2, sort_keys=True)

    def test_exporter_key_without_alg_is_unsupported(self):
        archive = self.archive()
        self._set_manifest(archive, lambda m: m.pop("exporter_alg"))
        self.assertIn("RECORD_ALG_UNSUPPORTED", self.codes(archive))

    def test_exporter_alg_outside_registry_is_unsupported(self):
        archive = self.archive()
        self._set_manifest(archive, lambda m: m.update(exporter_alg="ML-DSA-44"))
        self.assertIn("RECORD_ALG_UNSUPPORTED", self.codes(archive))

    def test_exporter_key_length_must_match_alg(self):
        archive = self.archive()
        self._set_manifest(archive, lambda m: m.update(exporter_alg="ML-DSA-65"))
        self.assertIn("RECORD_ALG_UNSUPPORTED", self.codes(archive))

    def _reseal(self, archive, algs, extra_seals=()):
        timestamp = archive.manifest.created_at_utc
        root = json.loads(archive_seals.create(archive._manifest_raw.encode("utf-8"), timestamp, algs))
        root["seals"].extend(dict(seal, created_at_utc=timestamp) for seal in extra_seals)
        archive.seals_raw = json.dumps(root)

    def test_self_seals_of_several_algorithms(self):
        archive = self.archive()
        self._reseal(archive, ["ML-DSA-65", "ML-DSA-87"])
        self.assertEqual([s["alg"] for s in json.loads(archive.seals_raw)["seals"]], ["ML-DSA-65", "ML-DSA-87"])
        self.assertEqual(self.codes(archive), [])
        self._reseal(archive, ["ML-DSA-87"])
        self.assertEqual(self.codes(archive), [])
        unknown = {"type": "self", "alg": "ML-DSA-44", "public_key": b64(os.urandom(1312)), "signature": b64(os.urandom(2420))}
        self._reseal(archive, ["ML-DSA-87"], [unknown])
        self.assertIn("ARCHIVE_SELF_SEAL_INVALID", self.codes(archive))
        with self.assertRaises(ValueError):
            archive_seals.create(archive._manifest_raw.encode("utf-8"), 0, ["ML-DSA-44"])

    def test_self_seal_key_of_another_alg_is_invalid(self):
        archive = self.archive()
        self._reseal(archive, [DEFAULT_SIGNATURE_ALG])
        root = json.loads(archive.seals_raw)
        root["seals"][0]["alg"] = "ML-DSA-87"
        archive.seals_raw = json.dumps(root)
        codes = self.codes(archive)
        self.assertIn("ARCHIVE_SELF_SEAL_INVALID", codes)
        self.assertIn("ARCHIVE_SELF_SEAL_MISSING", codes)

    def test_classical_only_self_seal_is_rejected(self):
        archive = self.archive()
        with self.assertRaises(ValueError):
            archive_seals.create(archive._manifest_raw.encode("utf-8"), archive.manifest.created_at_utc, ["ES384"])
        # Strip all PQ self seals so only ES384 remains -> verifier must fail closed.
        root = json.loads(archive.seals_raw)
        root["seals"] = [s for s in root["seals"] if s["alg"] == "ES384"]
        self.assertEqual(len(root["seals"]), 1)
        archive.seals_raw = json.dumps(root)
        codes = self.codes(archive)
        self.assertIn("ARCHIVE_SELF_SEAL_MISSING", codes)

    def test_seal_only_vectors_and_device_origin_witness_seals(self):
        import hashlib
        for vec in VECTORS.get("seal_vectors", []):
            alg = vec["alg"]
            msg = vec["message"].encode("utf-8")
            self.assertEqual(
                archive_seals.verify_seal_signature(alg, vec["public_key"], vec["signature"], msg),
                vec["expect"] == "valid",
                vec["name"],
            )

        for kat in VECTORS.get("seal_known_answers", []):
            alg = kat["alg"]
            seed = bytes.fromhex(kat["seed_hex"])
            msg = kat["message"].encode("utf-8")
            pk, sk, sig = archive_seals.slh_dsa_generate_and_sign(alg, msg, seed=seed, deterministic=True)
            self.assertEqual(hashlib.sha256(pk).hexdigest(), kat["public_key_sha256"])
            self.assertEqual(hashlib.sha256(sk).hexdigest(), kat["secret_key_sha256"])
            self.assertEqual(hashlib.sha256(sig).hexdigest(), kat["deterministic_signature_sha256"])
            self.assertTrue(archive_seals.verify_seal_signature(alg, b64(pk), b64(sig), msg))

        # Device origin + same-root witness seals
        archive = self.archive([self.block0])
        manifest_bytes = archive._manifest_raw.encode("utf-8")
        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
        payload = archive_seals._payload(manifest_hash, T)

        origin_sig = b64(self.device65.private_key.sign(payload))
        witness_sig = b64(self.device87.private_key.sign(payload))

        origin_seal = {
            "alg": "ML-DSA-65",
            "device_id": self.device65.device_id,
            "public_key": self.device65.public_key_base64,
            "signature": origin_sig,
            "created_at_utc": T,
        }
        witness_seal = {
            "alg": "ML-DSA-87",
            "device_id": self.device87.device_id,
            "public_key": self.device87.public_key_base64,
            "signature": witness_sig,
            "created_at_utc": T,
            "attestation_dac_der": b64(self.dac87.public_bytes(serialization.Encoding.DER)),
            "attestation_manufacturer_der": b64(self.pki.manufacturer.public_bytes(serialization.Encoding.DER)),
            "attestation_intermediate_der": b64(self.pki.intermediate.public_bytes(serialization.Encoding.DER)),
        }
        archive.seals_raw = archive_seals.create(manifest_bytes, T, device_seals=[origin_seal, witness_seal])
        with _trusted_root(self.pki.root_pem()):
            issues, report = archive.verify_with_seal_report(OPTIONS)
        self.assertEqual(_critical(issues), [])
        self.assertEqual(report.strength, "hardware_origin_attested")
        self.assertTrue(report.origin_device_matched_all)
        self.assertEqual(report.witness_device_count, 1)
        self.assertEqual(len(report.self_seal_algs), 5)


class MixedAlgSampleTests(unittest.TestCase):
    """samples/dotluku/mixed-alg (see its README.md and expected.json)."""

    expected = json.loads((MIXED / "expected.json").read_text())

    def verify(self, name, trusted=True):
        options = LukuVerifyOptions(trust_profile=self.expected["trust_profile"])
        data = (MIXED / name).read_bytes()
        if not trusted:
            return LukuFile.verify_file(data, options)
        with _trusted_root((MIXED / self.expected["trusted_root"]).read_text()):
            return LukuFile.verify_file(data, options)

    def test_mixed_sample_verifies_with_its_test_root(self):
        expected = self.expected["mixed-algorithms.luku"]
        self.assertEqual(_critical(self.verify("mixed-algorithms.luku")), expected["critical_codes"])
        with zipfile.ZipFile(MIXED / "mixed-algorithms.luku") as archive:
            manifest = json.loads(archive.read("manifest.json"))
            blocks = [json.loads(line) for line in archive.read("blocks.jsonl").decode().splitlines() if line.strip()]
        self.assertEqual(manifest["exporter_alg"], expected["exporter_alg"])
        for block, want in zip(blocks, expected["blocks"], strict=True):
            self.assertEqual(block["device"]["device_id"], want["device_id"])
            self.assertEqual(len(base64.b64decode(block["device"]["public_key"])), want["public_key_bytes"])
            self.assertEqual({record["alg"] for record in block["batch"]}, {want["alg"]})
            self.assertEqual(len(block["batch"]), want["records"])

    def test_mixed_sample_fails_without_its_test_root(self):
        self.assertIn("ATTESTATION_FAILED", _critical(self.verify("mixed-algorithms.luku", trusted=False)))

    def test_wrong_alg_sample(self):
        codes = _critical(self.verify("mixed-algorithms-wrong-alg.luku"))
        for code in self.expected["mixed-algorithms-wrong-alg.luku"]["critical_codes_include"]:
            self.assertIn(code, codes)



class HardwareSampleTests(unittest.TestCase):
    """Real Animal Reader evidence (ML-DSA-65 device) with an ML-DSA-87 exporter, test PKI."""

    expected = json.loads((MIXED / "expected.json").read_text())["animalreader-hardware-mldsa87-exporter.luku"]
    data = (MIXED / "animalreader-hardware-mldsa87-exporter.luku").read_bytes()

    def test_verifies_under_test_profile_with_pinned_root_only(self):
        issues = LukuFile.verify_file(self.data, LukuVerifyOptions(trust_profile=self.expected["trust_profile"]))
        self.assertEqual(_critical(issues), self.expected["critical_codes"])
        archive = LukuFile.open_bytes(self.data)
        self.assertEqual(archive.manifest.extra["exporter_alg"], self.expected["exporter_alg"])
        self.assertEqual([r["type"] for r in archive.blocks[0].batch], self.expected["record_types"])
        self.assertTrue(all(r["alg"] == self.expected["record_alg"] for r in archive.blocks[0].batch))

    def test_fails_under_prod_profile(self):
        issues = LukuFile.verify_file(self.data, LukuVerifyOptions(trust_profile="prod"))
        self.assertIn("ATTESTATION_FAILED", _critical(issues))


if __name__ == "__main__":
    unittest.main()
