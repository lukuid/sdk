# SPDX-License-Identifier: Apache-2.0
import base64
import unittest

from cryptography.hazmat.primitives import serialization

from _mldsa_pki import DeviceKey, MlDsaTestPki, b64, pinned_test_root, serial_hex
from lukuid_sdk.attestation import DeviceAttestationInputs, pem_from_der_string, verify_device_attestation


def _chain(*certs) -> str:
    return "".join(pem_from_der_string(b64(cert.public_bytes(serialization.Encoding.DER))) for cert in certs)


class TestPqcVerification(unittest.TestCase):
    def test_pqc_stub_rejection(self):
        # Test that a PQC chain is actually parsed and rejected if invalid
        inputs = DeviceAttestationInputs(
            id="test-device",
            key=base64.b64encode(bytes(1952)).decode(),
            dac_serial="01",
            certificate_chain="-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----",
            trust_profile="prod"
        )
        result = verify_device_attestation(inputs)
        self.assertFalse(result.ok)

    def test_mldsa_chain_signatures_are_cryptographically_checked(self):
        pki = MlDsaTestPki()
        device = DeviceKey()
        dac = pki.issue_dac(device)
        inputs = DeviceAttestationInputs(
            id=device.device_id, key=device.public_key_base64, dac_serial=serial_hex(dac.serial_number),
            vendor="LUKUID", certificate_chain=_chain(dac, pki.manufacturer, pki.intermediate), trust_profile="dev",
        )
        with pinned_test_root(pki):
            self.assertTrue(verify_device_attestation(inputs).ok)

            # Zero the DAC's ML-DSA-65 signature: the chain must fail, not fall back.
            der = bytearray(dac.public_bytes(serialization.Encoding.DER))
            der[-3309:] = bytes(3309)
            inputs.certificate_chain = pem_from_der_string(b64(bytes(der))) + _chain(pki.manufacturer, pki.intermediate)
            result = verify_device_attestation(inputs)
            self.assertFalse(result.ok)
            self.assertIn("chain level 0", result.reason)

    def test_unpinned_root_is_rejected_without_allow_untrusted_roots(self):
        pki = MlDsaTestPki()
        device = DeviceKey()
        dac = pki.issue_dac(device)
        inputs = DeviceAttestationInputs(
            id=device.device_id, key=device.public_key_base64, dac_serial=serial_hex(dac.serial_number),
            vendor="LUKUID", certificate_chain=_chain(dac, pki.manufacturer, pki.intermediate), trust_profile="dev",
        )
        self.assertFalse(verify_device_attestation(inputs).ok)
        inputs.allow_untrusted_roots = True
        self.assertTrue(verify_device_attestation(inputs).ok)


if __name__ == "__main__":
    unittest.main()
