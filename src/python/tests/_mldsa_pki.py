# SPDX-License-Identifier: Apache-2.0
"""Throwaway, in-test ML-DSA-65 PKI and device keys (never trusted outside tests).

root -> intermediate (OU = trust profile) -> manufacturer authority -> DAC
                                          -> heartbeat authority    -> SLAC
The test root is not a pinned LukuID root, so verification uses the SDK's
`allow_untrusted_roots` option (or patches the pinned root list explicitly).
"""
from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import itertools
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import NameOID

from lukuid_sdk.luku import LukuArchive, LukuDeviceIdentity, LukuFile, LukuSigner, _recompute_record_canonical_string

NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2100, 1, 1, tzinfo=datetime.timezone.utc)
_serials = itertools.count(0x7F0001)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def serial_hex(serial: int) -> str:
    """Lowercase hex of the DER INTEGER content octets (leading 00 when the high bit is set)."""
    return serial.to_bytes((serial.bit_length() + 8) // 8, "big").hex()


class DeviceKey:
    def __init__(self) -> None:
        self.private_key = mldsa.MLDSA65PrivateKey.generate()
        self.raw_public_key = self.private_key.public_key().public_bytes_raw()
        self.public_key_base64 = b64(self.raw_public_key)
        self.device_id = self.raw_public_key[:4].hex().upper()

    def sign(self, data: bytes) -> str:
        return b64(self.private_key.sign(data))

    def exporter(self) -> LukuSigner:
        pem = self.private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode("ascii")
        return LukuSigner(private_key_pem=pem, public_key_base64=self.public_key_base64)


def _name(common_name: str, *, organization: str | None = None, unit: str | None = None) -> x509.Name:
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if organization:
        attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
    if unit:
        attributes.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, unit))
    return x509.Name(attributes)


def _issue(subject: x509.Name, public_key, issuer_name: x509.Name, issuer_key, *, ca: bool, serial: int | None = None,
           not_before: datetime.datetime = NOT_BEFORE, not_after: datetime.datetime = NOT_AFTER) -> x509.Certificate:
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(serial if serial is not None else next(_serials))
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(issuer_key, None)
    )


class MlDsaTestPki:
    def __init__(self, profile_unit: str = "lukuid-dev") -> None:
        self.root_key = mldsa.MLDSA65PrivateKey.generate()
        self.root_name = _name("LukuID Test Root CA", organization="LukuID")
        self.root = _issue(self.root_name, self.root_key.public_key(), self.root_name, self.root_key, ca=True)
        self.intermediate_key = mldsa.MLDSA65PrivateKey.generate()
        self.intermediate_name = _name("LukuID Test Intermediate", organization="LukuID", unit=profile_unit)
        self.intermediate = _issue(self.intermediate_name, self.intermediate_key.public_key(), self.root_name, self.root_key, ca=True)
        self.manufacturer_key = mldsa.MLDSA65PrivateKey.generate()
        self.manufacturer_name = _name("LukuID Test Manufacturer Authority", organization="LukuID")
        self.manufacturer = _issue(self.manufacturer_name, self.manufacturer_key.public_key(), self.intermediate_name, self.intermediate_key, ca=True)
        self.heartbeat_key = mldsa.MLDSA65PrivateKey.generate()
        self.heartbeat_name = _name("LukuID Test Heartbeat Authority", organization="LukuID")
        self.heartbeat = _issue(self.heartbeat_name, self.heartbeat_key.public_key(), self.intermediate_name, self.intermediate_key, ca=True)

    def root_pem(self) -> str:
        return self.root.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def issue_dac(self, device: DeviceKey, *, vendor: str = "LUKUID", serial: int | None = None,
                  not_before: datetime.datetime = NOT_BEFORE, not_after: datetime.datetime = NOT_AFTER) -> x509.Certificate:
        subject = _name("LukuID-Device", organization=vendor)
        return _issue(subject, device.private_key.public_key(), self.manufacturer_name, self.manufacturer_key, ca=False,
                      serial=serial, not_before=not_before, not_after=not_after)

    def issue_slac(self, device: DeviceKey, *, serial: int | None = None) -> x509.Certificate:
        subject = _name("LukuID-SLAC", organization="LUKUID")
        return _issue(subject, device.private_key.public_key(), self.heartbeat_name, self.heartbeat_key, ca=False, serial=serial)

    def bind(self, device: DeviceKey, *, last_sync_utc: int = 1770800000, dac: x509.Certificate | None = None,
             slac: x509.Certificate | None = None) -> tuple[dict, dict]:
        """Returns (identity binding values, certificate fields in the block/envelope layout)."""
        dac = dac or self.issue_dac(device)
        slac = slac or self.issue_slac(device)
        identity = {
            "dac_serial": serial_hex(dac.serial_number),
            "slac_serial": serial_hex(slac.serial_number),
            "last_sync_utc": last_sync_utc,
        }
        der = lambda cert: b64(cert.public_bytes(serialization.Encoding.DER))  # noqa: E731
        certs = {
            "attestation_dac_der": der(dac),
            "attestation_manufacturer_der": der(self.manufacturer),
            "attestation_intermediate_der": der(self.intermediate),
            "heartbeat_slac_der": der(slac),
            "heartbeat_der": der(self.heartbeat),
            "heartbeat_intermediate_der": der(self.intermediate),
        }
        return identity, certs


def sign_record(device: DeviceKey, record: dict, device_id: str | None = None) -> str:
    """Sets canonical_string (independently recomputed per LUKU.md, incl. the Identity
    Binding Suffix) and the ML-DSA-65 signature over it; returns the signature. Records
    default to version "1.1", the Algorithm Binding form (`alg` after the public key)."""
    record.setdefault("alg", "ML-DSA-65")
    record.setdefault("version", "1.1")
    canonical = _recompute_record_canonical_string(record, record["type"], device_id or device.device_id, device.public_key_base64)
    record["canonical_string"] = canonical
    record["signature"] = device.sign(canonical.encode("utf-8"))
    return record["signature"]


def digest_link(signature_b64: str) -> str:
    return b64(hashlib.sha256(base64.b64decode(signature_b64)).digest())


def genesis_link(device: DeviceKey) -> str:
    return b64(hashlib.sha256(device.raw_public_key).digest())


@contextlib.contextmanager
def pinned_test_root(pki: MlDsaTestPki):
    """Pins the throwaway test root in place of the LukuID root for the duration."""
    from lukuid_sdk import attestation
    attestation._cert_validation_cache.clear()
    try:
        with mock.patch.object(attestation, "TRUSTED_ROOT_CERTS_PEM", [pki.root_pem()]):
            yield
    finally:
        attestation._cert_validation_cache.clear()


_COMMON_CERT_KEYS = {
    "attestation_dac_der": "dac_der",
    "attestation_manufacturer_der": "attestation_manufacturer_der",
    "attestation_intermediate_der": "attestation_intermediate_der",
    "heartbeat_slac_der": "slac_der",
    "heartbeat_der": "heartbeat_der",
    "heartbeat_intermediate_der": "heartbeat_intermediate_der",
}


def export_archive(device: DeviceKey, records: list[dict], certs: dict | None = None, attachments: dict | None = None,
                   vendor: str = "LUKUID") -> LukuArchive:
    """Exports `records` as one block carrying `certs` (block-level DAC/SLAC chains) and reopens it."""
    identity = LukuDeviceIdentity(device_id=device.device_id, public_key=device.public_key_base64, vendor=vendor)
    common = {_COMMON_CERT_KEYS[key]: value for key, value in (certs or {}).items()}
    block = LukuFile.build_block_from_records(0, 0, None, identity, records, common)
    exported = LukuFile.export_blocks_with_manifest([block], attachments or {}, "ML-DSA test export", {}, device.exporter())
    return LukuFile.open_bytes(exported.save_to_bytes())


def build_mldsa_envelope(pki: MlDsaTestPki, device: DeviceKey | None = None) -> dict:
    """A conforming ML-DSA-65 record envelope under the throwaway test PKI."""
    device = device or DeviceKey()
    identity, certs = pki.bind(device)
    record = {
        "type": "environment", "id": "ENV-ENVELOPE-1", "version": "1.1",
        "previous_signature": genesis_link(device), "identity": identity,
        "payload": {"ctr": 4502, "timestamp_utc": 1770823456, "uptime_us": 3600000000, "firmware": "v1.0.0",
                    "temp_c": 22.4, "humidity_pct": 45.2, "genesis_hash": genesis_link(device)},
    }
    sign_record(device, record)
    return {**record, **certs, "device": {"vendor": "LUKUID", "device_id": device.device_id, "public_key": device.public_key_base64}}
