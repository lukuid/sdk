# SPDX-License-Identifier: Apache-2.0
"""Offline archive seals (`seals.json`, dotluku "Archive seals"):
- Multi-algorithm NIST `self` seals spanning FIPS 204 (ML-DSA-65, ML-DSA-87),
  FIPS 205 (SLH-DSA-SHA2-192f, SLH-DSA-SHAKE-128f), and FIPS 186-5 (ES384).
- Optional hardware-attested `device` seals signed by connected LukuID devices
  (originating record signers and same-root hardware co-witnesses).
- Optional offline `platform` seals (Android StrongBox / TEE hardware attestation).
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from asn1crypto import core, parser
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from .algorithms import b64decode_strict, signature_algorithm, verify_signature
from .attestation import pem_from_der_string, validate_certificate_chain

_ANDROID_ROOTS = {
    "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc",
    "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0",
}
_ANDROID_ATTESTATION_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")

DEFAULT_SELF_SEAL_ALGORITHMS: tuple[str, ...] = (
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHAKE-128f",
    "ES384",
)

SEAL_ONLY_SPECS: dict[str, dict[str, Any]] = {
    "SLH-DSA-SHA2-192f": {
        "oid": "2.16.840.1.101.3.4.3.23",
        "family": "FIPS 205 Hash PQC (SHA-2)",
        "post_quantum": True,
        "public_key_bytes": 48,
        "secret_key_bytes": 96,
        "signature_bytes": 35664,
        "seed_bytes": 72,
    },
    "SLH-DSA-SHAKE-128f": {
        "oid": "2.16.840.1.101.3.4.3.27",
        "family": "FIPS 205 Hash PQC (SHAKE256)",
        "post_quantum": True,
        "public_key_bytes": 32,
        "secret_key_bytes": 64,
        "signature_bytes": 17088,
        "seed_bytes": 48,
    },
    "ES384": {
        "oid": "1.2.840.10045.4.3.3",
        "family": "FIPS 186-5 Classical EC (P-384)",
        "post_quantum": False,
        "public_key_bytes": 97,
        "signature_bytes": 96,
    },
}

SEAL_SELF_TEST_KNOWN_ANSWERS: dict[str, dict[str, str]] = {
    "SLH-DSA-SHA2-192f": {
        "public_key": "305951b67f8a79021a7f6ad01ac0e4ecc111f7c8aeb07579741431f1e6cbe9d9",
        "secret_key": "13d9d4e00ef66bcd20e6ee5b53a3f94227e607c849a9805985b52846203688b2",
        "signature": "e0134f43872fb0899e3f6305e6b0536ce9b4cbf621110c7f354562fcbc55cc41",
    },
    "SLH-DSA-SHAKE-128f": {
        "public_key": "99197c0060fec43eaefd42ebb68848f66cf3b2db814670dee2ac5c37d4aade64",
        "secret_key": "215e7d26a839c7a4d619e378003d8e60e8009ee317280c279a0382bf2ea5898f",
        "signature": "1f2ddf6353f9e6ed072739a4dcce15f7ff838124247b7c791edd473e36f91364",
    },
}


# ------------------------------------------------------------------ OpenSSL 3.5+ SLH-DSA bridge

class _OSSLParam(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_char_p),
        ("data_type", ctypes.c_uint),
        ("data", ctypes.c_void_p),
        ("data_size", ctypes.c_size_t),
        ("return_size", ctypes.c_size_t),
    ]


_OSSL_PARAM_INTEGER = 1
_OSSL_PARAM_OCTET_STRING = 5
_LIBCRYPTO: ctypes.CDLL | None = None


def _load_libcrypto() -> ctypes.CDLL:
    global _LIBCRYPTO
    if _LIBCRYPTO is not None:
        return _LIBCRYPTO
    name = ctypes.util.find_library("crypto") or "libcrypto.so.3"
    lib = ctypes.CDLL(name)
    lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.EVP_PKEY_new_raw_public_key_ex.restype = ctypes.c_void_p
    lib.EVP_PKEY_Q_keygen.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_PKEY_Q_keygen.restype = ctypes.c_void_p
    lib.EVP_PKEY_get_raw_public_key.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
    lib.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int
    lib.EVP_PKEY_get_raw_private_key.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
    lib.EVP_PKEY_get_raw_private_key.restype = ctypes.c_int
    lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_CTX_new_from_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_PKEY_CTX_new_from_name.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
    lib.EVP_PKEY_CTX_new_from_pkey.restype = ctypes.c_void_p
    lib.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_keygen_init.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_keygen_init.restype = ctypes.c_int
    lib.EVP_PKEY_CTX_set_params.argtypes = [ctypes.c_void_p, ctypes.POINTER(_OSSLParam)]
    lib.EVP_PKEY_CTX_set_params.restype = ctypes.c_int
    lib.EVP_PKEY_generate.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.EVP_PKEY_generate.restype = ctypes.c_int
    lib.EVP_SIGNATURE_fetch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_SIGNATURE_fetch.restype = ctypes.c_void_p
    lib.EVP_SIGNATURE_free.argtypes = [ctypes.c_void_p]
    lib.EVP_PKEY_sign_message_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_OSSLParam)]
    lib.EVP_PKEY_sign_message_init.restype = ctypes.c_int
    lib.EVP_PKEY_sign.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p, ctypes.c_size_t]
    lib.EVP_PKEY_sign.restype = ctypes.c_int
    lib.EVP_PKEY_verify_message_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(_OSSLParam)]
    lib.EVP_PKEY_verify_message_init.restype = ctypes.c_int
    lib.EVP_PKEY_verify.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
    lib.EVP_PKEY_verify.restype = ctypes.c_int
    _LIBCRYPTO = lib
    return lib


def slh_dsa_generate_and_sign(alg_name: str, message: bytes, seed: bytes | None = None, deterministic: bool = False) -> tuple[bytes, bytes, bytes]:
    spec = SEAL_ONLY_SPECS[alg_name]
    lib = _load_libcrypto()
    alg_b = alg_name.encode("ascii")
    pkey = ctypes.c_void_p()
    if seed is not None:
        if len(seed) != spec["seed_bytes"]:
            raise ValueError(f"{alg_name} seed must be {spec['seed_bytes']} bytes")
        ctx = lib.EVP_PKEY_CTX_new_from_name(None, alg_b, None)
        if not ctx:
            raise RuntimeError(f"OpenSSL lacks {alg_name}")
        try:
            if lib.EVP_PKEY_keygen_init(ctx) != 1:
                raise RuntimeError(f"{alg_name} keygen_init failed")
            seed_buf = ctypes.create_string_buffer(seed, len(seed))
            params = (_OSSLParam * 2)(
                _OSSLParam(b"seed", _OSSL_PARAM_OCTET_STRING, ctypes.addressof(seed_buf), len(seed), 0),
                _OSSLParam(None, 0, None, 0, 0),
            )
            if lib.EVP_PKEY_CTX_set_params(ctx, params) != 1 or lib.EVP_PKEY_generate(ctx, ctypes.byref(pkey)) != 1:
                raise RuntimeError(f"{alg_name} seeded keygen failed")
        finally:
            lib.EVP_PKEY_CTX_free(ctx)
    else:
        raw_pkey = lib.EVP_PKEY_Q_keygen(None, None, alg_b)
        if not raw_pkey:
            raise RuntimeError(f"OpenSSL lacks {alg_name}")
        pkey = ctypes.c_void_p(raw_pkey)

    try:
        pk_buf = ctypes.create_string_buffer(spec["public_key_bytes"])
        pk_len = ctypes.c_size_t(spec["public_key_bytes"])
        sk_buf = ctypes.create_string_buffer(spec["secret_key_bytes"])
        sk_len = ctypes.c_size_t(spec["secret_key_bytes"])
        if (lib.EVP_PKEY_get_raw_public_key(pkey, pk_buf, ctypes.byref(pk_len)) != 1
                or pk_len.value != spec["public_key_bytes"]
                or lib.EVP_PKEY_get_raw_private_key(pkey, sk_buf, ctypes.byref(sk_len)) != 1
                or sk_len.value != spec["secret_key_bytes"]):
            raise RuntimeError(f"{alg_name} raw key export failed")
        sig_alg = lib.EVP_SIGNATURE_fetch(None, alg_b, None)
        if not sig_alg:
            raise RuntimeError(f"OpenSSL lacks signature impl for {alg_name}")
        try:
            sctx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
            if not sctx:
                raise RuntimeError(f"{alg_name} sign ctx failed")
            try:
                sparams = None
                if deterministic:
                    det = ctypes.c_int(1)
                    sparams = (_OSSLParam * 2)(
                        _OSSLParam(b"deterministic", _OSSL_PARAM_INTEGER, ctypes.addressof(det), ctypes.sizeof(det), 0),
                        _OSSLParam(None, 0, None, 0, 0),
                    )
                if lib.EVP_PKEY_sign_message_init(sctx, sig_alg, sparams) != 1:
                    raise RuntimeError(f"{alg_name} sign_message_init failed")
                sig_buf = ctypes.create_string_buffer(spec["signature_bytes"])
                sig_len = ctypes.c_size_t(spec["signature_bytes"])
                if lib.EVP_PKEY_sign(sctx, sig_buf, ctypes.byref(sig_len), message, len(message)) != 1 or sig_len.value != spec["signature_bytes"]:
                    raise RuntimeError(f"{alg_name} signing failed")
                return pk_buf.raw, sk_buf.raw, sig_buf.raw
            finally:
                lib.EVP_PKEY_CTX_free(sctx)
        finally:
            lib.EVP_SIGNATURE_free(sig_alg)
    finally:
        lib.EVP_PKEY_free(pkey)


def slh_dsa_verify(alg_name: str, public_key: bytes, signature: bytes, message: bytes) -> bool:
    spec = SEAL_ONLY_SPECS.get(alg_name)
    if not spec or len(public_key) != spec["public_key_bytes"] or len(signature) != spec["signature_bytes"]:
        return False
    try:
        lib = _load_libcrypto()
        alg_b = alg_name.encode("ascii")
        pkey = lib.EVP_PKEY_new_raw_public_key_ex(None, alg_b, None, public_key, len(public_key))
        if not pkey:
            return False
        try:
            sig_alg = lib.EVP_SIGNATURE_fetch(None, alg_b, None)
            if not sig_alg:
                return False
            try:
                vctx = lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
                if not vctx:
                    return False
                try:
                    if lib.EVP_PKEY_verify_message_init(vctx, sig_alg, None) != 1:
                        return False
                    return lib.EVP_PKEY_verify(vctx, signature, len(signature), message, len(message)) == 1
                finally:
                    lib.EVP_PKEY_CTX_free(vctx)
            finally:
                lib.EVP_SIGNATURE_free(sig_alg)
        finally:
            lib.EVP_PKEY_free(pkey)
    except Exception:
        return False


def es384_generate_and_sign(message: bytes) -> tuple[bytes, bytes]:
    priv = ec.generate_private_key(ec.SECP384R1())
    pub = priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    der_sig = priv.sign(message, ec.ECDSA(hashes.SHA384()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(48, "big") + s.to_bytes(48, "big")
    if len(pub) != 97 or pub[0] != 0x04 or len(raw_sig) != 96:
        raise RuntimeError("Nonconforming ES384 material")
    return pub, raw_sig


def es384_verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    if len(public_key) != 97 or public_key[0] != 0x04 or len(signature) != 96:
        return False
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public_key)
        r = int.from_bytes(signature[:48], "big")
        s = int.from_bytes(signature[48:], "big")
        pub.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA384()))
        return True
    except (ValueError, InvalidSignature, UnsupportedAlgorithm):
        return False


def seal_algorithm_info(name: object) -> dict[str, Any] | None:
    if not isinstance(name, str):
        return None
    primary = signature_algorithm(name)
    if primary is not None:
        return {
            "name": primary.name,
            "oid": primary.oid,
            "family": "FIPS 204 Lattice PQC",
            "post_quantum": True,
            "public_key_bytes": primary.public_key_bytes,
            "signature_bytes": primary.signature_bytes,
        }
    spec = SEAL_ONLY_SPECS.get(name)
    if spec is not None:
        return {"name": name, **spec}
    return None


def verify_seal_signature(alg_name: str, public_key_b64: object, signature_b64: object, message: bytes) -> bool:
    primary = signature_algorithm(alg_name)
    if primary is not None:
        return verify_signature(primary, public_key_b64, signature_b64, message)
    pk = b64decode_strict(public_key_b64)
    sig = b64decode_strict(signature_b64)
    if pk is None or sig is None:
        return False
    if alg_name in ("SLH-DSA-SHA2-192f", "SLH-DSA-SHAKE-128f"):
        return slh_dsa_verify(alg_name, pk, sig, message)
    if alg_name == "ES384":
        return es384_verify(pk, sig, message)
    return False


# ------------------------------------------------------------------ Structured seal models

@dataclass(slots=True)
class VerifiedBlockIdentity:
    device_id: str
    public_key: str
    alg: str | None
    dac_verified: bool


@dataclass(slots=True)
class VerifiedSeal:
    seal_type: str
    alg: str
    family: str
    post_quantum: bool
    verified: bool
    created_at_utc: int
    key_fingerprint: str | None = None
    device_id: str | None = None
    origin_match: str | None = None
    matched_block_count: int | None = None
    total_block_count: int | None = None
    platform: str | None = None
    security_level: str | None = None
    error: str | None = None


@dataclass(slots=True)
class ArchiveSealReport:
    strength: str
    manifest_hash: str
    created_at_utc: int | None = None
    self_seal_verified: bool = False
    self_seal_algs: list[str] = field(default_factory=list)
    device_seal_verified: bool = False
    origin_device_matched_all: bool = False
    origin_device_matched_any: bool = False
    witness_device_count: int = 0
    android_hardware_level: str | None = None
    platform_seal_unsupported: bool = False
    seals: list[VerifiedSeal] = field(default_factory=list)


# ------------------------------------------------------------------ Android platform seal

class _IntegerSet(core.SetOf):
    _child_spec = core.Integer


def _der_children(encoded: bytes, expected_tag: int) -> list[tuple[int, int, bytes]]:
    class_id, method, tag, _, content, trailer = parser.parse(encoded, strict=True)
    if class_id != 0 or method != 1 or tag != expected_tag or trailer:
        raise ValueError("Invalid attestation DER structure")
    children = []
    while content:
        consumed = parser.peek(content)
        child_class, child_method, child_tag, header, child_content, _ = parser.parse(content[:consumed], strict=True)
        children.append((child_class, child_tag, header + child_content))
        content = content[consumed:]
        if child_class == 2 and child_method != 1:
            raise ValueError("Invalid attestation authorization tag")
    return children


def _authorization_value(encoded: bytes, tag: int, expected_tag: int) -> bytes:
    for child_class, child_tag, child in _der_children(encoded, 16):
        if child_class == 2 and child_tag == tag:
            _, _, _, _, inner, trailer = parser.parse(child, strict=True)
            if trailer:
                raise ValueError("Trailing authorization DER")
            class_id, _, actual_tag, _, _, trailing = parser.parse(inner, strict=True)
            if class_id != 0 or actual_tag != expected_tag or trailing:
                raise ValueError("Invalid authorization value")
            return inner
    raise ValueError("Missing hardware authorization")


def _signed_android_level(cert: x509.Certificate, challenge: bytes) -> str:
    extension = cert.extensions.get_extension_for_oid(_ANDROID_ATTESTATION_OID)
    children = _der_children(extension.value.value, 16)
    if len(children) < 8:
        raise ValueError("Incomplete Android attestation")
    attestation_level = int(core.Enumerated.load(children[1][2]))
    key_level = int(core.Enumerated.load(children[3][2]))
    if attestation_level not in (1, 2) or key_level != attestation_level:
        raise ValueError("Software security level")
    if core.OctetString.load(children[4][2]).native != challenge:
        raise ValueError("Attestation challenge mismatch")
    hardware = children[7][2]
    if (core.Integer.load(_authorization_value(hardware, 2, 2)).native != 3
            or core.Integer.load(_authorization_value(hardware, 3, 2)).native != 256
            or core.Integer.load(_authorization_value(hardware, 702, 2)).native != 0):
        raise ValueError("Hardware key properties mismatch")
    purposes = _IntegerSet.load(_authorization_value(hardware, 1, 17))
    digests = _IntegerSet.load(_authorization_value(hardware, 5, 17))
    if 2 not in purposes.native or 4 not in digests.native:
        raise ValueError("Hardware signing authorization absent")
    return "strongbox" if attestation_level == 2 else "tee"


def _verify_cert_signature(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    key = issuer.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    elif isinstance(key, rsa.RSAPublicKey):
        key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    else:
        raise ValueError("Unsupported Android attestation certificate key")


def verify_android(seal: dict[str, Any], manifest_hash: str) -> bool:
    try:
        if seal.get("platform") != "android" or seal.get("alg") != "ES256":
            return False
        key_der = base64.b64decode(seal["public_key"], validate=True)
        signature = base64.b64decode(seal["signature"], validate=True)
        chain_values = seal["certificate_chain"]
        if (len(signature) != 64 or type(chain_values) is not list or not 2 <= len(chain_values) <= 12
                or seal.get("key_id") != hashlib.sha256(key_der).hexdigest()):
            return False
        chain_der = [base64.b64decode(value, validate=True) for value in chain_values]
        if (base64.b64encode(key_der).decode("ascii") != seal["public_key"]
                or base64.b64encode(signature).decode("ascii") != seal["signature"]
                or any(base64.b64encode(value).decode("ascii") != source for value, source in zip(chain_der, chain_values))):
            return False
        chain = [x509.load_der_x509_certificate(value) for value in chain_der]
        if hashlib.sha256(chain_der[-1]).hexdigest() not in _ANDROID_ROOTS:
            return False
        timestamp = datetime.fromtimestamp(seal["created_at_utc"], tz=timezone.utc)
        for index, cert in enumerate(chain):
            valid_from = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
            valid_to = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
            if not valid_from <= timestamp <= valid_to:
                return False
            if index > 0:
                if not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                    return False
                try:
                    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
                    if not usage.key_cert_sign:
                        return False
                except x509.ExtensionNotFound:
                    pass
            if index < len(chain) - 1:
                if cert.issuer != chain[index + 1].subject:
                    return False
                _verify_cert_signature(cert, chain[index + 1])
        _verify_cert_signature(chain[-1], chain[-1])
        for cert in chain[1:]:
            try:
                cert.extensions.get_extension_for_oid(_ANDROID_ATTESTATION_OID)
                return False
            except x509.ExtensionNotFound:
                pass
    except (ValueError, TypeError, KeyError, OverflowError, AttributeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound):
        return False
    try:
        key = chain[0].public_key()
        if (not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1)
                or key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != key_der):
            return False
        level = _signed_android_level(chain[0], bytes.fromhex(manifest_hash))
        if seal.get("metadata", {}).get("security_level") != level:
            return False
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        key.verify(encode_dss_signature(r, s), _payload(manifest_hash, seal["created_at_utc"]), ec.ECDSA(hashes.SHA256()))
        return True
    except (ValueError, TypeError, KeyError, AttributeError, x509.ExtensionNotFound, InvalidSignature, UnsupportedAlgorithm):
        return False


def _payload(manifest_hash: str, timestamp: int) -> bytes:
    if type(timestamp) is not int or timestamp < 0:
        raise ValueError("Archive seal timestamp is invalid")
    return (
        "LUKUID-ARCHIVE-SEAL-V1\n"
        "manifest_hash_alg=SHA-256\n"
        f"manifest_hash={manifest_hash}\n"
        f"created_at_utc={timestamp}"
    ).encode("utf-8")


def _key_fingerprint(pk_b64: object) -> str | None:
    raw = b64decode_strict(pk_b64)
    return hashlib.sha256(raw).hexdigest()[:16] if raw else None


def create(
    manifest: bytes,
    timestamp: int,
    algs: list[str] | tuple[str, ...] | None = None,
    device_seals: list[dict[str, Any]] | None = None,
) -> str:
    """seals.json with self seals for `algs` (default: all 5 NIST algorithms) + optional device seals."""
    manifest_hash = hashlib.sha256(manifest).hexdigest()
    device_seals = list(device_seals or [])
    shared_ts = device_seals[0]["created_at_utc"] if device_seals else timestamp
    payload = _payload(manifest_hash, shared_ts)

    chosen = list(algs) if algs is not None else list(DEFAULT_SELF_SEAL_ALGORITHMS)
    if not chosen:
        raise ValueError("At least one self seal algorithm is required")
    resolved: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for name in chosen:
        info = seal_algorithm_info(name)
        if info is None:
            raise ValueError(f"Self seal algorithm {name!r} is not supported")
        if name not in seen_names:
            seen_names.add(name)
            resolved.append(info)
    if not any(info["post_quantum"] for info in resolved):
        raise ValueError("At least one post-quantum self seal algorithm is required")

    seals: list[dict[str, Any]] = []
    for info in resolved:
        name = info["name"]
        primary = signature_algorithm(name)
        if primary is not None:
            private_key = primary.generate()
            raw_pk = private_key.public_key().public_bytes_raw()
            raw_sig = primary.sign(private_key, payload)
        elif name in ("SLH-DSA-SHA2-192f", "SLH-DSA-SHAKE-128f"):
            raw_pk, _, raw_sig = slh_dsa_generate_and_sign(name, payload)
        elif name == "ES384":
            raw_pk, raw_sig = es384_generate_and_sign(payload)
        else:
            raise ValueError(f"Unsupported self seal algorithm {name!r}")
        pk_b64 = base64.b64encode(raw_pk).decode("ascii")
        sig_b64 = base64.b64encode(raw_sig).decode("ascii")
        if not verify_seal_signature(name, pk_b64, sig_b64, payload):
            raise RuntimeError(f"Nonconforming {name} material")
        seals.append({
            "type": "self",
            "alg": name,
            "created_at_utc": shared_ts,
            "public_key": pk_b64,
            "signature": sig_b64,
        })

    seen_dev_ids: set[str] = set()
    for ds in device_seals:
        if ds.get("created_at_utc") != shared_ts:
            raise ValueError("Device seals do not share one canonical payload timestamp")
        alg_entry = signature_algorithm(ds.get("alg"))
        if alg_entry is None:
            raise ValueError(f"Device seal algorithm {ds.get('alg')!r} is not in the signature algorithm registry")
        pk_raw = b64decode_strict(ds.get("public_key"))
        if pk_raw is None or len(pk_raw) != alg_entry.public_key_bytes:
            raise ValueError(f"Invalid device seal public_key for {alg_entry.name}")
        derived_id = pk_raw[:4].hex().upper()
        if derived_id != ds.get("device_id"):
            raise ValueError(f"Device seal device_id {ds.get('device_id')!r} does not match public key ({derived_id})")
        if not verify_signature(alg_entry, ds.get("public_key"), ds.get("signature"), payload):
            raise ValueError(f"Device seal from {derived_id} failed cryptographic verification")
        if derived_id in seen_dev_ids:
            continue
        seen_dev_ids.add(derived_id)
        entry: dict[str, Any] = {
            "type": "device",
            "alg": alg_entry.name,
            "created_at_utc": shared_ts,
            "device_id": derived_id,
            "public_key": ds["public_key"],
            "signature": ds["signature"],
        }
        for cert_key in (
            "attestation_dac_der",
            "attestation_manufacturer_der",
            "attestation_intermediate_der",
            "attestation_root_fingerprint",
        ):
            if isinstance(ds.get(cert_key), str) and ds[cert_key]:
                entry[cert_key] = ds[cert_key]
        seals.append(entry)

    return json.dumps({
        "version": 1,
        "manifest_hash": {"alg": "SHA-256", "value": manifest_hash},
        "seals": seals,
    }, indent=2)


def verify_self(seal: dict[str, Any], manifest_hash: str) -> bool:
    try:
        payload = _payload(manifest_hash, seal["created_at_utc"])
        alg_name = seal["alg"]
    except (ValueError, TypeError, KeyError):
        return False
    return isinstance(alg_name, str) and seal_algorithm_info(alg_name) is not None and verify_seal_signature(
        alg_name, seal.get("public_key"), seal.get("signature"), payload
    )


def verify(raw: str | None, manifest: bytes) -> list[tuple[str, str, str]]:
    return verify_with_context(raw, manifest, (), None)[1]


def verify_with_context(
    raw: str | None,
    manifest: bytes,
    blocks: tuple[VerifiedBlockIdentity, ...] | list[VerifiedBlockIdentity] = (),
    options: Any = None,
) -> tuple[ArchiveSealReport, list[tuple[str, str, str]]]:
    manifest_hash = hashlib.sha256(manifest).hexdigest()
    report = ArchiveSealReport(strength="invalid", manifest_hash=manifest_hash)
    if raw is None:
        return report, [("ARCHIVE_SEALS_MISSING", "The required seals.json file is missing.", "critical")]
    try:
        root = json.loads(raw)
        seals = root["seals"]
        if (type(root) is not dict or type(root.get("version")) is not int or root["version"] != 1
                or type(seals) is not list or not seals
                or type(root.get("manifest_hash")) is not dict
                or root["manifest_hash"]["alg"] != "SHA-256"):
            raise ValueError("Invalid required fields")
    except (ValueError, TypeError, KeyError):
        return report, [("ARCHIVE_SEALS_MALFORMED", "seals.json has invalid required fields.", "critical")]
    if root["manifest_hash"].get("value") != manifest_hash:
        return report, [("ARCHIVE_SEALS_MANIFEST_HASH_MISMATCH", "seals.json does not commit to the exact manifest.json bytes.", "critical")]

    issues: list[tuple[str, str, str]] = []
    valid_pq_self = False
    self_failed = False
    device_failed = False
    platform_failed = False
    shared_timestamp: int | None = None

    for seal in seals:
        if (type(seal) is not dict or type(seal.get("created_at_utc")) is not int
                or seal["created_at_utc"] < 0 or type(seal.get("type")) is not str):
            issues.append(("ARCHIVE_SEALS_MALFORMED", "A seal has invalid required fields.", "critical"))
            continue
        ts = seal["created_at_utc"]
        if shared_timestamp is not None and ts != shared_timestamp:
            issues.append(("ARCHIVE_SEALS_MALFORMED", "Seals do not share one canonical payload timestamp.", "critical"))
            continue
        shared_timestamp = ts
        report.created_at_utc = ts
        payload = _payload(manifest_hash, ts)

        kind = seal["type"]
        if kind == "self":
            alg_name = seal.get("alg")
            info = seal_algorithm_info(alg_name)
            fp = _key_fingerprint(seal.get("public_key"))
            if info is None:
                self_failed = True
                msg = f"A self seal uses algorithm {alg_name!r}, which is not supported for archive seals."
                issues.append(("ARCHIVE_SELF_SEAL_INVALID", msg, "critical"))
                report.seals.append(VerifiedSeal(
                    seal_type="self", alg=str(alg_name or ""), family="Unknown", post_quantum=False,
                    verified=False, created_at_utc=ts, key_fingerprint=fp, error=msg,
                ))
            elif verify_seal_signature(info["name"], seal.get("public_key"), seal.get("signature"), payload):
                if info["post_quantum"]:
                    valid_pq_self = True
                if info["name"] not in report.self_seal_algs:
                    report.self_seal_algs.append(info["name"])
                report.seals.append(VerifiedSeal(
                    seal_type="self", alg=info["name"], family=info["family"], post_quantum=info["post_quantum"],
                    verified=True, created_at_utc=ts, key_fingerprint=fp,
                ))
            else:
                self_failed = True
                msg = f"A required {info['name']} self seal failed cryptographic verification."
                issues.append(("ARCHIVE_SELF_SEAL_INVALID", msg, "critical"))
                report.seals.append(VerifiedSeal(
                    seal_type="self", alg=info["name"], family=info["family"], post_quantum=info["post_quantum"],
                    verified=False, created_at_utc=ts, key_fingerprint=fp, error=msg,
                ))
        elif kind == "device":
            alg_name = seal.get("alg")
            dev_id = seal.get("device_id") if isinstance(seal.get("device_id"), str) else ""
            pk_b64 = seal.get("public_key") if isinstance(seal.get("public_key"), str) else ""
            sig_b64 = seal.get("signature") if isinstance(seal.get("signature"), str) else ""
            fp = _key_fingerprint(pk_b64)
            alg_entry = signature_algorithm(alg_name)
            if alg_entry is None:
                device_failed = True
                msg = f"Device seal uses algorithm {alg_name!r}, which is not in the primary signature algorithm registry."
                issues.append(("ARCHIVE_DEVICE_SEAL_INVALID", msg, "critical"))
                report.seals.append(VerifiedSeal(
                    seal_type="device", alg=str(alg_name or ""), family="Unknown", post_quantum=False,
                    verified=False, created_at_utc=ts, key_fingerprint=fp, device_id=dev_id or None,
                    total_block_count=len(blocks), error=msg,
                ))
                continue
            pk_raw = b64decode_strict(pk_b64)
            id_ok = pk_raw is not None and len(pk_raw) == alg_entry.public_key_bytes and bool(dev_id) and pk_raw[:4].hex().upper() == dev_id
            if not id_ok or not verify_signature(alg_entry, pk_b64, sig_b64, payload):
                device_failed = True
                msg = f"Hardware device seal ({dev_id}, {alg_entry.name}) failed cryptographic or device_id verification."
                issues.append(("ARCHIVE_DEVICE_SEAL_INVALID", msg, "critical"))
                report.seals.append(VerifiedSeal(
                    seal_type="device", alg=alg_entry.name, family="FIPS 204 Lattice PQC · Hardware", post_quantum=True,
                    verified=False, created_at_utc=ts, key_fingerprint=fp, device_id=dev_id or None,
                    total_block_count=len(blocks), error=msg,
                ))
                continue

            total_blocks = len(blocks)
            matched_blocks = sum(
                1 for b in blocks
                if b.dac_verified and b.device_id == dev_id and b.public_key == pk_b64
                and (b.alg is None or b.alg == alg_entry.name)
            )
            if total_blocks > 0 and matched_blocks == total_blocks:
                origin_match = "all_blocks"
            elif matched_blocks > 0:
                origin_match = "partial_blocks"
            else:
                origin_match = "unattested"

            dac_der = seal.get("attestation_dac_der")
            if origin_match == "unattested" and isinstance(dac_der, str) and dac_der.strip() and options is not None:
                if getattr(options, "allow_untrusted_roots", False):
                    origin_match = "witness_verified"
                else:
                    chain_pem = "".join(
                        p for p in (
                            pem_from_der_string(dac_der),
                            pem_from_der_string(seal.get("attestation_manufacturer_der")),
                            pem_from_der_string(seal.get("attestation_intermediate_der")),
                        ) if p
                    )
                    chain_res = validate_certificate_chain(
                        chain_pem,
                        created=None,
                        trust_profile=getattr(options, "trust_profile", "prod"),
                        allow_untrusted_roots=False,
                        revocation_manager=getattr(options, "revocation_manager", None),
                        validity_anchor="dac_not_before_plus_grace",
                    )
                    if chain_res.ok and chain_res.leaf_alg == alg_entry.name and chain_res.leaf_public_key == pk_raw:
                        origin_match = "witness_verified"
                    else:
                        device_failed = True
                        reason = chain_res.reason if not chain_res.ok else "DAC leaf public key does not match seal public key"
                        msg = f"Co-witness device seal ({dev_id}) failed DAC certificate verification: {reason or 'invalid chain'}"
                        issues.append(("ARCHIVE_DEVICE_SEAL_INVALID", msg, "critical"))
                        report.seals.append(VerifiedSeal(
                            seal_type="device", alg=alg_entry.name, family="FIPS 204 Lattice PQC · Hardware", post_quantum=True,
                            verified=False, created_at_utc=ts, key_fingerprint=fp, device_id=dev_id,
                            origin_match="unattested", matched_block_count=0, total_block_count=total_blocks, error=msg,
                        ))
                        continue

            if origin_match == "unattested" and options is not None:
                issues.append((
                    "ARCHIVE_DEVICE_SEAL_UNATTESTED",
                    f"Device seal ({dev_id}) signature is valid, but no verified DAC chain links it to a trusted LukuID device.",
                    "warning",
                ))
            if origin_match == "all_blocks":
                report.device_seal_verified = True
                report.origin_device_matched_all = True
                report.origin_device_matched_any = True
            elif origin_match == "partial_blocks":
                report.device_seal_verified = True
                report.origin_device_matched_any = True
            elif origin_match == "witness_verified":
                report.device_seal_verified = True
                report.witness_device_count += 1

            report.seals.append(VerifiedSeal(
                seal_type="device", alg=alg_entry.name, family="FIPS 204 Lattice PQC · Hardware", post_quantum=True,
                verified=True, created_at_utc=ts, key_fingerprint=fp, device_id=dev_id,
                origin_match=origin_match, matched_block_count=matched_blocks, total_block_count=total_blocks,
            ))
        elif kind == "platform":
            if not all(type(seal.get(field)) is str and seal[field] for field in ("platform", "alg", "public_key", "signature")):
                platform_failed = True
                issues.append(("ARCHIVE_SEALS_MALFORMED", "A platform seal has invalid required fields.", "critical"))
            elif seal["platform"] == "android" and seal["alg"] == "ES256":
                if verify_android(seal, manifest_hash):
                    level = "StrongBox-backed" if seal.get("metadata", {}).get("security_level") == "strongbox" else "TEE-backed"
                    report.android_hardware_level = level
                    report.seals.append(VerifiedSeal(
                        seal_type="platform", alg="ES256", family="Android Key Attestation (ECDSA P-256)",
                        post_quantum=False, verified=True, created_at_utc=ts,
                        key_fingerprint=_key_fingerprint(seal.get("public_key")),
                        platform="android", security_level=level,
                    ))
                else:
                    platform_failed = True
                    msg = "The Android hardware seal failed offline signature or attestation verification."
                    issues.append(("ARCHIVE_PLATFORM_SEAL_INVALID", msg, "critical"))
                    report.seals.append(VerifiedSeal(
                        seal_type="platform", alg="ES256", family="Android Key Attestation (ECDSA P-256)",
                        post_quantum=False, verified=False, created_at_utc=ts,
                        key_fingerprint=_key_fingerprint(seal.get("public_key")),
                        platform="android", error=msg,
                    ))
            else:
                report.platform_seal_unsupported = True
                issues.append(("ARCHIVE_PLATFORM_SEAL_UNSUPPORTED", "This SDK cannot independently validate this platform seal.", "warning"))
        elif kind == "authority":
            if (not all(type(seal.get(field)) is str and seal[field] for field in ("alg", "key_id", "root_fingerprint", "signature"))
                    or type(seal.get("certificate_chain")) is not list):
                issues.append(("ARCHIVE_SEALS_MALFORMED", "An authority seal has invalid required fields.", "critical"))
            else:
                issues.append(("ARCHIVE_AUTHORITY_SEAL_UNSUPPORTED", "Authority seals are reserved and are not trusted by this SDK.", "warning"))
        else:
            issues.append(("ARCHIVE_SEALS_MALFORMED", "Unknown seal type.", "critical"))

    if not valid_pq_self:
        issues.append(("ARCHIVE_SELF_SEAL_MISSING", "The archive has no valid post-quantum self seal.", "critical"))

    any_critical = any(level == "critical" for _, _, level in issues)
    report.self_seal_verified = valid_pq_self and not self_failed and not any_critical
    if any_critical or device_failed or platform_failed or not valid_pq_self:
        report.strength = "invalid"
    elif report.origin_device_matched_any:
        report.strength = "hardware_origin_attested"
    elif report.witness_device_count > 0:
        report.strength = "hardware_witness_attested"
    elif report.android_hardware_level is not None:
        report.strength = "platform_attested"
    else:
        report.strength = "self_sealed"

    return report, issues
