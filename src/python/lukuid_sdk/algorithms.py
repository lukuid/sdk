# SPDX-License-Identifier: Apache-2.0
"""The LukuID Signature Algorithm Registry (dotluku "Signature Algorithms").

Every LukuID signature names its algorithm (record `alg`, `exporter_alg`, seal `alg`,
`collector_attestation.alg`, certificate OIDs) and is checked with that algorithm, looked
up here. Nothing else in this package knows which algorithms exist.

To add an algorithm: add an entry to SIGNATURE_ALGORITHMS (and to
samples/algorithms/registry.json; the tests compare the two) plus its known answer in
SELF_TEST_KNOWN_ANSWERS. To change the algorithm new keys use: change DEFAULT_SIGNATURE_ALG.

Signing and verification use the `cryptography` package (OpenSSL ML-DSA). It has no
deterministic signing and does not export the expanded secret key, so the known-answer
self-test alone uses the OpenSSL 3.5+ `openssl` executable for those two values.
"""
from __future__ import annotations

import base64
import binascii
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any

from asn1crypto import parser as der_parser
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa


@dataclass(frozen=True)
class SignatureAlgorithm:
    name: str
    """The `alg` value written into evidence (exact, case-sensitive)."""
    oid: str
    """Dotted OID for both SubjectPublicKeyInfo and signatureAlgorithm (absent parameters)."""
    public_key_bytes: int
    secret_key_bytes: int
    signature_bytes: int
    private_key_type: Any
    public_key_type: Any

    def generate(self, seed: bytes | None = None) -> Any:
        """A private key from a 32-byte seed (deterministic), or a fresh random one."""
        if seed is None:
            return self.private_key_type.generate()
        if len(seed) != 32:
            raise ValueError(f"{self.name} seed must be 32 bytes")
        return self.private_key_type.from_seed_bytes(seed)

    def sign(self, private_key: Any, message: bytes) -> bytes:
        """Hedged (randomized) signature over the exact message bytes."""
        if not isinstance(private_key, self.private_key_type):
            raise ValueError(f"Expected an {self.name} private key")
        return private_key.sign(message)

    def verify(self, public_key: bytes, signature: bytes, message: bytes) -> bool:
        """False (never a throw) for a wrong signature or malformed input. Raises
        `cryptography.exceptions.UnsupportedAlgorithm` when the backend lacks the algorithm."""
        if len(public_key) != self.public_key_bytes or len(signature) != self.signature_bytes:
            return False
        try:
            key = self.public_key_type.from_public_bytes(public_key)
        except ValueError:
            return False
        try:
            key.verify(signature, message)
            return True
        except InvalidSignature:
            return False

    def algorithm_identifier_der(self) -> bytes:
        """DER AlgorithmIdentifier (OID, absent parameters)."""
        return _der(0x30, _der(0x06, _oid_bytes(self.oid)))

    def spki_der(self, public_key: bytes) -> bytes:
        """DER SubjectPublicKeyInfo carrying a raw public key of this algorithm."""
        if len(public_key) != self.public_key_bytes:
            raise ValueError(f"{self.name} public key must be {self.public_key_bytes} bytes")
        return _der(0x30, self.algorithm_identifier_der() + _der(0x03, b"\x00" + public_key))


# The registry. Order does not matter; names, OIDs and sizes must be unique.
SIGNATURE_ALGORITHMS: tuple[SignatureAlgorithm, ...] = (
    SignatureAlgorithm("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952, 4032, 3309,
                       mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    SignatureAlgorithm("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592, 4896, 4627,
                       mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
)

# The algorithm new keys use (exporters, seals). Existing keys keep theirs.
DEFAULT_SIGNATURE_ALG = "ML-DSA-65"

# Self-test known answers per registry algorithm: SHA-256 of the key pair from seed
# 0x00..0x1f and of the deterministic signature of `LUKUID-KAT-<alg>`. Same values as
# samples/algorithms/vectors.json `known_answers`; add one when adding an algorithm.
SELF_TEST_KNOWN_ANSWERS: dict[str, dict[str, str]] = {
    "ML-DSA-65": {
        "public_key": "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
        "secret_key": "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063",
        "signature": "dd5fdf658eb483bc82157c47cdafa0bc4ef69f75dd9e7b385c134bc08629f298",
    },
    "ML-DSA-87": {
        "public_key": "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
        "secret_key": "764d3e223ed90c07bc91a0ab6ecd170e5c66ffe39f7039298596039a36005435",
        "signature": "1ee7e21bf31712465d91f6b81a2b5cdfe16b35c3add50fc620b2fb5975a3c18b",
    },
}


def signature_algorithm(name: object) -> SignatureAlgorithm | None:
    """The registry entry for an exact `alg` name, or None."""
    if not isinstance(name, str):
        return None
    return next((alg for alg in SIGNATURE_ALGORITHMS if alg.name == name), None)


def signature_algorithm_by_oid(oid: object) -> SignatureAlgorithm | None:
    """The registry entry for a dotted certificate OID, or None."""
    if not isinstance(oid, str):
        return None
    return next((alg for alg in SIGNATURE_ALGORITHMS if alg.oid == oid), None)


def default_signature_algorithm() -> SignatureAlgorithm:
    alg = signature_algorithm(DEFAULT_SIGNATURE_ALG)
    if alg is None:
        raise RuntimeError(f"DEFAULT_SIGNATURE_ALG {DEFAULT_SIGNATURE_ALG} is not in the registry")
    return alg


def signature_algorithm_for_private_key(private_key: object) -> SignatureAlgorithm | None:
    """The registry entry for a loaded private key object, or None."""
    return next((alg for alg in SIGNATURE_ALGORITHMS if isinstance(private_key, alg.private_key_type)), None)


def signature_algorithm_for_public_key(public_key: object) -> SignatureAlgorithm | None:
    """The registry entry for a loaded public key object, or None."""
    return next((alg for alg in SIGNATURE_ALGORITHMS if isinstance(public_key, alg.public_key_type)), None)


def _resolve(alg: str | SignatureAlgorithm) -> SignatureAlgorithm | None:
    return alg if isinstance(alg, SignatureAlgorithm) else signature_algorithm(alg)


def b64decode_strict(value: object) -> bytes | None:
    """Standard padded base64 without whitespace, in its canonical encoding."""
    if not isinstance(value, str) or not value:
        return None
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(decoded).decode("ascii") != value:
        return None
    return decoded


def decode_public_key(alg: str | SignatureAlgorithm, value: object) -> bytes | None:
    """The raw public key of `alg` in base64 `value`, or None (unknown alg, wrong length or encoding)."""
    entry = _resolve(alg)
    raw = b64decode_strict(value)
    return raw if entry is not None and raw is not None and len(raw) == entry.public_key_bytes else None


def decode_signature(alg: str | SignatureAlgorithm, value: object) -> bytes | None:
    """The raw signature of `alg` in base64 `value`, or None (unknown alg, wrong length or encoding)."""
    entry = _resolve(alg)
    raw = b64decode_strict(value)
    return raw if entry is not None and raw is not None and len(raw) == entry.signature_bytes else None


def is_registry_public_key_length(length: int) -> bool:
    return any(alg.public_key_bytes == length for alg in SIGNATURE_ALGORITHMS)


def is_registry_signature_length(length: int) -> bool:
    return any(alg.signature_bytes == length for alg in SIGNATURE_ALGORITHMS)


def verify_raw(alg: str | SignatureAlgorithm, public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Verifies raw `signature` over `message` with raw `public_key` using `alg`; False for unknown/malformed."""
    entry = _resolve(alg)
    return entry is not None and entry.verify(public_key, signature, message)


def verify_signature(alg: str | SignatureAlgorithm, public_key_base64: object, signature_base64: object, message: bytes) -> bool:
    """Verifies base64 `signature` over `message` with base64 raw `public_key` using the declared `alg`."""
    public_key = decode_public_key(alg, public_key_base64)
    signature = decode_signature(alg, signature_base64)
    return public_key is not None and signature is not None and verify_raw(alg, public_key, signature, message)


def sign_with(alg: str | SignatureAlgorithm, private_key: Any, message: bytes) -> bytes:
    """Hedged signature with `alg`. Raises for an unknown alg or a key of another algorithm."""
    entry = _resolve(alg)
    if entry is None:
        raise ValueError(f"Signature algorithm {alg!r} is not in the registry")
    return entry.sign(private_key, message)


def public_key_from_spki(spki_der: bytes) -> tuple[SignatureAlgorithm, bytes] | None:
    """The algorithm and raw key inside a SubjectPublicKeyInfo DER, or None when it is not exactly
    a registry algorithm's SPKI (OID with absent parameters and a key of the registry length)."""
    for alg in SIGNATURE_ALGORITHMS:
        prefix = alg.spki_der(bytes(alg.public_key_bytes))[:-alg.public_key_bytes]
        if len(spki_der) == len(prefix) + alg.public_key_bytes and spki_der.startswith(prefix):
            return alg, spki_der[len(prefix):]
    return None


def signature_algorithm_by_identifier_der(algorithm_identifier: bytes) -> SignatureAlgorithm | None:
    """The registry entry whose exact DER AlgorithmIdentifier (absent parameters) is given, or None."""
    return next((alg for alg in SIGNATURE_ALGORITHMS if alg.algorithm_identifier_der() == algorithm_identifier), None)


def load_private_key_pem(private_key_pem: str) -> tuple[SignatureAlgorithm, Any]:
    """A PKCS#8 PEM private key of a registry algorithm. Raises for any other key."""
    private_key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    alg = signature_algorithm_for_private_key(private_key)
    if alg is None:
        raise ValueError("The private key is not a signature algorithm registry key")
    return alg, private_key


def private_key_pem(private_key: Any) -> str:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def known_answer_material(alg: SignatureAlgorithm, private_key: Any, message: bytes) -> tuple[bytes, bytes]:
    """(expanded raw secret key, deterministic signature of `message`) for the self-test, via the
    OpenSSL 3.5+ `openssl` executable. Raises when it is unavailable or lacks the algorithm."""
    executable = shutil.which("openssl")
    if executable is None:
        raise RuntimeError("The openssl executable is required for the signature known-answer self-test")
    with tempfile.TemporaryDirectory() as directory:
        key_path = os.path.join(directory, "key.pem")
        message_path = os.path.join(directory, "message")
        with open(key_path, "w", encoding="ascii") as handle:
            handle.write(private_key_pem(private_key))
        with open(message_path, "wb") as handle:
            handle.write(message)
        pkcs8 = subprocess.run(
            [executable, "pkey", "-in", key_path, "-outform", "DER", "-provparam", "ml-dsa.output_formats=priv-only"],
            check=True, capture_output=True, timeout=30,
        ).stdout
        signature = subprocess.run(
            [executable, "pkeyutl", "-sign", "-inkey", key_path, "-rawin", "-in", message_path, "-pkeyopt", "deterministic:1"],
            check=True, capture_output=True, timeout=30,
        ).stdout
    secret_key = _pkcs8_expanded_secret_key(pkcs8, alg)
    return secret_key, signature


def _pkcs8_expanded_secret_key(pkcs8: bytes, alg: SignatureAlgorithm) -> bytes:
    """The expandedKey of an ML-DSA PKCS#8 "priv-only" encoding (RFC 9881)."""
    def children(encoded: bytes) -> list[bytes]:
        _, _, _, _, contents, trailer = der_parser.parse(encoded, strict=True)
        if trailer:
            raise ValueError("Trailing DER")
        out = []
        while contents:
            consumed = der_parser.peek(contents)
            out.append(contents[:consumed])
            contents = contents[consumed:]
        return out

    fields = children(pkcs8)
    if len(fields) < 3 or fields[1] != alg.algorithm_identifier_der():
        raise ValueError(f"Not an {alg.name} PKCS#8 private key")
    _, _, tag, _, inner, _ = der_parser.parse(fields[2], strict=True)
    if tag != 4:
        raise ValueError("Missing privateKey OCTET STRING")
    _, _, tag, _, expanded, trailer = der_parser.parse(inner, strict=True)
    if tag != 4 or trailer or len(expanded) != alg.secret_key_bytes:
        raise ValueError(f"Not an expanded {alg.name} secret key")
    return expanded


def _oid_bytes(oid: str) -> bytes:
    parts = [int(part) for part in oid.split(".")]
    out = [40 * parts[0] + parts[1]]
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.insert(0, (part & 0x7F) | 0x80)
            part >>= 7
        out.extend(chunk)
    return bytes(out)


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(content)) + content
