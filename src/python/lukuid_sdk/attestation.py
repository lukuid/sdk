# SPDX-License-Identifier: Apache-2.0
"""LukuID trust verification (dotluku LUKU.md "Signature Algorithms").

Every LukuID signature, key and certificate uses an algorithm from the Signature Algorithm
Registry (`algorithms.py`), looked up by its declared name or certificate OID and verified
with the `cryptography` package (OpenSSL ML-DSA). Certificate chains may mix registry
algorithms level by level; each certificate is checked with its issuer key's algorithm.
Classical algorithms are accepted only for third-party `external_identity` chains whose
root is not the LukuID root, which keep their issuers' algorithms.
"""
from __future__ import annotations

import base64
import binascii
import os
import re
import hashlib
from dataclasses import dataclass

from asn1crypto import parser as der_parser
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, padding

from .algorithms import (
    DEFAULT_SIGNATURE_ALG,
    SignatureAlgorithm,
    b64decode_strict,
    decode_public_key,
    is_registry_public_key_length,
    is_registry_signature_length,
    load_private_key_pem,
    private_key_pem,
    public_key_from_spki,
    signature_algorithm,
    signature_algorithm_by_identifier_der,
    signature_algorithm_for_public_key,
    verify_raw,
    verify_signature,
)

# ML-DSA-65 names kept for compatibility; the registry (algorithms.py) is authoritative.
MLDSA65_ALG = "ML-DSA-65"
MLDSA65_PUBLIC_KEY_BYTES = 1952
MLDSA65_SIGNATURE_BYTES = 3309
# DER SubjectPublicKeyInfo prefix for id-ml-dsa-65 and a 1952-byte key.
MLDSA65_SPKI_PREFIX = bytes.fromhex("308207b2300b0609608648016503040312038207a100")


@dataclass(slots=True)
class DeviceAttestationInputs:
    """DAC binding of a record: the DAC chain must be valid, its leaf key must equal
    `key` and its serial must equal the record's bound `identity.dac_serial`."""
    id: str
    key: str
    dac_serial: str | None
    vendor: str | None = None
    certificate_chain: str | None = None
    trust_profile: str = os.environ.get("LUKUID_TRUST_PROFILE", "prod")
    allow_untrusted_roots: bool = False
    # Registry name of the device key's algorithm (record `alg`); it must equal the DAC leaf
    # key's algorithm. None: the DAC leaf key's algorithm is used.
    alg: str | None = None


@dataclass(slots=True)
class HeartbeatAttestationInputs:
    """SLAC binding of a record: the SLAC chain must be valid, its leaf key must equal
    `key` and its serial must equal the record's bound `identity.slac_serial`."""
    id: str
    key: str
    slac_serial: str | None
    certificate_chain: str | None = None
    created: int | None = None
    trust_profile: str = os.environ.get("LUKUID_TRUST_PROFILE", "prod")
    allow_untrusted_roots: bool = False
    # Registry name of the device key's algorithm (record `alg`); None: the SLAC leaf key's.
    alg: str | None = None


@dataclass(slots=True)
class VerificationResult:
    ok: bool
    reason: str | None = None
    # True when a key or certificate is not a registry algorithm, or not the declared one
    # (RECORD_ALG_UNSUPPORTED).
    alg_unsupported: bool = False


@dataclass(slots=True)
class CertificateChainValidationResult:
    ok: bool
    reason: str | None = None
    certificates: list[x509.Certificate] | None = None
    alg_unsupported: bool = False
    leaf_public_key: bytes | None = None
    leaf_serial: str | None = None
    # Registry name of the leaf certificate key's algorithm.
    leaf_alg: str | None = None


@dataclass(slots=True)
class ExternalIdentityInputs:
    endorser_id: str
    root_fingerprint: str
    cert_chain_der: list[str]
    signature: str
    expected_payload: str
    trusted_fingerprints: list[str]


@dataclass(slots=True)
class _RegistryCertificate:
    cert: x509.Certificate
    raw_public_key: bytes
    serial: str
    # Algorithm of the certificate's own key (SPKI OID).
    alg: SignatureAlgorithm
    # Algorithm it was signed with (signatureAlgorithm OID); must be the issuer key's.
    signature_alg: SignatureAlgorithm


def build_record_attestation_payload(id: str, key: str, ctr: int | None = None, vendor: str | None = None, record_id: str | None = None) -> bytes:
    if ctr is not None and vendor and record_id:
        return f"attestation:{id}:{key}:{ctr}:{vendor}:{record_id}".encode("utf-8")
    return f"{id}:{key}".encode("utf-8")


def build_record_heartbeat_payload(id: str, last_sync_utc: int, ctr: int | None = None, record_id: str | None = None) -> bytes:
    if ctr is not None and record_id:
        return f"heartbeat:{id}:{last_sync_utc}:{ctr}:{record_id}".encode("utf-8")
    return f"heartbeat:{id}:{last_sync_utc}".encode("utf-8")


# Trusted Root Certificates (PEM)
TRUSTED_ROOT_CERTS_PEM = [
    """-----BEGIN CERTIFICATE-----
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
DxQWGRk=
-----END CERTIFICATE-----"""
]

_CERT_PATTERN = re.compile(
    r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----"
)
_LUKUROOT_EXTERNAL_IDENTITY_OID = "1.3.6.1.4.1.65432.1.4"
_DAC_VALIDITY_ANCHOR_GRACE_SECONDS = 3600


from .revocation import RevocationManager


def decode_mldsa65_public_key(public_key_base64: object) -> bytes | None:
    """Raw 1952-byte ML-DSA-65 public key, or None for any other key/encoding."""
    return decode_public_key(MLDSA65_ALG, public_key_base64)


def signature_digest_link(signature_base64: object) -> str | None:
    """Signature Digest Link: base64(SHA-256(raw decoded signature bytes)) for a signature of
    any registry algorithm's size; None for anything else (never a valid link target)."""
    raw = b64decode_strict(signature_base64)
    if raw is None or not is_registry_signature_length(len(raw)):
        return None
    return base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")


def genesis_anchor(public_key_base64: object, alg: str | None = None) -> str | None:
    """Genesis anchor: base64(SHA-256(raw public key)). With `alg` the key must be that
    algorithm's size; without it, any registry algorithm's size."""
    raw = decode_public_key(alg, public_key_base64) if alg is not None else b64decode_strict(public_key_base64)
    if raw is None or not is_registry_public_key_length(len(raw)):
        return None
    return base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")


def verify_mldsa65(raw_public_key: bytes, payload: bytes, signature: bytes) -> bool:
    """ML-DSA-65 verification over raw bytes (compatibility wrapper for `verify_raw`)."""
    return verify_raw(MLDSA65_ALG, raw_public_key, signature, payload)


def _der_sequence_children(encoded: bytes) -> list[bytes]:
    class_id, method, tag, _, contents, trailer = der_parser.parse(encoded, strict=True)
    if class_id != 0 or method != 1 or tag != 16 or trailer:
        raise ValueError("Expected a DER SEQUENCE")
    children: list[bytes] = []
    while contents:
        consumed = der_parser.peek(contents)
        children.append(contents[:consumed])
        contents = contents[consumed:]
    return children


def _parse_registry_certificate(der: bytes) -> _RegistryCertificate | None:
    """Parse a certificate whose key (SPKI) and signatureAlgorithm are both registry algorithms
    with absent parameters and whose inner and outer signature algorithms are identical. The
    two may differ (the signature algorithm is the issuer's). None for anything else."""
    try:
        outer = _der_sequence_children(der)
        if len(outer) != 3:
            return None
        signature_alg = signature_algorithm_by_identifier_der(outer[1])
        if signature_alg is None:
            return None
        tbs = _der_sequence_children(outer[0])
        index = 1 if tbs and tbs[0][:1] == b"\xa0" else 0
        if len(tbs) < index + 6:
            return None
        serial_der, tbs_signature_algorithm, spki = tbs[index], tbs[index + 1], tbs[index + 5]
        if tbs_signature_algorithm != outer[1]:
            return None
        key = public_key_from_spki(spki)
        if key is None:
            return None
        class_id, _, tag, _, serial_contents, _ = der_parser.parse(serial_der, strict=True)
        if class_id != 0 or tag != 2 or not serial_contents:
            return None
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return None
    return _RegistryCertificate(
        cert=cert,
        raw_public_key=key[1],
        serial=serial_contents.hex(),
        alg=key[0],
        signature_alg=signature_alg,
    )


def _certificate_signed_by(certificate: _RegistryCertificate, issuer: _RegistryCertificate) -> bool:
    """`certificate` was signed by `issuer`'s key, with that key's algorithm."""
    if certificate.signature_alg is not issuer.alg:
        return False
    return verify_raw(issuer.alg, issuer.raw_public_key, certificate.cert.signature, certificate.cert.tbs_certificate_bytes)


def _trusted_roots() -> list[_RegistryCertificate]:
    roots = []
    for root_pem in TRUSTED_ROOT_CERTS_PEM:
        try:
            parsed = _parse_registry_certificate(base64.b64decode(_pem_to_der_b64(root_pem), validate=True))
        except (binascii.Error, ValueError):
            parsed = None
        if parsed is not None:
            roots.append(parsed)
    return roots


def verify_device_attestation(
    inputs: DeviceAttestationInputs,
    revocation_manager: RevocationManager | None = None
) -> VerificationResult:
    """DAC binding (dotluku "Identity Binding Suffix"): valid registry-algorithm DAC chain
    evaluated at the DAC notBefore + 60 minute anchor, leaf key algorithm == record alg, leaf
    key == record key, leaf serial == bound dac_serial, and leaf O= == vendor when declared."""
    if not inputs.certificate_chain:
        return VerificationResult(False, "DAC certificate chain missing")
    result = _verify_leaf_binding(
        inputs.certificate_chain,
        public_key_base64=inputs.key,
        alg=inputs.alg,
        bound_serial=inputs.dac_serial,
        label="DAC",
        created=None,
        trust_profile=inputs.trust_profile,
        allow_untrusted_roots=inputs.allow_untrusted_roots,
        revocation_manager=revocation_manager,
        validity_anchor="dac_not_before_plus_grace",
    )
    if not result.ok:
        return result
    if inputs.vendor:
        certs_pem = _CERT_PATTERN.findall(inputs.certificate_chain)
        subject = _certificate_metadata(certs_pem[0], include_pubkey=False)["subject"]
        # Parse an RFC 4514 string like "CN=LukuID-Device,O=LUKUID" to extract 'O='.
        vendor_found = False
        for rdn in subject.split(','):
            if rdn.strip().startswith('O='):
                if rdn.strip()[2:] == inputs.vendor:
                    vendor_found = True
                break
        if not vendor_found:
            return VerificationResult(False, f"Certificate does not contain expected vendor {inputs.vendor}")
    return VerificationResult(True)


def verify_heartbeat_attestation(
    inputs: HeartbeatAttestationInputs,
    revocation_manager: RevocationManager | None = None
) -> VerificationResult:
    """SLAC binding: valid registry-algorithm SLAC chain, leaf key algorithm == record alg,
    leaf key == record key and leaf serial == bound slac_serial. The caller applies the
    last_sync_utc time rules."""
    if not inputs.certificate_chain:
        return VerificationResult(False, "SLAC certificate chain missing")
    return _verify_leaf_binding(
        inputs.certificate_chain,
        public_key_base64=inputs.key,
        alg=inputs.alg,
        bound_serial=inputs.slac_serial,
        label="SLAC",
        created=inputs.created,
        trust_profile=inputs.trust_profile,
        allow_untrusted_roots=inputs.allow_untrusted_roots,
        revocation_manager=revocation_manager,
        validity_anchor="created",
    )


def _verify_leaf_binding(
    certificate_chain: str,
    *,
    public_key_base64: str,
    alg: str | None,
    bound_serial: str | None,
    label: str,
    created: int | None,
    trust_profile: str,
    allow_untrusted_roots: bool,
    revocation_manager: RevocationManager | None,
    validity_anchor: str,
) -> VerificationResult:
    if alg is not None and signature_algorithm(alg) is None:
        return VerificationResult(False, f"Device algorithm {alg!r} is not in the signature algorithm registry", True)
    chain_result = validate_certificate_chain(
        certificate_chain,
        created=created,
        trust_profile=trust_profile,
        allow_untrusted_roots=allow_untrusted_roots,
        revocation_manager=revocation_manager,
        validity_anchor=validity_anchor,
    )
    if not chain_result.ok:
        return VerificationResult(False, chain_result.reason, chain_result.alg_unsupported)
    entry = signature_algorithm(alg if alg is not None else chain_result.leaf_alg)
    if entry is None or chain_result.leaf_alg != entry.name:
        return VerificationResult(False, f"{label} leaf key is {chain_result.leaf_alg}, not the declared device algorithm {alg}", True)
    record_key = decode_public_key(entry, public_key_base64)
    if record_key is None:
        return VerificationResult(False, f"Record public_key is not a {entry.public_key_bytes}-byte {entry.name} key", True)
    if chain_result.leaf_public_key != record_key:
        return VerificationResult(False, f"{label} leaf public key does not match the record public_key")
    if not bound_serial:
        return VerificationResult(False, f"Record does not bind a {label} serial in its identity")
    if chain_result.leaf_serial != bound_serial:
        return VerificationResult(False, f"{label} leaf serial {chain_result.leaf_serial} does not match the bound serial {bound_serial}")
    return VerificationResult(True)


_cert_validation_cache: dict[tuple, CertificateChainValidationResult] = {}

def validate_certificate_chain(
    certificate_chain: str,
    *,
    created: int | None,
    trust_profile: str,
    allow_untrusted_roots: bool = False,
    revocation_manager: RevocationManager | None = None,
    validity_anchor: str = "created",
) -> CertificateChainValidationResult:
    cache_key = None
    if revocation_manager is None:
        cache_key = (certificate_chain, created, trust_profile, allow_untrusted_roots, validity_anchor)
        if cache_key in _cert_validation_cache:
            return _cert_validation_cache[cache_key]

    result = _validate_certificate_chain_inner(
        certificate_chain,
        created=created,
        trust_profile=trust_profile,
        allow_untrusted_roots=allow_untrusted_roots,
        revocation_manager=revocation_manager,
        validity_anchor=validity_anchor,
    )

    if cache_key is not None:
        _cert_validation_cache[cache_key] = result

    return result


def _validate_certificate_chain_inner(
    certificate_chain: str,
    *,
    created: int | None,
    trust_profile: str,
    allow_untrusted_roots: bool = False,
    revocation_manager: RevocationManager | None = None,
    validity_anchor: str = "created",
) -> CertificateChainValidationResult:
    certs_pem = _CERT_PATTERN.findall(certificate_chain)
    if not certs_pem:
        return CertificateChainValidationResult(False, "Invalid certificate chain PEM")

    chain: list[_RegistryCertificate] = []
    for index, cert_pem in enumerate(certs_pem):
        try:
            der = base64.b64decode(_pem_to_der_b64(cert_pem), validate=True)
            x509.load_der_x509_certificate(der)
        except Exception as exc:
            return CertificateChainValidationResult(False, f"Chain processing error: {exc}")
        parsed = _parse_registry_certificate(der)
        if parsed is None:
            return CertificateChainValidationResult(
                False,
                f"Certificate at chain level {index} does not use a signature algorithm from the registry",
                alg_unsupported=True,
            )
        chain.append(parsed)
    certs = [entry.cert for entry in chain]

    required_ou = {
        "dev": "lukuid-dev",
        "test": "lukuid-test",
        "prod": "lukuid-production",
    }.get(trust_profile, "lukuid-production")

    try:
        # The environment OU belongs on the root-issued intermediate (the last certificate
        # that is not self-signed), matched exactly. "Any certificate after the first"
        # missed it when the intermediate signs directly (the CRL chain).
        from cryptography.x509.oid import NameOID
        intermediate = next((c for c in reversed(certs) if c.subject != c.issuer), None)
        has_valid_profile = intermediate is not None and any(
            attr.value == required_ou
            for attr in intermediate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        )
    except Exception as exc:
        return CertificateChainValidationResult(False, f"Chain processing error: {exc}")

    if not has_valid_profile:
        return CertificateChainValidationResult(
            False,
            f"Certificate chain does not match the requested trust profile: {trust_profile}",
        )

    roots = _trusted_roots()
    for index, entry in enumerate(chain):
        if index + 1 < len(chain):
            verified = _certificate_signed_by(entry, chain[index + 1])
        else:
            verified = any(_certificate_signed_by(entry, root) for root in roots)
            if not verified and allow_untrusted_roots:
                verified = True

        if not verified:
            return CertificateChainValidationResult(False, f"Signature verification failed at chain level {index}")

    if revocation_manager:
        if not revocation_manager.has_verified_snapshot():
            return CertificateChainValidationResult(False, "No verified CRL available")
        for cert in certs:
            if revocation_manager.is_revoked(cert):
                return CertificateChainValidationResult(False, f"Certificate is revoked: {revocation_manager.get_fingerprint(cert)}")

    temporal_reference = created
    if validity_anchor == "dac_not_before_plus_grace":
        temporal_reference = int(certs[0].not_valid_before_utc.timestamp()) + _DAC_VALIDITY_ANCHOR_GRACE_SECONDS

    if temporal_reference is not None:
        try:
            for cert in certs:
                valid_from = int(cert.not_valid_before_utc.timestamp())
                valid_to = int(cert.not_valid_after_utc.timestamp())
                if temporal_reference < valid_from or temporal_reference > valid_to:
                    return CertificateChainValidationResult(
                        False,
                        f"Temporal birth check failed: created ({temporal_reference}) is outside cert window [{valid_from} - {valid_to}]",
                    )
        except Exception as exc:
            return CertificateChainValidationResult(False, f"Chain processing error: {exc}")

    return CertificateChainValidationResult(
        True,
        certificates=certs,
        leaf_public_key=chain[0].raw_public_key,
        leaf_serial=chain[0].serial,
        leaf_alg=chain[0].alg.name,
    )


def certificate_public_key(certificate: x509.Certificate) -> tuple[SignatureAlgorithm, bytes] | None:
    """Registry algorithm and raw key of a registry certificate, or None for any other certificate."""
    parsed = _parse_registry_certificate(certificate.public_bytes(serialization.Encoding.DER))
    return (parsed.alg, parsed.raw_public_key) if parsed is not None else None


def certificate_mldsa65_public_key(certificate: x509.Certificate) -> bytes | None:
    """Raw 1952-byte key of an ML-DSA-65 certificate, or None for any other certificate."""
    key = certificate_public_key(certificate)
    return key[1] if key is not None and key[0].name == MLDSA65_ALG else None


def verify_detached_signature(public_key_base64: str, payload: bytes, signature_base64: str, alg: str = MLDSA65_ALG) -> bool:
    """`alg` signature over `payload`: a key and signature of that algorithm's sizes, both strict base64."""
    return verify_signature(alg, public_key_base64, signature_base64, payload)


def verify_external_identity(
    inputs: ExternalIdentityInputs,
    revocation_manager: RevocationManager | None = None
) -> VerificationResult:
    try:
        signature_bytes = base64.b64decode(inputs.signature, validate=True)
    except Exception:
        return VerificationResult(False, "signature is not valid base64")

    if not inputs.cert_chain_der:
        return VerificationResult(False, "Certificate chain is empty")

    certs = []
    ders = []
    for der_b64 in inputs.cert_chain_der:
        try:
            der = base64.b64decode(der_b64)
            cert = x509.load_der_x509_certificate(der)
            certs.append(cert)
            ders.append(der)
        except Exception:
            return VerificationResult(False, "Failed to parse X509 certificate in chain")

    # Revocation Check: Check every certificate in the chain
    if revocation_manager:
        if not revocation_manager.has_verified_snapshot():
            return VerificationResult(False, "No verified CRL available")
        for cert in certs:
            if revocation_manager.is_revoked(cert):
                return VerificationResult(False, f"External identity certificate is revoked: {revocation_manager.get_fingerprint(cert)}")

    root_cert = certs[-1]
    root_der = root_cert.public_bytes(serialization.Encoding.DER)

    actual_root_fingerprint = hashlib.sha256(root_der).hexdigest()

    if actual_root_fingerprint != inputs.root_fingerprint.lower():
        return VerificationResult(False, f"Root fingerprint mismatch: expected {inputs.root_fingerprint}, got {actual_root_fingerprint}")

    trusted = actual_root_fingerprint in {f.lower() for f in inputs.trusted_fingerprints}
    lukuroot = any(
        hashlib.sha256(base64.b64decode(_pem_to_der_b64(root_pem))).hexdigest() == actual_root_fingerprint
        for root_pem in TRUSTED_ROOT_CERTS_PEM
    )

    if not trusted and lukuroot:
        # Lukuroot exception: implicitly trusted only for a leaf carrying the external-identity OID.
        try:
            trusted = any(ext.oid.dotted_string == _LUKUROOT_EXTERNAL_IDENTITY_OID for ext in certs[0].extensions)
        except Exception:
            trusted = False

    if not trusted:
        return VerificationResult(False, f"Root fingerprint {actual_root_fingerprint} is not in the trusted list")

    payload = inputs.expected_payload.encode("utf-8")
    if lukuroot:
        # A chain under the LukuID root is LukuID trust material: registry algorithms throughout.
        chain = [_parse_registry_certificate(der) for der in ders]
        if any(entry is None for entry in chain):
            return VerificationResult(False, "External identity chain under the LukuID root must use registry signature algorithms", True)
        for index in range(len(chain) - 1):
            if not _certificate_signed_by(chain[index], chain[index + 1]):
                return VerificationResult(False, f"External identity chain signature verification failed at level {index}")
        if verify_raw(chain[0].alg, chain[0].raw_public_key, signature_bytes, payload):
            return VerificationResult(True)
        return VerificationResult(False, "External identity signature verification failed")

    # Third-party roots keep their issuers' algorithms (dotluku "Out of scope").
    for index in range(len(certs) - 1):
        try:
            certs[index].verify_directly_issued_by(certs[index + 1])
        except Exception:
            return VerificationResult(False, f"External identity chain signature verification failed at level {index}")
    if _verify_third_party_signature(certs[0].public_key(), payload, signature_bytes):
        return VerificationResult(True)
    return VerificationResult(False, "External identity signature verification failed")


def private_key_alg(private_key_pem: str) -> str:
    """Registry name of a PKCS#8 PEM private key's algorithm. Raises for any other key."""
    return load_private_key_pem(private_key_pem)[0].name


def sign_detached(private_key_pem: str, payload: bytes) -> str:
    """Hedged signature with the PKCS#8 key's registry algorithm, standard base64."""
    alg, private_key = load_private_key_pem(private_key_pem)
    return base64.b64encode(alg.sign(private_key, payload)).decode("ascii")


def public_key_base64_from_private_key_pem(private_key_pem: str) -> str:
    _, private_key = load_private_key_pem(private_key_pem)
    return base64.b64encode(private_key.public_key().public_bytes_raw()).decode("ascii")


def generate_signer(alg: str = DEFAULT_SIGNATURE_ALG) -> tuple[str, str]:
    """A fresh (PKCS#8 PEM private key, base64 raw public key) of `alg` (default: registry default)."""
    entry = signature_algorithm(alg)
    if entry is None:
        raise ValueError(f"Signature algorithm {alg!r} is not in the registry")
    private_key = entry.generate()
    public_key_base64 = base64.b64encode(private_key.public_key().public_bytes_raw()).decode("ascii")
    return private_key_pem(private_key), public_key_base64


def pem_from_der_string(value: str | None) -> str | None:
    if not value:
        return None
    try:
        der_bytes = base64.b64decode(value)
    except Exception:
        return None
    body = base64.encodebytes(der_bytes).decode("ascii").replace("\n", "")
    lines = [body[index:index + 64] for index in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def _certificate_metadata(cert_pem: str, include_pubkey: bool = True) -> dict[str, any]:
    cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
    public_key_pem = None
    if include_pubkey:
        try:
            public_key_pem = cert.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode("utf-8")
        except Exception:
            public_key_pem = None

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": int(cert.not_valid_before_utc.timestamp()),
        "not_after": int(cert.not_valid_after_utc.timestamp()),
        "public_key_pem": public_key_pem,
        "sig_len": len(cert.signature),
    }


def _pem_to_der_b64(pem: str) -> str:
    return pem.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "").replace("\n", "").replace("\r", "").replace(" ", "")


def _verify_third_party_signature(public_key: object, payload: bytes, signature: bytes) -> bool:
    """Leaf signature of a third-party (non-LukuID-rooted) external identity. Never used
    for LukuID records, envelopes, archives or LukuID-rooted chains."""
    try:
        registry_alg = signature_algorithm_for_public_key(public_key)
        if registry_alg is not None:
            return registry_alg.verify(public_key.public_bytes_raw(), signature, payload)
        if isinstance(public_key, ed25519.Ed25519PublicKey):
            public_key.verify(signature, payload)
            return True
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            try:
                public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
                return True
            except InvalidSignature:
                if len(signature) == 64:
                    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
                    r = int.from_bytes(signature[:32], byteorder='big')
                    s = int.from_bytes(signature[32:], byteorder='big')
                    der_signature = encode_dss_signature(r, s)
                    public_key.verify(der_signature, payload, ec.ECDSA(hashes.SHA256()))
                    return True
                raise
        if isinstance(public_key, rsa.RSAPublicKey):
            public_key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
            return True
    except InvalidSignature:
        return False
    except Exception:
        return False
    return False
