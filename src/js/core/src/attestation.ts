// SPDX-License-Identifier: Apache-2.0
// LukuID certificate-chain and attestation verification. Every LukuID chain step (root ->
// intermediate -> functional authority -> DAC/SLAC) is ML-DSA-65 only (dotluku "Signature
// Algorithm Profile (ML-DSA-65)"): any other key or signature algorithm is rejected.
// Third-party `external_identity` roots keep their issuers' algorithms (out of scope).
import type { RevocationManager } from './revocation.js';
import {
  ML_DSA_65,
  ML_DSA_65_OID,
  bytesEqual,
  decodeBase64Strict,
  decodeMlDsa65PublicKey,
  decodeMlDsa65Signature,
  mlDsa65PublicKeyFromSpki,
  verifyMlDsa65Raw
} from './mldsa.js';

export interface DeviceAttestationInputs {
  id: string;
  /** Standard base64 of the raw 1952-byte ML-DSA-65 device public key. */
  key: string;
  /** PEM chain DAC -> manufacturer authority -> intermediate (root optional). */
  certificateChain?: string;
  /**
   * The record's bound `identity.dac_serial` (lowercase hex of the DER serialNumber content
   * octets). When given, the DAC leaf serial must equal it.
   */
  dacSerial?: string;
  /**
   * Device-info self-signature: ML-DSA-65 by the device key over UTF-8 `"{id}:{key}"`.
   * When given, it must verify.
   */
  attestationSig?: string;
  /** When given, must be `ML-DSA-65`. */
  attestationAlg?: string;
  vendor?: string;
  trustProfile?: string;
  /** TEST ONLY: see {@link CertificateChainValidationInputs.testOnlyTrustedRootsPem}. */
  testOnlyTrustedRootsPem?: string[];
}

export interface DeviceAttestationResult {
  ok: boolean;
  reason?: string;
  /** Set when a certificate in the chain is not ML-DSA-65 (RECORD_ALG_UNSUPPORTED). */
  algUnsupported?: boolean;
}

export interface CertificateChainValidationInputs {
  certificateChain: string;
  created?: number;
  trustProfile?: string;
  validityAnchor?: 'created' | 'dac_not_before_plus_grace';
  /**
   * TEST ONLY. Additional self-signed ML-DSA-65 root certificates (PEM) accepted as chain
   * anchors next to the pinned LukuID root, so tests can build throwaway PKIs. Empty by
   * default; production callers must never set it.
   */
  testOnlyTrustedRootsPem?: string[];
}

export interface CertificateChainValidationResult {
  ok: boolean;
  reason?: string;
  certSpkis?: Uint8Array[];
  leafVendor?: string;
  /** Raw 1952-byte ML-DSA-65 public key of the leaf certificate. */
  leafPublicKey?: Uint8Array;
  /** Lowercase hex of the leaf DER serialNumber INTEGER content octets. */
  leafSerial?: string;
  /** Set when a certificate in the chain is not ML-DSA-65 (RECORD_ALG_UNSUPPORTED). */
  algUnsupported?: boolean;
}

export interface ExternalIdentityInputs {
  endorserId: string;
  rootFingerprint: string;
  certChainDer: string[];
  signature: string;
  expectedPayload: string;
  trustedFingerprints: string[];
  /** TEST ONLY: additional roots treated like the pinned LukuID root (Lukuroot exception). */
  testOnlyTrustedRootsPem?: string[];
}

// Trusted Root Certificates (PEM)
const TRUSTED_ROOT_CERTS_PEM = [
  `-----BEGIN CERTIFICATE-----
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
DxQWGRk=
-----END CERTIFICATE-----`
];

/** OID marking a leaf as a LukuID-issued external identity (dotluku "Lukuroot Exception"). */
const LUKUROOT_EXTERNAL_IDENTITY_OID = '1.3.6.1.4.1.65432.1.4';
const CERTIFICATE_POLICIES_OID = '2.5.29.32';
const ED25519_OID = '1.3.101.112';

const textEncoder = new TextEncoder();

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

interface AlgorithmIdentifier {
  oid: string;
  paramsAbsent: boolean;
}

interface ParsedCertificate {
  certDer: Uint8Array;
  tbsDer: Uint8Array;
  serialHex: string;
  signatureAlgorithm: AlgorithmIdentifier;
  tbsSignatureAlgorithm: AlgorithmIdentifier;
  signatureBits: Uint8Array;
  subjectOrganization?: string;
  subjectOrganizationalUnits: string[];
  subjectDer: Uint8Array;
  issuerDer: Uint8Array;
  validFrom: number;
  validTo: number;
  spkiDer: Uint8Array;
  spkiAlgorithm: AlgorithmIdentifier;
  extensionOids: string[];
  policyOids: string[];
}

interface DerElement {
  tag: number;
  start: number;
  headerLength: number;
  contentStart: number;
  contentEnd: number;
  end: number;
}

function readDerElement(bytes: Uint8Array, start: number, limit: number = bytes.length): DerElement {
  if (start + 2 > limit) {
    throw new Error('Unexpected end of DER input');
  }
  const tag = bytes[start];
  const lengthOctet = bytes[start + 1];
  let length = 0;
  let lengthBytes = 1;
  if ((lengthOctet & 0x80) === 0) {
    length = lengthOctet;
  } else {
    const count = lengthOctet & 0x7f;
    if (count === 0 || count > 3) {
      throw new Error('Unsupported DER length encoding');
    }
    lengthBytes += count;
    if (start + 1 + count >= limit) {
      throw new Error('Truncated DER length');
    }
    for (let index = 0; index < count; index += 1) {
      length = length * 256 + bytes[start + 2 + index];
    }
  }
  const headerLength = 1 + lengthBytes;
  const contentStart = start + headerLength;
  const contentEnd = contentStart + length;
  if (contentEnd > limit) {
    throw new Error('Truncated DER element');
  }
  return { tag, start, headerLength, contentStart, contentEnd, end: contentEnd };
}

function expectTag(element: DerElement, tag: number, label: string): DerElement {
  if (element.tag !== tag) {
    throw new Error(`${label}: unexpected DER tag 0x${element.tag.toString(16)}`);
  }
  return element;
}

function decodePemCertificate(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN CERTIFICATE-----/g, '')
    .replace(/-----END CERTIFICATE-----/g, '')
    .replace(/\s+/g, '');
  const der = decodeBase64Strict(body);
  if (!der) {
    throw new Error('Invalid certificate PEM');
  }
  return der;
}

function decodeDerOid(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    throw new Error('Invalid DER OID');
  }
  const values: number[] = [];
  const first = bytes[0];
  values.push(first < 80 ? Math.floor(first / 40) : 2);
  values.push(first < 80 ? first % 40 : first - 80);
  let value = 0;
  for (let index = 1; index < bytes.length; index += 1) {
    value = value * 128 + (bytes[index] & 0x7f);
    if ((bytes[index] & 0x80) === 0) {
      values.push(value);
      value = 0;
    }
  }
  return values.join('.');
}

function decodeDerString(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

function parseDerTime(bytes: Uint8Array, tag: number): number {
  const value = decodeDerString(bytes);
  if (tag === 0x17) {
    const match = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(value);
    if (!match) {
      throw new Error(`Invalid UTCTime: ${value}`);
    }
    const year = Number(match[1]);
    return Date.UTC(year >= 50 ? 1900 + year : 2000 + year, Number(match[2]) - 1, Number(match[3]), Number(match[4]), Number(match[5]), Number(match[6])) / 1000;
  }
  if (tag === 0x18) {
    const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(value);
    if (!match) {
      throw new Error(`Invalid GeneralizedTime: ${value}`);
    }
    return Date.UTC(Number(match[1]), Number(match[2]) - 1, Number(match[3]), Number(match[4]), Number(match[5]), Number(match[6])) / 1000;
  }
  throw new Error(`Unsupported time tag 0x${tag.toString(16)}`);
}

function parseAlgorithmIdentifier(bytes: Uint8Array, element: DerElement): AlgorithmIdentifier {
  expectTag(element, 0x30, 'AlgorithmIdentifier');
  const oidElement = expectTag(readDerElement(bytes, element.contentStart, element.contentEnd), 0x06, 'AlgorithmIdentifier OID');
  return {
    oid: decodeDerOid(bytes.slice(oidElement.contentStart, oidElement.contentEnd)),
    paramsAbsent: oidElement.end === element.contentEnd
  };
}

function parseSubjectAttributes(bytes: Uint8Array, nameElement: DerElement): { organization?: string; organizationalUnits: string[] } {
  let organization: string | undefined;
  const organizationalUnits: string[] = [];
  let cursor = nameElement.contentStart;
  while (cursor < nameElement.contentEnd) {
    const setElement = readDerElement(bytes, cursor, nameElement.contentEnd);
    let setCursor = setElement.contentStart;
    while (setCursor < setElement.contentEnd) {
      const attribute = readDerElement(bytes, setCursor, setElement.contentEnd);
      const oidElement = readDerElement(bytes, attribute.contentStart, attribute.contentEnd);
      const oid = decodeDerOid(bytes.slice(oidElement.contentStart, oidElement.contentEnd));
      const value = readDerElement(bytes, oidElement.end, attribute.contentEnd);
      const valueString = decodeDerString(bytes.slice(value.contentStart, value.contentEnd));
      if (oid === '2.5.4.10') {
        organization = valueString;
      } else if (oid === '2.5.4.11') {
        organizationalUnits.push(valueString);
      }
      setCursor = attribute.end;
    }
    cursor = setElement.end;
  }
  return { organization, organizationalUnits };
}

function parseExtensions(bytes: Uint8Array, wrapper: DerElement): { extensionOids: string[]; policyOids: string[] } {
  const extensionOids: string[] = [];
  const policyOids: string[] = [];
  const sequence = expectTag(readDerElement(bytes, wrapper.contentStart, wrapper.contentEnd), 0x30, 'Extensions');
  let cursor = sequence.contentStart;
  while (cursor < sequence.contentEnd) {
    const extension = expectTag(readDerElement(bytes, cursor, sequence.contentEnd), 0x30, 'Extension');
    const oidElement = expectTag(readDerElement(bytes, extension.contentStart, extension.contentEnd), 0x06, 'Extension OID');
    const oid = decodeDerOid(bytes.slice(oidElement.contentStart, oidElement.contentEnd));
    extensionOids.push(oid);
    let valueElement = readDerElement(bytes, oidElement.end, extension.contentEnd);
    if (valueElement.tag === 0x01) {
      valueElement = readDerElement(bytes, valueElement.end, extension.contentEnd);
    }
    expectTag(valueElement, 0x04, 'Extension value');
    if (oid === CERTIFICATE_POLICIES_OID) {
      const policies = expectTag(readDerElement(bytes, valueElement.contentStart, valueElement.contentEnd), 0x30, 'CertificatePolicies');
      let policyCursor = policies.contentStart;
      while (policyCursor < policies.contentEnd) {
        const policy = expectTag(readDerElement(bytes, policyCursor, policies.contentEnd), 0x30, 'PolicyInformation');
        const policyOid = expectTag(readDerElement(bytes, policy.contentStart, policy.contentEnd), 0x06, 'Policy OID');
        policyOids.push(decodeDerOid(bytes.slice(policyOid.contentStart, policyOid.contentEnd)));
        policyCursor = policy.end;
      }
    }
    cursor = extension.end;
  }
  return { extensionOids, policyOids };
}

function parseDerCertificate(certDer: Uint8Array): ParsedCertificate {
  const certificate = expectTag(readDerElement(certDer, 0), 0x30, 'Certificate');
  if (certificate.end !== certDer.length) {
    throw new Error('Certificate has trailing data');
  }
  const tbs = expectTag(readDerElement(certDer, certificate.contentStart, certificate.contentEnd), 0x30, 'TBSCertificate');
  const signatureAlgorithmElement = readDerElement(certDer, tbs.end, certificate.contentEnd);
  const signatureValue = expectTag(readDerElement(certDer, signatureAlgorithmElement.end, certificate.contentEnd), 0x03, 'signatureValue');
  if (signatureValue.end !== certificate.contentEnd || signatureValue.contentEnd <= signatureValue.contentStart || certDer[signatureValue.contentStart] !== 0) {
    throw new Error('Invalid certificate signature encoding');
  }

  let cursor = tbs.contentStart;
  let element = readDerElement(certDer, cursor, tbs.contentEnd);
  if (element.tag === 0xa0) {
    cursor = element.end;
    element = readDerElement(certDer, cursor, tbs.contentEnd);
  }
  const serial = expectTag(element, 0x02, 'serialNumber');
  const tbsSignatureAlgorithmElement = readDerElement(certDer, serial.end, tbs.contentEnd);
  const issuer = expectTag(readDerElement(certDer, tbsSignatureAlgorithmElement.end, tbs.contentEnd), 0x30, 'issuer');
  const validity = expectTag(readDerElement(certDer, issuer.end, tbs.contentEnd), 0x30, 'validity');
  const subject = expectTag(readDerElement(certDer, validity.end, tbs.contentEnd), 0x30, 'subject');
  const spki = expectTag(readDerElement(certDer, subject.end, tbs.contentEnd), 0x30, 'subjectPublicKeyInfo');
  const notBefore = readDerElement(certDer, validity.contentStart, validity.contentEnd);
  const notAfter = readDerElement(certDer, notBefore.end, validity.contentEnd);

  let extensions = { extensionOids: [] as string[], policyOids: [] as string[] };
  cursor = spki.end;
  while (cursor < tbs.contentEnd) {
    const optional = readDerElement(certDer, cursor, tbs.contentEnd);
    if (optional.tag === 0xa3) {
      extensions = parseExtensions(certDer, optional);
    }
    cursor = optional.end;
  }

  const attrs = parseSubjectAttributes(certDer, subject);
  return {
    certDer,
    tbsDer: certDer.slice(tbs.start, tbs.end),
    serialHex: bytesToHex(certDer.slice(serial.contentStart, serial.contentEnd)),
    signatureAlgorithm: parseAlgorithmIdentifier(certDer, signatureAlgorithmElement),
    tbsSignatureAlgorithm: parseAlgorithmIdentifier(certDer, tbsSignatureAlgorithmElement),
    signatureBits: certDer.slice(signatureValue.contentStart + 1, signatureValue.contentEnd),
    subjectOrganization: attrs.organization,
    subjectOrganizationalUnits: attrs.organizationalUnits,
    subjectDer: certDer.slice(subject.start, subject.end),
    issuerDer: certDer.slice(issuer.start, issuer.end),
    validFrom: parseDerTime(certDer.slice(notBefore.contentStart, notBefore.contentEnd), notBefore.tag),
    validTo: parseDerTime(certDer.slice(notAfter.contentStart, notAfter.contentEnd), notAfter.tag),
    spkiDer: certDer.slice(spki.start, spki.end),
    spkiAlgorithm: parseAlgorithmIdentifier(certDer, readDerElement(certDer, spki.contentStart, spki.contentEnd)),
    ...extensions
  };
}

function parsePemChain(chainPem: string): ParsedCertificate[] {
  const matches = chainPem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  return matches.map((pem) => parseDerCertificate(decodePemCertificate(pem)));
}

/** Raw public-key bits (the SPKI BIT STRING content after the unused-bits octet). */
export function spkiPublicKeyBits(spkiDer: Uint8Array): Uint8Array {
  const spki = expectTag(readDerElement(spkiDer, 0), 0x30, 'SubjectPublicKeyInfo');
  const algorithm = expectTag(readDerElement(spkiDer, spki.contentStart, spki.contentEnd), 0x30, 'SPKI algorithm');
  const bits = expectTag(readDerElement(spkiDer, algorithm.end, spki.contentEnd), 0x03, 'SPKI public key');
  if (bits.end !== spki.contentEnd || bits.contentEnd <= bits.contentStart || spkiDer[bits.contentStart] !== 0) {
    throw new Error('Invalid SPKI public key encoding');
  }
  return spkiDer.slice(bits.contentStart + 1, bits.contentEnd);
}

function getSubtleCrypto(): SubtleCrypto {
  const subtle = typeof crypto !== 'undefined' ? crypto.subtle : undefined;
  if (!subtle) {
    throw new Error('WebCrypto subtle API is not available');
  }
  return subtle;
}

async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await getSubtleCrypto().digest('SHA-256', toArrayBuffer(data));
  return bytesToHex(new Uint8Array(digest));
}

const DAC_VALIDITY_ANCHOR_GRACE_SECONDS = 3600;

/** A certificate whose key and signature are both ML-DSA-65 with absent parameters (RFC 9881). */
function isMlDsa65Certificate(cert: ParsedCertificate): boolean {
  return cert.signatureAlgorithm.oid === ML_DSA_65_OID && cert.signatureAlgorithm.paramsAbsent
    && cert.tbsSignatureAlgorithm.oid === ML_DSA_65_OID && cert.tbsSignatureAlgorithm.paramsAbsent
    && cert.spkiAlgorithm.oid === ML_DSA_65_OID && cert.spkiAlgorithm.paramsAbsent
    && mlDsa65PublicKeyFromSpki(cert.spkiDer) !== null;
}

/** ML-DSA-65 check that `cert` was signed by the holder of `issuerSpkiDer`. */
function certificateSignedBy(cert: ParsedCertificate, issuerSpkiDer: Uint8Array): boolean {
  const issuerKey = mlDsa65PublicKeyFromSpki(issuerSpkiDer);
  return Boolean(issuerKey && isMlDsa65Certificate(cert) && verifyMlDsa65Raw(issuerKey, cert.signatureBits, cert.tbsDer));
}

function trustedRoots(testOnlyTrustedRootsPem: string[] | undefined): ParsedCertificate[] {
  const roots = TRUSTED_ROOT_CERTS_PEM.map((pem) => parseDerCertificate(decodePemCertificate(pem)));
  for (const pem of testOnlyTrustedRootsPem ?? []) {
    roots.push(...parsePemChain(pem));
  }
  // A root anchors a chain only if it is itself a valid self-signed ML-DSA-65 certificate.
  return roots.filter((root) => certificateSignedBy(root, root.spkiDer));
}

/**
 * Verifies the ML-DSA-65 device-info attestation or a record's DAC binding: the DAC chain
 * validates to a pinned root under the DAC anchor time rule, the DAC leaf key equals `key`,
 * and the bound serial (record) and/or info self-signature (device info) match.
 */
export async function verifyDeviceAttestation(
  inputs: DeviceAttestationInputs,
  revocationManager?: RevocationManager
): Promise<DeviceAttestationResult> {
  if (inputs.attestationAlg !== undefined && inputs.attestationAlg !== ML_DSA_65) {
    return { ok: false, reason: `RECORD_ALG_UNSUPPORTED: attestation algorithm ${inputs.attestationAlg} is not ${ML_DSA_65}` };
  }
  const devicePublicKey = decodeMlDsa65PublicKey(inputs.key);
  if (!devicePublicKey) {
    return { ok: false, reason: 'RECORD_ALG_UNSUPPORTED: device public key is not a 1952-byte ML-DSA-65 key' };
  }
  if (inputs.dacSerial === undefined && inputs.attestationSig === undefined) {
    return { ok: false, reason: 'Nothing is bound to the DAC (no dac_serial and no attestation signature)' };
  }
  if (!inputs.certificateChain) {
    return { ok: false, reason: 'Missing DAC certificate chain' };
  }

  const chainResult = await validateCertificateChain({
    certificateChain: inputs.certificateChain,
    validityAnchor: 'dac_not_before_plus_grace',
    trustProfile: inputs.trustProfile,
    testOnlyTrustedRootsPem: inputs.testOnlyTrustedRootsPem
  }, revocationManager);
  if (!chainResult.ok) {
    return { ok: false, reason: chainResult.reason ?? 'Chain processing error', algUnsupported: chainResult.algUnsupported };
  }
  if (!chainResult.leafPublicKey || !bytesEqual(chainResult.leafPublicKey, devicePublicKey)) {
    return { ok: false, reason: 'DAC leaf public key does not match the device public key' };
  }
  if (inputs.dacSerial !== undefined && chainResult.leafSerial !== inputs.dacSerial) {
    return { ok: false, reason: `DAC serial ${chainResult.leafSerial ?? 'missing'} does not match bound dac_serial ${inputs.dacSerial || '(empty)'}` };
  }
  if (inputs.vendor) {
    if (!chainResult.leafVendor) {
      return { ok: false, reason: 'Certificate does not contain a vendor organization' };
    }
    if (chainResult.leafVendor !== inputs.vendor) {
      return { ok: false, reason: `Vendor mismatch: expected ${inputs.vendor}, got ${chainResult.leafVendor}` };
    }
  }
  if (inputs.attestationSig !== undefined) {
    const signature = decodeMlDsa65Signature(inputs.attestationSig);
    if (!signature) {
      return { ok: false, reason: 'Attestation signature is not a 3309-byte ML-DSA-65 signature' };
    }
    if (!verifyMlDsa65Raw(devicePublicKey, signature, `${inputs.id}:${inputs.key}`)) {
      return { ok: false, reason: 'Attestation signature verification failed against the device key' };
    }
  }
  return { ok: true };
}

export interface HeartbeatAttestationInputs {
  id: string;
  /** Standard base64 of the raw 1952-byte ML-DSA-65 device public key. */
  key: string;
  /** The record's bound `identity.slac_serial`. */
  slacSerial: string;
  /** The record's bound `identity.last_sync_utc` (trusted heartbeat time). */
  lastSyncUtc: number;
  certificateChain?: string;
  /** Record time used for the SLAC chain validity window, when temporal checks apply. */
  created?: number;
  trustProfile?: string;
  /** TEST ONLY: see {@link CertificateChainValidationInputs.testOnlyTrustedRootsPem}. */
  testOnlyTrustedRootsPem?: string[];
}

/**
 * Verifies a record's SLAC (trusted-time) binding: the SLAC chain validates to a pinned root,
 * the SLAC leaf key equals `key`, the leaf serial equals the bound `slacSerial`, and a trusted
 * heartbeat time is present.
 */
export async function verifyHeartbeatAttestation(
  inputs: HeartbeatAttestationInputs,
  revocationManager?: RevocationManager
): Promise<DeviceAttestationResult> {
  const devicePublicKey = decodeMlDsa65PublicKey(inputs.key);
  if (!devicePublicKey) {
    return { ok: false, reason: 'RECORD_ALG_UNSUPPORTED: device public key is not a 1952-byte ML-DSA-65 key' };
  }
  if (!Number.isSafeInteger(inputs.lastSyncUtc) || inputs.lastSyncUtc <= 0) {
    return { ok: false, reason: 'Missing trusted heartbeat timestamp' };
  }
  if (!inputs.certificateChain) {
    return { ok: false, reason: 'Missing SLAC certificate chain' };
  }
  const chainResult = await validateCertificateChain({
    certificateChain: inputs.certificateChain,
    created: inputs.created,
    trustProfile: inputs.trustProfile,
    testOnlyTrustedRootsPem: inputs.testOnlyTrustedRootsPem
  }, revocationManager);
  if (!chainResult.ok) {
    return { ok: false, reason: chainResult.reason ?? 'Chain processing error', algUnsupported: chainResult.algUnsupported };
  }
  if (!chainResult.leafPublicKey || !bytesEqual(chainResult.leafPublicKey, devicePublicKey)) {
    return { ok: false, reason: 'SLAC leaf public key does not match the device public key' };
  }
  if (chainResult.leafSerial !== inputs.slacSerial) {
    return { ok: false, reason: `SLAC serial ${chainResult.leafSerial ?? 'missing'} does not match bound slac_serial ${inputs.slacSerial || '(empty)'}` };
  }
  return { ok: true };
}

const certValidationCache = new Map<string, CertificateChainValidationResult>();

export async function validateCertificateChain(
  inputs: CertificateChainValidationInputs,
  revocationManager?: RevocationManager
): Promise<CertificateChainValidationResult> {
  const cacheKey = !revocationManager
    ? `${inputs.certificateChain}|${inputs.created ?? ''}|${inputs.trustProfile ?? ''}|${inputs.validityAnchor ?? ''}|${(inputs.testOnlyTrustedRootsPem ?? []).join('|')}`
    : null;
  if (cacheKey) {
    const cached = certValidationCache.get(cacheKey);
    if (cached) {
      return cached;
    }
  }
  const result = validateCertificateChainInner(inputs, revocationManager);
  if (cacheKey) {
    certValidationCache.set(cacheKey, result);
  }
  return result;
}

function validateCertificateChainInner(
  inputs: CertificateChainValidationInputs,
  revocationManager?: RevocationManager
): CertificateChainValidationResult {
  try {
    const requiredOu = (() => {
      switch (inputs.trustProfile) {
        case 'dev':
          return 'lukuid-dev';
        case 'test':
          return 'lukuid-test';
        case 'prod':
        default:
          return 'lukuid-production';
      }
    })();

    const certs = parsePemChain(inputs.certificateChain);
    if (certs.length === 0) {
      return { ok: false, reason: 'Invalid certificate chain PEM' };
    }
    const nonMlDsa = certs.findIndex((cert) => !isMlDsa65Certificate(cert));
    if (nonMlDsa >= 0) {
      return { ok: false, algUnsupported: true, reason: `certificate at level ${nonMlDsa} is not an ${ML_DSA_65} certificate` };
    }

    // The environment OU belongs on the root-issued intermediate (the last certificate that is
    // not self-issued), matched exactly.
    const isSelfIssued = (cert: ParsedCertificate): boolean => bytesEqual(cert.subjectDer, cert.issuerDer);
    const intermediate = [...certs].reverse().find((cert) => !isSelfIssued(cert));
    if (!intermediate || !intermediate.subjectOrganizationalUnits.includes(requiredOu)) {
      return {
        ok: false,
        reason: `Certificate chain does not match the requested trust profile: ${inputs.trustProfile ?? 'prod'}`
      };
    }

    const roots = trustedRoots(inputs.testOnlyTrustedRootsPem);
    for (let i = 0; i < certs.length; i++) {
      const current = certs[i];
      let stepVerified = false;
      if (i + 1 < certs.length) {
        stepVerified = certificateSignedBy(current, certs[i + 1].spkiDer);
      } else {
        stepVerified = roots.some((root) => bytesEqual(root.certDer, current.certDer) || certificateSignedBy(current, root.spkiDer));
      }
      if (!stepVerified) {
        return { ok: false, reason: `Certificate chain verification failed at level ${i}` };
      }
    }

    if (revocationManager) {
      if (!revocationManager.hasVerifiedSnapshot()) return { ok: false, reason: 'No verified CRL available' };
      for (const cert of certs) {
        if (revocationManager.isRevoked(cert.spkiDer)) {
          return { ok: false, reason: 'Certificate is revoked' };
        }
      }
    }

    const temporalReference = inputs.validityAnchor === 'dac_not_before_plus_grace'
      ? certs[0].validFrom + DAC_VALIDITY_ANCHOR_GRACE_SECONDS
      : inputs.created;
    if (temporalReference !== undefined) {
      if (!Number.isFinite(temporalReference)) {
        return { ok: false, reason: 'Temporal DAC provisioning check failed: invalid DAC validity start' };
      }
      for (const cert of certs) {
        if (temporalReference < cert.validFrom || temporalReference > cert.validTo) {
          return { ok: false, reason: `Temporal birth check failed: created (${temporalReference}) is outside cert window [${cert.validFrom} - ${cert.validTo}]` };
        }
      }
    }

    return {
      ok: true,
      certSpkis: certs.map((cert) => cert.spkiDer),
      leafVendor: certs[0].subjectOrganization,
      leafPublicKey: mlDsa65PublicKeyFromSpki(certs[0].spkiDer) ?? undefined,
      leafSerial: certs[0].serialHex
    };
  } catch (error) {
    return { ok: false, reason: `Chain processing error: ${error instanceof Error ? error.message : String(error)}` };
  }
}

/** True when `spkiDer` is an ML-DSA-65 SPKI carrying exactly the raw key in `publicKeyBase64`. */
export function spkiMatchesMlDsa65PublicKey(spkiDer: Uint8Array, publicKeyBase64: string): boolean {
  const expected = decodeMlDsa65PublicKey(publicKeyBase64);
  const actual = mlDsa65PublicKeyFromSpki(spkiDer);
  return Boolean(expected && actual && bytesEqual(expected, actual));
}

/**
 * Verifies a LukuID authority signature (e.g. the signed CRL): raw 3309-byte ML-DSA-65 over
 * the UTF-8 payload, by the ML-DSA-65 key in `spkiDer`. Any other key algorithm is rejected.
 */
export async function verifyPayloadSignatureWithSpki(
  spkiDer: Uint8Array,
  signatureBase64: string,
  payloadString: string
): Promise<DeviceAttestationResult> {
  const publicKey = mlDsa65PublicKeyFromSpki(spkiDer);
  if (!publicKey) {
    return { ok: false, reason: `RECORD_ALG_UNSUPPORTED: authority certificate key is not ${ML_DSA_65}` };
  }
  const signature = decodeMlDsa65Signature(signatureBase64);
  if (!signature) {
    return { ok: false, reason: 'Signature is not a 3309-byte ML-DSA-65 signature' };
  }
  return verifyMlDsa65Raw(publicKey, signature, payloadString)
    ? { ok: true }
    : { ok: false, reason: 'Signature verification failed against authority certificate' };
}

/**
 * Verifies an `external_identity` endorsement. A chain under the pinned LukuID root (the
 * Lukuroot exception) must be ML-DSA-65 end to end and is verified link by link. A
 * third-party root keeps its issuer's algorithm (dotluku "Out of scope"): it must be in
 * `trustedFingerprints`, and the leaf signature is verified with the leaf key (Ed25519 or
 * ML-DSA-65).
 */
export async function verifyExternalIdentity(
  inputs: ExternalIdentityInputs,
  revocationManager?: RevocationManager
): Promise<DeviceAttestationResult> {
  const signatureBytes = decodeBase64Strict(inputs.signature.replace(/\s+/g, ''));
  if (!signatureBytes) {
    return { ok: false, reason: 'Invalid signature base64' };
  }
  if (inputs.certChainDer.length === 0) {
    return { ok: false, reason: 'Certificate chain is empty' };
  }

  let certs: ParsedCertificate[];
  try {
    certs = inputs.certChainDer.map((der) => {
      const bytes = decodeBase64Strict(der.replace(/\s+/g, ''));
      if (!bytes) throw new Error('Invalid base64 in cert_chain_der');
      return parseDerCertificate(bytes);
    });
  } catch (error) {
    return { ok: false, reason: `Certificate processing error: ${error instanceof Error ? error.message : String(error)}` };
  }

  if (revocationManager) {
    if (!revocationManager.hasVerifiedSnapshot()) return { ok: false, reason: 'No verified CRL available' };
    for (const cert of certs) {
      if (revocationManager.isRevoked(cert.spkiDer)) {
        return { ok: false, reason: 'External identity certificate is revoked' };
      }
    }
  }

  const leaf = certs[0];
  const last = certs[certs.length - 1];
  const actualRootFingerprint = await sha256Hex(last.certDer);
  if (actualRootFingerprint !== inputs.rootFingerprint.toLowerCase()) {
    return { ok: false, reason: `Root fingerprint mismatch: expected ${inputs.rootFingerprint}, got ${actualRootFingerprint}` };
  }

  let lukuRooted = false;
  for (const root of trustedRoots(inputs.testOnlyTrustedRootsPem)) {
    if (await sha256Hex(root.certDer) === actualRootFingerprint) {
      lukuRooted = true;
      break;
    }
  }

  const explicitlyTrusted = inputs.trustedFingerprints.map((f) => f.toLowerCase()).includes(actualRootFingerprint);
  const carriesLukurootOid = leaf.extensionOids.includes(LUKUROOT_EXTERNAL_IDENTITY_OID) || leaf.policyOids.includes(LUKUROOT_EXTERNAL_IDENTITY_OID);
  if (!explicitlyTrusted && !(lukuRooted && carriesLukurootOid)) {
    return { ok: false, reason: `Root fingerprint ${actualRootFingerprint} is not in the trusted list` };
  }

  if (lukuRooted) {
    // LukuID-issued identity: ML-DSA-65 only, every link verified up to the pinned root.
    for (let i = 0; i + 1 < certs.length; i += 1) {
      if (!certificateSignedBy(certs[i], certs[i + 1].spkiDer)) {
        return { ok: false, reason: `LukuID external identity chain verification failed at level ${i}` };
      }
    }
    const leafKey = mlDsa65PublicKeyFromSpki(leaf.spkiDer);
    if (!leafKey || !isMlDsa65Certificate(leaf)) {
      return { ok: false, reason: `RECORD_ALG_UNSUPPORTED: LukuID external identity leaf is not ${ML_DSA_65}` };
    }
    return verifyMlDsa65Raw(leafKey, signatureBytes, inputs.expectedPayload)
      ? { ok: true }
      : { ok: false, reason: 'External identity signature verification failed' };
  }

  // Third-party root: the issuer's own algorithm.
  const leafMlDsaKey = mlDsa65PublicKeyFromSpki(leaf.spkiDer);
  if (leafMlDsaKey) {
    return verifyMlDsa65Raw(leafMlDsaKey, signatureBytes, inputs.expectedPayload)
      ? { ok: true }
      : { ok: false, reason: 'External identity signature verification failed' };
  }
  if (leaf.spkiAlgorithm.oid !== ED25519_OID) {
    return { ok: false, reason: `Unsupported external identity key algorithm ${leaf.spkiAlgorithm.oid}` };
  }
  try {
    const subtle = getSubtleCrypto();
    const importedKey = await subtle.importKey('spki', toArrayBuffer(leaf.spkiDer), { name: 'Ed25519' }, false, ['verify']);
    const verified = await subtle.verify('Ed25519', importedKey, toArrayBuffer(signatureBytes), toArrayBuffer(textEncoder.encode(inputs.expectedPayload)));
    return verified
      ? { ok: true }
      : { ok: false, reason: 'External identity signature verification failed' };
  } catch (error) {
    return { ok: false, reason: `External identity verification error: ${error instanceof Error ? error.message : String(error)}` };
  }
}
