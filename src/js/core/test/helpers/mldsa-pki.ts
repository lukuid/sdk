// SPDX-License-Identifier: Apache-2.0
// Test-only ML-DSA helpers: device/exporter keys, record signing, Signature Digest Links,
// and a throwaway root -> intermediate -> authority -> DAC/SLAC PKI. Keys default to ML-DSA-65;
// pass a registry `alg` (e.g. 'ML-DSA-87') for mixed-algorithm tests. The root is passed to the
// SDK only through the opt-in `testOnlyTrustedRootsPem` option; production trusts only the
// pinned LukuID root.
import { createHash, randomBytes } from 'node:crypto';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  generateExporterSigner,
  recomputeRecordCanonicalString,
  type JsonObject,
  type LukuExporterSigner
} from '../../src/index.js';

export type TestAlg = 'ML-DSA-65' | 'ML-DSA-87';

const IMPL = { 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 } as const;
const OIDS = { 'ML-DSA-65': '2.16.840.1.101.3.4.3.18', 'ML-DSA-87': '2.16.840.1.101.3.4.3.19' } as const;
/** Secret key length identifies the algorithm (4032 = ML-DSA-65, 4896 = ML-DSA-87). */
function algOfSecretKey(secretKey: Uint8Array): TestAlg {
  return secretKey.length === 4896 ? 'ML-DSA-87' : 'ML-DSA-65';
}

export interface MlDsaKey {
  alg: TestAlg;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyBase64: string;
}

export function mldsaKey(alg: TestAlg = 'ML-DSA-65'): MlDsaKey {
  const pair = IMPL[alg].keygen();
  return { alg, publicKey: pair.publicKey, secretKey: pair.secretKey, publicKeyBase64: Buffer.from(pair.publicKey).toString('base64') };
}

export function signText(secretKey: Uint8Array, text: string | Uint8Array): string {
  const message = typeof text === 'string' ? new TextEncoder().encode(text) : text;
  return Buffer.from(IMPL[algOfSecretKey(secretKey)].sign(message, secretKey)).toString('base64');
}

/** dotluku Signature Digest Link: base64(SHA-256(raw signature bytes)). */
export function link(signatureBase64: string): string {
  return createHash('sha256').update(Buffer.from(signatureBase64, 'base64')).digest('base64');
}

/** dotluku Genesis Anchoring: base64(SHA-256(raw public key)). */
export function genesisLink(publicKeyBase64: string): string {
  return createHash('sha256').update(Buffer.from(publicKeyBase64, 'base64')).digest('base64');
}

export function exporterSigner(alg?: TestAlg): LukuExporterSigner {
  return generateExporterSigner(undefined, alg);
}

/** A well-formed 3309-byte ML-DSA-65 signature that verifies for nothing. */
export function zeroSignature(): string {
  return Buffer.alloc(3309).toString('base64');
}

/** The Identity Binding Suffix components for an identity object (empty when absent). */
export function identitySuffix(identity?: { dac_serial?: string; slac_serial?: string; last_sync_utc?: number }): string {
  return `:${identity?.dac_serial ?? ''}:${identity?.slac_serial ?? ''}:${identity?.last_sync_utc ?? ''}`;
}

/**
 * Sets `canonical_string` from the SDK's recomputation and signs it with `device`.
 * Returns the record for chaining.
 */
export function signRecord(record: JsonObject, device: { deviceId: string; key: MlDsaKey }): JsonObject {
  // Records are made in the current (dotluku 1.2.0) form: version 1.1 signs `alg` after public_key.
  record.version ??= '1.1';
  record.alg = device.key.alg;
  const canonical = recomputeRecordCanonicalString(record, String(record.type), device.deviceId, device.key.publicKeyBase64);
  if (canonical === null) throw new Error(`cannot build canonical string for ${String(record.type)}`);
  record.canonical_string = canonical;
  record.signature = signText(device.key.secretKey, canonical);
  return record;
}

// --- minimal DER encoder ---------------------------------------------------------------

function derLength(length: number): Uint8Array {
  if (length < 0x80) return Uint8Array.of(length);
  const bytes: number[] = [];
  for (let n = length; n > 0; n = Math.floor(n / 256)) bytes.unshift(n & 0xff);
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  return Uint8Array.from(Buffer.concat(parts.map((part) => Buffer.from(part))));
}

function tlv(tag: number, ...content: Uint8Array[]): Uint8Array {
  const body = concat(...content);
  return concat(Uint8Array.of(tag), derLength(body.length), body);
}

const seq = (...content: Uint8Array[]): Uint8Array => tlv(0x30, ...content);

function oid(value: string): Uint8Array {
  const parts = value.split('.').map(Number);
  const bytes = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const chunk: number[] = [part & 0x7f];
    for (let n = Math.floor(part / 128); n > 0; n = Math.floor(n / 128)) chunk.unshift((n & 0x7f) | 0x80);
    bytes.push(...chunk);
  }
  return tlv(0x06, Uint8Array.from(bytes));
}

function name(attributes: Array<[string, string]>): Uint8Array {
  return seq(...attributes.map(([type, value]) => tlv(0x31, seq(oid(type), tlv(0x0c, new TextEncoder().encode(value))))));
}

function generalizedTime(date: string): Uint8Array {
  return tlv(0x18, new TextEncoder().encode(date));
}

const algId = (alg: TestAlg): Uint8Array => seq(oid(OIDS[alg]));

/** SubjectPublicKeyInfo for a raw ML-DSA key; the key length picks the algorithm. */
export function mldsaSpki(publicKey: Uint8Array): Uint8Array {
  const alg: TestAlg = publicKey.length === 2592 ? 'ML-DSA-87' : 'ML-DSA-65';
  return seq(algId(alg), tlv(0x03, Uint8Array.of(0), publicKey));
}

/** A positive DER INTEGER serial; `leadingZero` forces a 0x00 pad octet (high bit set). */
function serialNumber(leadingZero: boolean): { der: Uint8Array; hex: string } {
  const bytes = randomBytes(16);
  bytes[0] = leadingZero ? bytes[0] | 0x80 : (bytes[0] & 0x7f) | 0x01;
  const content = leadingZero ? Buffer.concat([Buffer.of(0), bytes]) : bytes;
  return { der: tlv(0x02, content), hex: content.toString('hex') };
}

export interface CertOptions {
  subject: Array<[string, string]>;
  issuer: Array<[string, string]>;
  publicKey: Uint8Array;
  issuerSecretKey: Uint8Array;
  notBefore?: string;
  notAfter?: string;
  extensions?: Uint8Array[];
  leadingZeroSerial?: boolean;
  /** Override the SPKI (e.g. a non-ML-DSA key for rejection tests). */
  spki?: Uint8Array;
  /** Override the signature AlgorithmIdentifier (e.g. ECDSA OID for rejection tests). */
  signatureAlgorithm?: Uint8Array;
}

export interface IssuedCert {
  der: Uint8Array;
  base64: string;
  pem: string;
  serialHex: string;
}

export function issueCert(options: CertOptions): IssuedCert {
  const serial = serialNumber(options.leadingZeroSerial ?? false);
  const issuerAlg = algOfSecretKey(options.issuerSecretKey);
  const algorithm = options.signatureAlgorithm ?? algId(issuerAlg);
  const parts = [
    tlv(0xa0, tlv(0x02, Uint8Array.of(2))),
    serial.der,
    algorithm,
    name(options.issuer),
    seq(generalizedTime(options.notBefore ?? '20200101000000Z'), generalizedTime(options.notAfter ?? '20990101000000Z')),
    name(options.subject),
    options.spki ?? mldsaSpki(options.publicKey)
  ];
  if (options.extensions?.length) parts.push(tlv(0xa3, seq(...options.extensions)));
  const tbs = seq(...parts);
  const signature = IMPL[issuerAlg].sign(tbs, options.issuerSecretKey);
  const der = seq(tbs, algorithm, tlv(0x03, Uint8Array.of(0), signature));
  const base64 = Buffer.from(der).toString('base64');
  return { der, base64, pem: `-----BEGIN CERTIFICATE-----\n${base64.replace(/.{1,64}/g, '$&\n')}-----END CERTIFICATE-----\n`, serialHex: serial.hex };
}

/** A non-critical extension with an empty OCTET STRING value (e.g. the Lukuroot marker OID). */
export function markerExtension(extensionOid: string): Uint8Array {
  return seq(oid(extensionOid), tlv(0x04, tlv(0x05)));
}

export interface TestPki {
  /** Pass as `testOnlyTrustedRootsPem`. */
  roots: string[];
  rootCert: IssuedCert;
  root: MlDsaKey;
  intermediate: MlDsaKey;
  intermediateCert: IssuedCert;
  manufacturer: MlDsaKey;
  manufacturerCert: IssuedCert;
  heartbeat: MlDsaKey;
  heartbeatCert: IssuedCert;
  ou: string;
}

/** Per-level key algorithms for {@link createTestPki}; each defaults to ML-DSA-65. */
export interface TestPkiAlgs {
  root?: TestAlg;
  intermediate?: TestAlg;
  authorities?: TestAlg;
}

/** A throwaway ML-DSA PKI whose intermediate carries `ou` (lukuid-dev/test/production). */
export function createTestPki(ou = 'lukuid-dev', algs: TestPkiAlgs = {}): TestPki {
  const root = mldsaKey(algs.root);
  const rootName: Array<[string, string]> = [['2.5.4.10', 'LukuID'], ['2.5.4.3', 'Test ML-DSA Root']];
  const rootCert = issueCert({ subject: rootName, issuer: rootName, publicKey: root.publicKey, issuerSecretKey: root.secretKey });
  const intermediate = mldsaKey(algs.intermediate);
  const intermediateName: Array<[string, string]> = [['2.5.4.10', 'LukuID'], ['2.5.4.11', ou], ['2.5.4.3', 'Test Intermediate']];
  const intermediateCert = issueCert({ subject: intermediateName, issuer: rootName, publicKey: intermediate.publicKey, issuerSecretKey: root.secretKey });
  const manufacturer = mldsaKey(algs.authorities);
  const manufacturerCert = issueCert({
    subject: [['2.5.4.10', 'LukuID'], ['2.5.4.3', 'Test Manufacturer Authority']],
    issuer: intermediateName,
    publicKey: manufacturer.publicKey,
    issuerSecretKey: intermediate.secretKey
  });
  const heartbeat = mldsaKey(algs.authorities);
  const heartbeatCert = issueCert({
    subject: [['2.5.4.10', 'LukuID'], ['2.5.4.3', 'Test Heartbeat Authority']],
    issuer: intermediateName,
    publicKey: heartbeat.publicKey,
    issuerSecretKey: intermediate.secretKey
  });
  return { roots: [rootCert.pem], rootCert, root, intermediate, intermediateCert, manufacturer, manufacturerCert, heartbeat, heartbeatCert, ou };
}

export function issueDac(pki: TestPki, devicePublicKey: Uint8Array, vendor = 'LUKUID', options: Partial<CertOptions> = {}): IssuedCert {
  return issueCert({
    subject: [['2.5.4.10', vendor], ['2.5.4.3', 'Test DAC']],
    issuer: [['2.5.4.10', 'LukuID'], ['2.5.4.3', 'Test Manufacturer Authority']],
    publicKey: devicePublicKey,
    issuerSecretKey: pki.manufacturer.secretKey,
    ...options
  });
}

export function issueSlac(pki: TestPki, devicePublicKey: Uint8Array, options: Partial<CertOptions> = {}): IssuedCert {
  return issueCert({
    subject: [['2.5.4.10', 'LukuID'], ['2.5.4.3', 'Test SLAC']],
    issuer: [['2.5.4.10', 'LukuID'], ['2.5.4.3', 'Test Heartbeat Authority']],
    publicKey: devicePublicKey,
    issuerSecretKey: pki.heartbeat.secretKey,
    ...options
  });
}

export interface TestDevice {
  deviceId: string;
  key: MlDsaKey;
  vendor: string;
  dac: IssuedCert;
  slac: IssuedCert;
  lastSyncUtc: number;
  /** The record `identity` object binding this device's DAC/SLAC. */
  identity: JsonObject;
  /** Envelope (and block) certificate fields for this device under `pki`. */
  certFields: Record<string, string>;
  /** The same certificates keyed for `LukuFile.buildBlockFromRecords(..., commonCerts)`. */
  commonCerts: Record<string, string>;
}

/** A device key with a DAC and SLAC issued by `pki`. `deviceId` defaults to the key-derived id. */
export function createTestDevice(pki: TestPki, options: { deviceId?: string; vendor?: string; lastSyncUtc?: number; alg?: TestAlg } = {}): TestDevice {
  const key = mldsaKey(options.alg);
  const vendor = options.vendor ?? 'LUKUID';
  const dac = issueDac(pki, key.publicKey, vendor);
  const slac = issueSlac(pki, key.publicKey);
  const lastSyncUtc = options.lastSyncUtc ?? 900;
  const manufacturerDer = Buffer.from(pki.manufacturerCert.der).toString('base64');
  const heartbeatDer = Buffer.from(pki.heartbeatCert.der).toString('base64');
  const intermediateDer = Buffer.from(pki.intermediateCert.der).toString('base64');
  return {
    deviceId: options.deviceId ?? Buffer.from(key.publicKey.slice(0, 4)).toString('hex').toUpperCase(),
    key,
    vendor,
    dac,
    slac,
    lastSyncUtc,
    identity: { dac_serial: dac.serialHex, slac_serial: slac.serialHex, last_sync_utc: lastSyncUtc },
    certFields: {
      attestation_dac_der: dac.base64,
      attestation_manufacturer_der: manufacturerDer,
      attestation_intermediate_der: intermediateDer,
      heartbeat_slac_der: slac.base64,
      heartbeat_der: heartbeatDer,
      heartbeat_intermediate_der: intermediateDer
    },
    commonCerts: {
      dac_der: dac.base64,
      attestation_manufacturer_der: manufacturerDer,
      attestation_intermediate_der: intermediateDer,
      slac_der: slac.base64,
      heartbeat_der: heartbeatDer,
      heartbeat_intermediate_der: intermediateDer
    }
  };
}

/**
 * A signed, fully bound `environment` record envelope for `device` (genesis-linked), with the
 * DAC/SLAC chains at envelope level. `edit` changes the record before it is signed.
 */
export function environmentEnvelope(device: TestDevice, edit?: (record: JsonObject) => void): JsonObject {
  const record: JsonObject = {
    type: 'environment',
    id: '4099-env',
    version: '1.0',
    previous_signature: genesisLink(device.key.publicKeyBase64),
    identity: { ...device.identity },
    payload: {
      ctr: 4099, timestamp_utc: 1793774874, uptime_us: 240387439, firmware: 'v1.0.0',
      battery_percent: 80, vbus_present: true, lux: 12.5, temp_c: 21.4, humidity_pct: 40.1,
      initial_temp_c: 20.9, pressure_hpa: 1013.25, tamper: false, accel_g: { x: 0, y: 0, z: 1 }
    }
  };
  edit?.(record);
  signRecord(record, device);
  return {
    ...record,
    device: { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor },
    ...device.certFields
  };
}
