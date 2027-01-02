// SPDX-License-Identifier: Apache-2.0
// Archive-level seals (`seals.json`, dotluku "Archive seals"):
// - Multi-algorithm NIST `self` seals spanning FIPS 204 (ML-DSA-65, ML-DSA-87),
//   FIPS 205 (SLH-DSA-SHA2-192f, SLH-DSA-SHAKE-128f), and FIPS 186-5 (ES384).
// - Optional hardware-attested `device` seals signed by connected LukuID devices
//   (originating record signers and same-root hardware co-witnesses) over the
//   domain-separated `LUKUID-ARCHIVE-SEAL-V1` manifest-hash payload.
// - Optional offline `platform` seals (Android StrongBox / TEE hardware attestation).

import { slh_dsa_sha2_192f, slh_dsa_shake_128f } from '@noble/post-quantum/slh-dsa.js';
import { publicKeyFromSpki, signatureAlgorithm } from './algorithms.js';
import { validateCertificateChain } from './attestation.js';
import { bytesEqual, decodeBase64Strict, encodeBase64Std, verifySignature } from './mldsa.js';
import type { RevocationManager } from './revocation.js';

export interface SealAlgorithmInfo {
  readonly name: string;
  readonly oid: string;
  readonly family: string;
  readonly postQuantum: boolean;
  readonly publicKeyBytes: number;
  readonly signatureBytes: number;
  readonly secretKeyBytes?: number;
  readonly seedBytes?: number;
  generateAndSign(message: Uint8Array): Promise<{ publicKey: Uint8Array; signature: Uint8Array }>;
  verify(publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array): Promise<boolean>;
  deterministicKat?(seed: Uint8Array, message: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array; signature: Uint8Array };
}

export interface DeviceArchiveSeal {
  alg: string;
  created_at_utc: number;
  device_id: string;
  public_key: string;
  signature: string;
  attestation_dac_der?: string;
  attestation_manufacturer_der?: string;
  attestation_intermediate_der?: string;
  attestation_root_fingerprint?: string;
}

export type SealStrength =
  | 'hardware_origin_attested'
  | 'hardware_witness_attested'
  | 'platform_attested'
  | 'self_sealed'
  | 'invalid';

export type DeviceOriginMatch =
  | 'all_blocks'
  | 'partial_blocks'
  | 'witness_verified'
  | 'unattested';

export interface VerifiedSeal {
  seal_type: 'device' | 'self' | 'platform' | 'authority';
  alg: string;
  family: string;
  post_quantum: boolean;
  verified: boolean;
  created_at_utc: number;
  key_fingerprint?: string;
  device_id?: string;
  origin_match?: DeviceOriginMatch;
  matched_block_count?: number;
  total_block_count?: number;
  platform?: string;
  security_level?: string;
  error?: string;
}

export interface ArchiveSealReport {
  strength: SealStrength;
  manifest_hash: string;
  created_at_utc: number | null;
  self_seal_verified: boolean;
  self_seal_algs: string[];
  device_seal_verified: boolean;
  origin_device_matched_all: boolean;
  origin_device_matched_any: boolean;
  witness_device_count: number;
  android_hardware_level: string | null;
  platform_seal_unsupported: boolean;
  seals: VerifiedSeal[];
}

export interface VerifiedBlockIdentity {
  device_id: string;
  public_key: string;
  alg?: string;
  dac_verified: boolean;
}

export interface SealVerificationIssue {
  code: string;
  message: string;
  criticality: 'critical' | 'warning' | 'info';
}

export interface SealVerifyContextOptions {
  allowUntrustedRoots?: boolean;
  trustProfile?: string;
  revocationManager?: RevocationManager;
  testOnlyTrustedRootsPem?: string[];
}

interface NobleSlhDsa {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(message: Uint8Array, secretKey: Uint8Array, opts?: { extraEntropy?: Uint8Array | false }): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto subtle is required for archive sealing');
  return subtle;
}

function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256HexBytes(data: Uint8Array): Promise<string> {
  const digest = await getSubtle().digest('SHA-256', toArrayBuffer(data));
  return bytesToHex(new Uint8Array(digest));
}

export async function archiveSealManifestHash(manifestRaw: string): Promise<string> {
  return sha256HexBytes(utf8(manifestRaw));
}

export function archiveSealPayload(manifestHash: string, createdAtUtc: number): Uint8Array {
  if (!Number.isSafeInteger(createdAtUtc) || createdAtUtc < 0) {
    throw new Error('Archive seal timestamp is invalid');
  }
  return utf8(`LUKUID-ARCHIVE-SEAL-V1\nmanifest_hash_alg=SHA-256\nmanifest_hash=${manifestHash}\ncreated_at_utc=${createdAtUtc}`);
}

function deviceIdForPublicKey(rawPublicKey: Uint8Array): string {
  return bytesToHex(rawPublicKey.subarray(0, 4)).toUpperCase();
}

async function keyFingerprintB64(publicKeyB64: string): Promise<string | undefined> {
  const raw = decodeBase64Strict(publicKeyB64);
  if (!raw) return undefined;
  return (await sha256HexBytes(raw)).slice(0, 16);
}

function pemFromB64Der(value: string | undefined): string | null {
  if (!value || !value.trim()) return null;
  const raw = decodeBase64Strict(value.trim());
  if (!raw) return null;
  const b64 = encodeBase64Std(raw);
  const lines = b64.match(/.{1,64}/g)?.join('\n') ?? b64;
  return `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----\n`;
}

function mlDsaSealAlg(name: 'ML-DSA-65' | 'ML-DSA-87'): SealAlgorithmInfo {
  const reg = signatureAlgorithm(name);
  if (!reg) throw new Error(`${name} missing from registry`);
  return {
    name: reg.name,
    oid: reg.oid,
    family: 'FIPS 204 Lattice PQC',
    postQuantum: true,
    publicKeyBytes: reg.publicKeyBytes,
    secretKeyBytes: reg.secretKeyBytes,
    signatureBytes: reg.signatureBytes,
    async generateAndSign(message) {
      const pair = reg.generate();
      return { publicKey: pair.publicKey, signature: reg.sign(pair.secretKey, message) };
    },
    async verify(publicKey, signature, message) {
      return reg.verify(publicKey, signature, message);
    }
  };
}

function slhDsaSealAlg(
  name: string,
  oid: string,
  family: string,
  sizes: { publicKey: number; secretKey: number; signature: number; seed: number },
  impl: NobleSlhDsa
): SealAlgorithmInfo {
  return {
    name,
    oid,
    family,
    postQuantum: true,
    publicKeyBytes: sizes.publicKey,
    secretKeyBytes: sizes.secretKey,
    signatureBytes: sizes.signature,
    seedBytes: sizes.seed,
    async generateAndSign(message) {
      const pair = impl.keygen();
      return { publicKey: pair.publicKey, signature: impl.sign(message, pair.secretKey) };
    },
    async verify(publicKey, signature, message) {
      if (publicKey.length !== sizes.publicKey || signature.length !== sizes.signature) return false;
      try {
        return impl.verify(signature, message, publicKey);
      } catch {
        return false;
      }
    },
    deterministicKat(seed, message) {
      if (seed.length !== sizes.seed) throw new Error(`${name} seed must be ${sizes.seed} bytes`);
      const pair = impl.keygen(seed);
      const signature = impl.sign(message, pair.secretKey, { extraEntropy: false });
      return { publicKey: pair.publicKey, secretKey: pair.secretKey, signature };
    }
  };
}

const ES384_SEAL_ALG: SealAlgorithmInfo = {
  name: 'ES384',
  oid: '1.2.840.10045.4.3.3',
  family: 'FIPS 186-5 Classical EC (P-384)',
  postQuantum: false,
  publicKeyBytes: 97,
  signatureBytes: 96,
  async generateAndSign(message) {
    const subtle = getSubtle();
    const pair = await subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-384' },
      true,
      ['sign', 'verify']
    ) as CryptoKeyPair;
    const rawPk = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
    const rawSig = new Uint8Array(
      await subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, pair.privateKey, toArrayBuffer(message))
    );
    if (rawPk.length !== 97 || rawPk[0] !== 0x04 || rawSig.length !== 96) {
      throw new Error('Nonconforming ES384 key or signature size');
    }
    return { publicKey: rawPk, signature: rawSig };
  },
  async verify(publicKey, signature, message) {
    if (publicKey.length !== 97 || publicKey[0] !== 0x04 || signature.length !== 96) return false;
    try {
      const subtle = getSubtle();
      const key = await subtle.importKey(
        'raw',
        toArrayBuffer(publicKey),
        { name: 'ECDSA', namedCurve: 'P-384' },
        false,
        ['verify']
      );
      return await subtle.verify(
        { name: 'ECDSA', hash: 'SHA-384' },
        key,
        toArrayBuffer(signature),
        toArrayBuffer(message)
      );
    } catch {
      return false;
    }
  }
};

export const SEAL_ONLY_ALGORITHMS: readonly SealAlgorithmInfo[] = [
  slhDsaSealAlg(
    'SLH-DSA-SHA2-192f',
    '2.16.840.1.101.3.4.3.23',
    'FIPS 205 Hash PQC (SHA-2)',
    { publicKey: 48, secretKey: 96, signature: 35664, seed: 72 },
    slh_dsa_sha2_192f
  ),
  slhDsaSealAlg(
    'SLH-DSA-SHAKE-128f',
    '2.16.840.1.101.3.4.3.27',
    'FIPS 205 Hash PQC (SHAKE256)',
    { publicKey: 32, secretKey: 64, signature: 17088, seed: 48 },
    slh_dsa_shake_128f
  ),
  ES384_SEAL_ALG
];

export const ALL_SELF_SEAL_ALGORITHMS: readonly SealAlgorithmInfo[] = [
  mlDsaSealAlg('ML-DSA-65'),
  mlDsaSealAlg('ML-DSA-87'),
  ...SEAL_ONLY_ALGORITHMS
];

export const DEFAULT_SELF_SEAL_ALGORITHMS: readonly string[] = ALL_SELF_SEAL_ALGORITHMS.map((a) => a.name);

export const SEAL_SELF_TEST_KNOWN_ANSWERS: Readonly<Record<string, { publicKey: string; secretKey: string; signature: string }>> = {
  'SLH-DSA-SHA2-192f': {
    publicKey: '305951b67f8a79021a7f6ad01ac0e4ecc111f7c8aeb07579741431f1e6cbe9d9',
    secretKey: '13d9d4e00ef66bcd20e6ee5b53a3f94227e607c849a9805985b52846203688b2',
    signature: 'e0134f43872fb0899e3f6305e6b0536ce9b4cbf621110c7f354562fcbc55cc41'
  },
  'SLH-DSA-SHAKE-128f': {
    publicKey: '99197c0060fec43eaefd42ebb68848f66cf3b2db814670dee2ac5c37d4aade64',
    secretKey: '215e7d26a839c7a4d619e378003d8e60e8009ee317280c279a0382bf2ea5898f',
    signature: '1f2ddf6353f9e6ed072739a4dcce15f7ff838124247b7c791edd473e36f91364'
  }
};

export function sealAlgorithm(name: unknown): SealAlgorithmInfo | null {
  return typeof name === 'string' ? ALL_SELF_SEAL_ALGORITHMS.find((a) => a.name === name) ?? null : null;
}

export async function verifySealSignature(
  algName: string,
  publicKeyB64: string,
  signatureB64: string,
  message: Uint8Array | string
): Promise<boolean> {
  const alg = sealAlgorithm(algName);
  if (!alg) return false;
  const pk = decodeBase64Strict(publicKeyB64);
  const sig = decodeBase64Strict(signatureB64);
  if (!pk || !sig) return false;
  const msgBytes = typeof message === 'string' ? utf8(message) : message;
  return alg.verify(pk, sig, msgBytes);
}

export async function createArchiveSealsFile(
  manifestRaw: string,
  options: {
    algs?: readonly string[];
    deviceSeals?: readonly DeviceArchiveSeal[];
    createdAtUtc?: number;
  } = {}
): Promise<string> {
  const manifestHash = await archiveSealManifestHash(manifestRaw);
  const deviceSeals = options.deviceSeals ?? [];
  const sharedTimestamp = deviceSeals.length > 0
    ? deviceSeals[0].created_at_utc
    : (options.createdAtUtc ?? Math.floor(Date.now() / 1000));
  if (!Number.isSafeInteger(sharedTimestamp) || sharedTimestamp < 0) {
    throw new Error('Archive seal timestamp is invalid');
  }

  const algNames = options.algs ?? DEFAULT_SELF_SEAL_ALGORITHMS;
  if (algNames.length === 0) {
    throw new Error('At least one self seal algorithm is required');
  }
  const resolved: SealAlgorithmInfo[] = [];
  for (const name of algNames) {
    const alg = sealAlgorithm(name);
    if (!alg) throw new Error(`Self seal algorithm ${name} is not supported`);
    if (!resolved.includes(alg)) resolved.push(alg);
  }
  if (!resolved.some((alg) => alg.postQuantum)) {
    throw new Error('At least one post-quantum self seal algorithm is required');
  }

  const payload = archiveSealPayload(manifestHash, sharedTimestamp);
  const seals: Record<string, unknown>[] = [];
  for (const alg of resolved) {
    const { publicKey, signature } = await alg.generateAndSign(payload);
    if (!(await alg.verify(publicKey, signature, payload))) {
      throw new Error(`Generated ${alg.name} self seal failed self-verification`);
    }
    seals.push({
      type: 'self',
      alg: alg.name,
      created_at_utc: sharedTimestamp,
      public_key: encodeBase64Std(publicKey),
      signature: encodeBase64Std(signature)
    });
  }

  const seenDeviceIds = new Set<string>();
  for (const ds of deviceSeals) {
    if (ds.created_at_utc !== sharedTimestamp) {
      throw new Error('Device seals do not share one canonical payload timestamp');
    }
    const alg = signatureAlgorithm(ds.alg);
    if (!alg) {
      throw new Error(`Device seal algorithm ${ds.alg} is not in the signature algorithm registry`);
    }
    const rawPk = decodeBase64Strict(ds.public_key);
    if (!rawPk || rawPk.length !== alg.publicKeyBytes) {
      throw new Error(`Device seal public key invalid for ${alg.name}`);
    }
    const derivedId = deviceIdForPublicKey(rawPk);
    if (derivedId !== ds.device_id) {
      throw new Error(`Device seal device_id ${ds.device_id} does not match public key (${derivedId})`);
    }
    if (!verifySignature(alg, ds.public_key, ds.signature, payload)) {
      throw new Error(`Device seal from ${ds.device_id} failed cryptographic verification`);
    }
    if (seenDeviceIds.has(ds.device_id)) continue;
    seenDeviceIds.add(ds.device_id);
    const entry: Record<string, unknown> = {
      type: 'device',
      alg: alg.name,
      created_at_utc: sharedTimestamp,
      device_id: ds.device_id,
      public_key: ds.public_key,
      signature: ds.signature
    };
    if (ds.attestation_dac_der) entry.attestation_dac_der = ds.attestation_dac_der;
    if (ds.attestation_manufacturer_der) entry.attestation_manufacturer_der = ds.attestation_manufacturer_der;
    if (ds.attestation_intermediate_der) entry.attestation_intermediate_der = ds.attestation_intermediate_der;
    if (ds.attestation_root_fingerprint) entry.attestation_root_fingerprint = ds.attestation_root_fingerprint;
    seals.push(entry);
  }

  return JSON.stringify({
    version: 1,
    manifest_hash: { alg: 'SHA-256', value: manifestHash },
    seals
  }, null, 2);
}

export async function verifyArchiveSeals(
  sealsRaw: string | undefined,
  manifestRaw: string,
  blocks: readonly VerifiedBlockIdentity[] = [],
  options?: SealVerifyContextOptions
): Promise<{ report: ArchiveSealReport; issues: SealVerificationIssue[] }> {
  const actualHash = await archiveSealManifestHash(manifestRaw);
  const report: ArchiveSealReport = {
    strength: 'invalid',
    manifest_hash: actualHash,
    created_at_utc: null,
    self_seal_verified: false,
    self_seal_algs: [],
    device_seal_verified: false,
    origin_device_matched_all: false,
    origin_device_matched_any: false,
    witness_device_count: 0,
    android_hardware_level: null,
    platform_seal_unsupported: false,
    seals: []
  };
  const issues: SealVerificationIssue[] = [];

  if (!sealsRaw) {
    issues.push({ code: 'ARCHIVE_SEALS_MISSING', message: 'The required seals.json file is missing.', criticality: 'critical' });
    return { report, issues };
  }

  let validPqSelf = false;
  let selfSealFailed = false;
  let deviceSealFailed = false;
  let platformSealFailed = false;
  let sharedTimestamp: number | undefined;

  try {
    const root = JSON.parse(sealsRaw) as Record<string, unknown>;
    if (!root || typeof root !== 'object' || Array.isArray(root)) {
      throw new Error('seals.json must be an object');
    }
    const manifestHashObj = root.manifest_hash as Record<string, unknown> | undefined;
    const seals = root.seals;
    if (
      root.version !== 1
      || !manifestHashObj
      || typeof manifestHashObj !== 'object'
      || manifestHashObj.alg !== 'SHA-256'
      || !Array.isArray(seals)
      || seals.length === 0
    ) {
      throw new Error('seals.json has an invalid version, manifest hash, or seals array');
    }
    if (manifestHashObj.value !== actualHash) {
      issues.push({
        code: 'ARCHIVE_SEALS_MANIFEST_HASH_MISMATCH',
        message: 'seals.json does not commit to the exact manifest.json bytes.',
        criticality: 'critical'
      });
      return { report, issues };
    }

    for (const rawSeal of seals) {
      if (!rawSeal || typeof rawSeal !== 'object' || Array.isArray(rawSeal)) {
        throw new Error('A seal entry is not an object');
      }
      const seal = rawSeal as Record<string, unknown>;
      const type = typeof seal.type === 'string' ? seal.type : '';
      const createdAtUtc = typeof seal.created_at_utc === 'number' ? seal.created_at_utc : undefined;
      if (!type || createdAtUtc === undefined || !Number.isSafeInteger(createdAtUtc) || createdAtUtc < 0) {
        throw new Error('A seal has invalid required fields');
      }
      if (sharedTimestamp !== undefined && createdAtUtc !== sharedTimestamp) {
        throw new Error('Seals must sign the same canonical payload timestamp');
      }
      sharedTimestamp = createdAtUtc;
      report.created_at_utc = createdAtUtc;
      const payload = archiveSealPayload(actualHash, createdAtUtc);

      if (type === 'self') {
        const algName = typeof seal.alg === 'string' ? seal.alg : '';
        const pk = typeof seal.public_key === 'string' ? seal.public_key : '';
        const sig = typeof seal.signature === 'string' ? seal.signature : '';
        const alg = sealAlgorithm(algName);
        const fp = await keyFingerprintB64(pk);
        if (!alg) {
          selfSealFailed = true;
          const msg = `A self seal uses algorithm ${JSON.stringify(seal.alg)}, which is not supported for archive seals.`;
          issues.push({ code: 'ARCHIVE_SELF_SEAL_INVALID', message: msg, criticality: 'critical' });
          report.seals.push({
            seal_type: 'self', alg: algName, family: 'Unknown', post_quantum: false,
            verified: false, created_at_utc: createdAtUtc, key_fingerprint: fp, error: msg
          });
          continue;
        }
        const rawPk = decodeBase64Strict(pk);
        const rawSig = decodeBase64Strict(sig);
        const ok = !!rawPk && !!rawSig && await alg.verify(rawPk, rawSig, payload);
        if (ok) {
          if (alg.postQuantum) validPqSelf = true;
          if (!report.self_seal_algs.includes(alg.name)) report.self_seal_algs.push(alg.name);
          report.seals.push({
            seal_type: 'self', alg: alg.name, family: alg.family, post_quantum: alg.postQuantum,
            verified: true, created_at_utc: createdAtUtc, key_fingerprint: fp
          });
        } else {
          selfSealFailed = true;
          const msg = `A required ${alg.name} self seal failed cryptographic verification.`;
          issues.push({ code: 'ARCHIVE_SELF_SEAL_INVALID', message: msg, criticality: 'critical' });
          report.seals.push({
            seal_type: 'self', alg: alg.name, family: alg.family, post_quantum: alg.postQuantum,
            verified: false, created_at_utc: createdAtUtc, key_fingerprint: fp, error: msg
          });
        }
        continue;
      }

      if (type === 'device') {
        const algName = typeof seal.alg === 'string' ? seal.alg : '';
        const devId = typeof seal.device_id === 'string' ? seal.device_id : '';
        const pk = typeof seal.public_key === 'string' ? seal.public_key : '';
        const sig = typeof seal.signature === 'string' ? seal.signature : '';
        const fp = await keyFingerprintB64(pk);
        const alg = signatureAlgorithm(algName);
        if (!alg) {
          deviceSealFailed = true;
          const msg = `Device seal uses algorithm ${JSON.stringify(seal.alg)}, which is not in the primary signature algorithm registry.`;
          issues.push({ code: 'ARCHIVE_DEVICE_SEAL_INVALID', message: msg, criticality: 'critical' });
          report.seals.push({
            seal_type: 'device', alg: algName, family: 'Unknown', post_quantum: false,
            verified: false, created_at_utc: createdAtUtc, key_fingerprint: fp,
            device_id: devId || undefined, total_block_count: blocks.length, error: msg
          });
          continue;
        }
        const rawPk = decodeBase64Strict(pk);
        const idMatches = !!rawPk && rawPk.length === alg.publicKeyBytes && devId.length > 0 && deviceIdForPublicKey(rawPk) === devId;
        if (!idMatches || !verifySignature(alg, pk, sig, payload)) {
          deviceSealFailed = true;
          const msg = `Hardware device seal (${devId}, ${alg.name}) failed cryptographic or device_id verification.`;
          issues.push({ code: 'ARCHIVE_DEVICE_SEAL_INVALID', message: msg, criticality: 'critical' });
          report.seals.push({
            seal_type: 'device', alg: alg.name, family: 'FIPS 204 Lattice PQC · Hardware', post_quantum: true,
            verified: false, created_at_utc: createdAtUtc, key_fingerprint: fp,
            device_id: devId || undefined, total_block_count: blocks.length, error: msg
          });
          continue;
        }

        const totalBlocks = blocks.length;
        const matchedBlocks = blocks.filter(
          (b) => b.dac_verified && b.device_id === devId && b.public_key === pk && (!b.alg || b.alg === alg.name)
        ).length;

        let originMatch: DeviceOriginMatch = totalBlocks > 0 && matchedBlocks === totalBlocks
          ? 'all_blocks'
          : (matchedBlocks > 0 ? 'partial_blocks' : 'unattested');

        const dacDer = typeof seal.attestation_dac_der === 'string' ? seal.attestation_dac_der : '';
        if (originMatch === 'unattested' && dacDer.trim().length > 0 && options) {
          if (options.allowUntrustedRoots) {
            originMatch = 'witness_verified';
          } else {
            const chainParts = [
              pemFromB64Der(dacDer),
              pemFromB64Der(typeof seal.attestation_manufacturer_der === 'string' ? seal.attestation_manufacturer_der : undefined),
              pemFromB64Der(typeof seal.attestation_intermediate_der === 'string' ? seal.attestation_intermediate_der : undefined)
            ].filter((p): p is string => p !== null);
            const chainRes = await validateCertificateChain({
              certificateChain: chainParts.join(''),
              trustProfile: options.trustProfile,
              validityAnchor: 'dac_not_before_plus_grace',
              testOnlyTrustedRootsPem: options.testOnlyTrustedRootsPem
            }, options.revocationManager);
            const leafSpki = chainRes.certSpkis?.[0];
            const parsedLeaf = leafSpki ? publicKeyFromSpki(leafSpki) : null;
            const leafMatchesKey = !!parsedLeaf && parsedLeaf.alg.name === alg.name && bytesEqual(parsedLeaf.publicKey, rawPk);
            if (chainRes.ok && leafMatchesKey) {
              originMatch = 'witness_verified';
            } else {
              deviceSealFailed = true;
              const reason = !chainRes.ok ? (chainRes.reason ?? 'invalid chain') : 'DAC leaf public key does not match seal public key';
              const msg = `Co-witness device seal (${devId}) failed DAC certificate verification: ${reason}`;
              issues.push({ code: 'ARCHIVE_DEVICE_SEAL_INVALID', message: msg, criticality: 'critical' });
              report.seals.push({
                seal_type: 'device', alg: alg.name, family: 'FIPS 204 Lattice PQC · Hardware', post_quantum: true,
                verified: false, created_at_utc: createdAtUtc, key_fingerprint: fp,
                device_id: devId, origin_match: 'unattested', matched_block_count: 0,
                total_block_count: totalBlocks, error: msg
              });
              continue;
            }
          }
        }

        if (originMatch === 'unattested' && options) {
          issues.push({
            code: 'ARCHIVE_DEVICE_SEAL_UNATTESTED',
            message: `Device seal (${devId}) signature is valid, but no verified DAC chain links it to a trusted LukuID device.`,
            criticality: 'warning'
          });
        }

        if (originMatch === 'all_blocks') {
          report.device_seal_verified = true;
          report.origin_device_matched_all = true;
          report.origin_device_matched_any = true;
        } else if (originMatch === 'partial_blocks') {
          report.device_seal_verified = true;
          report.origin_device_matched_any = true;
        } else if (originMatch === 'witness_verified') {
          report.device_seal_verified = true;
          report.witness_device_count += 1;
        }

        report.seals.push({
          seal_type: 'device', alg: alg.name, family: 'FIPS 204 Lattice PQC · Hardware', post_quantum: true,
          verified: true, created_at_utc: createdAtUtc, key_fingerprint: fp,
          device_id: devId, origin_match: originMatch, matched_block_count: matchedBlocks,
          total_block_count: totalBlocks
        });
        continue;
      }

      if (type === 'platform') {
        const plat = typeof seal.platform === 'string' ? seal.platform : '';
        const algName = typeof seal.alg === 'string' ? seal.alg : '';
        const pk = typeof seal.public_key === 'string' ? seal.public_key : '';
        const sig = typeof seal.signature === 'string' ? seal.signature : '';
        if (!plat || !algName || !pk || !sig) {
          platformSealFailed = true;
          throw new Error('A platform seal has invalid required fields');
        }
        if (plat === 'android' && algName === 'ES256') {
          const chain = Array.isArray(seal.certificate_chain) ? seal.certificate_chain : null;
          const metadata = seal.metadata && typeof seal.metadata === 'object' ? seal.metadata as Record<string, unknown> : null;
          const keyBytes = decodeBase64Strict(pk);
          const sigBytes = decodeBase64Strict(sig);
          const keyId = typeof seal.key_id === 'string' ? seal.key_id : '';
          const secLevel = typeof metadata?.security_level === 'string' ? metadata.security_level : '';
          if (
            !/^[0-9a-f]{64}$/.test(keyId)
            || !keyBytes
            || !sigBytes
            || sigBytes.length !== 64
            || !chain
            || chain.length < 2
            || chain.length > 12
            || !chain.every((cert) => typeof cert === 'string' && !!decodeBase64Strict(cert))
            || !['strongbox', 'tee'].includes(secLevel)
          ) {
            platformSealFailed = true;
            throw new Error('An Android platform seal has malformed verification material');
          }
        }
        report.platform_seal_unsupported = true;
        issues.push({
          code: 'ARCHIVE_PLATFORM_SEAL_UNSUPPORTED',
          message: 'This implementation cannot independently validate this platform seal.',
          criticality: 'warning'
        });
        report.seals.push({
          seal_type: 'platform', alg: algName, family: `Platform (${plat})`, post_quantum: false,
          verified: false, created_at_utc: createdAtUtc, key_fingerprint: await keyFingerprintB64(pk),
          platform: plat, error: 'Unsupported platform seal'
        });
        continue;
      }

      if (type === 'authority') {
        if (
          !signatureAlgorithm(seal.alg)
          || typeof seal.key_id !== 'string' || !seal.key_id
          || typeof seal.root_fingerprint !== 'string' || !seal.root_fingerprint
          || !Array.isArray(seal.certificate_chain)
          || typeof seal.signature !== 'string' || !seal.signature
        ) {
          throw new Error('An authority seal has invalid required fields');
        }
        issues.push({
          code: 'ARCHIVE_AUTHORITY_SEAL_UNSUPPORTED',
          message: 'Authority seals are reserved and are not trusted by this implementation.',
          criticality: 'warning'
        });
        continue;
      }

      throw new Error('A seal has an unsupported type');
    }

    if (!validPqSelf) {
      issues.push({
        code: 'ARCHIVE_SELF_SEAL_MISSING',
        message: 'The archive has no valid post-quantum self seal.',
        criticality: 'critical'
      });
    }
  } catch (error) {
    issues.push({
      code: 'ARCHIVE_SEALS_MALFORMED',
      message: `seals.json is malformed: ${String(error)}`,
      criticality: 'critical'
    });
  }

  const anyCritical = issues.some((i) => i.criticality === 'critical');
  report.self_seal_verified = validPqSelf && !selfSealFailed && !anyCritical;
  if (anyCritical || deviceSealFailed || platformSealFailed || !validPqSelf) {
    report.strength = 'invalid';
  } else if (report.origin_device_matched_any) {
    report.strength = 'hardware_origin_attested';
  } else if (report.witness_device_count > 0) {
    report.strength = 'hardware_witness_attested';
  } else if (report.android_hardware_level) {
    report.strength = 'platform_attested';
  } else {
    report.strength = 'self_sealed';
  }

  return { report, issues };
}
