// SPDX-License-Identifier: Apache-2.0
// The LukuID Signature Algorithm Registry (dotluku "Signature Algorithms").
//
// Every LukuID signature names its algorithm (record `alg`, `exporter_alg`, seal `alg`,
// certificate OIDs) and is checked with that algorithm, looked up here. Nothing else in
// this package knows which algorithms exist.
//
// To add an algorithm: add an entry to SIGNATURE_ALGORITHMS (and to
// samples/algorithms/registry.json; the tests compare the two).
// To change the algorithm new keys use: change DEFAULT_SIGNATURE_ALG.
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export interface SignatureKeyPair {
  /** Registry name of the algorithm, e.g. `ML-DSA-65`. */
  alg: string;
  /** Raw secret key in the algorithm's standard encoding. */
  secretKey: Uint8Array;
  /** Raw public key in the algorithm's standard encoding. */
  publicKey: Uint8Array;
}

export interface SignatureAlgorithm {
  /** The `alg` value written into evidence (exact, case-sensitive). */
  readonly name: string;
  /** Dotted OID used for both SubjectPublicKeyInfo and signatureAlgorithm (absent parameters). */
  readonly oid: string;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly signatureBytes: number;
  /** Key pair from a 32-byte seed (deterministic), or a fresh random one. */
  generate(seed?: Uint8Array): SignatureKeyPair;
  /** Hedged (randomized) signature over the exact message bytes. */
  sign(secretKey: Uint8Array, message: Uint8Array): Uint8Array;
  /** Deterministic signature (no randomness), for known-answer self-tests only. */
  signDeterministic(secretKey: Uint8Array, message: Uint8Array): Uint8Array;
  /** False (never a throw) for a wrong signature or malformed input. */
  verify(publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array): boolean;
}

interface NobleMlDsa {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(message: Uint8Array, secretKey: Uint8Array, opts?: { extraEntropy?: Uint8Array | false }): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}

function mlDsa(name: string, oid: string, sizes: { publicKey: number; secretKey: number; signature: number }, impl: NobleMlDsa): SignatureAlgorithm {
  return {
    name,
    oid,
    publicKeyBytes: sizes.publicKey,
    secretKeyBytes: sizes.secretKey,
    signatureBytes: sizes.signature,
    generate(seed) {
      if (seed !== undefined && seed.length !== 32) throw new Error(`${name} seed must be 32 bytes`);
      const pair = impl.keygen(seed);
      return { alg: name, secretKey: pair.secretKey, publicKey: pair.publicKey };
    },
    sign(secretKey, message) {
      if (secretKey.length !== sizes.secretKey) throw new Error(`${name} secret key must be ${sizes.secretKey} bytes`);
      return impl.sign(message, secretKey);
    },
    signDeterministic(secretKey, message) {
      if (secretKey.length !== sizes.secretKey) throw new Error(`${name} secret key must be ${sizes.secretKey} bytes`);
      return impl.sign(message, secretKey, { extraEntropy: false });
    },
    verify(publicKey, signature, message) {
      if (publicKey.length !== sizes.publicKey || signature.length !== sizes.signature) return false;
      try {
        return impl.verify(signature, message, publicKey);
      } catch {
        return false;
      }
    }
  };
}

/** The registry. Order does not matter; names, OIDs and sizes must be unique. */
export const SIGNATURE_ALGORITHMS: readonly SignatureAlgorithm[] = [
  mlDsa('ML-DSA-65', '2.16.840.1.101.3.4.3.18', { publicKey: 1952, secretKey: 4032, signature: 3309 }, ml_dsa65),
  mlDsa('ML-DSA-87', '2.16.840.1.101.3.4.3.19', { publicKey: 2592, secretKey: 4896, signature: 4627 }, ml_dsa87)
];

/** The algorithm new keys use (devices, exporters, seals). Existing keys keep theirs. */
export const DEFAULT_SIGNATURE_ALG = 'ML-DSA-65';

/** The registry entry for an exact `alg` name, or null when it is not in the registry. */
export function signatureAlgorithm(name: unknown): SignatureAlgorithm | null {
  return typeof name === 'string' ? SIGNATURE_ALGORITHMS.find((alg) => alg.name === name) ?? null : null;
}

/** The registry entry for a certificate OID, or null. */
export function signatureAlgorithmByOid(oid: unknown): SignatureAlgorithm | null {
  return typeof oid === 'string' ? SIGNATURE_ALGORITHMS.find((alg) => alg.oid === oid) ?? null : null;
}

/** The default algorithm's registry entry. */
export function defaultSignatureAlgorithm(): SignatureAlgorithm {
  const alg = signatureAlgorithm(DEFAULT_SIGNATURE_ALG);
  if (!alg) throw new Error(`DEFAULT_SIGNATURE_ALG ${DEFAULT_SIGNATURE_ALG} is not in the registry`);
  return alg;
}

function oidBytes(oid: string): Uint8Array {
  const parts = oid.split('.').map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (const part of parts.slice(2)) {
    const chunk = [part & 0x7f];
    for (let value = part >>> 7; value > 0; value >>>= 7) chunk.unshift((value & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return Uint8Array.from(out);
}

function derLength(length: number): number[] {
  if (length < 0x80) return [length];
  const bytes: number[] = [];
  for (let value = length; value > 0; value >>>= 8) bytes.unshift(value & 0xff);
  return [0x80 | bytes.length, ...bytes];
}

function der(tag: number, content: Uint8Array): Uint8Array {
  return Uint8Array.from([tag, ...derLength(content.length), ...content]);
}

/** DER AlgorithmIdentifier (OID, absent parameters) for an algorithm. */
export function algorithmIdentifierDer(alg: SignatureAlgorithm): Uint8Array {
  return der(0x30, der(0x06, oidBytes(alg.oid)));
}

/** DER SubjectPublicKeyInfo carrying a raw public key of `alg`. */
export function subjectPublicKeyInfoDer(alg: SignatureAlgorithm, publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== alg.publicKeyBytes) throw new Error(`${alg.name} public key must be ${alg.publicKeyBytes} bytes`);
  const bitString = der(0x03, Uint8Array.from([0x00, ...publicKey]));
  const algId = algorithmIdentifierDer(alg);
  const content = new Uint8Array(algId.length + bitString.length);
  content.set(algId, 0);
  content.set(bitString, algId.length);
  return der(0x30, content);
}

/**
 * The algorithm and raw key inside a SubjectPublicKeyInfo DER, or null when it is not exactly a
 * registry algorithm's SPKI (OID with absent parameters and a key of the registry length).
 */
export function publicKeyFromSpki(spkiDer: Uint8Array): { alg: SignatureAlgorithm; publicKey: Uint8Array } | null {
  for (const alg of SIGNATURE_ALGORITHMS) {
    const prefix = subjectPublicKeyInfoDer(alg, new Uint8Array(alg.publicKeyBytes)).subarray(0, -alg.publicKeyBytes);
    if (spkiDer.length !== prefix.length + alg.publicKeyBytes) continue;
    let matches = true;
    for (let index = 0; index < prefix.length && matches; index += 1) matches = spkiDer[index] === prefix[index];
    if (matches) return { alg, publicKey: spkiDer.slice(prefix.length) };
  }
  return null;
}

/**
 * The algorithm of a device key whose evidence does not name one: device info from firmware that
 * predates the `alg` field. Every such device has an ML-DSA-65 key. Records always name their `alg`.
 */
export const LEGACY_UNDECLARED_DEVICE_ALG = 'ML-DSA-65';
