// SPDX-License-Identifier: Apache-2.0
// Signature helpers shared by every LukuID signature check in this package. Which algorithms
// exist lives only in ./algorithms.ts (the Signature Algorithm Registry); the functions here take
// the algorithm name declared by the evidence. The ML_DSA_65_* names are kept for compatibility.
import { SIGNATURE_ALGORITHMS, signatureAlgorithm, type SignatureAlgorithm } from './algorithms.js';

export const ML_DSA_65 = 'ML-DSA-65';
/** OID 2.16.840.1.101.3.4.3.18, used for both the SPKI algorithm and the signatureAlgorithm (RFC 9881). */
export const ML_DSA_65_OID = '2.16.840.1.101.3.4.3.18';
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SECRET_KEY_BYTES = 4032;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;

/** DER prefix of a 1974-byte ML-DSA-65 SubjectPublicKeyInfo (absent parameters), followed by the raw key. */
export const ML_DSA_65_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
  0x12, 0x03, 0x82, 0x07, 0xa1, 0x00
]);

function nodeBuffer(): { from(input: string | Uint8Array, encoding?: string): Uint8Array & { toString(encoding: string): string } } | undefined {
  return (globalThis as Record<string, unknown>).Buffer as
    | { from(input: string | Uint8Array, encoding?: string): Uint8Array & { toString(encoding: string): string } }
    | undefined;
}

export function encodeBase64Std(bytes: Uint8Array): string {
  const buffer = nodeBuffer();
  if (buffer) return buffer.from(bytes).toString('base64');
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Strict standard padded base64 (RFC 4648) without whitespace: the decoded bytes must
 * re-encode to exactly the input, so no alternative spelling of a key or signature is accepted.
 */
export function decodeBase64Strict(value: string): Uint8Array | null {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
    return null;
  }
  try {
    let bytes: Uint8Array;
    const buffer = nodeBuffer();
    if (buffer) {
      bytes = Uint8Array.from(buffer.from(value, 'base64'));
    } else {
      const binary = atob(value);
      bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    }
    return encodeBase64Std(bytes) === value ? bytes : null;
  } catch {
    return null;
  }
}

function resolve(alg: string | SignatureAlgorithm): SignatureAlgorithm | null {
  return typeof alg === 'string' ? signatureAlgorithm(alg) : alg;
}

/** The raw public key of algorithm `alg` in base64 `value`, or null (unknown alg, wrong length or encoding). */
export function decodePublicKey(alg: string | SignatureAlgorithm, value: string | null | undefined): Uint8Array | null {
  const entry = resolve(alg);
  const bytes = entry && typeof value === 'string' ? decodeBase64Strict(value) : null;
  return entry && bytes && bytes.length === entry.publicKeyBytes ? bytes : null;
}

/** The raw signature of algorithm `alg` in base64 `value`, or null (unknown alg, wrong length or encoding). */
export function decodeSignature(alg: string | SignatureAlgorithm, value: string | null | undefined): Uint8Array | null {
  const entry = resolve(alg);
  const bytes = entry && typeof value === 'string' ? decodeBase64Strict(value) : null;
  return entry && bytes && bytes.length === entry.signatureBytes ? bytes : null;
}

function utf8Bytes(message: string | Uint8Array): Uint8Array {
  return typeof message === 'string' ? new TextEncoder().encode(message) : message;
}

/** Verifies raw `signature` over `message` with raw `publicKey` using `alg`; false for anything malformed or unknown. */
export function verifyRaw(alg: string | SignatureAlgorithm, publicKey: Uint8Array, signature: Uint8Array, message: string | Uint8Array): boolean {
  const entry = resolve(alg);
  return Boolean(entry && entry.verify(publicKey, signature, utf8Bytes(message)));
}

/** Verifies base64 `signature` over `message` with base64 raw `publicKey` using the declared `alg`. */
export function verifySignature(alg: string | SignatureAlgorithm, publicKeyBase64: string, signatureBase64: string, message: string | Uint8Array): boolean {
  const publicKey = decodePublicKey(alg, publicKeyBase64);
  const signature = decodeSignature(alg, signatureBase64);
  return Boolean(publicKey && signature && verifyRaw(alg, publicKey, signature, message));
}

/** Hedged (randomized) signature with `alg` over `message`. Throws for an unknown alg or wrong key size. */
export function signWith(alg: string | SignatureAlgorithm, secretKey: Uint8Array, message: string | Uint8Array): Uint8Array {
  const entry = resolve(alg);
  if (!entry) throw new Error(`Signature algorithm ${String(alg)} is not in the registry`);
  return entry.sign(secretKey, utf8Bytes(message));
}

/** The raw 1952-byte ML-DSA-65 public key in `value`, or null for any other length/encoding. */
export function decodeMlDsa65PublicKey(value: string | null | undefined): Uint8Array | null {
  return decodePublicKey(ML_DSA_65, value);
}

/** The raw 3309-byte ML-DSA-65 signature in `value`, or null for any other length/encoding. */
export function decodeMlDsa65Signature(value: string | null | undefined): Uint8Array | null {
  return decodeSignature(ML_DSA_65, value);
}

/** ML-DSA-65 verification over raw bytes; false (never a throw) for malformed input. */
export function verifyMlDsa65Raw(publicKey: Uint8Array, signature: Uint8Array, message: string | Uint8Array): boolean {
  return verifyRaw(ML_DSA_65, publicKey, signature, message);
}

/** ML-DSA-65 verification of base64 `signature` over `message` with base64 raw `publicKey`. */
export function verifyMlDsa65(publicKeyBase64: string, signatureBase64: string, message: string | Uint8Array): boolean {
  return verifySignature(ML_DSA_65, publicKeyBase64, signatureBase64, message);
}

/** Hedged (FIPS 204 default, randomized) ML-DSA-65 signing over UTF-8 `message`. */
export function signMlDsa65(secretKey: Uint8Array, message: string | Uint8Array): Uint8Array {
  return signWith(ML_DSA_65, secretKey, message);
}

/** Raw ML-DSA-65 key inside an SPKI DER, or null when the SPKI is any other algorithm/shape. */
export function mlDsa65PublicKeyFromSpki(spkiDer: Uint8Array): Uint8Array | null {
  if (spkiDer.length !== ML_DSA_65_SPKI_PREFIX.length + ML_DSA_65_PUBLIC_KEY_BYTES) {
    return null;
  }
  for (let index = 0; index < ML_DSA_65_SPKI_PREFIX.length; index += 1) {
    if (spkiDer[index] !== ML_DSA_65_SPKI_PREFIX[index]) return null;
  }
  return spkiDer.slice(ML_DSA_65_SPKI_PREFIX.length);
}

export function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let index = 0; index < left.length; index += 1) diff |= left[index] ^ right[index];
  return diff === 0;
}

/**
 * dotluku "Signature Digest Link": base64(SHA-256(raw signature bytes)), the value a
 * `previous_signature` / `parent_signature` carries, for a signature of any registry algorithm.
 * Null when `signatureBase64` is not a well-formed signature of a registry algorithm's size
 * (such a record can never be a valid link target).
 */
export async function signatureDigestLink(signatureBase64: string): Promise<string | null> {
  const signature = decodeBase64Strict(signatureBase64);
  if (!signature || !SIGNATURE_ALGORITHMS.some((alg) => alg.signatureBytes === signature.length)) return null;
  return sha256Base64(signature);
}

/**
 * dotluku "Genesis Anchoring": base64(SHA-256(raw public key)). With `alg`, the key must be that
 * algorithm's size; without it, any registry algorithm's size. Null for an invalid key.
 */
export async function genesisLinkForPublicKey(publicKeyBase64: string, alg?: string): Promise<string | null> {
  const publicKey = alg !== undefined
    ? decodePublicKey(alg, publicKeyBase64)
    : decodeBase64Strict(publicKeyBase64);
  if (!publicKey || !SIGNATURE_ALGORITHMS.some((entry) => entry.publicKeyBytes === publicKey.length)) return null;
  return sha256Base64(publicKey);
}

async function sha256Base64(bytes: Uint8Array): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto subtle API is not available');
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return encodeBase64Std(new Uint8Array(await subtle.digest('SHA-256', buffer)));
}
