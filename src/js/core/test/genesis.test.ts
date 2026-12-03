// SPDX-License-Identifier: Apache-2.0
// Genesis record rule (dotluku "Genesis Anchoring"): a native record is the Genesis Record iff
// its previous_signature equals base64(SHA-256(raw 1952-byte ML-DSA-65 public key)); every link
// is 32 bytes, so genesis is detected by equality, never by length. genesis_hash, when present
// on it, must match. Independent of the (reissuable) DAC.
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { randomBytes } from 'node:crypto';
import { LukuFile, LukuVerifyOptions } from '../src/index.js';
import { exporterSigner, genesisLink, mldsaKey, signText } from './helpers/mldsa-pki.js';

const options: LukuVerifyOptions = {
  allowUntrustedRoots: false,
  skipCertificateTemporalChecks: true,
  trustedExternalFingerprints: [],
  trustProfile: 'dev'
};

type PreviousSignature = (keyHashB64: string) => string;

async function genesisIssues(previous: PreviousSignature, genesisHash?: PreviousSignature, dacB64?: string, publicKeyOverride?: string) {
  const key = mldsaKey();
  const keyHash = genesisLink(key.publicKeyBase64);
  const signature = signText(key.secretKey, 'can1');
  const payload: Record<string, unknown> = { ctr: 7, timestamp_utc: 1000 };
  if (genesisHash) payload.genesis_hash = genesisHash(keyHash);
  const exported = await LukuFile.exportWithIdentity(
    [{ type: 'scan', alg: 'ML-DSA-65', signature, previous_signature: previous(keyHash), canonical_string: 'can1', payload }],
    { device_id: 'LUK-GENESIS', public_key: publicKeyOverride ?? key.publicKeyBase64 },
    {},
    exporterSigner()
  );
  const archive = await LukuFile.openBytes(await exported.saveToBytes());
  if (dacB64 !== undefined) archive.blocks[0].attestation_dac_der = dacB64;
  return (await archive.verify(options)).filter((i) => i.code === 'GENESIS_HASH_MISMATCH');
}

const own = (keyHash: string) => keyHash;
const random32 = () => randomBytes(32).toString('base64');

describe('Genesis record anchoring (device public key)', () => {
  it('accepts a genesis record anchored to its public key with matching genesis_hash', async () => {
    assert.deepStrictEqual(await genesisIssues(own, own), []);
  });

  it('accepts a genesis record anchored to its public key without genesis_hash', async () => {
    assert.deepStrictEqual(await genesisIssues(own), []);
  });

  it('does not depend on the DAC (reissued or arbitrary DAC still verifies)', async () => {
    assert.deepStrictEqual(await genesisIssues(own, own, randomBytes(300).toString('base64')), []);
  });

  it('treats a random 32-byte link (not the public key hash) as a floating anchor, not a genesis record', async () => {
    assert.deepStrictEqual(await genesisIssues(random32), []);
  });

  it('rejects genesis_hash that differs from previous_signature', async () => {
    const issues = await genesisIssues(own, random32);
    assert.ok(issues.some((i) => /genesis_hash that does not match previous_signature/.test(i.message)));
  });

  it('does not treat a non-genesis link as a genesis record, whatever its genesis_hash', async () => {
    assert.deepStrictEqual(await genesisIssues(random32, () => 'genesis_fake'), []);
    assert.deepStrictEqual(await genesisIssues(() => randomBytes(3309).toString('base64'), () => 'genesis_fake'), []);
  });

  it('cannot anchor a first record whose public key is not a 1952-byte ML-DSA-65 key', async () => {
    const issues = await genesisIssues(own, undefined, undefined, randomBytes(32).toString('base64'));
    assert.ok(issues.some((i) => i.criticality === 'critical' && /1952-byte ML-DSA-65/.test(i.message)));
  });
});
