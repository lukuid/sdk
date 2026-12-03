// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { webcrypto } from 'node:crypto';
import {
  LukuFile,
  type JsonObject,
  type LukuVerifyOptions
} from '../src/index.js';
import { createTestDevice, createTestPki, environmentEnvelope, mldsaKey, signRecord, signText } from './helpers/mldsa-pki.js';

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto as Crypto;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/** The committed sample envelopes are legacy Ed25519/ECDSA evidence. */
async function readSampleEnvelope(...segments: string[]): Promise<JsonObject> {
  let current = __dirname;
  while (true) {
    const candidate = path.join(current, 'samples', 'envelopes', ...segments);
    if (existsSync(candidate)) return JSON.parse(await readFile(candidate, 'utf-8'));
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  throw new Error(`Missing samples/envelopes/${segments.join('/')}`);
}

async function runWithBrowserCrypto<T>(fn: () => Promise<T>): Promise<T> {
  const originalProcess = (globalThis as { process?: unknown }).process;
  try {
    Object.defineProperty(globalThis, 'process', {
      value: undefined,
      configurable: true,
      writable: true
    });
    return await fn();
  } finally {
    Object.defineProperty(globalThis, 'process', {
      value: originalProcess,
      configurable: true,
      writable: true
    });
  }
}

const pki = createTestPki('lukuid-dev');
const options: LukuVerifyOptions = {
  allowUntrustedRoots: false,
  skipCertificateTemporalChecks: true,
  trustProfile: 'dev',
  testOnlyTrustedRootsPem: pki.roots
};
const verify = (envelope: JsonObject, extra: Partial<LukuVerifyOptions> = {}) =>
  runWithBrowserCrypto(() => LukuFile.verifyEnvelope(envelope, { ...options, ...extra }));

describe('LukuFile.verifyEnvelope', () => {
  it('should verify a valid environment envelope with cert chains', async () => {
    // allowUntrustedRoots: false means it WILL verify the cert chains against the trustProfile.
    const issues = await verify(environmentEnvelope(createTestDevice(pki)));
    assert.deepEqual(issues.map((i) => `${i.criticality}:${i.code}`), [], JSON.stringify(issues));
  });

  it('rejects the committed legacy Ed25519 sample envelopes with RECORD_ALG_UNSUPPORTED', async () => {
    for (const segments of [['test', '1.1.0', 'valid_envelope.json'], ['dev', '1.0.0', 'valid_envelope.json']]) {
      const issues = await verify(await readSampleEnvelope(...segments), { trustProfile: segments[0], testOnlyTrustedRootsPem: undefined });
      assert.ok(issues.some((i) => i.code === 'RECORD_ALG_UNSUPPORTED' && i.criticality === 'critical'), JSON.stringify(issues));
      assert.ok(!issues.some((i) => i.code === 'RECORD_SIGNATURE_INVALID'), 'a legacy record is never verified through a fallback');
    }
  });

  it('should fail if public key does not match attestation certificate', async () => {
    const device = createTestDevice(pki);
    const envelope = environmentEnvelope(device);
    // Re-sign with a new key so the signature is valid for that key, ensuring the failure
    // explicitly comes from the certificate binding.
    const key = mldsaKey();
    (envelope.device as JsonObject).public_key = key.publicKeyBase64;
    signRecord(envelope, { deviceId: device.deviceId, key });
    const issues = await verify(envelope);
    assert.ok(issues.some((i) => i.code === 'ATTESTATION_FAILED'), 'Expected ATTESTATION_FAILED');
    assert.ok(issues.some((i) => i.code === 'HEARTBEAT_VERIFICATION_FAILED'), 'Expected HEARTBEAT_VERIFICATION_FAILED');
  });

  it('should fail if signature is tampered', async () => {
    const envelope = environmentEnvelope(createTestDevice(pki));
    envelope.signature = Buffer.alloc(3309).toString('base64'); // well-formed but invalid
    const issues = await verify(envelope);
    assert.ok(issues.some((i) => i.code === 'RECORD_SIGNATURE_INVALID'), 'Expected RECORD_SIGNATURE_INVALID');
  });

  it('should fail if device identity is missing', async () => {
    const envelope = environmentEnvelope(createTestDevice(pki));
    delete envelope.device;
    const issues = await verify(envelope);
    assert.ok(issues.some((i) => i.code === 'DEVICE_IDENTITY_MISSING'), 'Expected DEVICE_IDENTITY_MISSING');
  });

  it('should fail if DAC attestation is tampered', async () => {
    const envelope = environmentEnvelope(createTestDevice(pki));
    envelope.attestation_intermediate_der = Buffer.from('bad_cert').toString('base64');
    const issues = await verify(envelope);
    assert.ok(issues.some((i) => i.code === 'ATTESTATION_FAILED'), 'Expected ATTESTATION_FAILED');
  });

  it('should fail when the record binds no DAC serial even if the cert chain still binds the device key', async () => {
    const device = createTestDevice(pki);
    const envelope = environmentEnvelope(device, (record) => { delete (record.identity as JsonObject).dac_serial; });
    const issues = await verify(envelope);
    assert.ok(
      issues.some((i) => i.code === 'ATTESTATION_FAILED' && i.message.includes('dac_serial')),
      `Expected unbound dac_serial failure, got: ${JSON.stringify(issues)}`
    );
  });

  it('rejects an envelope that still carries the removed detached DAC signature', async () => {
    const device = createTestDevice(pki);
    const envelope = environmentEnvelope(device);
    envelope.attestation_dac_signature = signText(device.key.secretKey, 'attestation:legacy');
    const issues = await verify(envelope);
    assert.deepEqual(issues.filter((i) => i.criticality === 'critical').map((i) => i.code), ['RECORD_ALG_UNSUPPORTED']);
  });

  it('should fail if a SLAC serial is bound without a trusted heartbeat timestamp', async () => {
    const envelope = environmentEnvelope(createTestDevice(pki), (record) => { delete (record.identity as JsonObject).last_sync_utc; });
    const issues = await verify(envelope);
    assert.ok(
      issues.some((i) => i.code === 'HEARTBEAT_VERIFICATION_FAILED' && i.message.includes('Missing trusted heartbeat timestamp')),
      `Expected heartbeat timestamp failure, got: ${JSON.stringify(issues)}`
    );
  });

  it('should fail if canonical string is tampered', async () => {
    const envelope = environmentEnvelope(createTestDevice(pki));
    envelope.canonical_string = 'tampered:canonical:string';
    const issues = await verify(envelope);
    assert.ok(issues.some((i) => i.code === 'RECORD_SIGNATURE_INVALID'), 'Expected RECORD_SIGNATURE_INVALID');
  });
});
