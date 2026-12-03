// SPDX-License-Identifier: Apache-2.0
// Tamper issue codes match the other SDKs (Rust, Python, Kotlin, Swift): the signature is checked
// against the stored canonical_string the device signed (sdk/ERRORS.md).
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { webcrypto } from 'node:crypto';
import { LukuFile, type JsonObject } from '../src/index.js';
import { createTestDevice, createTestPki, environmentEnvelope, exporterSigner } from './helpers/mldsa-pki.js';

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto as Crypto;
}

const pki = createTestPki('lukuid-test');
const device = createTestDevice(pki);
const envelope = environmentEnvelope(device);
const testOptions = { trustProfile: 'test', testOnlyTrustedRootsPem: pki.roots };

async function archiveBytes (): Promise<Uint8Array> {
  const { device: _device, ...record } = structuredClone(envelope);
  for (const field of Object.keys(device.certFields)) delete record[field];
  const block = await LukuFile.buildBlockFromRecords(0, 1793774874, null,
    { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor }, [record], device.commonCerts);
  return (await LukuFile.exportBlocksWithManifest([block], {}, 'tamper codes', {}, exporterSigner())).saveToBytes();
}

function clone (): JsonObject { return structuredClone(envelope); }
function payload (e: JsonObject): JsonObject { return e.payload as JsonObject; }
async function codes (e: JsonObject): Promise<string[]> {
  const issues = await LukuFile.verifyEnvelope(e, testOptions);
  return issues.filter((i) => i.criticality === 'critical').map((i) => i.code);
}

describe('tamper issue codes', () => {
  it('the untouched ML-DSA-65 test envelope verifies', async () => {
    assert.deepEqual(await codes(clone()), []);
  });

  it('a payload change is a canonical mismatch, not a signature failure', async () => {
    const e = clone();
    payload(e).battery_percent = Number(payload(e).battery_percent) + 1;
    assert.deepEqual(await codes(e), ['RECORD_CANONICAL_MISMATCH']);
  });

  it('a canonical string changed to match the payload fails the signature', async () => {
    const e = clone();
    const original = String(e.canonical_string);
    e.canonical_string = original.replace(':4099:', ':4100:');
    assert.notEqual(e.canonical_string, original);
    payload(e).ctr = 4100;
    const found = await codes(e);
    assert.ok(found.includes('RECORD_SIGNATURE_INVALID'), found.join(','));
  });

  it('a missing canonical string is reported, not rebuilt from the payload', async () => {
    const e = clone();
    delete e.canonical_string;
    assert.ok((await codes(e)).includes('RECORD_CANONICAL_MISSING'));
  });

  it('a payload change inside an archive reports the same codes as Rust and Python', async () => {
    const luku = await LukuFile.openBytes(await archiveBytes());
    const record = (luku.blocks[0].batch as JsonObject[]).find((r) => r.type === 'environment') as JsonObject;
    payload(record).battery_percent = Number(payload(record).battery_percent) + 1;
    const found = (await luku.verify(testOptions)).filter((i) => i.criticality === 'critical').map((i) => i.code);
    assert.ok(found.includes('RECORD_CANONICAL_MISMATCH'), found.join(','));
    assert.ok(!found.includes('RECORD_SIGNATURE_INVALID'), found.join(','));
  });
});
