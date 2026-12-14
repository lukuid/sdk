// SPDX-License-Identifier: Apache-2.0
// dotluku 1.2.0 "Algorithm Binding": version 1.1+ records sign their `alg` right after
// public_key; legacy (earlier / no version) records are valid only as ML-DSA-65; the form is
// chosen from `version` alone; the device-info proof signs the reported alg.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import {
  LukuFile,
  SIGNATURE_ALGORITHMS,
  recomputeRecordCanonicalString,
  recordBindsAlg,
  verifyDeviceAttestation,
  type JsonObject,
  type LukuVerifyOptions,
  type VerificationIssue
} from '../src/index.js';
import {
  createTestDevice,
  createTestPki,
  exporterSigner,
  genesisLink,
  link,
  signRecord,
  signText,
  type TestAlg,
  type TestDevice
} from './helpers/mldsa-pki.js';

const pki = createTestPki('lukuid-dev');
const options = (): LukuVerifyOptions => ({
  skipCertificateTemporalChecks: true,
  trustProfile: 'dev',
  testOnlyTrustedRootsPem: pki.roots
});
const critical = (issues: VerificationIssue[]): string[] => [...new Set(issues.filter((i) => i.criticality === 'critical').map((i) => i.code))].sort();

function scan(device: TestDevice, version: string | undefined, previous: string, ctr = 1): JsonObject {
  const record: JsonObject = {
    type: 'scan',
    id: `S${ctr}`,
    previous_signature: previous,
    identity: { ...device.identity },
    payload: {
      ctr, timestamp_utc: 1000 + ctr, uptime_us: 1, profile: 'animal', nonce: '', firmware: 'v1.0.0',
      protocol: 'FDX-B', scan_version: '1.0.0', tag_id: `98200000000000${ctr}`, temperature_c: 38.5
    }
  };
  if (version !== undefined) record.version = version;
  else delete record.version;
  return version === undefined ? signLegacyNoVersion(record, device) : signRecord(record, device);
}

/** Signs a record that carries no `version` at all (legacy form). */
function signLegacyNoVersion(record: JsonObject, device: TestDevice): JsonObject {
  record.alg = device.key.alg;
  const canonical = recomputeRecordCanonicalString(record, 'scan', device.deviceId, device.key.publicKeyBase64);
  record.canonical_string = canonical;
  record.signature = signText(device.key.secretKey, String(canonical));
  return record;
}

async function verify(device: TestDevice, records: JsonObject[]): Promise<string[]> {
  const block = await LukuFile.buildBlockFromRecords(0, 1010, null,
    { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor }, records, device.commonCerts);
  const luku = await LukuFile.exportBlocksWithManifest([block], {}, 'alg binding', {}, exporterSigner());
  return critical(await (await LukuFile.openBytes(await luku.saveToBytes())).verify(options()));
}

describe('Algorithm Binding (dotluku 1.2.0)', () => {
  for (const alg of ['ML-DSA-65', 'ML-DSA-87'] as TestAlg[]) {
    it(`a version 1.1 ${alg} record signs its alg right after public_key and verifies`, async () => {
      const device = createTestDevice(pki, { alg });
      const record = scan(device, '1.1', genesisLink(device.key.publicKeyBase64));
      assert.ok(String(record.canonical_string).startsWith(`${device.deviceId}:${device.key.publicKeyBase64}:${alg}:scan:`));
      assert.deepEqual(await verify(device, [record]), []);
    });
  }

  it('version 1.1.0 is the new form too; 1.0, 1.0.0, absent and junk are legacy', () => {
    assert.equal(recordBindsAlg({ version: '1.1' }), true);
    assert.equal(recordBindsAlg({ version: '1.1.0' }), true);
    assert.equal(recordBindsAlg({ version: '2.0' }), true);
    for (const version of ['1.0', '1.0.0', undefined, 1.1, 'v1.1', '1', '']) {
      assert.equal(recordBindsAlg(version === undefined ? {} : { version }), false, String(version));
    }
  });

  it('changing only the alg label of a version 1.1 record breaks it', async () => {
    const device = createTestDevice(pki, { alg: 'ML-DSA-65' });
    const record = scan(device, '1.1', genesisLink(device.key.publicKeyBase64));
    record.alg = 'ML-DSA-87';
    const codes = await verify(device, [record]);
    assert.ok(codes.includes('RECORD_CANONICAL_MISMATCH'), codes.join(','));
  });

  it('flipping version 1.1 -> 1.0 is a canonical mismatch (never tried in both forms)', async () => {
    const device = createTestDevice(pki, { alg: 'ML-DSA-65' });
    const record = scan(device, '1.1', genesisLink(device.key.publicKeyBase64));
    record.version = '1.0';
    assert.ok((await verify(device, [record])).includes('RECORD_CANONICAL_MISMATCH'));
  });

  it('legacy ML-DSA-65 records (1.0 and no version) still verify', async () => {
    const device = createTestDevice(pki, { alg: 'ML-DSA-65' });
    const first = scan(device, '1.0', genesisLink(device.key.publicKeyBase64), 1);
    const second = scan(device, undefined, link(String(first.signature)), 2);
    assert.ok(!String(first.canonical_string).includes(':ML-DSA-65:'));
    assert.deepEqual(await verify(device, [first, second]), []);
  });

  it('a legacy ML-DSA-87 record is RECORD_ALG_UNSUPPORTED', async () => {
    const device = createTestDevice(pki, { alg: 'ML-DSA-87' });
    const record = scan(device, '1.0', genesisLink(device.key.publicKeyBase64));
    assert.ok((await verify(device, [record])).includes('RECORD_ALG_UNSUPPORTED'));
  });

  it('registry algorithms have unique public-key and signature sizes', () => {
    const keys = SIGNATURE_ALGORITHMS.map((alg) => alg.publicKeyBytes);
    const signatures = SIGNATURE_ALGORITHMS.map((alg) => alg.signatureBytes);
    assert.equal(new Set(keys).size, keys.length);
    assert.equal(new Set(signatures).size, signatures.length);
  });

  it('shared sample mixed-algorithms-legacy-87.luku is rejected', async () => {
    let dir = path.dirname(fileURLToPath(import.meta.url));
    while (!existsSync(path.join(dir, 'samples', 'dotluku', 'mixed-alg'))) dir = path.dirname(dir);
    const sampleDir = path.join(dir, 'samples', 'dotluku', 'mixed-alg');
    const expected = JSON.parse(readFileSync(path.join(sampleDir, 'expected.json'), 'utf8'));
    const luku = await LukuFile.openBytes(new Uint8Array(readFileSync(path.join(sampleDir, 'mixed-algorithms-legacy-87.luku'))));
    const codes = critical(await luku.verify({ trustProfile: 'dev', testOnlyTrustedRootsPem: [readFileSync(path.join(sampleDir, 'test-root.crt.pem'), 'utf8')] }));
    for (const code of expected['mixed-algorithms-legacy-87.luku'].critical_codes_include) assert.ok(codes.includes(code), code);
    assert.ok(!codes.includes('RECORD_SIGNATURE_INVALID'));
  });
});

describe('Algorithm Binding: device-info proof', () => {
  const chainPem = (device: TestDevice): string => [device.dac.pem, pki.manufacturerCert.pem, pki.intermediateCert.pem].join('');

  for (const alg of ['ML-DSA-65', 'ML-DSA-87'] as TestAlg[]) {
    it(`a device that reports ${alg} signs "{id}:{key}:{alg}"`, async () => {
      const device = createTestDevice(pki, { alg });
      const base = { id: device.deviceId, key: device.key.publicKeyBase64, certificateChain: chainPem(device), trustProfile: 'dev', testOnlyTrustedRootsPem: pki.roots, attestationAlg: alg };
      const bound = signText(device.key.secretKey, `${device.deviceId}:${device.key.publicKeyBase64}:${alg}`);
      assert.equal((await verifyDeviceAttestation({ ...base, attestationSig: bound, attestationAlgReported: true })).ok, true);
      // The same proof without alg reported is the legacy form: a different message.
      const legacy = await verifyDeviceAttestation({ ...base, attestationSig: bound, attestationAlgReported: false });
      assert.equal(legacy.ok, false);
    });
  }

  it('legacy "{id}:{key}" is accepted only for ML-DSA-65', async () => {
    const d65 = createTestDevice(pki, { alg: 'ML-DSA-65' });
    const ok = await verifyDeviceAttestation({
      id: d65.deviceId, key: d65.key.publicKeyBase64, certificateChain: chainPem(d65), trustProfile: 'dev', testOnlyTrustedRootsPem: pki.roots,
      attestationAlg: 'ML-DSA-65', attestationSig: signText(d65.key.secretKey, `${d65.deviceId}:${d65.key.publicKeyBase64}`)
    });
    assert.equal(ok.ok, true);
    const d87 = createTestDevice(pki, { alg: 'ML-DSA-87' });
    const rejected = await verifyDeviceAttestation({
      id: d87.deviceId, key: d87.key.publicKeyBase64, certificateChain: chainPem(d87), trustProfile: 'dev', testOnlyTrustedRootsPem: pki.roots,
      attestationAlg: 'ML-DSA-87', attestationSig: signText(d87.key.secretKey, `${d87.deviceId}:${d87.key.publicKeyBase64}`)
    });
    assert.equal(rejected.ok, false);
    assert.match(rejected.reason ?? '', /RECORD_ALG_UNSUPPORTED/);
  });
});
