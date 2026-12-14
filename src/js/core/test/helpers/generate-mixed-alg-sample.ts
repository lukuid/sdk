// SPDX-License-Identifier: Apache-2.0
// Regenerates samples/dotluku/mixed-alg/ (cross-SDK conformance for dotluku "Several algorithms
// in one file"): run `node --import tsx test/helpers/generate-mixed-alg-sample.ts` from
// sdk/src/js/core. Writes a throwaway root (NOT the LukuID root), a valid archive that mixes
// ML-DSA-65 and ML-DSA-87, and a variant whose ML-DSA-87 record declares ML-DSA-65.
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { strFromU8, unzipSync, zipSync } from 'fflate';
import { LukuFile, type JsonObject } from '../../src/index.js';
import { createTestDevice, createTestPki, exporterSigner, genesisLink, link, signRecord, type TestDevice } from './mldsa-pki.js';

const outDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../../../samples/dotluku/mixed-alg');
mkdirSync(outDir, { recursive: true });

// Root ML-DSA-65 -> intermediate ML-DSA-87 (OU lukuid-dev) -> authorities ML-DSA-65.
const pki = createTestPki('lukuid-dev', { root: 'ML-DSA-65', intermediate: 'ML-DSA-87', authorities: 'ML-DSA-65' });
const lastSyncUtc = 1_796_000_000;

function scans(device: TestDevice, tagBase: number, version = '1.1'): JsonObject[] {
  const records: JsonObject[] = [];
  let previous = genesisLink(device.key.publicKeyBase64);
  for (let i = 1; i <= 3; i += 1) {
    const record = signRecord({
      type: 'scan',
      id: `${device.deviceId}-${i}`,
      version,
      previous_signature: previous,
      identity: { ...device.identity },
      payload: {
        ctr: 10 + i, timestamp_utc: lastSyncUtc + 60 * i, uptime_us: 1_000_000 * i, profile: 'animal', nonce: '', firmware: 'v1.1.0',
        protocol: 'FDX-B', scan_version: '1.0.0', tag_id: `999-${String(tagBase + i).padStart(12, '0')}`, temperature_c: 38.5
      }
    }, device);
    records.push(record);
    previous = link(String(record.signature));
  }
  return records;
}

const devices = [
  createTestDevice(pki, { alg: 'ML-DSA-65', lastSyncUtc }),
  createTestDevice(pki, { alg: 'ML-DSA-87', lastSyncUtc })
];
const blocks = [];
let previous: string | null = null;
for (const [index, device] of devices.entries()) {
  const block = await LukuFile.buildBlockFromRecords(index, lastSyncUtc + 600 + index, previous,
    { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor }, scans(device, 1000 * (index + 1)), device.commonCerts);
  previous = String(block.block_hash);
  blocks.push(block);
}
const exported = await LukuFile.exportBlocksWithManifest(blocks, {}, 'Mixed signature algorithms (conformance sample)', {}, exporterSigner('ML-DSA-87'));
const bytes = await exported.saveToBytes();
writeFileSync(path.join(outDir, 'mixed-algorithms.luku'), bytes);
writeFileSync(path.join(outDir, 'test-root.crt.pem'), pki.rootCert.pem);

// Variant: the ML-DSA-87 device's first record claims ML-DSA-65 (still correctly signed; the
// declared algorithm and key size no longer agree, so verifiers must reject it).
const entries = unzipSync(bytes);
const lines = strFromU8(entries['blocks.jsonl']).trim().split('\n').map((line) => JSON.parse(line));
lines[1].batch[0].alg = 'ML-DSA-65';
entries['blocks.jsonl'] = new TextEncoder().encode(`${lines.map((line) => JSON.stringify(line)).join('\n')}\n`);
writeFileSync(path.join(outDir, 'mixed-algorithms-wrong-alg.luku'), zipSync(entries));

const verify = async (file: Uint8Array): Promise<string[]> => (await (await LukuFile.openBytes(file)).verify({
  trustProfile: 'dev', testOnlyTrustedRootsPem: pki.roots
})).filter((entry) => entry.criticality === 'critical').map((entry) => entry.code);
// Variant: the ML-DSA-87 device's records in the legacy form (version 1.0, alg not signed).
// dotluku 1.2.0 allows the legacy form only for ML-DSA-65, so verifiers must reject it.
const legacyDevice = devices[1];
const legacyRecords = scans(legacyDevice, 3000, '1.0');
const legacyBlock = await LukuFile.buildBlockFromRecords(0, lastSyncUtc + 700, null,
  { device_id: legacyDevice.deviceId, public_key: legacyDevice.key.publicKeyBase64, vendor: legacyDevice.vendor }, legacyRecords, legacyDevice.commonCerts);
const legacyBytes = await (await LukuFile.exportBlocksWithManifest([legacyBlock], {}, 'Legacy-form ML-DSA-87 records (must be rejected)', {}, exporterSigner('ML-DSA-65'))).saveToBytes();
writeFileSync(path.join(outDir, 'mixed-algorithms-legacy-87.luku'), legacyBytes);
console.log('mixed-algorithms-legacy-87.luku critical:', await verify(legacyBytes));
console.log('mixed-algorithms.luku critical:', await verify(bytes));
console.log('mixed-algorithms-wrong-alg.luku critical:', await verify(zipSync(entries)));
console.log('devices:', devices.map((device) => `${device.deviceId} ${device.key.alg}`).join(', '));
