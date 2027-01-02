// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { it } from 'node:test';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { strFromU8, unzipSync, zipSync } from 'fflate';
import {
  DEFAULT_SELF_SEAL_ALGORITHMS,
  LukuFile,
  archiveSealManifestHash,
  archiveSealPayload,
  createArchiveSealsFile,
  signWith
} from '../src/index.js';
import { createTestDevice, createTestPki, exporterSigner, genesisLink, mldsaKey, signRecord } from './helpers/mldsa-pki.js';

if (!globalThis.crypto) globalThis.crypto = webcrypto as Crypto;

it('exports and verifies a mandatory ML-DSA-65 self seal without a browser platform seal', async () => {
  const publicKey = mldsaKey().publicKeyBase64;
  const archive = await LukuFile.exportWithIdentity([], { device_id: 'SEAL-TEST', public_key: publicKey }, {}, exporterSigner());
  const bytes = await archive.saveToBytes();
  const entries = unzipSync(bytes);
  assert.ok(entries['seals.json']);
  const sealsFile = JSON.parse(strFromU8(entries['seals.json']));
  assert.equal(sealsFile.seals[0].type, 'self');
  assert.equal(sealsFile.seals[0].alg, 'ML-DSA-65');
  assert.equal(sealsFile.seals.some((seal: { type: string }) => seal.type === 'platform'), false);
  const reopened = await LukuFile.openBytes(bytes);
  const issues = await reopened.verify();
  assert.equal(issues.some((entry) => entry.code === 'ARCHIVE_SELF_SEAL_INVALID' || entry.code === 'ARCHIVE_SELF_SEAL_MISSING'), false);

  const corrupted = { ...sealsFile, seals: [{ ...sealsFile.seals[0], signature: Buffer.alloc(10).toString('base64') }] };
  const corruptedArchive = zipSync({
    ...entries,
    'seals.json': [new TextEncoder().encode(JSON.stringify(corrupted)), { level: 6 }]
  });
  const corruptedFile = await LukuFile.openBytes(corruptedArchive);
  const corruptedIssues = await corruptedFile.verify();
  assert.ok(corruptedIssues.some((entry) => entry.code === 'ARCHIVE_SELF_SEAL_INVALID'));
  await assert.rejects(() => corruptedFile.saveToBytes(), /valid archive self seal/);
});

it('verifies the shared self-only archive fixture and reports missing seals', async () => {
  const bytes = readFileSync(new URL('../../../../samples/dotluku/sealed-self-only.luku', import.meta.url));
  const archive = await LukuFile.openBytes(bytes);
  assert.equal((await archive.verify()).some((entry) => entry.code.startsWith('ARCHIVE_')), false);
  const entries = unzipSync(bytes);
  delete entries['seals.json'];
  const unsealed = await LukuFile.openBytes(zipSync(entries));
  assert.ok((await unsealed.verify()).some((entry) => entry.code === 'ARCHIVE_SEALS_MISSING'));
});

it('reports unsupported platform seals and rejects malformed ones', async () => {
  const bytes = readFileSync(new URL('../../../../samples/dotluku/sealed-self-only.luku', import.meta.url));
  const entries = unzipSync(bytes);
  const root = JSON.parse(strFromU8(entries['seals.json']));
  root.seals.push({
    type: 'platform', platform: 'future-platform', alg: 'ES256',
    created_at_utc: root.seals[0].created_at_utc, public_key: 'AA==', signature: 'AA=='
  });
  const unsupported = await LukuFile.openBytes(zipSync({ ...entries, 'seals.json': new TextEncoder().encode(JSON.stringify(root)) }));
  assert.ok((await unsupported.verify()).some((entry) => entry.code === 'ARCHIVE_PLATFORM_SEAL_UNSUPPORTED'));
  root.seals[1].created_at_utc += 1;
  const mismatchedTimestamp = await LukuFile.openBytes(zipSync({ ...entries, 'seals.json': new TextEncoder().encode(JSON.stringify(root)) }));
  assert.ok((await mismatchedTimestamp.verify()).some((entry) => entry.code === 'ARCHIVE_SEALS_MALFORMED'));
  root.seals[1].created_at_utc -= 1;
  const noSelf = await LukuFile.openBytes(zipSync({ ...entries, 'seals.json': new TextEncoder().encode(JSON.stringify({ ...root, seals: [root.seals[1]] })) }));
  assert.ok((await noSelf.verify()).some((entry) => entry.code === 'ARCHIVE_SELF_SEAL_MISSING'));
  root.seals[1].platform = 'android';
  const malformed = await LukuFile.openBytes(zipSync({ ...entries, 'seals.json': new TextEncoder().encode(JSON.stringify(root)) }));
  assert.ok((await malformed.verify()).some((entry) => entry.code === 'ARCHIVE_SEALS_MALFORMED'));
});

it('rejects invalid UTF-8 before computing the manifest commitment', async () => {
  const bytes = readFileSync(new URL('../../../../samples/dotluku/sealed-self-only.luku', import.meta.url));
  const entries = unzipSync(bytes);
  await assert.rejects(() => LukuFile.openBytes(zipSync({ ...entries, 'manifest.json': Uint8Array.of(0xff) })));
  await assert.rejects(() => LukuFile.openBytes(zipSync({ ...entries, 'seals.json': Uint8Array.of(0xff) })));
});

it('default export emits all 5 NIST self seals and elevates verified originating + co-witness device seals', async () => {
  const pki = createTestPki('lukuid-dev');
  const origin = createTestDevice(pki, { alg: 'ML-DSA-65' });
  const witness = createTestDevice(pki, { alg: 'ML-DSA-87' });
  const scan = signRecord({
    type: 'scan',
    id: 'S-SEAL-1',
    version: '1.1',
    previous_signature: genesisLink(origin.key.publicKeyBase64),
    identity: { ...origin.identity },
    payload: {
      ctr: 1, timestamp_utc: 1791051600, uptime_us: 1, profile: 'animal', nonce: '', firmware: 'v1.0.0',
      protocol: 'FDX-B', scan_version: '1.0.0', tag_id: '982000000000001', temperature_c: 38.5
    }
  }, origin);
  const block = await LukuFile.buildBlockFromRecords(
    0, 1791051600, null,
    { device_id: origin.deviceId, public_key: origin.key.publicKeyBase64, vendor: origin.vendor },
    [scan],
    origin.commonCerts
  );
  const archive = await LukuFile.exportBlocksWithManifest([block], {}, 'Multi-alg + device seal', {}, exporterSigner());
  const baseBytes = await archive.saveToBytes();
  const baseEntries = unzipSync(baseBytes);
  const baseSeals = JSON.parse(strFromU8(baseEntries['seals.json']));
  assert.deepEqual(baseSeals.seals.map((s: { alg: string }) => s.alg), [...DEFAULT_SELF_SEAL_ALGORITHMS]);

  const manifestRaw = strFromU8(baseEntries['manifest.json']);
  const mhash = await archiveSealManifestHash(manifestRaw);
  const ts = 1791051600;
  const payload = archiveSealPayload(mhash, ts);
  const sealsWithDevices = await createArchiveSealsFile(manifestRaw, {
    createdAtUtc: ts,
    deviceSeals: [
      {
        alg: 'ML-DSA-65',
        created_at_utc: ts,
        device_id: origin.deviceId,
        public_key: origin.key.publicKeyBase64,
        signature: Buffer.from(signWith('ML-DSA-65', origin.key.secretKey, payload)).toString('base64')
      },
      {
        alg: 'ML-DSA-87',
        created_at_utc: ts,
        device_id: witness.deviceId,
        public_key: witness.key.publicKeyBase64,
        signature: Buffer.from(signWith('ML-DSA-87', witness.key.secretKey, payload)).toString('base64'),
        attestation_dac_der: witness.commonCerts.dac_der,
        attestation_manufacturer_der: witness.commonCerts.attestation_manufacturer_der,
        attestation_intermediate_der: witness.commonCerts.attestation_intermediate_der,
        attestation_root_fingerprint: witness.identity.attestation_root_fingerprint as string
      }
    ]
  });

  const wrapped = await LukuFile.openBytes(zipSync({
    ...baseEntries,
    'seals.json': [new TextEncoder().encode(sealsWithDevices), { level: 6 }]
  }));
  const { issues, sealReport } = await wrapped.verifyWithSealReport({
    skipCertificateTemporalChecks: true,
    trustProfile: 'dev',
    testOnlyTrustedRootsPem: pki.roots
  });
  assert.deepEqual(issues.filter((i) => i.criticality === 'critical'), []);
  assert.equal(sealReport.strength, 'hardware_origin_attested');
  assert.equal(sealReport.origin_device_matched_all, true);
  assert.equal(sealReport.witness_device_count, 1);
  assert.deepEqual(sealReport.self_seal_algs, [...DEFAULT_SELF_SEAL_ALGORITHMS]);

  // Classical ES384-only self seal must be rejected (at least one PQ self seal is mandatory).
  await assert.rejects(() => createArchiveSealsFile(manifestRaw, { algs: ['ES384'] }), /post-quantum/);
});
