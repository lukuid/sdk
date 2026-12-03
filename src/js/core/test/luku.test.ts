// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { webcrypto } from 'node:crypto';
import { zipSync } from 'fflate';
import {
  LUKU_MIMETYPE,
  LukuDeviceIdentity,
  LukuFile,
  LukuVerifyOptions,
  type JsonObject
} from '../src/index.js';
import { createTestDevice, createTestPki, exporterSigner, link, mldsaKey, signRecord, signText, type MlDsaKey, type TestDevice } from './helpers/mldsa-pki.js';

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto as Crypto;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/** Current-format real exports under the test PKI (samples/dotluku/test/1.1.0/README.md). */
function resolveCurrentSamplesDir(): string {
  let current = __dirname;
  while (true) {
    const candidate = path.join(current, 'samples', 'dotluku', 'test', '1.1.0');
    if (existsSync(candidate)) return candidate;
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return path.join(__dirname, 'samples', 'dotluku', 'test', '1.1.0');
}

const currentSamplesDir = resolveCurrentSamplesDir();
const currentSampleOptions = () => ({ ...testOptions(), trustProfile: 'test' });

function resolveExternalIdentityFixture(): string {
  let current = __dirname;

  while (true) {
    const candidate = path.join(current, 'samples', 'external_identity', 'dev', 'self_signed_ed25519.json');
    if (existsSync(candidate)) {
      return candidate;
    }

    const parent = path.dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }

  return path.join(__dirname, 'samples', 'external_identity', 'dev', 'self_signed_ed25519.json');
}

type TestSigner = MlDsaKey;

function createTestSigner(): TestSigner {
  return mldsaKey();
}

function signCanonical(key: TestSigner, canonical: string): string {
  return signText(key.secretKey, canonical);
}

function testOptions(): LukuVerifyOptions {
  return {
    allowUntrustedRoots: true,
    skipCertificateTemporalChecks: true,
    trustedExternalFingerprints: [],
    trustProfile: 'dev'
  };
}

async function createValidExport(deviceId: string): Promise<{
  luku: LukuFile;
  signer: TestSigner;
}> {
  const signer = createTestSigner();
  const identity: LukuDeviceIdentity = {
    device_id: deviceId,
    public_key: signer.publicKeyBase64,
    vendor: 'LUKUID'
  };

  const p1 = { ctr: 1, timestamp_utc: 1000, profile: 'animal', protocol: 'FDX-B', scan_version: 'v1.0', tag_id: '982000000000001', temperature_c: 38.5, genesis_hash: 'genesis_fake' };
  const c1 = `${deviceId}:${signer.publicKeyBase64}:scan:1:1:1000::animal:::FDX-B:v1.0:982000000000001:38.50::genesis_fake:::`;
  const s1 = signCanonical(signer, c1);

  const p2 = { ctr: 2, timestamp_utc: 1005, profile: 'animal', protocol: 'FDX-B', scan_version: 'v1.0', tag_id: '982000000000002', temperature_c: 38.6, genesis_hash: 'genesis_fake' };
  const c2 = `${deviceId}:${signer.publicKeyBase64}:scan:2:2:1005::animal:::FDX-B:v1.0:982000000000002:38.60::${link(s1)}:::`;
  const s2 = signCanonical(signer, c2);

  const p3 = { ctr: 3, timestamp_utc: 1010, profile: 'animal', protocol: 'FDX-B', scan_version: 'v1.0', tag_id: '982000000000003', temperature_c: 38.7, genesis_hash: 'genesis_fake' };
  const c3 = `${deviceId}:${signer.publicKeyBase64}:scan:3:3:1010::animal:::FDX-B:v1.0:982000000000003:38.70::${link(s2)}:::`;
  const s3 = signCanonical(signer, c3);

  const records: JsonObject[] = [
    { id: '1', type: 'scan', alg: 'ML-DSA-65', signature: s1, previous_signature: 'genesis_fake', canonical_string: c1, payload: p1 },
    { id: '2', type: 'scan', alg: 'ML-DSA-65', signature: s2, previous_signature: link(s1), canonical_string: c2, payload: p2 },
    { id: '3', type: 'scan', alg: 'ML-DSA-65', signature: s3, previous_signature: link(s2), canonical_string: c3, payload: p3 }
  ];

  const exported = await LukuFile.exportWithIdentity(records, identity, {}, exporterSigner());
  const reopened = await LukuFile.openBytes(await exported.saveToBytes());
  return { luku: reopened, signer };
}

function pkiScan(device: TestDevice, id: string, ctr: number, ts: number, previous: string): JsonObject {
  return signRecord({
    type: 'scan',
    alg: 'ML-DSA-65',
    id,
    previous_signature: previous,
    identity: { ...device.identity },
    payload: {
      ctr, timestamp_utc: ts, uptime_us: 1, profile: 'animal', nonce: '', firmware: 'v1.0.0',
      protocol: 'FDX-B', scan_version: '1.0.0', tag_id: `98200000000000${ctr}`, temperature_c: 38.5
    }
  }, device);
}

/** Two blocks of chained, DAC/SLAC-bound ML-DSA-65 scans under a throwaway PKI with `ou`. */
async function pkiBoundArchive(ou: string): Promise<{ bytes: Uint8Array; options: LukuVerifyOptions }> {
  const pki = createTestPki(ou);
  const device = createTestDevice(pki);
  const r1 = pkiScan(device, 'S1', 1, 1000, 'floating_anchor');
  const r2 = pkiScan(device, 'S2', 2, 1005, link(String(r1.signature)));
  const r3 = pkiScan(device, 'S3', 3, 1010, link(String(r2.signature)));
  const r4 = pkiScan(device, 'S4', 4, 1015, link(String(r3.signature)));
  const identity: LukuDeviceIdentity = { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor };
  const block0 = await LukuFile.buildBlockFromRecords(0, 1010, null, identity, [r1, r2, r3], device.commonCerts);
  const block1 = await LukuFile.buildBlockFromRecords(1, 1015, block0.block_hash, identity, [r4], device.commonCerts);
  const exported = await LukuFile.exportBlocksWithManifest([block0, block1], {}, 'PKI-bound test archive', {}, exporterSigner());
  return {
    bytes: await exported.saveToBytes(),
    options: { ...testOptions(), allowUntrustedRoots: false, trustProfile: 'test', testOnlyTrustedRootsPem: pki.roots }
  };
}

function hasIssue(issues: Array<{ code: string }>, ...codes: string[]): boolean {
  return issues.some((issue) => codes.includes(issue.code));
}

describe('LukuFile', () => {
  it('exports and re-opens archives', async () => {
    const signer = createTestSigner();
    const identity: LukuDeviceIdentity = {
      device_id: 'LUK-TEST',
      public_key: signer.publicKeyBase64,
      vendor: 'LUKUID'
    };
    const canonical = 'can1';

    const exported = await LukuFile.export(
      [
        {
          type: 'scan',
          alg: 'ML-DSA-65',
          signature: signCanonical(signer, canonical),
          previous_signature: 'genesis_fake',
          canonical_string: canonical,
          payload: { ctr: 1, timestamp_utc: 1000 }
        }
      ],
      identity,
      {},
      exporterSigner()
    );

    const reopened = await LukuFile.openBytes(await exported.saveToBytes());
    assert.equal(reopened.manifest.version, '1.0.0');
    assert.equal(reopened.blocks.length, 1);
    assert.equal(reopened.blocks[0].batch.length, 1);
  });

  it('preserves temporal continuity manifest metadata', async () => {
    const signer = createTestSigner();
    const identity: LukuDeviceIdentity = {
      device_id: 'LUK-META',
      public_key: signer.publicKeyBase64,
      vendor: 'LUKUID'
    };
    const canonical = 'manifest-extra-scan';
    const signature = signCanonical(signer, canonical);

    const block = await LukuFile.buildBlockFromRecords(
      0,
      1000,
      null,
      identity,
      [
        {
          type: 'scan',
          alg: 'ML-DSA-65',
          signature,
          previous_signature: 'genesis_fake',
          canonical_string: canonical,
          payload: { ctr: 1, timestamp_utc: 1000, genesis_hash: 'genesis_fake' }
        }
      ],
      null
    );

    const exported = await LukuFile.exportBlocksWithManifest(
      [block],
      {},
      'Manifest extra parity',
      {
        native_continuity_gap_seconds: 600,
        lukuid_block_reasons: [
          {
            block_id: 0,
            code: 'archive_start',
            label: 'Block start',
            detail_code: null,
            detail_label: null
          }
        ]
      },
      exporterSigner()
    );

    const reopened = await LukuFile.openBytes(await exported.saveToBytes());
    assert.equal(reopened.manifest.native_continuity_gap_seconds, 600);
    assert.deepEqual(reopened.manifest.lukuid_block_reasons, [
      {
        block_id: 0,
        code: 'archive_start',
        label: 'Block start',
        detail_code: null,
        detail_label: null
      }
    ]);
  });

  it('builds block fallback cert fields', async () => {
    const identity: LukuDeviceIdentity = {
      device_id: 'LUK-TEST',
      public_key: Buffer.from(new Uint8Array(32)).toString('base64')
    };

    const block = await LukuFile.buildBlockFromRecords(
      0,
      1000,
      null,
      identity,
      [
        {
          type: 'scan',
          alg: 'ML-DSA-65',
          signature: 'sig1',
          canonical_string: 'can1',
          payload: { ctr: 1, timestamp_utc: 1000 }
        }
      ],
      {
        dac_der: 'mock_dac_der',
        attestation_root_fingerprint: 'mock_fingerprint'
      }
    );

    assert.equal(block.attestation_dac_der, 'mock_dac_der');
    assert.equal(block.attestation_root_fingerprint, 'mock_fingerprint');
  });

  it('verifies a valid archive', async () => {
    const { luku } = await createValidExport('LUK-VALID');
    const issues = await luku.verify(testOptions());
    assert.equal(
      issues.filter((entry) => entry.criticality === 'critical').length,
      0
    );
  });

  it('enforces requested native continuity checks', async () => {
    const signer = createTestSigner();
    const identity: LukuDeviceIdentity = {
      device_id: 'LUK-CONT',
      public_key: signer.publicKeyBase64,
      vendor: 'LUKUID'
    };

    const envOneSignature = signCanonical(signer, 'env-1');
    const archive = await LukuFile.exportWithIdentity(
      [
        {
          type: 'environment',
          alg: 'ML-DSA-65',
          signature: envOneSignature,
          previous_signature: 'genesis_fake',
          canonical_string: 'env-1',
          payload: { ctr: 1, timestamp_utc: 1000, genesis_hash: 'genesis_fake' }
        },
        {
          type: 'environment',
          alg: 'ML-DSA-65',
          signature: signCanonical(signer, 'env-2'),
          previous_signature: link(envOneSignature),
          canonical_string: 'env-2',
          payload: { ctr: 2, timestamp_utc: 2000, genesis_hash: 'genesis_fake' }
        }
      ],
      identity,
      {},
      exporterSigner(),
      {
        policy: { name: 'environment', native_continuity_gap_seconds: 600 }
      }
    );

    const issues = await archive.verify({
      ...testOptions(),
      require_continuity: true
    });
    assert.equal(hasIssue(issues, 'CONTINUITY_GAP_EXCEEDED'), true);
  });

  it('rejects untrusted external identity endorsements', async () => {
    const fixture = JSON.parse(await readFile(resolveExternalIdentityFixture(), 'utf8')) as {
      attachment_utf8: string;
      cert_chain_der: string[];
      checksum: string;
      endorser_id: string;
      root_fingerprint: string;
      signature: string;
    };
    const signer = createTestSigner();
    const identity: LukuDeviceIdentity = {
      device_id: 'LUK-EXT',
      public_key: signer.publicKeyBase64,
      vendor: 'LUKUID'
    };

    const archive = await LukuFile.exportWithIdentity(
      [{
        type: 'attachment',
        alg: 'ML-DSA-65',
        id: 'ATT-EXT-1',
        signature: signCanonical(signer, 'attachment-ext'),
        previous_signature: '',
        canonical_string: 'attachment-ext',
        checksum: fixture.checksum,
        external_identity: {
          endorser_id: fixture.endorser_id,
          root_fingerprint: fixture.root_fingerprint,
          cert_chain_der: fixture.cert_chain_der,
          signature: fixture.signature
        }
      }],
      identity,
      {
        [fixture.checksum]: new TextEncoder().encode(fixture.attachment_utf8)
      },
      exporterSigner()
    );

    const trusted = await archive.verify({
      ...testOptions(),
      trustedExternalFingerprints: [fixture.root_fingerprint]
    });
    assert.equal(hasIssue(trusted, 'EXTERNAL_IDENTITY_VERIFICATION_FAILED'), false);

    const untrusted = await archive.verify({
      ...testOptions(),
      trustedExternalFingerprints: []
    });
    assert.equal(hasIssue(untrusted, 'EXTERNAL_IDENTITY_VERIFICATION_FAILED'), true);
  });

  it('detects record deletion', async () => {
    const { luku } = await createValidExport('LUK-DEL');
    luku.blocks[0].batch.splice(1, 1);
    const issues = await luku.verify(testOptions());
    assert.ok(hasIssue(issues, 'RECORD_CHAIN_BROKEN'));
  });

  it('detects record injection', async () => {
    const { luku } = await createValidExport('LUK-INJ');
    luku.blocks[0].batch.splice(1, 0, {
      type: 'scan',
      alg: 'ML-DSA-65',
      signature: 'fake_sig',
      previous_signature: 'doesnt_matter',
      payload: { ctr: 2, timestamp_utc: 1002 }
    });
    const issues = await luku.verify(testOptions());
    assert.ok(hasIssue(issues, 'RECORD_CHAIN_BROKEN', 'RECORD_SIGNATURE_INVALID'));
  });

  it('detects time regression', async () => {
    const { luku } = await createValidExport('LUK-TIME');
    const payload = luku.blocks[0].batch[1].payload as JsonObject;
    payload.timestamp_utc = 999;
    const issues = await luku.verify(testOptions());
    assert.ok(hasIssue(issues, 'TIME_REGRESSION'));
  });

  it('detects counter regression', async () => {
    const { luku } = await createValidExport('LUK-CTR');
    const payload = luku.blocks[0].batch[1].payload as JsonObject;
    payload.ctr = 1;
    const issues = await luku.verify(testOptions());
    assert.ok(hasIssue(issues, 'COUNTER_REGRESSION'));
  });

  it('detects export tampering', async () => {
    const { luku } = await createValidExport('LUK-EXP');
    luku.blocks[0].block_id = 999;
    const tampered = await LukuFile.openBytes(await luku.saveToBytes());
    const issues = await tampered.verify(testOptions());
    assert.ok(hasIssue(issues, 'BLOCKS_HASH_MISMATCH'));
  });

  it('detects attachment corruption', async () => {
    const { luku } = await createValidExport('LUK-ATT');
    const checksum = await luku.addAttachmentAsync(new TextEncoder().encode('valid_data'));
    luku.blocks[0].batch.push({
      type: 'attachment',
      alg: 'ML-DSA-65',
      checksum,
      payload: { ctr: 3 }
    });
    luku.attachments.set(checksum, new TextEncoder().encode('tampered_data'));
    const issues = await luku.verify(testOptions());
    assert.ok(hasIssue(issues, 'ATTACHMENT_CORRUPT'));
  });

  it('keeps attested attachments out of the native chain', async () => {
    const signer = createTestSigner();
    const deviceId = 'LUK-ATTACH';
    const attachmentBytes = new TextEncoder().encode('attestation file content');
    const attachmentHash = await crypto.subtle.digest('SHA-256', attachmentBytes);
    const checksum = Buffer.from(new Uint8Array(attachmentHash)).toString('hex');

    const scanPayload = { ctr: 1, timestamp_utc: 1000, profile: 'animal', protocol: 'FDX-B', scan_version: 'v1.0', tag_id: '982000000000001', temperature_c: 38.5, genesis_hash: 'genesis_fake' };
    const scanCanonical = `${deviceId}:${signer.publicKeyBase64}:scan:SCAN-ATTEST-1:1:1000::animal:::FDX-B:v1.0:982000000000001:38.50::genesis_fake:::`;
    const scanSig = signCanonical(signer, scanCanonical);

    const attCanonical = `${link(scanSig)}:${deviceId}:${signer.publicKeyBase64}:attachment:ATT-ATTEST-1:SCAN-ATTEST-1:1001:${checksum}::text/plain:Desktop Note::::`;
    const attSig = signCanonical(signer, attCanonical);

    const envPayload = { ctr: 2, timestamp_utc: 1002, battery_percent: 100, vbus_present: true, lux: 0, temp_c: 20.0, humidity_pct: 40.0, pressure_hpa: 1000.0, voc_raw: 0, voc_index: 0, tamper: false, accel_g_x: 0, accel_g_y: 0, accel_g_z: 1.0 };
    const envCanonical = `${deviceId}:${signer.publicKeyBase64}:environment:ENV-ATTEST-1:2:1002::0.00:0.00:1.00:100:::::::::40.00::0.00:::::::::::::1000.00:false:20.00:true:0:0:${link(scanSig)}:::`;
    const envSig = signCanonical(signer, envCanonical);

    const block = await LukuFile.buildBlockFromRecords(
      0,
      1003,
      null,
      { device_id: deviceId, public_key: signer.publicKeyBase64, vendor: 'LUKUID' },
      [
        {
          type: 'scan',
          alg: 'ML-DSA-65',
          id: 'SCAN-ATTEST-1',
          device_id: deviceId,
          public_key: signer.publicKeyBase64,
          signature: scanSig,
          previous_signature: 'genesis_fake',
          canonical_string: scanCanonical,
          payload: scanPayload
        },
        {
          type: 'attachment',
          alg: 'ML-DSA-65',
          id: 'ATT-ATTEST-1',
          parent_record_id: 'SCAN-ATTEST-1',
          device_id: deviceId,
          public_key: signer.publicKeyBase64,
          signature: attSig,
          parent_signature: link(scanSig),
          canonical_string: attCanonical,
          timestamp_utc: 1001,
          checksum,
          mime: 'text/plain',
          title: 'Desktop Note'
        },
        {
          type: 'environment',
          alg: 'ML-DSA-65',
          id: 'ENV-ATTEST-1',
          device_id: deviceId,
          public_key: signer.publicKeyBase64,
          signature: envSig,
          previous_signature: link(scanSig),
          canonical_string: envCanonical,
          payload: envPayload
        }
      ],
      undefined
    );

    const exported = await LukuFile.exportBlocksWithManifest(
      [block],
      { [checksum]: attachmentBytes },
      'Attested attachment export',
      {},
      exporterSigner()
    );
    const reopened = await LukuFile.openBytes(await exported.saveToBytes());
    const issues = await reopened.verify(testOptions());
    assert.equal(
      issues.filter((entry) => entry.criticality === 'critical').length,
      0
    );
    assert.equal(hasIssue(issues, 'RECORD_CHAIN_BROKEN'), false);
  });

  it('keeps attested custody records out of the native chain', async () => {
    const signer = createTestSigner();
    const deviceId = 'LUK-CUSTODY';

    const scanPayload = { ctr: 1, timestamp_utc: 1000, profile: 'animal', protocol: 'FDX-B', scan_version: 'v1.0', tag_id: '982000000000001', temperature_c: 38.5, genesis_hash: 'genesis_fake' };
    const scanCanonical = `${deviceId}:${signer.publicKeyBase64}:scan:SCAN-CUSTODY-1:1:1000::animal:::FDX-B:v1.0:982000000000001:38.50::genesis_fake:::`;
    const scanSig = signCanonical(signer, scanCanonical);

    const custodyCanonical = `${link(scanSig)}:${deviceId}:${signer.publicKeyBase64}:custody:CUSTODY-1:SCAN-CUSTODY-1:1001:shipment-123:handoff:received::::`;
    const custodySig = signCanonical(signer, custodyCanonical);

    const envPayload = { ctr: 2, timestamp_utc: 1002, battery_percent: 100, vbus_present: true, lux: 0, temp_c: 20.0, humidity_pct: 40.0, pressure_hpa: 1000.0, voc_raw: 0, voc_index: 0, tamper: false, accel_g_x: 0, accel_g_y: 0, accel_g_z: 1.0 };
    const envCanonical = `${deviceId}:${signer.publicKeyBase64}:environment:ENV-CUSTODY-1:2:1002::0.00:0.00:1.00:100:::::::::40.00::0.00:::::::::::::1000.00:false:20.00:true:0:0:${link(scanSig)}:::`;
    const envSig = signCanonical(signer, envCanonical);

    const block = await LukuFile.buildBlockFromRecords(
      0,
      1003,
      null,
      { device_id: deviceId, public_key: signer.publicKeyBase64, vendor: 'LUKUID' },
      [
        {
          type: 'scan',
          alg: 'ML-DSA-65',
          id: 'SCAN-CUSTODY-1',
          device_id: deviceId,
          public_key: signer.publicKeyBase64,
          signature: scanSig,
          previous_signature: 'genesis_fake',
          canonical_string: scanCanonical,
          payload: scanPayload
        },
        {
          type: 'custody',
          alg: 'ML-DSA-65',
          id: 'CUSTODY-1',
          parent_record_id: 'SCAN-CUSTODY-1',
          device_id: deviceId,
          public_key: signer.publicKeyBase64,
          signature: custodySig,
          parent_signature: link(scanSig),
          canonical_string: custodyCanonical,
          timestamp_utc: 1001,
          payload: { event: 'handoff', status: 'received', context_ref: 'shipment-123' }
        },
        {
          type: 'environment',
          alg: 'ML-DSA-65',
          id: 'ENV-CUSTODY-1',
          device_id: deviceId,
          public_key: signer.publicKeyBase64,
          signature: envSig,
          previous_signature: link(scanSig),
          canonical_string: envCanonical,
          payload: envPayload
        }
      ],
      undefined
    );

    const exported = await LukuFile.exportBlocksWithManifest([block], {}, 'Attested custody export', {}, exporterSigner());
    const reopened = await LukuFile.openBytes(await exported.saveToBytes());
    const issues = await reopened.verify(testOptions());
    assert.equal(
      issues.filter((entry) => entry.criticality === 'critical').length,
      0
    );
    assert.equal(hasIssue(issues, 'RECORD_CHAIN_BROKEN'), false);
  });

  it('fails strict attestation when the chain is fake', async () => {
    const { luku } = await createValidExport('LUK-STRICT');
    luku.blocks[0].attestation_dac_der = Buffer.from('fake_der_data').toString('base64');
    const issues = await luku.verify({
      ...testOptions(),
      allowUntrustedRoots: false
    });
    assert.ok(hasIssue(issues, 'ATTESTATION_FAILED', 'ATTESTATION_CHAIN_MISSING'));
  });

  it('rejects structurally invalid archives', async () => {
    await assert.rejects(() => LukuFile.openBytes(new TextEncoder().encode('just random garbage bytes')));

    const wrongMime = zipSync({
      mimetype: [new TextEncoder().encode('application/pdf'), { level: 0 as const }]
    });
    await assert.rejects(async () => {
      await LukuFile.openBytes(wrongMime);
    }, /Invalid mimetype/);

    const missingManifest = zipSync({
      mimetype: [new TextEncoder().encode(LUKU_MIMETYPE), { level: 0 as const }]
    });
    await assert.rejects(async () => {
      await LukuFile.openBytes(missingManifest);
    }, /manifest\.json missing/);
  });

  it('rejects the committed legacy Ed25519 sample archives with RECORD_ALG_UNSUPPORTED', async () => {
    for (const name of ['first-passable-verification-sample.luku', 'signature-mismatch.luku', 'invalid-chain.luku']) {
      const archive = await LukuFile.openBytes(new Uint8Array(await readFile(path.join(currentSamplesDir, name))));
      const issues = await archive.verify({ ...currentSampleOptions(), allowUntrustedRoots: false });
      assert.ok(hasIssue(issues, 'RECORD_ALG_UNSUPPORTED'), name);
      assert.ok(issues.some((entry) => entry.criticality === 'critical'), name);
    }
  });

  it('mutates a PKI-bound ML-DSA-65 archive in memory', async () => {
    const { bytes, options } = await pkiBoundArchive('lukuid-test');
    const original = await LukuFile.openBytes(bytes);
    assert.equal((await original.verify(options)).filter((entry) => entry.criticality === 'critical').length, 0);

    const invalidSignature = await LukuFile.openBytes(bytes);
    invalidSignature.blocks[0].batch[0].signature = 'not_base64_data!!!';
    assert.ok(hasIssue(await invalidSignature.verify(options), 'RECORD_SIGNATURE_INVALID', 'ATTESTATION_FAILED'));

    const mutatedCanonical = await LukuFile.openBytes(bytes);
    mutatedCanonical.blocks[0].batch[0].canonical_string = `${mutatedCanonical.blocks[0].batch[0].canonical_string as string}X`;
    assert.ok(hasIssue(await mutatedCanonical.verify(options), 'RECORD_CANONICAL_MISMATCH', 'RECORD_SIGNATURE_INVALID'));

    const brokenChain = await LukuFile.openBytes(bytes);
    brokenChain.blocks[0].batch[1].previous_signature = 'broken_link';
    assert.ok(hasIssue(await brokenChain.verify(options), 'RECORD_CHAIN_BROKEN'));

    const floatingAnchor = await LukuFile.openBytes(bytes);
    floatingAnchor.blocks[1].batch[0].previous_signature = 'floating_anchor_test';
    assert.equal(hasIssue(await floatingAnchor.verify(options), 'RECORD_CHAIN_BROKEN'), false);

    const regressedCounter = await LukuFile.openBytes(bytes);
    const payload = regressedCounter.blocks[0].batch[1].payload as JsonObject;
    payload.ctr = 0;
    assert.ok(hasIssue(await regressedCounter.verify(options), 'COUNTER_REGRESSION'));
  });

  it('enforces the trust profile of a PKI-bound archive', async () => {
    const { bytes, options } = await pkiBoundArchive('lukuid-test');
    const archive = await LukuFile.openBytes(bytes);
    // A test-PKI archive passes its own profile and is rejected by dev and prod.
    const profileMismatch = async (trustProfile: string) =>
      (await archive.verify({ ...options, trustProfile })).some(
        (entry) =>
          entry.code === 'ATTESTATION_FAILED'
          && entry.message.includes('Certificate chain does not match the requested trust profile')
      );
    assert.equal(await profileMismatch('test'), false);
    assert.equal(await profileMismatch('dev'), true);
    assert.equal(await profileMismatch('prod'), true);
  });

  it.skip('valid fixture files', async () => {});
});
