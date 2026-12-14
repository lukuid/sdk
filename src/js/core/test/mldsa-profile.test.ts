// SPDX-License-Identifier: Apache-2.0
// dotluku "Signature Algorithm Profile (ML-DSA-65)": records, envelopes, chains and manifest.sig
// are ML-DSA-65 only; links are Signature Digest Links; genesis is detected by equality; the
// Identity Binding Suffix replaces detached DAC/heartbeat signatures.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import { strFromU8, unzipSync, zipSync } from 'fflate';
import {
  LukuFile,
  verifyExternalIdentity,
  verifyPayloadSignatureWithSpki,
  type JsonObject,
  type LukuVerifyOptions,
  type VerificationIssue
} from '../src/index.js';
import {
  createTestDevice,
  createTestPki,
  exporterSigner,
  genesisLink,
  issueCert,
  issueDac,
  link,
  markerExtension,
  mldsaKey,
  mldsaSpki,
  signRecord,
  signText,
  type TestDevice,
  type TestPki
} from './helpers/mldsa-pki.js';

const pki: TestPki = createTestPki('lukuid-dev');
const options = (extra: Partial<LukuVerifyOptions> = {}): LukuVerifyOptions => ({
  allowUntrustedRoots: false,
  skipCertificateTemporalChecks: true,
  trustProfile: 'dev',
  testOnlyTrustedRootsPem: pki.roots,
  ...extra
});
const critical = (issues: VerificationIssue[]): string[] => issues.filter((i) => i.criticality === 'critical').map((i) => i.code);

function scan(device: TestDevice, id: string, ctr: number, ts: number, previous: string): JsonObject {
  return signRecord({
    type: 'scan',
    id,
    previous_signature: previous,
    identity: { ...device.identity },
    payload: {
      ctr, timestamp_utc: ts, uptime_us: 1, profile: 'animal', nonce: '', firmware: 'v1.0.0',
      protocol: 'FDX-B', scan_version: '1.0.0', tag_id: `98200000000000${ctr}`, temperature_c: 38.5
    }
  }, device);
}

/** Three chained native records, the first a Genesis Record. */
function chain(device: TestDevice): JsonObject[] {
  const r1 = scan(device, 'S1', 1, 1000, genesisLink(device.key.publicKeyBase64));
  const r2 = scan(device, 'S2', 2, 1005, link(String(r1.signature)));
  const r3 = scan(device, 'S3', 3, 1010, link(String(r2.signature)));
  return [r1, r2, r3];
}

async function archive(device: TestDevice, records: JsonObject[]): Promise<LukuFile> {
  const block = await LukuFile.buildBlockFromRecords(0, 1010, null,
    { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor }, records, device.commonCerts);
  const exported = await LukuFile.exportBlocksWithManifest([block], {}, 'ML-DSA profile test', {}, exporterSigner());
  return LukuFile.openBytes(await exported.saveToBytes());
}

function envelope(device: TestDevice, record: JsonObject): JsonObject {
  return {
    ...record,
    device: { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor },
    ...device.certFields
  };
}

describe('ML-DSA-65 profile: archives', () => {
  it('verifies a fully DAC/SLAC-bound ML-DSA-65 archive under a test PKI', async () => {
    const device = createTestDevice(pki);
    const luku = await archive(device, chain(device));
    assert.deepEqual(critical(await luku.verify(options())), []);
    assert.equal(luku.manifest.exporter_alg, 'ML-DSA-65');
    assert.equal(Buffer.from(String(luku.manifest.exporter_public_key), 'base64').length, 1952);
  });

  it('rejects the test PKI under the production default (only the pinned root is trusted)', async () => {
    const device = createTestDevice(pki);
    const luku = await archive(device, chain(device));
    const codes = critical(await luku.verify(options({ testOnlyTrustedRootsPem: undefined })));
    assert.ok(codes.includes('ATTESTATION_FAILED'), codes.join(','));
    assert.ok(codes.includes('HEARTBEAT_VERIFICATION_FAILED'), codes.join(','));
  });

  it('breaks the chain when previous_signature is the raw signature instead of its digest link', async () => {
    const device = createTestDevice(pki);
    const [r1, r2] = chain(device);
    const wrong = scan(device, 'S2', 2, 1005, String(r1.signature)); // full signature, not SHA-256 link
    assert.ok(critical(await (await archive(device, [r1, r2])).verify(options())).length === 0);
    const codes = critical(await (await archive(device, [r1, wrong])).verify(options()));
    assert.ok(codes.includes('RECORD_CHAIN_BROKEN'), codes.join(','));
  });

  it('breaks the chain when a digest link points at a different record', async () => {
    const device = createTestDevice(pki);
    const [r1, , r3] = chain(device);
    const codes = critical(await (await archive(device, [r1, r3])).verify(options()));
    assert.deepEqual(codes, ['RECORD_CHAIN_BROKEN']);
  });

  it('detects genesis by equality: a 32-byte link that is not the key hash is a floating anchor', async () => {
    const device = createTestDevice(pki);
    const floating = scan(device, 'S9', 9, 1000, Buffer.alloc(32, 7).toString('base64'));
    const luku = await archive(device, [floating]);
    const issues = await luku.verify(options());
    assert.ok(!issues.some((i) => i.code === 'GENESIS_HASH_MISMATCH'), JSON.stringify(issues));
    assert.deepEqual(critical(issues), []);
  });

  it('checks genesis_hash on a Genesis Record and ignores it on a floating anchor', async () => {
    const device = createTestDevice(pki);
    const record = scan(device, 'S1', 1, 1000, genesisLink(device.key.publicKeyBase64));
    (record.payload as JsonObject).genesis_hash = Buffer.alloc(32, 1).toString('base64');
    signRecord(record, device);
    const codes = critical(await (await archive(device, [record])).verify(options()));
    assert.ok(codes.includes('GENESIS_HASH_MISMATCH'), codes.join(','));
  });

  it('a changed identity.dac_serial is a canonical mismatch and a DAC binding failure', async () => {
    const device = createTestDevice(pki);
    const luku = await archive(device, chain(device));
    (luku.blocks[0].batch[1].identity as JsonObject).dac_serial = '00ff';
    const codes = critical(await luku.verify(options()));
    assert.ok(codes.includes('RECORD_CANONICAL_MISMATCH'), codes.join(','));
    assert.ok(codes.includes('ATTESTATION_FAILED'), codes.join(','));
  });

  it('a re-signed record with a foreign slac_serial fails the SLAC binding', async () => {
    const device = createTestDevice(pki);
    const [r1] = chain(device);
    (r1.identity as JsonObject).slac_serial = 'abcdef';
    signRecord(r1, device);
    const codes = critical(await (await archive(device, [r1])).verify(options()));
    assert.deepEqual(codes, ['HEARTBEAT_VERIFICATION_FAILED']);
  });

  it('a DAC whose leaf key is not the record key fails attestation', async () => {
    const device = createTestDevice(pki);
    const other = mldsaKey();
    const foreignDac = issueDac(pki, other.publicKey);
    const records = chain(device).map((record) => {
      (record.identity as JsonObject).dac_serial = foreignDac.serialHex;
      return signRecord(record, device);
    });
    // Re-link after re-signing.
    records[1].previous_signature = link(String(records[0].signature));
    signRecord(records[1], device);
    records[2].previous_signature = link(String(records[1].signature));
    signRecord(records[2], device);
    const block = await LukuFile.buildBlockFromRecords(0, 1010, null,
      { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor }, records,
      { ...device.commonCerts, dac_der: foreignDac.base64 });
    const luku = await LukuFile.openBytes(await (await LukuFile.exportBlocksWithManifest([block], {}, 'x', {}, exporterSigner())).saveToBytes());
    const issues = await luku.verify(options());
    assert.deepEqual([...new Set(critical(issues))], ['ATTESTATION_FAILED']);
    assert.ok(issues.some((i) => /DAC leaf public key does not match/.test(i.message)));
  });

  it('rejects a chain containing a non-ML-DSA-65 certificate', async () => {
    const device = createTestDevice(pki);
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const ecDac = issueCert({
      subject: [['2.5.4.10', 'LUKUID'], ['2.5.4.3', 'EC DAC']],
      issuer: [['2.5.4.10', 'LukuID'], ['2.5.4.3', 'Test Manufacturer Authority']],
      publicKey: new Uint8Array(),
      issuerSecretKey: pki.manufacturer.secretKey,
      spki: new Uint8Array(ec.publicKey.export({ format: 'der', type: 'spki' }))
    });
    const records = chain(device).map((record) => record);
    const block = await LukuFile.buildBlockFromRecords(0, 1010, null,
      { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor }, records,
      { ...device.commonCerts, dac_der: ecDac.base64 });
    const luku = await LukuFile.openBytes(await (await LukuFile.exportBlocksWithManifest([block], {}, 'x', {}, exporterSigner())).saveToBytes());
    const codes = critical(await luku.verify(options()));
    assert.ok(codes.includes('RECORD_ALG_UNSUPPORTED'), codes.join(','));
    assert.ok(codes.includes('ATTESTATION_FAILED'), codes.join(','));
  });

  it('rejects a legacy Ed25519 record with RECORD_ALG_UNSUPPORTED and never verifies it', async () => {
    const device = createTestDevice(pki);
    const ed = generateKeyPairSync('ed25519');
    const edKey = (ed.publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(12).toString('base64');
    const canonical = `LEGACY:${edKey}:scan:L1:1:1000:1:animal::v1.0.0:FDX-B:1.0.0:982:38.50::x:::`;
    const legacy: JsonObject = {
      type: 'scan', id: 'L1', previous_signature: 'x', canonical_string: canonical,
      signature: nodeSign(null, Buffer.from(canonical), ed.privateKey).toString('base64'),
      payload: { ctr: 1, timestamp_utc: 1000, profile: 'animal' }
    };
    const block = await LukuFile.buildBlockFromRecords(0, 1000, null, { device_id: 'LEGACY', public_key: edKey, vendor: 'LUKUID' }, [legacy], device.commonCerts);
    const luku = await LukuFile.openBytes(await (await LukuFile.exportBlocksWithManifest([block], {}, 'x', {}, exporterSigner())).saveToBytes());
    const codes = critical(await luku.verify(options()));
    assert.ok(codes.includes('RECORD_ALG_UNSUPPORTED'), codes.join(','));
    assert.ok(!codes.includes('RECORD_SIGNATURE_INVALID'), codes.join(','));
  });

  it('rejects a record that still carries a detached dac_signature', async () => {
    const device = createTestDevice(pki);
    const [r1] = chain(device);
    (r1.identity as JsonObject).dac_signature = signText(device.key.secretKey, 'legacy detached payload');
    const codes = critical(await (await archive(device, [r1])).verify(options()));
    assert.deepEqual(codes, ['RECORD_ALG_UNSUPPORTED']);
  });

  it('rejects a record that declares another alg', async () => {
    const device = createTestDevice(pki);
    const [r1] = chain(device);
    r1.alg = 'ED25519';
    const codes = critical(await (await archive(device, [r1])).verify(options()));
    // dotluku 1.2.0: alg is inside the signed canonical string, so the relabel is also a mismatch.
    assert.deepEqual(codes, ['RECORD_ALG_UNSUPPORTED', 'RECORD_CANONICAL_MISMATCH']);
  });
});

describe('ML-DSA-65 profile: manifest.sig', () => {
  async function rezip(luku: LukuFile, edit: (entries: Record<string, Uint8Array>) => void): Promise<VerificationIssue[]> {
    const entries = unzipSync(await luku.saveToBytes());
    edit(entries);
    return (await LukuFile.openBytes(zipSync(entries))).verify(options());
  }

  it('rejects a tampered ML-DSA-65 manifest.sig', async () => {
    const device = createTestDevice(pki);
    const luku = await archive(device, chain(device));
    const issues = await rezip(luku, (entries) => {
      const signature = Buffer.from(strFromU8(entries['manifest.sig']), 'base64');
      signature[10] ^= 0x01;
      entries['manifest.sig'] = new TextEncoder().encode(signature.toString('base64'));
    });
    assert.ok(critical(issues).includes('MANIFEST_SIGNATURE_INVALID'));
  });

  it('rejects a manifest.sig from a different exporter key', async () => {
    const device = createTestDevice(pki);
    const luku = await archive(device, chain(device));
    const issues = await rezip(luku, (entries) => {
      entries['manifest.sig'] = new TextEncoder().encode(signText(exporterSigner().secretKey, entries['manifest.json']));
    });
    assert.ok(critical(issues).includes('MANIFEST_SIGNATURE_INVALID'));
  });

  it('rejects a non-ML-DSA exporter_alg or exporter key', async () => {
    const device = createTestDevice(pki);
    const luku = await archive(device, chain(device));
    luku.manifest.exporter_alg = 'ED25519';
    (luku as unknown as { manifestRaw: string }).manifestRaw = JSON.stringify(luku.manifest, null, 2);
    assert.ok(critical(await luku.verify(options())).includes('RECORD_ALG_UNSUPPORTED'));
    luku.manifest.exporter_alg = 'ML-DSA-65';
    luku.manifest.exporter_public_key = Buffer.alloc(32).toString('base64');
    (luku as unknown as { manifestRaw: string }).manifestRaw = JSON.stringify(luku.manifest, null, 2);
    assert.ok(critical(await luku.verify(options())).includes('RECORD_ALG_UNSUPPORTED'));
  });

  it('refuses to export with a non-ML-DSA-65 exporter key', async () => {
    const device = createTestDevice(pki);
    await assert.rejects(
      LukuFile.exportWithIdentity(chain(device), { device_id: device.deviceId, public_key: device.key.publicKeyBase64 }, {},
        { secretKey: new Uint8Array(32), publicKey: new Uint8Array(32) }),
      /ML-DSA-65 key pair/
    );
    const mismatched = { secretKey: exporterSigner().secretKey, publicKey: exporterSigner().publicKey };
    await assert.rejects(
      LukuFile.exportWithIdentity(chain(device), { device_id: device.deviceId, public_key: device.key.publicKeyBase64 }, {}, mismatched),
      /does not match its publicKey/
    );
  });
});

describe('ML-DSA-65 profile: envelopes', () => {
  it('verifies a bound envelope and rejects a foreign DAC leaf key', async () => {
    const device = createTestDevice(pki);
    const [r1] = chain(device);
    assert.deepEqual(critical(await LukuFile.verifyEnvelope(envelope(device, r1), options())), []);

    const other = createTestDevice(pki);
    const swapped: JsonObject = { ...envelope(device, r1), attestation_dac_der: other.dac.base64 };
    swapped.identity = { ...device.identity, dac_serial: other.dac.serialHex };
    signRecord(swapped, device);
    const codes = critical(await LukuFile.verifyEnvelope(swapped, options()));
    assert.deepEqual([...new Set(codes)], ['ATTESTATION_FAILED']);
  });

  it('rejects an envelope that carries attestation_dac_signature', async () => {
    const device = createTestDevice(pki);
    const [r1] = chain(device);
    const legacy = { ...envelope(device, r1), attestation_dac_signature: signText(device.key.secretKey, 'x') };
    assert.deepEqual(critical(await LukuFile.verifyEnvelope(legacy, options())), ['RECORD_ALG_UNSUPPORTED']);
  });

  it('reports a bound SLAC serial without its chain as HEARTBEAT_CHAIN_MISSING', async () => {
    const device = createTestDevice(pki);
    const [r1] = chain(device);
    const env = envelope(device, r1);
    delete env.heartbeat_slac_der;
    const issues = await LukuFile.verifyEnvelope(env, options());
    assert.ok(issues.some((i) => i.code === 'HEARTBEAT_CHAIN_MISSING' && i.criticality === 'warning'));
    assert.deepEqual(critical(issues), []);
  });

  it('rejects last_sync_utc after the record time', async () => {
    const device = createTestDevice(pki, { lastSyncUtc: 5000 });
    const [r1] = chain(device);
    assert.ok(critical(await LukuFile.verifyEnvelope(envelope(device, r1), options())).includes('LAST_SYNC_AFTER_RECORD'));
  });

  it('accepts a DAC serial with a leading 00 octet when bound exactly', async () => {
    const device = createTestDevice(pki);
    const dac = issueDac(pki, device.key.publicKey, device.vendor, { leadingZeroSerial: true });
    assert.ok(dac.serialHex.startsWith('00'));
    const [r1] = chain({ ...device, identity: { ...device.identity, dac_serial: dac.serialHex } });
    const env = { ...envelope(device, r1), attestation_dac_der: dac.base64 };
    assert.deepEqual(critical(await LukuFile.verifyEnvelope(env, options())), []);
  });
});

describe('ML-DSA-65 profile: authority and external identity signatures', () => {
  it('verifies authority payload signatures with ML-DSA-65 keys only', async () => {
    const authority = mldsaKey();
    const signature = signText(authority.secretKey, 'payload');
    assert.equal((await verifyPayloadSignatureWithSpki(mldsaSpki(authority.publicKey), signature, 'payload')).ok, true);
    assert.equal((await verifyPayloadSignatureWithSpki(mldsaSpki(authority.publicKey), signature, 'payload!')).ok, false);
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const ecSpki = new Uint8Array(ec.publicKey.export({ format: 'der', type: 'spki' }));
    const ecSignature = nodeSign('sha256', Buffer.from('payload'), ec.privateKey).toString('base64');
    assert.equal((await verifyPayloadSignatureWithSpki(ecSpki, ecSignature, 'payload')).ok, false);
  });

  it('verifies a Lukuroot external identity end to end in ML-DSA-65 and rejects a broken link', async () => {
    const endorser = mldsaKey();
    const leaf = issueCert({
      subject: [['2.5.4.10', 'Vet'], ['2.5.4.3', 'VET-1']],
      issuer: [['2.5.4.10', 'LukuID'], ['2.5.4.11', pki.ou], ['2.5.4.3', 'Test Intermediate']],
      publicKey: endorser.publicKey,
      issuerSecretKey: pki.intermediate.secretKey,
      extensions: [markerExtension('1.3.6.1.4.1.65432.1.4')]
    });
    const rootFingerprint = (await import('node:crypto')).createHash('sha256').update(pki.rootCert.der).digest('hex');
    const inputs = {
      endorserId: 'VET-1',
      rootFingerprint,
      certChainDer: [leaf.base64, Buffer.from(pki.intermediateCert.der).toString('base64'), pki.rootCert.base64],
      signature: signText(endorser.secretKey, 'checksum::VET-1'),
      expectedPayload: 'checksum::VET-1',
      trustedFingerprints: [],
      testOnlyTrustedRootsPem: pki.roots
    };
    assert.deepEqual(await verifyExternalIdentity(inputs), { ok: true });
    assert.equal((await verifyExternalIdentity({ ...inputs, testOnlyTrustedRootsPem: undefined })).ok, false);
    const foreignIntermediate = createTestPki('lukuid-dev').intermediateCert;
    const broken = { ...inputs, certChainDer: [leaf.base64, Buffer.from(foreignIntermediate.der).toString('base64'), pki.rootCert.base64] };
    assert.equal((await verifyExternalIdentity(broken)).ok, false);
  });
});
