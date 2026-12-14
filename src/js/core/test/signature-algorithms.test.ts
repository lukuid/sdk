// SPDX-License-Identifier: Apache-2.0
// dotluku "Signature Algorithms": the registry matches the shared samples/algorithms files, every
// shared vector behaves as expected, and one archive can carry several algorithms (devices,
// exporter key, seals, certificate levels), each checked with its own declared algorithm.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';
import { strFromU8, unzipSync, zipSync } from 'fflate';
import {
  DEFAULT_SIGNATURE_ALG,
  LukuFile,
  SELF_TEST_KNOWN_ANSWERS,
  SIGNATURE_ALGORITHMS,
  decodePublicKey,
  decodeSignature,
  signatureAlgorithm,
  signatureAlgorithmByOid,
  verifySignature,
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
  type TestAlg,
  type TestDevice,
  type TestPki
} from './helpers/mldsa-pki.js';

function algorithmsDir(): string {
  let current = path.dirname(fileURLToPath(import.meta.url));
  for (;;) {
    const candidate = path.join(current, 'samples', 'algorithms');
    if (existsSync(path.join(candidate, 'registry.json'))) return candidate;
    const parent = path.dirname(current);
    if (parent === current) throw new Error('samples/algorithms not found');
    current = parent;
  }
}

const dir = algorithmsDir();
const registry = JSON.parse(readFileSync(path.join(dir, 'registry.json'), 'utf8'));
const vectors = JSON.parse(readFileSync(path.join(dir, 'vectors.json'), 'utf8'));
const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

describe('Signature algorithm registry', () => {
  it('matches samples/algorithms/registry.json exactly', () => {
    assert.equal(DEFAULT_SIGNATURE_ALG, registry.default);
    assert.deepEqual(
      SIGNATURE_ALGORITHMS.map((alg) => ({ name: alg.name, oid: alg.oid, public_key_bytes: alg.publicKeyBytes, signature_bytes: alg.signatureBytes })),
      registry.algorithms.map((alg: JsonObject) => ({ name: alg.name, oid: alg.oid, public_key_bytes: alg.public_key_bytes, signature_bytes: alg.signature_bytes }))
    );
    for (const alg of SIGNATURE_ALGORITHMS) {
      assert.equal(signatureAlgorithm(alg.name), alg);
      assert.equal(signatureAlgorithmByOid(alg.oid), alg);
    }
  });

  for (const vector of vectors.vectors as JsonObject[]) {
    it(`vector: ${String(vector.name)} -> ${String(vector.expect)}`, () => {
      const alg = signatureAlgorithm(vector.alg);
      const key = String(vector.public_key);
      const signature = String(vector.signature);
      const message = String(vector.message);
      switch (vector.expect) {
        case 'valid':
          assert.ok(alg);
          assert.equal(verifySignature(alg, key, signature, message), true);
          if (typeof vector.seed_hex === 'string') {
            const pair = alg.generate(Uint8Array.from(Buffer.from(vector.seed_hex, 'hex')));
            assert.equal(Buffer.from(pair.publicKey).toString('base64'), key);
          }
          break;
        case 'invalid':
          assert.ok(alg && decodePublicKey(alg, key) && decodeSignature(alg, signature));
          assert.equal(verifySignature(alg, key, signature, message), false);
          break;
        case 'malformed':
          assert.ok(alg);
          assert.ok(!decodePublicKey(alg, key) || !decodeSignature(alg, signature));
          assert.equal(verifySignature(alg, key, signature, message), false);
          break;
        case 'unsupported':
          assert.equal(alg, null);
          assert.equal(verifySignature(String(vector.alg), key, signature, message), false);
          break;
        default:
          assert.fail(`unknown expectation ${String(vector.expect)}`);
      }
    });
  }

  it('self-test known answers match samples/algorithms/vectors.json for every algorithm', () => {
    const shared = Object.fromEntries((vectors.known_answers as JsonObject[]).map((entry) => [entry.alg, {
      publicKey: entry.public_key_sha256,
      secretKey: entry.secret_key_sha256,
      signature: entry.deterministic_signature_sha256
    }]));
    assert.deepEqual(SELF_TEST_KNOWN_ANSWERS, shared);
    for (const alg of SIGNATURE_ALGORITHMS) {
      const known = SELF_TEST_KNOWN_ANSWERS[alg.name];
      assert.ok(known, `${alg.name} needs a known answer`);
      const pair = alg.generate(Uint8Array.from({ length: 32 }, (_, index) => index));
      assert.equal(sha256(pair.publicKey), known.publicKey);
      assert.equal(sha256(alg.signDeterministic(pair.secretKey, new TextEncoder().encode(`LUKUID-KAT-${alg.name}`))), known.signature);
    }
  });
});

// --- mixed-algorithm archives ------------------------------------------------------------

// Root ML-DSA-65 -> intermediate ML-DSA-87 -> authorities ML-DSA-65: a chain that mixes levels.
const pki: TestPki = createTestPki('lukuid-dev', { root: 'ML-DSA-65', intermediate: 'ML-DSA-87', authorities: 'ML-DSA-65' });
const options = (extra: Partial<LukuVerifyOptions> = {}): LukuVerifyOptions => ({
  allowUntrustedRoots: false,
  skipCertificateTemporalChecks: true,
  trustProfile: 'dev',
  testOnlyTrustedRootsPem: pki.roots,
  ...extra
});
const critical = (issues: VerificationIssue[]): string[] => issues.filter((i) => i.criticality === 'critical').map((i) => i.code);

function scans(device: TestDevice, base: number): JsonObject[] {
  const records: JsonObject[] = [];
  let previous = genesisLink(device.key.publicKeyBase64);
  for (let i = 1; i <= 2; i += 1) {
    const record = signRecord({
      type: 'scan',
      id: `S${base + i}`,
      previous_signature: previous,
      identity: { ...device.identity },
      payload: {
        ctr: i, timestamp_utc: 1000 + i, uptime_us: 1, profile: 'animal', nonce: '', firmware: 'v1.0.0',
        protocol: 'FDX-B', scan_version: '1.0.0', tag_id: `98200000000000${base + i}`, temperature_c: 38.5
      }
    }, device);
    records.push(record);
    previous = link(String(record.signature));
  }
  return records;
}

async function mixedArchive(exporterAlg: TestAlg, devices: TestDevice[]): Promise<LukuFile> {
  const blocks = [];
  let previous: string | null = null;
  for (const [index, device] of devices.entries()) {
    const block = await LukuFile.buildBlockFromRecords(index, 1010 + index, previous,
      { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor }, scans(device, index * 10), device.commonCerts);
    previous = String(block.block_hash);
    blocks.push(block);
  }
  const exported = await LukuFile.exportBlocksWithManifest(blocks, {}, 'mixed algorithms', {}, exporterSigner(exporterAlg));
  return LukuFile.openBytes(await exported.saveToBytes());
}

async function rezip(luku: LukuFile, edit: (entries: Record<string, Uint8Array>) => void): Promise<VerificationIssue[]> {
  const entries = unzipSync(await luku.saveToBytes());
  edit(entries);
  return (await LukuFile.openBytes(zipSync(entries))).verify(options());
}

describe('Mixed signature algorithms in one archive', () => {
  const device65 = createTestDevice(pki, { alg: 'ML-DSA-65' });
  const device87 = createTestDevice(pki, { alg: 'ML-DSA-87' });

  it('verifies an ML-DSA-87 exporter with an ML-DSA-65 block and an ML-DSA-87 block', async () => {
    const luku = await mixedArchive('ML-DSA-87', [device65, device87]);
    assert.deepEqual(critical(await luku.verify(options())), []);
    assert.equal(luku.manifest.exporter_alg, 'ML-DSA-87');
    assert.equal(Buffer.from(String(luku.manifest.exporter_public_key), 'base64').length, 2592);
    assert.deepEqual(luku.blocks.map((block) => block.batch[0].alg), ['ML-DSA-65', 'ML-DSA-87']);
  });

  it('verifies self seals of different algorithms side by side, and rejects an unknown seal alg', async () => {
    const luku = await mixedArchive('ML-DSA-65', [device65]);
    const sealsWith = (algs: string[]) => (entries: Record<string, Uint8Array>): void => {
      const manifestHash = createHash('sha256').update(entries['manifest.json']).digest('hex');
      const createdAtUtc = 1_800_000_000;
      const payload = new TextEncoder().encode(`LUKUID-ARCHIVE-SEAL-V1\nmanifest_hash_alg=SHA-256\nmanifest_hash=${manifestHash}\ncreated_at_utc=${createdAtUtc}`);
      const seals = algs.map((name) => {
        const alg = signatureAlgorithm(name) ?? signatureAlgorithm('ML-DSA-65')!;
        const pair = alg.generate();
        return {
          type: 'self', alg: name, created_at_utc: createdAtUtc,
          public_key: Buffer.from(pair.publicKey).toString('base64'),
          signature: Buffer.from(alg.sign(pair.secretKey, payload)).toString('base64')
        };
      });
      entries['seals.json'] = new TextEncoder().encode(JSON.stringify({ version: 1, manifest_hash: { alg: 'SHA-256', value: manifestHash }, seals }));
    };
    assert.deepEqual(critical(await rezip(luku, sealsWith(['ML-DSA-65', 'ML-DSA-87']))), []);
    assert.deepEqual(critical(await rezip(luku, sealsWith(['ML-DSA-87']))), []);
    assert.ok(critical(await rezip(luku, sealsWith(['ML-DSA-87', 'ML-DSA-44']))).includes('ARCHIVE_SELF_SEAL_INVALID'));
  });

  it('rejects a record whose declared alg differs from its DAC key algorithm', async () => {
    const luku = await mixedArchive('ML-DSA-65', [device87]);
    const issues = await rezip(luku, (entries) => {
      const lines = strFromU8(entries['blocks.jsonl']).trim().split('\n').map((line) => JSON.parse(line));
      lines[0].batch[0].alg = 'ML-DSA-65';
      entries['blocks.jsonl'] = new TextEncoder().encode(`${lines.map((line) => JSON.stringify(line)).join('\n')}\n`);
    });
    assert.ok(critical(issues).includes('RECORD_ALG_UNSUPPORTED'));
  });

  it('rejects exporter_public_key without exporter_alg', async () => {
    const luku = await mixedArchive('ML-DSA-87', [device65]);
    const manifest = { ...luku.manifest } as JsonObject;
    delete manifest.exporter_alg;
    const issues = await rezip(luku, (entries) => {
      entries['manifest.json'] = new TextEncoder().encode(JSON.stringify(manifest, null, 2));
    });
    assert.ok(critical(issues).includes('RECORD_ALG_UNSUPPORTED'));
  });

  it('rejects an exporter_alg outside the registry', async () => {
    const luku = await mixedArchive('ML-DSA-65', [device65]);
    const manifest = { ...luku.manifest, exporter_alg: 'ML-DSA-44' } as JsonObject;
    const issues = await rezip(luku, (entries) => {
      entries['manifest.json'] = new TextEncoder().encode(JSON.stringify(manifest, null, 2));
    });
    assert.ok(critical(issues).includes('RECORD_ALG_UNSUPPORTED'));
  });

  it('rejects a record declaring ML-DSA-87 for an ML-DSA-65 device key', async () => {
    const luku = await mixedArchive('ML-DSA-65', [device65]);
    const issues = await rezip(luku, (entries) => {
      const lines = strFromU8(entries['blocks.jsonl']).trim().split('\n').map((line) => JSON.parse(line));
      lines[0].batch[0].alg = 'ML-DSA-87';
      entries['blocks.jsonl'] = new TextEncoder().encode(`${lines.map((line) => JSON.stringify(line)).join('\n')}\n`);
    });
    assert.ok(critical(issues).includes('RECORD_ALG_UNSUPPORTED'));
  });
});

describe('Shared mixed-algorithm sample (samples/dotluku/mixed-alg)', () => {
  const sampleDir = path.join(path.dirname(dir), 'dotluku', 'mixed-alg');
  const expected = JSON.parse(readFileSync(path.join(sampleDir, 'expected.json'), 'utf8'));
  const sampleOptions = (roots: string[] | undefined): LukuVerifyOptions => ({
    trustProfile: expected.trust_profile,
    testOnlyTrustedRootsPem: roots
  });
  const root = readFileSync(path.join(sampleDir, expected.trusted_root), 'utf8');

  it('verifies mixed-algorithms.luku as expected.json says', async () => {
    const luku = await LukuFile.openBytes(new Uint8Array(readFileSync(path.join(sampleDir, 'mixed-algorithms.luku'))));
    const want = expected['mixed-algorithms.luku'];
    assert.deepEqual(critical(await luku.verify(sampleOptions([root]))), want.critical_codes);
    assert.equal(luku.manifest.exporter_alg, want.exporter_alg);
    assert.deepEqual(luku.blocks.map((block) => ({
      device_id: block.device.device_id,
      alg: block.batch[0].alg,
      public_key_bytes: Buffer.from(String(block.device.public_key), 'base64').length,
      records: block.batch.length
    })), want.blocks);
  });

  it('fails without trusting the sample root', async () => {
    const luku = await LukuFile.openBytes(new Uint8Array(readFileSync(path.join(sampleDir, 'mixed-algorithms.luku'))));
    assert.ok(critical(await luku.verify(sampleOptions(undefined))).includes('ATTESTATION_FAILED'));
  });

  it('rejects mixed-algorithms-wrong-alg.luku', async () => {
    const luku = await LukuFile.openBytes(new Uint8Array(readFileSync(path.join(sampleDir, 'mixed-algorithms-wrong-alg.luku'))));
    const codes = critical(await luku.verify(sampleOptions([root])));
    for (const code of expected['mixed-algorithms-wrong-alg.luku'].critical_codes_include) assert.ok(codes.includes(code), code);
  });
});

describe('Real hardware evidence with an ML-DSA-87 exporter (samples/dotluku/mixed-alg)', () => {
  const sampleDir = path.join(path.dirname(dir), 'dotluku', 'mixed-alg');
  const want = JSON.parse(readFileSync(path.join(sampleDir, 'expected.json'), 'utf8'))['animalreader-hardware-mldsa87-exporter.luku'];
  const open = async (): Promise<LukuFile> => LukuFile.openBytes(new Uint8Array(readFileSync(path.join(sampleDir, 'animalreader-hardware-mldsa87-exporter.luku'))));

  it('verifies under the test profile with only the pinned LukuID root', async () => {
    const luku = await open();
    assert.deepEqual(critical(await luku.verify({ trustProfile: want.trust_profile })), want.critical_codes);
    assert.equal(luku.manifest.exporter_alg, want.exporter_alg);
    assert.equal(luku.blocks[0].device.device_id, want.device_id);
    assert.deepEqual(luku.blocks[0].batch.map((record) => record.type), want.record_types);
    assert.ok(luku.blocks[0].batch.every((record) => record.alg === want.record_alg));
  });

  it('fails under the prod profile', async () => {
    assert.ok(critical(await (await open()).verify({ trustProfile: 'prod' })).includes('ATTESTATION_FAILED'));
  });
});
