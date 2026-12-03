// SPDX-License-Identifier: Apache-2.0
// Real ML-DSA-65 export from an Animal Reader provisioned against a throwaway local PKI.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { LukuFile } from '../src/index.js';

const dir = join(dirname(fileURLToPath(import.meta.url)), '../../../../samples/dotluku/local-mldsa');
const archive = new Uint8Array(readFileSync(join(dir, 'animalreader-scans-attest.luku')));
const rootPem = readFileSync(join(dir, 'local-test-root.crt.pem'), 'utf8');

describe('hardware ML-DSA-65 sample', () => {
  it('verifies against its own (explicitly trusted) local root', async () => {
    const issues = await LukuFile.verifyFile(archive, { trustProfile: 'test', requireContinuity: true, testOnlyTrustedRootsPem: [rootPem] });
    assert.deepEqual(issues.map((i) => i.code), []);
  });

  it('fails with the pinned roots only', async () => {
    const issues = await LukuFile.verifyFile(archive, { trustProfile: 'test' });
    assert.ok(issues.some((i) => i.code === 'ATTESTATION_FAILED'), JSON.stringify(issues.map((i) => i.code)));
  });
});
