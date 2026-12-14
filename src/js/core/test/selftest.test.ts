// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { LukuFile, SIGNATURE_ALGORITHMS } from '../src/index.js';
import { webcrypto } from 'node:crypto';

// Setup WebCrypto for Node environment if needed
if (!globalThis.crypto) {
  (globalThis as any).crypto = webcrypto;
}

describe('SDK Self-Test', () => {
  it('runs cryptographic self-tests and returns results', async () => {
    const results = await LukuFile.selfTest();
    // Per registry algorithm: KEYGEN/SIGN known answers, VERIFY, two REJECTs; then SHA-256.
    // These are the only algorithms LukuID evidence uses (no Ed25519/P-256 in the verifier).
    assert.strictEqual(results.length, SIGNATURE_ALGORITHMS.length * 5 + 1);
    assert.deepStrictEqual([...new Set(results.map((r) => r.alg))], [...SIGNATURE_ALGORITHMS.map((alg) => alg.name), 'SHA-256']);
    
    for (const result of results) {
      console.log(`${result.alg} ${result.operation}\t${result.passed ? 'PASS' : 'FAIL'}\t${result.id}`);
      assert.strictEqual(result.passed, true, `Self-test failed for ${result.alg} ${result.operation}`);
    }
  });
});
