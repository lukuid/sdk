// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { LukuFile, SEAL_SELF_TEST_KNOWN_ANSWERS, SIGNATURE_ALGORITHMS } from '../src/index.js';
import { webcrypto } from 'node:crypto';

// Setup WebCrypto for Node environment if needed
if (!globalThis.crypto) {
  (globalThis as any).crypto = webcrypto;
}

describe('SDK Self-Test', () => {
  it('runs cryptographic self-tests and returns results', async () => {
    const results = await LukuFile.selfTest();
    // Per registry algorithm (ML-DSA-65/87): 5 checks; per SLH-DSA seal algorithm: 5 checks;
    // ES384 seal algorithm: 3 checks; SHA-256: 1 check.
    const slhAlgs = Object.keys(SEAL_SELF_TEST_KNOWN_ANSWERS);
    assert.strictEqual(results.length, SIGNATURE_ALGORITHMS.length * 5 + slhAlgs.length * 5 + 3 + 1);
    assert.deepStrictEqual(
      [...new Set(results.map((r) => r.alg))],
      [...SIGNATURE_ALGORITHMS.map((alg) => alg.name), ...slhAlgs, 'ES384', 'SHA-256']
    );
    
    for (const result of results) {
      console.log(`${result.alg} ${result.operation}\t${result.passed ? 'PASS' : 'FAIL'}\t${result.id}`);
      assert.strictEqual(result.passed, true, `Self-test failed for ${result.alg} ${result.operation}`);
    }
  });
});
