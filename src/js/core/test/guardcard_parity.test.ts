// SPDX-License-Identifier: Apache-2.0
// Environment (GuardCard) envelope parity: the DAC/SLAC identity a record was made under is
// bound by the Identity Binding Suffix of its ML-DSA-65 signature, not by detached signatures.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { webcrypto } from 'node:crypto';
import {
  LukuFile,
  type JsonObject
} from '../src/index.js';
import { createTestDevice, createTestPki, environmentEnvelope } from './helpers/mldsa-pki.js';

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto as Crypto;
}

async function runWithBrowserCrypto<T>(fn: () => Promise<T>): Promise<T> {
  const originalProcess = (globalThis as { process?: unknown }).process;
  try {
    Object.defineProperty(globalThis, 'process', {
      value: undefined,
      configurable: true,
      writable: true
    });
    return await fn();
  } finally {
    Object.defineProperty(globalThis, 'process', {
      value: originalProcess,
      configurable: true,
      writable: true
    });
  }
}

const pki = createTestPki('lukuid-dev');
const verify = (envelope: JsonObject) => runWithBrowserCrypto(() => LukuFile.verifyEnvelope(envelope, {
  allowUntrustedRoots: false,
  skipCertificateTemporalChecks: true,
  trustProfile: 'dev',
  testOnlyTrustedRootsPem: pki.roots
}));

describe('LukuID Environment Envelope Parity', () => {
  it('fails when the record binds no DAC serial', async () => {
    const envelope = environmentEnvelope(createTestDevice(pki), (record) => { delete (record.identity as JsonObject).dac_serial; });
    const issues = await verify(envelope);
    assert.ok(
      issues.some((issue) => issue.code === 'ATTESTATION_FAILED' && issue.message.includes('dac_serial')),
      `Expected unbound dac_serial failure, got: ${JSON.stringify(issues)}`
    );
  });

  it('fails when a SLAC serial is bound without a trusted heartbeat timestamp', async () => {
    const envelope = environmentEnvelope(createTestDevice(pki), (record) => { delete (record.identity as JsonObject).last_sync_utc; });
    const issues = await verify(envelope);
    assert.ok(
      issues.some((issue) => issue.code === 'HEARTBEAT_VERIFICATION_FAILED' && issue.message.includes('Missing trusted heartbeat timestamp')),
      `Expected missing heartbeat timestamp failure, got: ${JSON.stringify(issues)}`
    );
  });

  it('fails when the bound SLAC serial is the DAC serial even with a timestamp', async () => {
    const device = createTestDevice(pki);
    const envelope = environmentEnvelope(device, (record) => { (record.identity as JsonObject).slac_serial = device.dac.serialHex; });
    const issues = await verify(envelope);
    assert.ok(
      issues.some((issue) => issue.code === 'HEARTBEAT_VERIFICATION_FAILED' && issue.message.includes('slac_serial')),
      `Expected heartbeat binding failure, got: ${JSON.stringify(issues)}`
    );
  });

  it('fails when trusted heartbeat time is later than the record timestamp', async () => {
    // record timestamp is 1793774874
    const envelope = environmentEnvelope(createTestDevice(pki, { lastSyncUtc: 1793774875 }));
    const issues = await verify(envelope);
    assert.ok(
      issues.some((issue) => issue.code === 'LAST_SYNC_AFTER_RECORD'),
      `Expected LAST_SYNC_AFTER_RECORD, got: ${JSON.stringify(issues)}`
    );
  });
});
