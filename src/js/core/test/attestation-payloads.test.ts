// SPDX-License-Identifier: Apache-2.0
// The detached per-record DAC/heartbeat payloads (`attestation:...`, `heartbeat:...`) were removed
// with the ML-DSA-65 profile: the record signature now binds the DAC/SLAC identity through the
// Identity Binding Suffix (dotluku "Signature Algorithm Profile").
import { describe, it } from 'node:test';
import assert from 'node:assert';
import * as attestation from '../src/attestation.js';
import { recomputeRecordCanonicalString } from '../src/index.js';

describe('Detached attestation payloads', () => {
  it('no longer exports the detached DAC/heartbeat payload builders', () => {
    const exported = attestation as Record<string, unknown>;
    assert.strictEqual(exported.buildRecordAttestationPayload, undefined);
    assert.strictEqual(exported.buildRecordHeartbeatPayload, undefined);
  });

  it('binds dac_serial, slac_serial and last_sync_utc at the end of the canonical string instead', () => {
    const record = {
      id: 'env-123',
      previous_signature: 'link',
      identity: { dac_serial: '00a1', slac_serial: 'b2', last_sync_utc: 1770800000 },
      payload: { ctr: 42, timestamp_utc: 1770800100, uptime_us: 1, firmware: 'v1.0.0' }
    };
    const canonical = recomputeRecordCanonicalString(record, 'environment', 'GC-2005-EU', 'key') as string;
    assert.ok(canonical.endsWith(':link:00a1:b2:1770800000'), canonical);
    const unbound = recomputeRecordCanonicalString({ ...record, identity: undefined } as never, 'environment', 'GC-2005-EU', 'key') as string;
    assert.ok(unbound.endsWith(':link:::'), unbound);
  });
});
