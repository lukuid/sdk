// SPDX-License-Identifier: Apache-2.0
// StatusResponse.battery_percent (11, optional): a number when a battery is detected
// (0 included), null when the device reports no battery.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import protobuf from 'protobufjs';
import { fileURLToPath } from 'node:url';
import { LukuDecoder } from '../src/index.js';

const root = new protobuf.Root().loadSync(fileURLToPath(new URL('../lukuid.proto', import.meta.url)), { keepCase: true });
const Response = root.lookupType('lukuid.CommandResponse');
const MAGIC = Uint8Array.from([0x4c, 0x55, 0x4b, 0x55, 0x49, 0x44, 0x01, 0x7e]);

function frame(body: Uint8Array): Uint8Array {
  const out = new Uint8Array(MAGIC.length + 4 + body.length + MAGIC.length);
  out.set(MAGIC, 0);
  new DataView(out.buffer).setUint32(MAGIC.length, body.length, true);
  out.set(body, MAGIC.length + 4);
  out.set(MAGIC, MAGIC.length + 4 + body.length);
  return out;
}

function decodeStatus(statusResponse: Record<string, unknown>): Record<string, unknown> {
  const body = Response.encode(Response.fromObject({
    action: 'status', success: true, status: 1, status_response: statusResponse
  })).finish();
  const [decoded] = new LukuDecoder().push(frame(body)) as Array<Record<string, unknown>>;
  return decoded;
}

describe('codec: status battery_percent', () => {
  it('decodes a detected battery charge, including 0 %', () => {
    assert.equal(decodeStatus({ id: 'F80C8E67', battery_percent: 87 }).battery_percent, 87);
    assert.equal(decodeStatus({ id: 'F80C8E67', battery_percent: 0 }).battery_percent, 0);
  });

  it('is null when the device reports no battery', () => {
    const decoded = decodeStatus({ id: 'F80C8E67' });
    assert.ok('battery_percent' in decoded);
    assert.equal(decoded.battery_percent, null);
  });
});
