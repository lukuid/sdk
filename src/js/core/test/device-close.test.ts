// SPDX-License-Identifier: Apache-2.0
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createDevice, type Connection } from '../src/index.js';

describe('LukuidDevice remote disconnect propagation', () => {
  it('closes the device, rejects in-flight commands, and emits close when connection.onClose fires', async () => {
    const closeHandlers = new Set<(reason?: string) => void>();
    let closeCalls = 0;

    const connection: Connection = {
      async write(): Promise<void> {
        // Leave the RPC pending until the link drops.
      },
      onData() {
        return () => undefined;
      },
      onClose(handler) {
        closeHandlers.add(handler);
        return () => closeHandlers.delete(handler);
      },
      async close(): Promise<void> {
        closeCalls += 1;
      }
    };

    const { device } = createDevice({
      descriptor: { transportId: 'webble:test', transport: 'webble' },
      openConnection: async () => connection,
      options: { commandTimeoutMs: 5000 }
    });

    const closeEvents: Array<{ reason?: string }> = [];
    device.on('close', (event) => closeEvents.push(event));

    const pending = device.call('ping', {});
    // Let ensureConnection() attach listeners before triggering remote disconnect.
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal(closeHandlers.size, 1);

    for (const handler of Array.from(closeHandlers)) {
      handler('gattserverdisconnected');
    }

    await assert.rejects(pending, /was cancelled/);
    assert.deepEqual(closeEvents, [{ reason: 'gattserverdisconnected' }]);
    assert.equal(closeCalls, 1);
    await assert.rejects(device.call('ping', {}), /Device is closed/);
  });
});
