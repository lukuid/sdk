// SPDX-License-Identifier: Apache-2.0
import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { createWebBleTransport } from '../dist/index.js';

const SERVICE_UUID = '7b7e4f7a-2f0d-4b5a-9d3d-3f0a7e0b9f7c';
const RX_UUID = '7b7e4f7a-2f0d-4b5a-9d3d-3f0a7e0b9f7d';
const TX_UUID = '7b7e4f7a-2f0d-4b5a-9d3d-3f0a7e0b9f7e';

const originalNavigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

function setMockBluetooth(bluetooth) {
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: bluetooth === undefined ? {} : { bluetooth }
  });
}

afterEach(() => {
  if (originalNavigatorDescriptor) {
    Object.defineProperty(globalThis, 'navigator', originalNavigatorDescriptor);
  } else {
    delete globalThis.navigator;
  }
});

function createFakeBleDevice({
  id = 'dev-1',
  name = 'LukuID Reader: A1B2C3',
  rxProps = { write: true, writeWithoutResponse: true },
  rxMode = 'modern',
  failStartNotifications = false,
  writeDelayMs = 0
} = {}) {
  const events = [];
  const deviceListeners = new Map();
  const txListeners = new Map();
  const writes = [];
  let connected = false;
  let disconnectCount = 0;
  let stopNotificationsCount = 0;
  let inFlightWrites = 0;
  let maxConcurrentWrites = 0;

  const addListener = (map, type, fn) => {
    const set = map.get(type) ?? new Set();
    set.add(fn);
    map.set(type, set);
  };
  const removeListener = (map, type, fn) => {
    map.get(type)?.delete(fn);
  };
  const dispatch = (map, type, event = {}) => {
    for (const fn of Array.from(map.get(type) ?? [])) {
      fn(event);
    }
  };

  const recordWrite = async (method, chunk) => {
    inFlightWrites += 1;
    maxConcurrentWrites = Math.max(maxConcurrentWrites, inFlightWrites);
    try {
      if (writeDelayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, writeDelayMs));
      }
      const bytes = chunk instanceof Uint8Array
        ? Uint8Array.from(chunk)
        : new Uint8Array(chunk.buffer.slice(chunk.byteOffset, chunk.byteOffset + chunk.byteLength));
      writes.push({ method, bytes });
    } finally {
      inFlightWrites -= 1;
    }
  };

  const rx = {
    properties: rxProps,
    ...(rxMode === 'modern'
      ? {
          writeValueWithResponse: (data) => recordWrite('writeValueWithResponse', data),
          writeValueWithoutResponse: (data) => recordWrite('writeValueWithoutResponse', data)
        }
      : {}),
    writeValue: (data) => recordWrite('writeValue', data)
  };

  const tx = {
    value: null,
    addEventListener(type, fn) {
      events.push(`tx.add:${type}`);
      addListener(txListeners, type, fn);
    },
    removeEventListener(type, fn) {
      events.push(`tx.remove:${type}`);
      removeListener(txListeners, type, fn);
    },
    async startNotifications() {
      events.push('tx.startNotifications');
      if (failStartNotifications) {
        throw new Error('CCCD write failed');
      }
    },
    async stopNotifications() {
      stopNotificationsCount += 1;
      events.push('tx.stopNotifications');
    }
  };

  const service = {
    async getCharacteristic(uuid) {
      if (uuid === RX_UUID) return rx;
      if (uuid === TX_UUID) return tx;
      throw new Error(`Unknown characteristic ${uuid}`);
    }
  };

  const gatt = {
    get connected() {
      return connected;
    },
    async connect() {
      connected = true;
      events.push('gatt.connect');
      return gatt;
    },
    async getPrimaryService(uuid) {
      assert.equal(uuid, SERVICE_UUID);
      return service;
    },
    disconnect() {
      disconnectCount += 1;
      events.push('gatt.disconnect');
      const wasConnected = connected;
      connected = false;
      if (wasConnected) {
        dispatch(deviceListeners, 'gattserverdisconnected');
      }
    }
  };

  const device = {
    id,
    name,
    gatt,
    addEventListener(type, fn) {
      events.push(`device.add:${type}`);
      addListener(deviceListeners, type, fn);
    },
    removeEventListener(type, fn) {
      events.push(`device.remove:${type}`);
      removeListener(deviceListeners, type, fn);
    }
  };

  return {
    device,
    events,
    writes,
    get disconnectCount() { return disconnectCount; },
    get stopNotificationsCount() { return stopNotificationsCount; },
    get maxConcurrentWrites() { return maxConcurrentWrites; },
    get txListenerCount() { return txListeners.get('characteristicvaluechanged')?.size ?? 0; },
    get deviceDisconnectListenerCount() { return deviceListeners.get('gattserverdisconnected')?.size ?? 0; },
    emitNotification(bytes) {
      tx.value = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      dispatch(txListeners, 'characteristicvaluechanged', { target: tx });
    },
    simulateRemoteDisconnect() {
      connected = false;
      dispatch(deviceListeners, 'gattserverdisconnected');
    }
  };
}

describe('@lukuid/transport-webble', () => {
  it('reports browser support from navigator.bluetooth', () => {
    const transport = createWebBleTransport();
    setMockBluetooth(undefined);
    assert.equal(transport.isSupported(), false);

    setMockBluetooth({ requestDevice: async () => { throw new Error('unused'); } });
    assert.equal(transport.isSupported(), true);
  });

  it('filters requestDevice by the LukuID service UUID by default and returns null on NotFoundError', async () => {
    const calls = [];
    const fake = createFakeBleDevice();
    setMockBluetooth({
      async requestDevice(opts) {
        calls.push(opts);
        if (calls.length === 4) {
          throw new DOMException('User cancelled', 'NotFoundError');
        }
        return fake.device;
      }
    });

    const transport = createWebBleTransport();
    const candidate = await transport.requestDevice();
    assert.equal(candidate?.transportId, 'webble:dev-1');
    assert.deepEqual(calls[0], {
      filters: [{ services: [SERVICE_UUID] }],
      optionalServices: [SERVICE_UUID]
    });

    await transport.requestDevice({ filters: [{ namePrefix: 'LukuID' }] });
    assert.deepEqual(calls[1], {
      filters: [{ namePrefix: 'LukuID' }],
      optionalServices: [SERVICE_UUID]
    });

    await transport.requestDevice({ acceptAllDevices: true });
    assert.deepEqual(calls[2], {
      acceptAllDevices: true,
      optionalServices: [SERVICE_UUID]
    });

    assert.equal(await transport.requestDevice(), null);
  });

  it('attaches characteristicvaluechanged before startNotifications and disconnects if setup fails', async () => {
    const good = createFakeBleDevice();
    setMockBluetooth({ requestDevice: async () => good.device });
    const transport = createWebBleTransport();
    const candidate = await transport.requestDevice();
    const conn = await transport.open(candidate);

    const addIdx = good.events.indexOf('tx.add:characteristicvaluechanged');
    const startIdx = good.events.indexOf('tx.startNotifications');
    assert.ok(addIdx >= 0 && startIdx > addIdx);

    const received = [];
    conn.onData((chunk) => received.push(Array.from(chunk)));
    good.emitNotification(Uint8Array.from([1, 2, 3]));
    assert.deepEqual(received, [[1, 2, 3]]);
    await conn.close();

    const failing = createFakeBleDevice({ failStartNotifications: true });
    setMockBluetooth({ requestDevice: async () => failing.device });
    const badCandidate = await transport.requestDevice();
    await assert.rejects(transport.open(badCandidate), /CCCD write failed/);
    assert.equal(failing.disconnectCount, 1);
    assert.equal(failing.txListenerCount, 0);
  });

  it('chunks at 180 bytes, prefers writeValueWithResponse, serializes concurrent writes, and falls back cleanly', async () => {
    const modern = createFakeBleDevice({ writeDelayMs: 5 });
    setMockBluetooth({ requestDevice: async () => modern.device });
    const transport = createWebBleTransport();
    const conn = await transport.open(await transport.requestDevice());

    const firstPayload = new Uint8Array(400).fill(0xaa);
    const secondPayload = new Uint8Array(20).fill(0xbb);
    await Promise.all([conn.write(firstPayload), conn.write(secondPayload)]);

    assert.equal(modern.maxConcurrentWrites, 1);
    assert.deepEqual(
      modern.writes.map((w) => [w.method, w.bytes.length, w.bytes[0]]),
      [
        ['writeValueWithResponse', 180, 0xaa],
        ['writeValueWithResponse', 180, 0xaa],
        ['writeValueWithResponse', 40, 0xaa],
        ['writeValueWithResponse', 20, 0xbb]
      ]
    );
    await conn.close();

    const noRspOnly = createFakeBleDevice({ rxProps: { write: false, writeWithoutResponse: true } });
    setMockBluetooth({ requestDevice: async () => noRspOnly.device });
    const connNoRsp = await transport.open(await transport.requestDevice());
    await connNoRsp.write(Uint8Array.from([9, 8]));
    assert.equal(noRspOnly.writes[0].method, 'writeValueWithoutResponse');
    await connNoRsp.close();

    const legacy = createFakeBleDevice({ rxMode: 'legacy' });
    setMockBluetooth({ requestDevice: async () => legacy.device });
    const connLegacy = await transport.open(await transport.requestDevice());
    await connLegacy.write(Uint8Array.from([7, 6]));
    assert.equal(legacy.writes[0].method, 'writeValue');
    await connLegacy.close();
  });

  it('propagates gattserverdisconnected via onClose, cleans up listeners, and avoids double-firing on explicit close', async () => {
    const remote = createFakeBleDevice();
    setMockBluetooth({ requestDevice: async () => remote.device });
    const transport = createWebBleTransport();
    const conn = await transport.open(await transport.requestDevice());

    const reasons = [];
    conn.onClose((reason) => reasons.push(reason));
    remote.simulateRemoteDisconnect();

    assert.deepEqual(reasons, ['gattserverdisconnected']);
    assert.equal(remote.txListenerCount, 0);
    assert.equal(remote.deviceDisconnectListenerCount, 0);
    await assert.rejects(conn.write(Uint8Array.from([1])), /disconnected/i);

    const local = createFakeBleDevice();
    setMockBluetooth({ requestDevice: async () => local.device });
    const conn2 = await transport.open(await transport.requestDevice());
    const localReasons = [];
    conn2.onClose((reason) => localReasons.push(reason));

    await conn2.close('user');
    assert.deepEqual(localReasons, ['user']);
    assert.equal(local.stopNotificationsCount, 1);
    assert.equal(local.disconnectCount, 1);
    assert.equal(local.txListenerCount, 0);
    assert.equal(local.deviceDisconnectListenerCount, 0);
  });
});
