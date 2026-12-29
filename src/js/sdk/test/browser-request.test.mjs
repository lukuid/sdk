// SPDX-License-Identifier: Apache-2.0
import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { LukuidSdk, LukuidRequestError, describeCaptureError } from '../dist/index.js';

const originalWindowDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'window');
const originalNavigatorDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'navigator');

function setBrowserGlobals(navigatorValue) {
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: {}
  });
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: navigatorValue
  });
}

afterEach(() => {
  if (originalWindowDescriptor) {
    Object.defineProperty(globalThis, 'window', originalWindowDescriptor);
  } else {
    delete globalThis.window;
  }

  if (originalNavigatorDescriptor) {
    Object.defineProperty(globalThis, 'navigator', originalNavigatorDescriptor);
  } else {
    delete globalThis.navigator;
  }
});

describe('@lukuid/sdk browser transport handling', () => {
  it('rejects requestDevice with UNSUPPORTED when no browser transport is available (e.g. Safari/Firefox)', async () => {
    setBrowserGlobals({});
    const sdk = new LukuidSdk({ disableExternalCalls: true, crlMemoryOnly: true, crlRefreshIntervalHours: 0 });
    try {
      await assert.rejects(
        sdk.requestDevice({ preferredTransports: ['webble'] }),
        (error) => error instanceof LukuidRequestError && error.code === 'UNSUPPORTED'
      );
      await assert.rejects(
        sdk.requestDevice(),
        (error) => error instanceof LukuidRequestError && error.code === 'UNSUPPORTED'
      );
    } finally {
      sdk.close();
    }
  });

  it('still rejects requestDevice with NO_CANDIDATES when a supported transport picker is cancelled', async () => {
    setBrowserGlobals({});
    const sdk = new LukuidSdk({ disableExternalCalls: true, crlMemoryOnly: true, crlRefreshIntervalHours: 0 });
    sdk.registerTransport({
      name: 'mock-webble',
      isSupported: () => true,
      listConnected: async () => [],
      requestDevice: async () => null,
      open: async () => { throw new Error('should not open'); }
    });

    try {
      await assert.rejects(
        sdk.requestDevice({ preferredTransports: ['mock-webble'] }),
        (error) => error instanceof LukuidRequestError && error.code === 'NO_CANDIDATES'
      );
    } finally {
      sdk.close();
    }
  });

  it('describes UNSUPPORTED as a non-retryable browser support error', () => {
    const info = describeCaptureError(new LukuidRequestError('UNSUPPORTED', 'No browser transport'));
    assert.equal(info.title, 'Browser not supported');
    assert.equal(info.retry, false);
    assert.match(info.detail, /Chromium/i);
  });

  it('removes a device and emits removed when its underlying connection closes remotely', async () => {
    const closeHandlers = new Set();
    const sdk = new LukuidSdk({ disableExternalCalls: true, crlMemoryOnly: true, crlRefreshIntervalHours: 0 });
    const candidate = {
      transportId: 'mock:1',
      transport: 'mock-ble',
      name: 'Mock LukuID',
      native: {}
    };

    sdk.registerTransport({
      name: 'mock-ble',
      isSupported: () => true,
      listConnected: async () => [candidate],
      open: async () => ({
        async write() {},
        onData() { return () => undefined; },
        onClose(handler) {
          closeHandlers.add(handler);
          return () => closeHandlers.delete(handler);
        },
        async close() {}
      })
    });

    const events = [];
    sdk.on('device', (event) => events.push(event.kind));

    try {
      const devices = await sdk.getConnectedDevices({ preferredTransports: ['mock-ble'] });
      assert.equal(devices.length, 1);
      // Trigger connection open via a pending call.
      const pending = devices[0].call('ping', {});
      await new Promise((resolve) => setTimeout(resolve, 10));
      assert.equal(closeHandlers.size, 1);

      for (const handler of Array.from(closeHandlers)) {
        handler('gattserverdisconnected');
      }

      await assert.rejects(pending, /was cancelled/);
      assert.equal(sdk.getConnectedDevicesSync().length, 0);
      assert.deepEqual(events, ['added', 'removed']);
    } finally {
      sdk.close();
    }
  });
});
