// SPDX-License-Identifier: Apache-2.0
import type {
  Connection,
  DeviceCandidate,
  DeviceDescriptor,
  Transport,
  TransportWatchHandler,
  WatcherHandle
} from '@lukuid/core';

const TRANSPORT_NAME = 'webble';

const BLE_UUIDS = {
  SERVICE: '7b7e4f7a-2f0d-4b5a-9d3d-3f0a7e0b9f7c',
  RX: '7b7e4f7a-2f0d-4b5a-9d3d-3f0a7e0b9f7d',
  TX: '7b7e4f7a-2f0d-4b5a-9d3d-3f0a7e0b9f7e'
} as const;
const BLE_WRITE_CHUNK_SIZE = 180;

export interface WebBleTransportOptions {
  pollIntervalMs?: number;
}

export type WebBleRequestOptions = RequestDeviceOptions;

export function createWebBleTransport(options: WebBleTransportOptions = {}): Transport {
  const normalized: Required<WebBleTransportOptions> = {
    pollIntervalMs: Math.max(1000, options.pollIntervalMs ?? 5000)
  };

  return {
    name: TRANSPORT_NAME,
    isSupported: () => typeof navigator !== 'undefined' && Boolean(navigator.bluetooth),
    listConnected: async () => {
      const bluetooth = getBluetooth();
      if (!bluetooth || typeof bluetooth.getDevices !== 'function') {
        return [];
      }

      const devices = await bluetooth.getDevices();
      return devices.map((device) => toCandidate(device));
    },
    requestDevice: async (request?: WebBleRequestOptions) => {
      const bluetooth = getBluetooth();
      if (!bluetooth) {
        return null;
      }

      const normalizedRequest = normalizeRequestOptions(request);
      try {
        const device = await bluetooth.requestDevice(normalizedRequest);
        return toCandidate(device);
      } catch (error) {
        if (error instanceof DOMException && error.name === 'NotFoundError') {
          return null;
        }
        throw error;
      }
    },
    startWatching: async (handler: TransportWatchHandler): Promise<WatcherHandle> => {
      const bluetooth = getBluetooth();
      if (!bluetooth || typeof bluetooth.getDevices !== 'function') {
        return { stop: () => undefined };
      }

      const tracked = new Map<string, BluetoothDevice>();
      let timer: ReturnType<typeof setInterval> | null = null;
      let stopped = false;

      const refresh = async () => {
        if (stopped) {
          return;
        }

        try {
          const devices = await bluetooth.getDevices();
          const next = new Map<string, BluetoothDevice>();
          for (const device of devices) {
            next.set(device.id, device);
            if (!tracked.has(device.id)) {
              tracked.set(device.id, device);
              handler({ kind: 'added', candidate: toCandidate(device) });
            }
          }

          for (const [id, existing] of tracked) {
            if (!next.has(id)) {
              tracked.delete(id);
              handler({ kind: 'removed', candidate: toCandidate(existing) });
            }
          }
        } catch (error) {
          console.warn('[lukuid:webble] refresh failed', error);
        }
      };

      timer = globalThis.setInterval(() => {
        void refresh();
      }, normalized.pollIntervalMs);

      void refresh();

      return {
        stop: () => {
          stopped = true;
          if (timer) {
            clearInterval(timer);
            timer = null;
          }
          tracked.clear();
        }
      };
    },
    open: (candidate: DeviceCandidate<BluetoothDevice>) => createConnection(candidate.native)
  };
}

function getBluetooth(): Bluetooth | undefined {
  if (typeof navigator === 'undefined') {
    return undefined;
  }

  return navigator.bluetooth;
}

function toCandidate(device: BluetoothDevice): DeviceCandidate<BluetoothDevice> {
  const descriptor: DeviceDescriptor = {
    transportId: `${TRANSPORT_NAME}:${device.id}`,
    transport: TRANSPORT_NAME,
    name: device.name ?? 'Bluetooth device',
    meta: {
      name: device.name ?? undefined
    }
  };

  return {
    ...descriptor,
    native: device
  };
}

async function createConnection(device: BluetoothDevice): Promise<Connection> {
  if (!device.gatt) {
    throw new Error('WebBluetooth device does not expose GATT');
  }

  const alreadyConnected = device.gatt.connected;
  const server = alreadyConnected ? device.gatt : await device.gatt.connect();

  let tx: BluetoothRemoteGATTCharacteristic | null = null;
  let rx: BluetoothRemoteGATTCharacteristic;
  const listeners = new Set<(chunk: Uint8Array) => void>();
  const closeListeners = new Set<(reason?: string) => void>();
  let closed = false;
  let writeQueue: Promise<void> = Promise.resolve();

  const valueListener = (event: Event) => {
    const target = event.target as BluetoothRemoteGATTCharacteristic;
    const value = target.value;
    if (!value) {
      return;
    }

    const chunk = new Uint8Array(value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength));
    for (const listener of listeners) {
      listener(chunk);
    }
  };

  const cleanup = (reason?: string) => {
    if (closed) {
      return;
    }

    closed = true;
    listeners.clear();
    device.removeEventListener('gattserverdisconnected', disconnectListener);
    tx?.removeEventListener('characteristicvaluechanged', valueListener);

    const pendingCloseListeners = Array.from(closeListeners);
    closeListeners.clear();
    for (const listener of pendingCloseListeners) {
      try {
        listener(reason);
      } catch {
        // ignored
      }
    }
  };

  const disconnectListener = () => {
    cleanup('gattserverdisconnected');
  };

  try {
    const service = await server.getPrimaryService(BLE_UUIDS.SERVICE);
    rx = await service.getCharacteristic(BLE_UUIDS.RX);
    tx = await service.getCharacteristic(BLE_UUIDS.TX);
    tx.addEventListener('characteristicvaluechanged', valueListener);
    await tx.startNotifications();
    device.addEventListener('gattserverdisconnected', disconnectListener);
  } catch (error) {
    tx?.removeEventListener('characteristicvaluechanged', valueListener);
    device.removeEventListener('gattserverdisconnected', disconnectListener);
    if (!alreadyConnected && server.connected) {
      server.disconnect();
    }
    throw error;
  }

  return {
    write(data: Uint8Array): Promise<void> {
      const run = async () => {
        if (closed || !server.connected) {
          throw new Error('WebBluetooth GATT server is disconnected');
        }
        for (let offset = 0; offset < data.length; offset += BLE_WRITE_CHUNK_SIZE) {
          if (closed || !server.connected) {
            throw new Error('WebBluetooth GATT server is disconnected');
          }
          const chunk = data.slice(offset, offset + BLE_WRITE_CHUNK_SIZE);
          await writeCharacteristicChunk(rx, chunk);
        }
      };

      const next = writeQueue.then(run, run);
      writeQueue = next.catch(() => undefined);
      return next;
    },
    onData(handler: (chunk: Uint8Array) => void) {
      if (closed) {
        return () => undefined;
      }
      listeners.add(handler);
      return () => listeners.delete(handler);
    },
    onClose(handler: (reason?: string) => void) {
      if (closed) {
        handler('closed');
        return () => undefined;
      }
      closeListeners.add(handler);
      return () => closeListeners.delete(handler);
    },
    async close(reason?: string): Promise<void> {
      if (closed) {
        return;
      }

      const activeTx = tx;
      const wasConnected = server.connected;
      cleanup(reason);

      if (activeTx && wasConnected) {
        try {
          await activeTx.stopNotifications();
        } catch {
          // ignored
        }
      }

      if (server.connected) {
        server.disconnect();
      }
    }
  };
}

type ModernWritableCharacteristic = BluetoothRemoteGATTCharacteristic & {
  writeValueWithResponse?(data: BufferSource): Promise<void>;
  writeValueWithoutResponse?(data: BufferSource): Promise<void>;
};

async function writeCharacteristicChunk(
  characteristic: BluetoothRemoteGATTCharacteristic,
  chunk: Uint8Array
): Promise<void> {
  const writable = characteristic as ModernWritableCharacteristic;
  const props = characteristic.properties;
  const canWriteWithResponse =
    typeof writable.writeValueWithResponse === 'function' && props?.write !== false;
  const canWriteWithoutResponse =
    typeof writable.writeValueWithoutResponse === 'function' && props?.writeWithoutResponse !== false;

  // Prefer acknowledged writes so unencrypted links receive ATT INSUFFICIENT_ENC
  // (triggering pairing/encryption) and large ML-DSA frames stay flow-controlled.
  if (canWriteWithResponse) {
    await writable.writeValueWithResponse!(chunk as BufferSource);
    return;
  }

  if (canWriteWithoutResponse) {
    await writable.writeValueWithoutResponse!(chunk as BufferSource);
    return;
  }

  await characteristic.writeValue(chunk as BufferSource);
}

function normalizeRequestOptions(options?: RequestDeviceOptions): RequestDeviceOptions {
  if (!options) {
    return {
      filters: [{ services: [BLE_UUIDS.SERVICE] }],
      optionalServices: [BLE_UUIDS.SERVICE]
    };
  }

  const normalized = { ...options } as RequestDeviceOptions & {
    filters?: BluetoothLEScanFilter[];
    acceptAllDevices?: boolean;
  };

  if (!normalized.acceptAllDevices && (!normalized.filters || normalized.filters.length === 0)) {
    normalized.filters = [{ services: [BLE_UUIDS.SERVICE] }];
  }

  const optionalServices = new Set(normalized.optionalServices ?? []);
  optionalServices.add(BLE_UUIDS.SERVICE);
  normalized.optionalServices = Array.from(optionalServices);
  return normalized;
}
