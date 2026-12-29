// SPDX-License-Identifier: Apache-2.0
import {
  createDevice,
  Device,
  DeviceCandidate,
  DeviceController,
  DeviceDescriptor,
  DeviceInfo,
  DeviceTrustError,
  TinyEventEmitter,
  Transport,
  TransportDeviceEvent,
  Unsubscribe,
  RevocationManager,
  CaptureError
} from '@lukuid/core';
import type { CaptureEvent, CaptureOptions, CaptureResult } from '@lukuid/core';
import { isValidChallengeToken, isValidMaxAge } from '@lukuid/core';

/** One stored record as listed by a device's `fetch` (unsigned summary; select it to check it). */
export interface RecordSummary {
  device: Device;
  id: string;
  type: 'scan' | 'environment';
  /** Record time (Unix seconds, as the device signed it in the full record). */
  timestampUtc: number;
  tagId?: string;
  tempC?: number;
}

export interface ListRecordsOptions {
  /** Devices to read (default: all connected devices). */
  devices?: Device[];
  /** Only records at most this old (seconds). */
  maxAgeSeconds?: number;
  /** Newest records per device (default 20). */
  limit?: number;
}

export interface SelectRecordOptions {
  /**
   * Oldest record the site accepts, in seconds. Omit for any age; 0 accepts only a fresh
   * capture (no history is shown).
   */
  maxAgeSeconds?: number;
  /**
   * Challenge token the record must carry as its signed nonce (see createChallengeToken).
   * Stored records cannot carry a new token, so the dialog only offers a fresh capture and
   * asks which device to make it with.
   */
  token?: string;
  /** Newest records listed per device (default 20). */
  limit?: number;
  title?: string;
  instruction?: string;
  container?: HTMLElement;
}

/** The record chosen in selectRecord: a stored one or a fresh capture, checked either way. */
export interface RecordSelection extends CaptureResult {
  device: Device;
  /** true when the record was captured in this dialog. */
  fresh: boolean;
  /** Age in seconds when it was returned. */
  ageSeconds: number;
}
export interface CaptureRequestOptions extends CaptureOptions {
  /** Device to capture with; defaults to the first connected device. */
  device?: Device;
  /** Show the built-in LukuID dialog (default true; ignored outside a browser). */
  ui?: boolean;
  /** Dialog title and instruction, replacing the product's default text. */
  title?: string;
  instruction?: string;
  /** Element the dialog is attached to (default `document.body`). */
  container?: HTMLElement;
}
import { isExternalCallAllowed } from './urlUtils.js';
import { autoRegisterDefaultTransports as registerEnvTransports, readFileAsUint8Array } from './env.js';

export interface DeviceDiscoveryOptions {
  preferredTransports?: string[];
}

export interface DeviceRequestOptions extends DeviceDiscoveryOptions {
  transportOptions?: Record<string, unknown>;
}

export interface DiscoveredDevice {
  transportId: string;
  transport: string;
  name?: string;
  meta?: Record<string, unknown>;
  info?: DeviceInfo;
}

export interface LukuidSdkOptions {
  logger?: (level: 'debug' | 'warn' | 'error', message: string, context?: Record<string, unknown>) => void;
  /**
   * If true, emit verbose SDK and transport diagnostics. Default is `false`.
   */
  debugLogging?: boolean;
  /**
   * Deprecated compatibility flag. Devices that fail cryptographic attestation
   * are always exposed with `verified: false`.
   */
  allowUnverifiedDevices?: boolean;
  /**
   * Base URL for the LukuID API. Defaults to https://api.lukuid.com.
   */
  apiUrl?: string;
  /** Certificate trust profile for CRL signing chain validation. */
  trustProfile?: string;
  /**
   * Completely disables network calls to LukuID (e.g. heartbeats, CRL fetches).
   * Defaults to false.
   * Custom endpoints configured on the device bypass this check.
   */
  disableExternalCalls?: boolean;
  /**
   * If true, certificate revocation list (CRL) is only kept in memory.
   * Default is `false`.
   */
  crlMemoryOnly?: boolean;
  /**
   * Local folder for storing the CRL cache. (In web, this might be ignored or used as prefix)
   */
  crlCachePath?: string;
  /**
   * Frequency of CRL background refresh in hours.
   * Set to 0 to disable auto-refresh.
   * Default is 4 hours.
   */
  crlRefreshIntervalHours?: number;
}

export interface AttestationItem {
  type: 'device' | 'time_authority' | string;
  data: Record<string, unknown>;
  signature: string;
}

export interface CheckResult {
  status: 'ok' | 'error';
  attestations: Array<{
    type: string;
    verified: boolean;
    status: string;
    [key: string]: unknown;
  }>;
}

function normalizeTelemetryRows(rows: unknown[]): { index: number; values: unknown[] }[] {
  if (!Array.isArray(rows)) {
    throw new Error('rows must be an array');
  }

  return rows.map((row, index) => {
    if (Array.isArray(row)) {
      return { index, values: row };
    }

    if (!row || typeof row !== 'object' || !Array.isArray((row as any).values)) {
      throw new Error(`row values are required at index ${index}`);
    }

    const telemetryRow = row as { index?: unknown; values: unknown[] };
    return {
      index: typeof telemetryRow.index === 'number' ? telemetryRow.index : index,
      values: telemetryRow.values
    };
  });
}

export interface HeartbeatRequest {
  deviceId: string;
  publicKey: string;
  signature: string;
  csr: string;
  attestationCertificate: string;
  attestationRootFingerprint?: string;
  counter: number;
  previousState: Record<string, unknown>;
  source: Record<string, unknown>;
  networkParticipationEnabled: boolean;
  telemetry?: Record<string, unknown>;
  /** Firmware version reported by the device; generate_heartbeat signs it. */
  firmware?: string;
}

export interface HeartbeatResponse {
  action?: string;
  slac_der: string;
  heartbeat_der: string;
  intermediate_der: string;
  signature: string;
  timestamp: number;
  [key: string]: unknown;
}

export type TransportFactory = () => Promise<Transport> | Transport;

interface SdkEventMap extends Record<string, unknown> {
  device: { kind: 'added' | 'removed'; device: Device };
  /** Progress of {@link LukuidSdk.capture} on `device`. */
  capture: { device: Device; event: CaptureEvent };
  error: { where: string; error: unknown; transport?: string; id?: string };
}

interface DeviceRecord {
  device: Device;
  transport: string;
  candidateId: string;
}

interface DeviceSummary {
  transportId: string;
  name?: string;
  transport: string;
  meta?: Record<string, unknown>;
}

export class LukuidRequestError extends Error {
  constructor(
    public readonly code: 'NO_CANDIDATES' | 'AMBIGUOUS' | 'FAILED' | 'UNSUPPORTED',
    message: string,
    public readonly candidates?: DeviceSummary[]
  ) {
    super(message);
    this.name = 'LukuidRequestError';
  }
}

const DEFAULT_DEVICE_REQUEST_OPTIONS: DeviceRequestOptions = {
  transportOptions: {
    webusb: {
      filters: [
        { vendorId: 0x303a, productId: 0x4002 }, // LukuID LukuID Environment (Native USB)
        { vendorId: 0x303a, productId: 0x0002 }, // ESP32-S3 default
        { vendorId: 0x303a }, // Any Espressif device
        { vendorId: 0x0403 }, // FTDI
        { vendorId: 0x10c4 }, // CP210x
        { vendorId: 0x1a86 }  // CH34x
      ]
    },
    webserial: {
      filters: [
        { usbVendorId: 0x303a, usbProductId: 0x4002 },
        { usbVendorId: 0x303a, usbProductId: 0x0002 },
        { usbVendorId: 0x303a },
        { usbVendorId: 0x0403 },
        { usbVendorId: 0x10c4 },
        { usbVendorId: 0x1a86 }
      ]
    }
  }
};

export class LukuidSdk {
  private readonly emitter = new TinyEventEmitter<SdkEventMap>();
  private readonly registry = new TransportRegistry((level, message, context) => this.log(level, message, context));
  private readonly devices = new Map<string, DeviceRecord>();
  private readonly deviceKeys = new WeakMap<Device, string>();
  private readonly deviceDisposers = new WeakMap<Device, () => void>();
  private readonly infoCache = new Map<string, DeviceInfo>();
  private readonly watchers = new Map<string, WatcherHandle>();
  private readonly defaultTransportsReady: Promise<void>;
  private watchRequested = false;
  private readonly revocationManager: RevocationManager;

  constructor(private readonly options: LukuidSdkOptions = {}) {
    this.defaultTransportsReady = registerEnvTransports(
      this.registry,
      (level, message, context) => this.log(level, message, context),
      this.options.debugLogging ?? false
    );
    this.revocationManager = new RevocationManager({
      apiUrl: this.options.apiUrl || 'https://api.lukuid.com',
      disableExternalCalls: this.options.disableExternalCalls,
      crlMemoryOnly: this.options.crlMemoryOnly,
      crlCachePath: this.options.crlCachePath,
      crlRefreshIntervalHours: this.options.crlRefreshIntervalHours ?? 4,
      debugLogging: this.options.debugLogging,
      trustProfile: this.options.trustProfile
    });
  }

  close(): void {
    this.revocationManager.close();
  }

  getRevocationManager(): RevocationManager {
    return this.revocationManager;
  }

  syncRevocations(): Promise<void> {
    return this.revocationManager.sync();
  }

  async getConnectedDevices(options?: DeviceDiscoveryOptions): Promise<Device[]> {
    const transports = await this.selectTransports(options?.preferredTransports);
    this.log('debug', 'Enumerating connected devices', {
      preferredTransports: options?.preferredTransports,
      selectedTransports: transports.map((transport) => transport.name)
    });
    const seen = new Set<string>();

    for (const transport of transports) {
      try {
        const candidates = await transport.listConnected();
        this.log('debug', 'Transport returned connected candidates', {
          transport: transport.name,
          count: candidates.length
        });
        for (const candidate of candidates) {
          const key = this.buildKey(transport.name, candidate.transportId);
          seen.add(key);
          await this.upsertDevice(transport, candidate, { propagateTrustError: true });
        }
      } catch (error) {
        if (error instanceof DeviceTrustError) {
          throw error;
        }
        this.emitError('listConnected', error, transport.name);
      }
    }

    const allowedTransports = new Set(transports.map((transport) => transport.name));
    for (const [key, record] of this.devices) {
      if (!allowedTransports.has(record.transport)) {
        continue;
      }

      if (!seen.has(key)) {
        await this.dropDevice(key, 'refresh');
      }
    }

    return Array.from(this.devices.values())
      .filter((record) => !options?.preferredTransports || options.preferredTransports.includes(record.transport))
      .map((record) => record.device);
  }

  async getDiscoveredDevices(options?: DeviceDiscoveryOptions): Promise<DiscoveredDevice[]> {
    const transports = await this.selectTransports(options?.preferredTransports);
    this.log('debug', 'Enumerating discovered devices', {
      preferredTransports: options?.preferredTransports,
      selectedTransports: transports.map((transport) => transport.name)
    });
    const discovered = new Map<string, DiscoveredDevice>();

    for (const transport of transports) {
      try {
        const inspectable = transport as Transport & {
          inspectConnected?: () => Promise<DiscoveredDevice[]>;
        };

        if (inspectable.inspectConnected) {
          const inspected = await inspectable.inspectConnected();
          this.log('debug', 'Transport inspection completed', {
            transport: transport.name,
            count: inspected.length,
            method: 'inspectConnected'
          });
          for (const item of inspected) {
            const key = this.buildKey(transport.name, item.transportId);
            discovered.set(key, {
              ...item,
              info: this.devices.get(key)?.device.info ?? item.info ?? this.infoCache.get(key)
            });
          }
          continue;
        }

        const candidates = await transport.listConnected();
        this.log('debug', 'Transport inspection fell back to listConnected', {
          transport: transport.name,
          count: candidates.length
        });
        for (const candidate of candidates) {
          const key = this.buildKey(transport.name, candidate.transportId);
          discovered.set(key, {
            transportId: candidate.transportId,
            transport: transport.name,
            name: candidate.name,
            meta: candidate.meta,
            info: this.devices.get(key)?.device.info ?? this.infoCache.get(key)
          });
        }
      } catch (error) {
        this.emitError('inspectConnected', error, transport.name);
      }
    }

    return Array.from(discovered.values());
  }

  async requestDevice(options?: DeviceRequestOptions): Promise<Device> {
    const mergedOptions: DeviceRequestOptions = {
      ...DEFAULT_DEVICE_REQUEST_OPTIONS,
      ...options,
      transportOptions: {
        ...DEFAULT_DEVICE_REQUEST_OPTIONS.transportOptions,
        ...options?.transportOptions
      }
    };

    const transports = await this.selectTransports(mergedOptions.preferredTransports);
    this.log('debug', 'Requesting device', {
      preferredTransports: mergedOptions.preferredTransports,
      selectedTransports: transports.map((transport) => transport.name),
      isBrowser: isBrowser()
    });
    if (isBrowser()) {
      const requestable = transports.filter((transport) => typeof transport.requestDevice === 'function');
      if (requestable.length === 0) {
        const requested = mergedOptions.preferredTransports?.join(', ');
        const detail = requested
          ? `None of the requested browser transports (${requested}) are supported in this browser.`
          : 'This browser does not support WebBluetooth, WebUSB, or WebSerial.';
        throw new LukuidRequestError('UNSUPPORTED', detail);
      }

      for (const transport of requestable) {
        try {
          const requestOptions = mergedOptions.transportOptions?.[transport.name];
          const candidate = await transport.requestDevice!(requestOptions);
          if (!candidate) {
            continue;
          }

          const device = await this.upsertDevice(transport, candidate, { propagateTrustError: true });
          if (device) {
            this.log('debug', 'Probing identity for requested device', {
              transport: transport.name,
              transportId: candidate.transportId
            });
            
            await device.ensureValidated();
            
            return device;
          }
        } catch (error) {
          this.emitError('requestDevice', error, transport.name);
          throw error;
        }
      }

      throw new LukuidRequestError('NO_CANDIDATES', 'No device selected');
    }

    const candidates: Array<{ transport: Transport; candidate: DeviceCandidate }> = [];
    for (const transport of transports) {
      try {
        const listed = await transport.listConnected();
        this.log('debug', 'Request-device candidate snapshot', {
          transport: transport.name,
          count: listed.length
        });
        for (const candidate of listed) {
          candidates.push({ transport, candidate });
        }
      } catch (error) {
        if (error instanceof DeviceTrustError) {
          throw error;
        }
        this.emitError('requestDevice', error, transport.name);
      }
    }

    if (candidates.length === 0) {
      throw new LukuidRequestError('NO_CANDIDATES', 'No devices available');
    }

    if (candidates.length > 1) {
      throw new LukuidRequestError(
        'AMBIGUOUS',
        'Multiple devices available',
        candidates.map((entry) => summarize(entry.candidate, entry.transport.name))
      );
    }

    const { transport, candidate } = candidates[0];
    const device = await this.upsertDevice(transport, candidate, { propagateTrustError: true });
    if (!device) {
      throw new LukuidRequestError('FAILED', 'Unable to open device');
    }

    return device;
  }

  /**
   * Performs an optional Level 2 Cloud Attestation check.
   * This sends an array of cryptographic attestations (device keys, time authority, etc.)
   * to our backend for high-assurance verification against revocation lists.
   */
  async check(attestations: AttestationItem[], customUrl?: string): Promise<CheckResult> {
    const defaultApiUrl = this.options.apiUrl || 'https://api.lukuid.com';
    const apiUrl = customUrl || defaultApiUrl;
    
    const response = await fetch(`${apiUrl.replace(/\/$/, '')}/check`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ attestations })
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.message || `Cloud check failed with status ${response.status}`);
    }

    return await response.json();
  }

  /**
   * Fetches a signed heartbeat payload from the LukuID API.
   */
  async heartbeat(
    request: HeartbeatRequest,
    customUrl?: string
  ): Promise<HeartbeatResponse> {
    const defaultApiUrl = this.options.apiUrl || 'https://api.lukuid.com';
    const apiUrl = customUrl || defaultApiUrl;

    if (!isExternalCallAllowed(apiUrl, this.options.disableExternalCalls || false)) {
      if (this.options.debugLogging) {
        console.warn(`[lukuid-sdk] External calls disabled, dropping heartbeat to ${apiUrl}`);
      }
      return {
        action: 'dropped',
        slac_der: '',
        heartbeat_der: '',
        intermediate_der: '',
        signature: '',
        timestamp: 0
      };
    }

    const payload: Record<string, unknown> = {
      device_id: request.deviceId,
      public_key: request.publicKey,
      signature: request.signature,
      csr: request.csr,
      attestation: request.attestationCertificate,
      attestation_root_fingerprint: request.attestationRootFingerprint,
      counter: request.counter,
      previous_state: request.previousState,
      source: request.source,
      network_participation_enabled: request.networkParticipationEnabled
    };

    // The device signs "device_id:public_key:counter:firmware"; the API only includes
    // the firmware in the verified string when it is sent.
    const firmware = request.firmware?.trim();
    if (firmware) {
      payload.firmware = firmware;
    }

    const disableTelemetry = typeof process !== 'undefined' && process?.env?.LUKUID_DISABLE_TELEMETRY === '1';
    if (request.telemetry && !disableTelemetry) {
      payload.telemetry = {
        ...request.telemetry,
        device_counter: request.counter
      };
    }

    const response = await fetch(`${apiUrl.replace(/\/$/, '')}/heartbeat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(payload)
    });
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.message || `Heartbeat failed with status ${response.status}`);
    }

    return await response.json();
  }

  /**
   * Pushes telemetry data to the LukuID API.
   */
  async telemetry(request: {
    deviceId: string;
    deviceCounter: number;
    rows: unknown[];
    rowCount?: number;
    signature?: string;
    canonicalString?: string;
    telemetryChainVersion?: number;
    telemetryChainTail?: string;
    customUrl?: string;
  }): Promise<Record<string, unknown>> {
    const defaultApiUrl = this.options.apiUrl || 'https://api.lukuid.com';
    const apiUrl = request.customUrl || defaultApiUrl;
    const normalizedRows = normalizeTelemetryRows(request.rows);

    if (!isExternalCallAllowed(apiUrl, this.options.disableExternalCalls || false)) {
      if (this.options.debugLogging) {
        console.warn(`[lukuid-sdk] External calls disabled, dropping telemetry to ${apiUrl}`);
      }
      return { status: 'dropped', reason: 'LUKUID_DISABLE_EXTERNAL_CALLS' };
    }

    const disableTelemetry = typeof process !== 'undefined' && process?.env?.LUKUID_DISABLE_TELEMETRY === '1';
    if (disableTelemetry) {
      if (this.options.debugLogging) {
        console.warn(`[lukuid-sdk] Telemetry disabled via LUKUID_DISABLE_TELEMETRY env var`);
      }
      return { status: 'dropped', reason: 'LUKUID_DISABLE_TELEMETRY' };
    }

    const payload = {
      device_id: request.deviceId,
      device_counter: request.deviceCounter,
      rows: normalizedRows,
      row_count: request.rowCount ?? normalizedRows.length,
      signature: request.signature,
      canonical_string: request.canonicalString,
      telemetry_chain_version: request.telemetryChainVersion,
      telemetry_chain_tail: request.telemetryChainTail
    };

    const response = await fetch(`${apiUrl.replace(/\/$/, '')}/participate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(payload)
    });
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(error.message || `Telemetry failed with status ${response.status}`);
    }

    return await response.json();
  }

  async startWatching(): Promise<void> {
    this.watchRequested = true;
    const transports = await this.selectTransports();
    this.log('debug', 'Starting transport watchers', {
      transports: transports.map((transport) => transport.name)
    });
    for (const transport of transports) {
      await this.ensureWatcher(transport);
    }

    await this.getConnectedDevices();
  }

  async stopWatching(): Promise<void> {
    this.watchRequested = false;
    this.log('debug', 'Stopping transport watchers', {
      transports: Array.from(this.watchers.keys())
    });
    for (const [name, handle] of this.watchers) {
      try {
        await handle.stop();
      } catch (error) {
        this.emitError('stopWatching', error, name);
      }
    }

    this.watchers.clear();
  }

  on<TEvent extends keyof SdkEventMap>(event: TEvent, handler: (payload: SdkEventMap[TEvent]) => void): Unsubscribe {
    return this.emitter.on(event, handler);
  }

  registerTransport(factoryOrInstance: Transport | TransportFactory): void {
    this.registry.register(factoryOrInstance);
    if (this.watchRequested) {
      void this.startWatching();
    }
  }

  async listTransports(): Promise<string[]> {
    const transports = await this.selectTransports();
    return transports.map((transport) => transport.name);
  }

  /**
   * Returns currently connected and validated devices immediately.
   */
  getConnectedDevicesSync(): Device[] {
    return Array.from(this.devices.values()).map((record) => record.device);
  }

  /**
   * Asks a device for one signed record now and resolves with it once it is stored on
   * the device and checked (canonical string, Ed25519 signature, challenge nonce).
   *
   * With `ui: true` (the default in a browser) a self-contained LukuID dialog shows the
   * wait (60 s for the Animal Reader), offers to connect a device when none is
   * connected, and shows the result or a retryable error; Cancel rejects with code
   * `CANCELLED`. With `ui: false` nothing is drawn: follow the `capture` events.
   * Pass `token` (see `createChallengeToken`) to bind the record to your challenge.
   */
  async capture(options: CaptureRequestOptions = {}): Promise<CaptureResult> {
    const { device: requested, ui, title, instruction, container, ...captureOptions } = options;
    const forward = (device: Device) => device.on('capture', (event) => this.emitter.emit('capture', { device, event }));
    if (!(ui ?? true) || typeof document === 'undefined') {
      const device = requested ?? this.getConnectedDevicesSync()[0];
      if (!device) throw new CaptureError('NO_DEVICE', 'No LukuID device is connected');
      const off = forward(device);
      try {
        return await device.capture(captureOptions);
      } finally {
        off();
      }
    }
    const { openCaptureDialog } = await import('./ui/CaptureDialog.js');
    const dialog = openCaptureDialog({ title, instruction }, container);
    try {
      const device = requested ?? this.getConnectedDevicesSync()[0] ?? (await dialog.connect(() => this.requestDevice()));
      const off = forward(device);
      try {
        return await dialog.track(device, () => device.capture(captureOptions));
      } finally {
        off();
      }
    } catch (error) {
      dialog.close();
      throw error;
    }
  }

  /**
   * Lists recent stored records from connected devices, newest first. Entries are the
   * devices' unsigned `fetch` summaries: check a chosen one with `device.getRecord(id)`.
   * Devices that cannot be read are reported in `errors`.
   */
  async listRecords(options: ListRecordsOptions = {}): Promise<{ records: RecordSummary[]; errors: Array<{ device: Device; error: unknown }> }> {
    if (!isValidMaxAge(options.maxAgeSeconds)) throw new CaptureError('INVALID_ARG', 'maxAgeSeconds must be a number >= 0');
    const devices = options.devices ?? this.getConnectedDevicesSync();
    const limit = options.limit ?? 20;
    const starts = options.maxAgeSeconds === undefined ? undefined : Math.floor(Date.now() / 1000) - options.maxAgeSeconds;
    const records: RecordSummary[] = [];
    const errors: Array<{ device: Device; error: unknown }> = [];
    await Promise.all(devices.map(async (device) => {
      try {
        const reply = await device.call('fetch', starts === undefined ? { limit } : { limit, starts });
        const data = (reply as { data?: unknown[] } | unknown[]);
        const entries = Array.isArray(data) ? data : Array.isArray(data?.data) ? data.data : [];
        for (const entry of entries as Array<{ type?: string; record?: Record<string, unknown> }>) {
          const record = entry?.record ?? {};
          const id = String(record.id ?? record.record_id ?? '');
          const raw = Number(record.timestamp_utc ?? 0);
          if (!id || !raw) continue;
          const timestampUtc = raw > 10_000_000_000 ? Math.floor(raw / 1000) : raw;
          if (starts !== undefined && timestampUtc < starts) continue;
          const temp = record.temp_c as { value?: number; avg?: number } | number | undefined;
          records.push({
            device,
            id,
            type: entry.type === 'environment_min' ? 'environment' : 'scan',
            timestampUtc,
            tagId: typeof record.tag_id === 'string' && record.tag_id ? record.tag_id : undefined,
            tempC: typeof temp === 'number' ? temp : typeof temp?.value === 'number' ? temp.value : typeof temp?.avg === 'number' ? temp.avg : undefined
          });
        }
      } catch (error) {
        errors.push({ device, error });
      }
    }));
    records.sort((a, b) => b.timestampUtc - a.timestampUtc);
    return { records, errors };
  }

  /**
   * Opens the LukuID record dialog: recent records from connected devices (filter by
   * device, connect more), or a fresh capture. Resolves with the chosen record once it is
   * checked (canonical string, Ed25519 signature, age, and the nonce when `token` is set).
   * `maxAgeSeconds: 0` or a `token` allow only a fresh capture. Cancel rejects with code
   * `CANCELLED`.
   */
  async selectRecord(options: SelectRecordOptions = {}): Promise<RecordSelection> {
    const { maxAgeSeconds, token, limit, title, instruction, container } = options;
    if (!isValidMaxAge(maxAgeSeconds)) throw new CaptureError('INVALID_ARG', 'maxAgeSeconds must be a number >= 0');
    if (token !== undefined && !isValidChallengeToken(token)) throw new CaptureError('INVALID_ARG', 'invalid_token');
    if (typeof document === 'undefined') throw new CaptureError('NO_UI', 'selectRecord needs a browser document');
    const { openCaptureDialog } = await import('./ui/CaptureDialog.js');
    const dialog = openCaptureDialog({ title, instruction }, container);
    const offs: Array<() => void> = [];
    const forward = (device: Device) => offs.push(device.on('capture', (event) => this.emitter.emit('capture', { device, event })));
    try {
      const picked = await dialog.select({
        allowHistory: maxAgeSeconds !== 0 && token === undefined,
        challenged: token !== undefined,
        maxAgeSeconds,
        devices: () => this.getConnectedDevicesSync(),
        addDevice: () => this.requestDevice(),
        listRecords: (devices) => this.listRecords({ devices, maxAgeSeconds, limit }),
        getRecord: (summary) => summary.device.getRecord(summary.id, { maxAgeSeconds }),
        capture: (device) => {
          forward(device);
          return device.capture(token !== undefined ? { token } : {});
        }
      });
      return { ...picked.result, device: picked.device, fresh: picked.fresh, ageSeconds: picked.ageSeconds };
    } catch (error) {
      dialog.close();
      throw error;
    } finally {
      offs.forEach((off) => off());
    }
  }

  /**
   * Shows the capture dialog and resolves with the scanned record, or `null` when the
   * user cancels. Prefer {@link capture}, which also reports why a capture failed.
   */
  async showScanDialog(options?: import('./ui/ScanDialog.js').ScanDialogOptions): Promise<import('./ui/ScanDialog.js').ScanResult | null> {
    let device: Device | undefined;
    const off = this.on('capture', (event) => { device = event.device; });
    try {
      const result = await this.capture({ ui: true, title: options?.title, instruction: options?.instruction });
      return device ? { device, data: result.record } : null;
    } catch (error) {
      if ((error as { code?: string }).code === 'CANCELLED') return null;
      throw error;
    } finally {
      off();
    }
  }

  /**
   * Shows a forensic report viewer for a .luku file.
   * Verifies the file before displaying.
   */
  async showReport(input: Uint8Array | string): Promise<void> {
    const result = await this.parse(input);
    const { showReportViewer } = await import('./ui/ReportViewer.js');
    return showReportViewer(result);
  }

  /**
   * Verifies a single JSON envelope (record) without archive-level continuity checks.
   */
  async verifyEnvelope(envelope: any, options?: import('@lukuid/core').LukuVerifyOptions): Promise<import('@lukuid/core').VerificationIssue[]> {
    const { LukuFile } = await import('@lukuid/core');
    return LukuFile.verifyEnvelope(envelope, options);
  }

  /**
   * Verifies a .luku file and returns a detailed result.
   * Alias for parse().
   */
  async verifyFile(input: Uint8Array | string): Promise<import('@lukuid/core').LukuParseResult> {
    return this.parse(input);
  }

  /**
   * Parses a .luku file.
   * Accepts binary data (Uint8Array) or a filename (string, Node.js only).
   */
  async parse(input: Uint8Array | string): Promise<import('@lukuid/core').LukuParseResult> {
    let data: Uint8Array;
    if (typeof input === 'string') {
      data = await readFileAsUint8Array(input);
    } else {
      data = input;
    }

    const { parseLukuFile } = await import('@lukuid/core');
    return parseLukuFile(data);
  }

  private async ensureWatcher(transport: Transport): Promise<void> {
    if (!this.watchRequested || this.watchers.has(transport.name)) {
      return;
    }

    if (!transport.startWatching) {
      this.log('debug', 'Transport has no watcher support', { transport: transport.name });
      return;
    }

    try {
      const handle = await transport.startWatching((event) => {
        void this.handleTransportEvent(transport, event);
      });
      this.watchers.set(transport.name, handle);
      this.log('debug', 'Transport watcher started', { transport: transport.name });
    } catch (error) {
      this.emitError('startWatching', error, transport.name);
    }
  }

  private async handleTransportEvent(transport: Transport, event: TransportDeviceEvent): Promise<void> {
    this.log('debug', 'Transport event received', {
      transport: transport.name,
      kind: event.kind,
      transportId: event.candidate.transportId
    });
    if (event.kind === 'added') {
      await this.upsertDevice(transport, event.candidate);
      return;
    }

    const key = this.buildKey(transport.name, event.candidate.transportId);
    await this.dropDevice(key, 'transport');
  }

  private async upsertDevice(
    transport: Transport,
    candidate: DeviceCandidate,
    options?: { propagateTrustError?: boolean }
  ): Promise<Device | null> {
    const key = this.buildKey(transport.name, candidate.transportId);
    const existing = this.devices.get(key);
    if (existing) {
      this.log('debug', 'Device already tracked', {
        transport: transport.name,
        transportId: candidate.transportId
      });
      return existing.device;
    }

    const controller = this.createDeviceController(transport, candidate, key);
    
    // We intentionally delay full info/validation (and telemetry/heartbeat sync)
    // until the consumer explicitly opens/verifies the device.
    const device = controller.device;
    this.devices.set(key, { device, transport: transport.name, candidateId: candidate.transportId });
    this.deviceKeys.set(device, key);
    this.attachDeviceListeners(device, key, transport.name, candidate.transportId);
    this.emitter.emit('device', { kind: 'added', device });
    this.log('debug', 'Device added without deep validation', {
      transport: transport.name,
      transportId: candidate.transportId
    });
    return device;
  }

  private createDeviceController(transport: Transport, candidate: DeviceCandidate, key: string): DeviceController {
    const descriptor: DeviceDescriptor = {
      transportId: candidate.transportId,
      transport: transport.name,
      name: candidate.name,
      meta: candidate.meta
    };

    return createDevice({
      descriptor,
      openConnection: () => transport.open(candidate),
      options: {
        cachedInfo: this.infoCache.get(key),
        onValidated: (info) => this.infoCache.set(key, info),
        logger: (level, message, context) => this.log(level, message, { transport: transport.name, ...context }),
        allowUnverifiedDevices: this.options.allowUnverifiedDevices,
        revocationManager: this.revocationManager,
        apiUrl: this.options.apiUrl
      }
    });
  }

  private attachDeviceListeners(device: Device, key: string, transport: string, candidateId: string): void {
    const offError = device.on('error', (payload) => this.emitError(payload.where, payload.error, transport, candidateId));
    const offClose = device.on('close', () => {
      const record = this.devices.get(key);
      if (!record || record.device !== device) {
        return;
      }

      this.devices.delete(key);
      this.deviceKeys.delete(device);
      this.deviceDisposers.delete(device);
      this.emitter.emit('device', { kind: 'removed', device });
    });

    this.deviceDisposers.set(device, () => {
      offError();
      offClose();
    });
  }

  private async dropDevice(key: string, reason: string): Promise<void> {
    const record = this.devices.get(key);
    if (!record) {
      return;
    }

    this.devices.delete(key);
    this.deviceKeys.delete(record.device);
    const disposer = this.deviceDisposers.get(record.device);
    disposer?.();
    this.deviceDisposers.delete(record.device);

    await record.device.close(reason).catch((error) => this.emitError('close', error, record.transport, record.candidateId));
    this.emitter.emit('device', { kind: 'removed', device: record.device });
  }

  private async selectTransports(preferred?: string[]): Promise<Transport[]> {
    await this.defaultTransportsReady;
    const transports = await this.registry.getTransports();
    this.log('debug', 'Transports available', {
      preferred,
      transports: transports.map((transport) => transport.name)
    });

    if (!preferred || preferred.length === 0) {
      return transports;
    }

    const allowed = new Set(preferred);
    const ordered: Transport[] = [];
    for (const name of preferred) {
      const transport = transports.find((entry) => entry.name === name);
      if (transport && !ordered.includes(transport)) {
        ordered.push(transport);
      }
    }

    return ordered;
  }

  private buildKey(transport: string, id: string): string {
    return `${transport}:${id}`;
  }

  private log(level: 'debug' | 'warn' | 'error', message: string, context?: Record<string, unknown>): void {
    this.options.logger?.(level, message, context);

    if (!this.options.logger) {
      if (level === 'debug' && !this.options.debugLogging) {
        return;
      }

      const payload = context ? `${message} ${JSON.stringify(context)}` : message;
      const target =
        level === 'error' ? console.error : level === 'warn' ? console.warn : console.debug;
      target(`[lukuid] ${payload}`);
    }
  }

  private emitError(where: string, error: unknown, transport?: string, id?: string): void {
    this.log('warn', where, { error: serializeError(error), transport, id });
    this.emitter.emit('error', { where, error, transport, id });
  }
}

interface WatcherHandle {
  stop(): Promise<void> | void;
}

export class TransportRegistry {
  private readonly entries: TransportEntry[] = [];

  constructor(private readonly logger: (level: 'debug' | 'warn' | 'error', message: string, context?: Record<string, unknown>) => void) {}

  register(factoryOrInstance: Transport | TransportFactory): void {
    const entry: TransportEntry = {
      loader: typeof factoryOrInstance === 'function' ? factoryOrInstance : () => factoryOrInstance,
      instance: null
    };
    this.entries.push(entry);
  }

  async getTransports(): Promise<Transport[]> {
    const transports: Transport[] = [];

    for (const entry of this.entries) {
      if (!entry.instance) {
        try {
          entry.instance = await entry.loader();
        } catch (error) {
          this.logger('warn', 'Transport failed to initialize', { error: serializeError(error) });
          entry.instance = null;
        }
      }

      if (entry.instance && entry.instance.isSupported()) {
        transports.push(entry.instance);
      }
    }

    return transports;
  }
}

interface TransportEntry {
  loader: TransportFactory;
  instance: Transport | null;
}

function isBrowser(): boolean {
  return typeof window !== 'undefined' && typeof navigator !== 'undefined';
}

function isNode(): boolean {
  return typeof process !== 'undefined' && Boolean(process.versions?.node);
}

function summarize(candidate: DeviceCandidate, transport: string): DeviceSummary {
  return {
    transportId: candidate.transportId,
    name: candidate.name,
    transport,
    meta: candidate.meta
  };
}

function serializeError(error: unknown): Record<string, unknown> {
  if (error instanceof Error) {
    return { name: error.name, message: error.message };
  }

  return { message: String(error) };
}
