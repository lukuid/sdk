// SPDX-License-Identifier: Apache-2.0
export type Unsubscribe = () => void;
export type MaybePromise<T> = T | Promise<T>;

export type Logger = (level: 'debug' | 'warn' | 'error', message: string, context?: Record<string, unknown>) => void;

export interface Connection {
  write(data: Uint8Array): Promise<void>;
  onData(handler: (chunk: Uint8Array) => void): Unsubscribe;
  /** Optional hook invoked when the underlying transport closes or disconnects remotely. */
  onClose?(handler: (reason?: string) => void): Unsubscribe;
  close(reason?: string): Promise<void>;
}

export interface WatcherHandle {
  stop(): MaybePromise<void>;
}

export interface DeviceDescriptor {
  transportId: string;
  transport: string;
  name?: string;
  meta?: Record<string, unknown>;
}

export interface DeviceInfo extends DeviceDescriptor {
  id: string;
  key: string;
  /** Signature Algorithm Registry name of the device key, e.g. `ML-DSA-65`. */
  alg?: string;
  capabilities: string[];
  firmware?: string;
  model?: string;
  /** Product family from `status`, e.g. `animalreader` or `environment`. */
  product?: string;
  signature?: string | null;
  attestation_dac_der?: string | null;
  attestation_manufacturer_der?: string | null;
  attestation_intermediate_der?: string | null;
  attestation_root_fingerprint?: string | null;
  heartbeat_slac_der?: string | null;
  heartbeat_der?: string | null;
  heartbeat_intermediate_der?: string | null;
  heartbeat_root_fingerprint?: string | null;
  verified: boolean;
  network_participation_enabled?: boolean;
  lastSync?: number;
  sync_required?: boolean;
  counter: number;
  custom_heartbeat_url?: string | null;
  bio_reporting?: boolean;
  wifi_ssid?: string | null;
  wifi_password_set?: boolean;
  upload_mode?: number;
  upload_destination?: string | null;
  upload_topic?: string | null;
  upload_auth?: number;
  upload_token_type?: number;
  upload_token_key?: string | null;
  upload_frequency?: number;
  record_interval?: number;
}

export interface DeviceCandidate<TNative = unknown> extends DeviceDescriptor {
  native: TNative;
}

export interface DiscoveredDevice extends DeviceDescriptor {
  info?: DeviceInfo;
}

export interface TransportDeviceEvent {
  kind: 'added' | 'removed';
  candidate: DeviceCandidate;
}

export type TransportWatchHandler = (event: TransportDeviceEvent) => void;

export interface Transport {
  name: string;
  isSupported(): boolean;
  listConnected(): Promise<DeviceCandidate[]>;
  inspectConnected?(): Promise<DiscoveredDevice[]>;
  requestDevice?(options?: unknown): Promise<DeviceCandidate | null>;
  startWatching?(handler: TransportWatchHandler): Promise<WatcherHandle>;
  open(candidate: DeviceCandidate): Promise<Connection>;
}

export interface DeviceEventMap extends Record<string, unknown> {
  event: { key: string; data: unknown };
  /** Progress of {@link Device.capture}. */
  capture: import('./capture.js').CaptureEvent;
  message: unknown;
  error: { where: string; error: unknown };
  close: { reason?: string };
}

export interface Device {
  readonly info: DeviceInfo;
  action(key: string, opts?: Record<string, unknown>): Promise<void>;
  call(key: string, opts?: Record<string, unknown>): Promise<unknown>;
  callWithTimeout(key: string, opts: Record<string, unknown>, timeoutMs: number): Promise<unknown>;
  send(data: Uint8Array): Promise<void>;
  close(reason?: string): Promise<void>;
  on<TEvent extends keyof DeviceEventMap>(event: TEvent, handler: (payload: DeviceEventMap[TEvent]) => void): Unsubscribe;
  ensureValidated(): Promise<DeviceInfo>;
  verify(): Promise<DeviceInfo>;
  /**
   * Asks the device for one signed record now and resolves with it once it is stored
   * and checked (canonical string, signature, nonce). The Animal Reader waits up to
   * 60 s for a tag; the Environment card records at once. Only one capture runs per
   * device: another one is refused with `BUSY` / `capture_in_progress`.
   */
  capture(options?: import('./capture.js').CaptureOptions): Promise<import('./capture.js').CaptureResult>;
  /**
   * Reads one stored record (`get`) and checks it as `capture` does (canonical string,
   * signature); rejects with `RECORD_TOO_OLD` when it is older than `maxAgeSeconds`.
   */
  getRecord(id: string, options?: { maxAgeSeconds?: number }): Promise<import('./capture.js').CaptureResult>;
  /**
   * Requests this connected hardware device to sign an archive's SHA-256 `manifestHash`
   * (64 lowercase hex chars) over `LUKUID-ARCHIVE-SEAL-V1`. Fails closed when the device
   * lacks trusted time, exceeds +/-15 s skew, or returns an invalid signature.
   */
  sealArchive(manifestHash: string, createdAtUtc?: number): Promise<import('./archiveSeals.js').DeviceArchiveSeal>;
}

import type { RevocationManager } from './revocation.js';

export interface DeviceFactoryOptions {
  logger?: Logger;
  cachedInfo?: DeviceInfo;
  onValidated?: (info: DeviceInfo) => void;
  allowUnverifiedDevices?: boolean;
  commandTimeoutMs?: number;
  revocationManager?: RevocationManager;
  apiUrl?: string;
  /**
   * Extra HTTP headers sent with every request to LukuID (heartbeat, telemetry). Apps use
   * it to identify themselves (X-LukuID-App, X-LukuID-App-Version, X-LukuID-Platform) and
   * to state a firmware channel preference (X-LukuID-Firmware-Channel).
   */
  extraHeaders?: Record<string, string>;
}

export interface DeviceContext {
  descriptor: DeviceDescriptor;
  openConnection: () => Promise<Connection>;
  options?: DeviceFactoryOptions;
}

export interface DeviceController {
  device: Device;
  ensureValidated(): Promise<DeviceInfo>;
}

export interface CommandFrame {
  action: string;
  id: string;
  opts?: Record<string, unknown>;
}

export interface ResponseFrameOk {
  action: string;
  id?: string;
  ok: true;
  success?: boolean;
  status?: string;
  message?: string;
  data?: unknown;
  [key: string]: unknown;
}

export interface ResponseFrameErr {
  action: string;
  id?: string;
  ok: false;
  success?: boolean;
  status?: string;
  message?: string;
  error?: string;
  error_code?: string;
  err: {
    code: string;
    msg?: string;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface SelfTestResult {
  alg: string;
  operation: string;
  passed: boolean;
  id: string;
}

export type ResponseFrame = ResponseFrameOk | ResponseFrameErr;

export interface EventFrame {
  action: string;
  data?: unknown;
  [key: string]: unknown;
}

export type DeviceFrame = CommandFrame | ResponseFrame | EventFrame;
