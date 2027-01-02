// SPDX-License-Identifier: Apache-2.0
import { LEGACY_UNDECLARED_DEVICE_ALG, signatureAlgorithm } from './algorithms.js';
import { archiveSealManifestHash, archiveSealPayload, type DeviceArchiveSeal } from './archiveSeals.js';
import { decodeBase64Strict, verifySignature } from './mldsa.js';
import { encodeFrame, LukuDecoder, encodeBase64 } from './codec.js';
import { TinyEventEmitter } from './events.js';
import type { DeviceAttestationInputs } from './attestation.js';
import { verifyDeviceAttestation } from './attestation.js';
import { DeviceTrustError } from './errors.js';
import { CAPTURE_WINDOW_MS, checkRecordAge, isValidChallengeToken, isValidMaxAge, verifyCaptureReply, type CaptureOptions, type CaptureResult } from './capture.js';
import type {
  CommandFrame,
  Connection,
  Device,
  DeviceContext,
  DeviceController,
  DeviceDescriptor,
  DeviceEventMap,
  DeviceFactoryOptions,
  DeviceInfo,
  EventFrame,
  Logger,
  ResponseFrame,
  Unsubscribe
} from './types.js';
import type { DeviceFrame } from './types.js';

export class DeviceCommandError extends Error {
  constructor(
    public readonly code: string,
    message?: string,
    public readonly details?: Record<string, unknown>
  ) {
    super(message ?? code);
    this.name = 'DeviceCommandError';
  }
}

export const DEFAULT_RPC_TIMEOUT_MS = 5000;
export const DEFAULT_COMMAND_TIMEOUT_MS = 30000;

export function createDevice(context: DeviceContext): DeviceController {
  const device = new LukuidDevice(context);
  return {
    device,
    ensureValidated: () => device.ensureValidated()
  };
}

export interface ParseInfoPayloadOptions {
  requireAttestation?: boolean;
}

// Ensure Buffer doesn't cause TS errors in universal environments
declare const Buffer: any;

function bytesToBase64(value: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(value).toString('base64');
  }

  let binary = '';
  for (const byte of value) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function chunkBase64(value: string): string {
  return value.replace(/.{1,64}/g, (chunk) => `${chunk}\n`);
}

function pemFromDerField(value: unknown): string | undefined {
  if (typeof value === 'string') {
    const direct = decodePemChainText(value);
    if (direct) {
      return direct;
    }

    const normalized = value.replace(/\s+/g, '');
    if (normalized.length === 0) {
      return undefined;
    }

    return `-----BEGIN CERTIFICATE-----\n${chunkBase64(normalized)}-----END CERTIFICATE-----\n`;
  }
  if (!(value instanceof Uint8Array)) {
    return undefined;
  }

  const text = new TextDecoder().decode(value);
  const direct = decodePemChainText(text);
  if (direct) {
    return direct;
  }

  return `-----BEGIN CERTIFICATE-----\n${chunkBase64(bytesToBase64(value))}-----END CERTIFICATE-----\n`;
}

function decodePemChainText(value: string): string | undefined {
  return value.includes('-----BEGIN CERTIFICATE-----') ? value : undefined;
}

function assembleCertificateChain(record: Record<string, unknown>): string | undefined {
  const parts = [
    pemFromDerField(record.attestation_dac_der),
    pemFromDerField(record.attestation_manufacturer_der),
    pemFromDerField(record.attestation_intermediate_der)
  ].filter((part): part is string => Boolean(part));

  return parts.length > 0 ? parts.join('') : undefined;
}

function normalizeTelemetryRows(rows: unknown[]): Array<{ index: number; values: unknown[] }> {
  return rows.map((row, index) => {
    if (
      row &&
      typeof row === 'object' &&
      'values' in row &&
      Array.isArray((row as { values: unknown[] }).values)
    ) {
      const telemetryRow = row as { index?: unknown; values: unknown[] };
      return {
        index: typeof telemetryRow.index === 'number' ? telemetryRow.index : index,
        values: telemetryRow.values
      };
    }

    if (Array.isArray(row)) {
      return { index, values: row };
    }

    return { index, values: [row] };
  });
}

class LukuidDevice implements Device {
  private readonly descriptor: DeviceDescriptor;
  private readonly openConnectionFn: () => Promise<Connection>;
  private readonly logger?: Logger;
  private readonly onValidated?: DeviceFactoryOptions['onValidated'];
  private readonly emitter = new TinyEventEmitter<DeviceEventMap>();
  private readonly decoder = new LukuDecoder();
  private connection: Connection | null = null;
  private connectionPromise: Promise<Connection> | null = null;
  private dataSubscription: Unsubscribe | null = null;
  private closeSubscription: Unsubscribe | null = null;
  private closed = false;
  private validationPromise: Promise<DeviceInfo> | null = null;
  private infoValue: DeviceInfo | null = null;
  private readonly pending = new Map<string, PendingCommand>();
  private commandQueue: Promise<unknown> = Promise.resolve();
  private readonly commandTimeoutMs: number;

  constructor(private readonly context: DeviceContext) {
    this.descriptor = context.descriptor;
    this.openConnectionFn = context.openConnection;
    this.logger = context.options?.logger;
    this.onValidated = context.options?.onValidated;
    this.commandTimeoutMs = context.options?.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;

    if (context.options?.cachedInfo) {
      this.infoValue = { ...this.descriptor, ...context.options.cachedInfo };
      this.validationPromise = Promise.resolve(this.infoValue);
      context.options.onValidated?.(this.infoValue);
    }
  }

  get info(): DeviceInfo {
    if (!this.infoValue) {
      throw new Error('Device is not yet validated');
    }

    return this.infoValue;
  }

  on<TEvent extends keyof DeviceEventMap>(event: TEvent, handler: (payload: DeviceEventMap[TEvent]) => void): Unsubscribe {
    return this.emitter.on(event, handler);
  }

  async action(key: string, opts: Record<string, unknown> = {}): Promise<void> {
    this.assertOpen();
    const connection = await this.ensureConnection();
    const id = generateRequestId();
    const payload: CommandFrame = {
      action: key,
      id,
      opts
    };
    const buffer = encodeFrame(payload);
    await connection.write(buffer);
  }

  async call(key: string, opts: Record<string, unknown> = {}): Promise<unknown> {
    return this.callWithTimeout(key, opts, this.commandTimeoutMs);
  }

  async callWithTimeout(key: string, opts: Record<string, unknown>, timeoutMs: number): Promise<unknown> {
    this.assertOpen();

    const task = async () => {
      const connection = await this.ensureConnection();
      return this.sendCommandWithTimeout(connection, key, opts, timeoutMs);
    };

    const next = this.commandQueue.then(task, task);
    this.commandQueue = next.catch(() => {});
    return next;
  }

  async send(data: Uint8Array): Promise<void> {
    this.assertOpen();
    const connection = await this.ensureConnection();
    await connection.write(data);
  }

  private async sendCommandWithTimeout(
    connection: Connection,
    key: string,
    opts: Record<string, unknown>,
    timeoutMs: number
  ): Promise<unknown> {
    const id = generateRequestId();
    const payload: CommandFrame = {
      action: key,
      id,
      opts
    };

    const buffer = encodeFrame(payload);

    return new Promise((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout>;
      const armTimeout = () => {
        clearTimeout(timer);
        timer = setTimeout(() => {
          if (this.pending.has(id)) {
            this.pending.delete(id);
            reject(
              new DeviceCommandError(
                'TIMEOUT',
                `Command ${key} (${id}) timed out after ${timeoutMs}ms`
              )
            );
          }
        }, timeoutMs);
      };

      this.pending.set(id, {
        action: key,
        chunks: { data: [], batches: [], exportEntries: [] },
        lastFrameSeq: 0,
        armTimeout,
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        }
      });

      armTimeout();

      connection.write(buffer).catch((error) => {
        this.pending.delete(id);
        clearTimeout(timer);
        reject(error);
      });
    });
  }

  async close(reason?: string): Promise<void> {
    if (this.closed) {
      return;
    }

    this.closed = true;

    if (this.closeSubscription) {
      try {
        this.closeSubscription();
      } catch (error) {
        this.emitError('device.close', error);
      }
      this.closeSubscription = null;
    }

    if (this.dataSubscription) {
      try {
        this.dataSubscription();
      } catch (error) {
        this.emitError('device.close', error);
      }
      this.dataSubscription = null;
    }

    const connection = await this.connectionPromise?.catch(() => this.connection) ?? this.connection;
    if (connection) {
      await connection.close(reason).catch((error) => this.emitError('device.close', error));
    }

    this.connection = null;
    this.connectionPromise = null;
    this.decoder.reset();

    for (const [id, pending] of this.pending) {
      pending.reject(new Error(`Command ${id} was cancelled`));
    }
    this.pending.clear();

    this.emitter.emit('close', { reason });
    this.emitter.removeAllListeners();
  }

  ensureValidated(): Promise<DeviceInfo> {
    if (this.validationPromise) {
      return this.validationPromise;
    }

    if (this.infoValue) {
      this.validationPromise = Promise.resolve(this.infoValue);
      return this.validationPromise;
    }

    this.validationPromise = this.fetchStatus();
    return this.validationPromise;
  }

  async verify(): Promise<DeviceInfo> {
    return this.fetchInfo();
  }

  async getRecord(id: string, options: { maxAgeSeconds?: number } = {}): Promise<CaptureResult> {
    if (!isValidMaxAge(options.maxAgeSeconds)) {
      throw new DeviceCommandError('INVALID_ARG', 'invalid_max_age');
    }
    let info = await this.ensureValidated();
    if (!info.key) info = await this.verify();
    const reply = await this.call('get', { id });
    const result = await verifyCaptureReply(reply, info);
    checkRecordAge(result, options.maxAgeSeconds);
    return result;
  }

  async capture(options: CaptureOptions = {}): Promise<CaptureResult> {
    const { token } = options;
    if (token !== undefined && !isValidChallengeToken(token)) {
      throw new DeviceCommandError('INVALID_ARG', 'invalid_token');
    }
    let info = await this.ensureValidated();
    if (!info.key) info = await this.verify();
    this.emitter.emit('capture', { state: 'waiting', token, windowMs: CAPTURE_WINDOW_MS, startedAt: Date.now() });
    try {
      const reply = await this.callWithTimeout('capture', token !== undefined ? { token } : {}, options.timeoutMs ?? this.commandTimeoutMs);
      const result = await verifyCaptureReply(reply, info, token);
      this.emitter.emit('capture', { state: 'captured', result });
      return result;
    } catch (error) {
      this.emitter.emit('capture', { state: 'failed', error });
      throw error;
    }
  }

  async sealArchive(manifestHash: string, createdAtUtc?: number): Promise<DeviceArchiveSeal> {
    if (!/^[0-9a-f]{64}$/.test(manifestHash)) {
      throw new DeviceCommandError('INVALID_ARG', 'manifest_hash must be 64 lowercase hexadecimal characters');
    }
    const payload: Record<string, unknown> = { manifest_hash: manifestHash };
    if (createdAtUtc !== undefined) {
      if (!Number.isSafeInteger(createdAtUtc) || createdAtUtc < 0) {
        throw new DeviceCommandError('INVALID_ARG', 'created_at_utc must be a non-negative integer');
      }
      if (createdAtUtc > 0) payload.created_at_utc = createdAtUtc;
    }
    const reply = await this.callWithTimeout('seal_archive', payload, Math.min(this.commandTimeoutMs, 5000)) as Record<string, unknown>;
    const deviceId = typeof reply?.device_id === 'string' ? reply.device_id : '';
    const algName = typeof reply?.alg === 'string' ? reply.alg : '';
    const publicKey = typeof reply?.public_key === 'string' ? reply.public_key : '';
    const signature = typeof reply?.signature === 'string' ? reply.signature : '';
    const sealTs = typeof reply?.created_at_utc === 'number' ? reply.created_at_utc : -1;
    if (!deviceId || !algName || !publicKey || !signature || !Number.isSafeInteger(sealTs) || sealTs < 0) {
      throw new DeviceCommandError('PROTOCOL_ERROR', 'seal_archive reply is missing required fields');
    }
    if (createdAtUtc !== undefined && createdAtUtc > 0 && sealTs !== createdAtUtc) {
      throw new DeviceCommandError('VERIFICATION_FAILED', `seal_archive returned timestamp ${sealTs}, expected ${createdAtUtc}`);
    }
    const alg = signatureAlgorithm(algName);
    if (!alg) {
      throw new DeviceCommandError('VERIFICATION_FAILED', `Unsupported device seal algorithm ${algName}`);
    }
    const rawPk = decodeBase64Strict(publicKey);
    if (!rawPk || rawPk.length !== alg.publicKeyBytes) {
      throw new DeviceCommandError('VERIFICATION_FAILED', 'Invalid device seal public_key');
    }
    const derivedId = Array.from(rawPk.subarray(0, 4), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    if (derivedId !== deviceId) {
      throw new DeviceCommandError('VERIFICATION_FAILED', `seal_archive device_id ${deviceId} does not match public key (${derivedId})`);
    }
    const canonical = archiveSealPayload(manifestHash, sealTs);
    if (!verifySignature(alg, publicKey, signature, canonical)) {
      throw new DeviceCommandError('VERIFICATION_FAILED', 'seal_archive returned an invalid cryptographic signature');
    }
    return {
      alg: algName,
      created_at_utc: sealTs,
      device_id: deviceId,
      public_key: publicKey,
      signature
    };
  }

  private async fetchStatus(): Promise<DeviceInfo> {
    const connection = await this.ensureConnection();
    const payload = await this.call('status', {});
    
    if (!payload || typeof payload !== 'object') {
        throw new Error('STATUS payload is invalid');
    }

    const record = payload as Record<string, unknown>;
    const id = typeof record.id === 'string' ? record.id : '';

    const info: DeviceInfo = {
        transportId: this.descriptor.transportId,
        transport: this.descriptor.transport,
        name: typeof record.name === 'string' ? record.name : undefined,
        id: id,
        key: typeof record.public_key === 'string' ? record.public_key : (record.public_key instanceof Uint8Array ? encodeBase64(record.public_key) : ''),
        capabilities: [],
        firmware: undefined,
        model: typeof record.model === 'string' ? record.model : undefined,
        product: typeof record.product === 'string' && record.product ? record.product : undefined,
        verified: false,
        sync_required: Boolean(record.needs_sync),
        counter: 0
    };

    this.infoValue = info;
    return info;
  }

  private async fetchInfo(): Promise<DeviceInfo> {
    const connection = await this.ensureConnection();
    const payload = await this.call('info', {}) as Record<string, unknown>;
    
    // Fetch certificates one by one
    const certs = [
      'attestation_dac',
      'attestation_manufacturer',
      'attestation_intermediate',
      'heartbeat_slac',
      'heartbeat',
      'heartbeat_intermediate'
    ];
    for (const name of certs) {
      try {
        const certRes = await this.call('get_certificate', { name }) as Record<string, unknown>;
        if (certRes && typeof certRes.der === 'string') {
          payload[`${name}_der`] = certRes.der;
        }
      } catch (err) {
        // Ignore errors for individual certs (might not exist)
      }
    }

    const normalized = parseInfoPayload(payload, this.descriptor, { requireAttestation: false });
    const result = normalized.attestation
      ? await verifyDeviceAttestation({
        id: normalized.attestation.id,
        key: normalized.attestation.key,
        attestationSig: normalized.attestation.attestationSig,
        attestationAlg: normalized.attestation.attestationAlg,
        attestationAlgReported: normalized.attestation.attestationAlgReported,
        certificateChain: normalized.attestation.certificateChain
      }, this.context.options?.revocationManager)
      : { ok: false, reason: 'INFO response missing attestation' };

    const info: DeviceInfo = {
        ...normalized.info,
        product: normalized.info.product ?? this.infoValue?.product,
        verified: result.ok
    };

    // Automatic Heartbeat if verified
    if (info.verified) {
        const now = Math.floor(Date.now() / 1000);
        const lastSync = info.lastSync ?? 0;
        if (now - lastSync > 24 * 3600 || info.sync_required) {
            try {
                const defaultApiUrl = (this.context as any).options?.apiUrl || 'https://api.lukuid.com';
                const extraHeaders: Record<string, string> = (this.context as any).options?.extraHeaders || {};
                const apiUrl = info.custom_heartbeat_url || defaultApiUrl;

                // 1. Push Telemetry to public API if enabled
                if (info.network_participation_enabled) {
                    try {
                        const telemetryResult = await this.call('telemetry', {}) as any;
                        const telemetry = telemetryResult?.data || [];
                        const normalizedTelemetry = normalizeTelemetryRows(Array.isArray(telemetry) ? telemetry : []);
                        const telemetrySignature = telemetryResult?.signature;
                        const telemetryCanonical = telemetryResult?.canonical_string;

                        if (normalizedTelemetry.length > 0) {
                            await fetch(`${apiUrl.replace(/\/$/, '')}/participate`, {
                                method: 'POST',
                                headers: { ...extraHeaders, 'Content-Type': 'application/json' },
                                body: JSON.stringify({
                                    device_id: info.id,
                                    rows: normalizedTelemetry,
                                    row_count: telemetryResult?.row_count ?? normalizedTelemetry.length,
                                    telemetry_chain_version: telemetryResult?.telemetry_chain_version,
                                    telemetry_chain_tail: telemetryResult?.telemetry_chain_tail,
                                    signature: telemetrySignature instanceof Uint8Array 
                                        ? encodeBase64(telemetrySignature) 
                                        : telemetrySignature,
                                    canonical_string: telemetryCanonical
                                })
                            });
                        }
                    } catch (e) {
                        // Ignore telemetry failure
                    }
                }

                // 2. Generate Heartbeat CSR
                const hbInit = await this.call('generate_heartbeat', {}) as any;
                const signature = hbInit?.signature;
                const csr = hbInit?.csr;
                const attestation = assembleCertificateChain(info as unknown as Record<string, unknown>) ?? hbInit?.attestation;
                const counter = hbInit?.counter;
                // generate_heartbeat signs the firmware version too; the API needs it to
                // verify the possession proof. Ask the device when info lacks it.
                let firmware = typeof info.firmware === 'string' ? info.firmware.trim() : '';
                if (!firmware) {
                    const deviceInfo = await this.call('info', {}).catch(() => null) as any;
                    firmware = typeof deviceInfo?.firmware === 'string' ? deviceInfo.firmware.trim() : '';
                }

                if (signature) {
                    const hbResponse = await fetch(`${apiUrl.replace(/\/$/, '')}/heartbeat`, {
                        method: 'POST',
                        headers: { ...extraHeaders, 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            device_id: info.id,
                            public_key: info.key,
                            signature: signature,
                            csr: csr,
                            attestation: attestation,
                            attestation_root_fingerprint: info.attestation_root_fingerprint,
                            counter: counter,
                            firmware: firmware || undefined,
                            // dotluku 1.2.0: a device that reports its alg signs it into the request.
                            alg: typeof hbInit?.alg === 'string' && hbInit.alg.length > 0 ? hbInit.alg : undefined,
                            source: {
                                platform: 'web',
                                version: '1.0.0', // SDK Version
                                bundle_id: typeof window !== 'undefined' ? window.location.origin : 'nodejs',
                                integration: 'js-sdk'
                            },
                            previous_state: {
                                last_sync_bucket: hbInit?.last_sync_bucket,
                                last_timestamp: hbInit?.latest_timestamp,
                                current_timestamp: hbInit?.current_timestamp,
                                last_intermediate_serial: hbInit?.last_intermediate_serial,
                                last_slac_serial: hbInit?.last_slac_serial
                            },
                            network_participation_enabled: info.network_participation_enabled || false
                        })
                    });
                    if (hbResponse.ok) {
                        const hbPayload = await hbResponse.json();
                        await this.call('set_heartbeat', {
                            slac_der: hbPayload.slac_der,
                            heartbeat_der: hbPayload.heartbeat_der,
                            intermediate_der: hbPayload.intermediate_der,
                            signature: hbPayload.signature,
                            timestamp: hbPayload.timestamp
                        });
                    }
                }
            } catch (error) {
                this.emitError('device.heartbeat', error);
            }
        }
    }

    this.infoValue = info;
    this.onValidated?.(info);
    return info;
  }

  private async ensureConnection(): Promise<Connection> {
    if (this.closed) {
      throw new Error('Device is closed');
    }

    if (this.connection) {
      return this.connection;
    }

    if (!this.connectionPromise) {
      this.connectionPromise = this.openConnectionFn()
        .then((connection) => {
          this.setupConnection(connection);
          this.connection = connection;
          return connection;
        })
        .catch((error) => {
          this.connectionPromise = null;
          throw error;
        });
    }

    return this.connectionPromise;
  }

  private setupConnection(connection: Connection): void {
    this.dataSubscription = connection.onData((chunk) => this.handleChunk(chunk));
    this.closeSubscription = connection.onClose?.((reason) => {
      void this.close(reason ?? 'disconnect');
    }) ?? null;
  }

  private handleChunk(chunk: Uint8Array): void {
    const frames = this.decoder.push(chunk);
    for (const frame of frames) {
      if (!isDeviceFrame(frame)) {
        continue;
      }

      this.emitter.emit('message', frame);
      
      // A frame is a response if:
      // 1. It has 'ok', 'err', or 'error' fields
      // 2. Its action name matches a pending command
      let isResponse = 'ok' in (frame as any) || 'err' in (frame as any) || 'error' in (frame as any);

      if (!isResponse) {
        for (const pending of this.pending.values()) {
          if (pending.action === (frame as any).action) {
            isResponse = true;
            break;
          }
        }
      }

      if (isResponse) {
        this.handleResponse(frame as ResponseFrame);
      } else {
        this.handleEvent(frame as EventFrame);
      }
    }
  }

  private handleResponse(frame: ResponseFrame): void {
    let id: string | undefined;
    let entry: PendingCommand | undefined;

    // 1. Try to match by request_id if provided (the device echoes CommandRequest.request_id
    // verbatim, so this is authoritative whenever it's present).
    // A reply whose request_id is not pending (a late reply to a timed-out call, or a
    // reply to a request this session did not send) is dropped, never handed to
    // another pending call of the same action.
    const echoed = (frame as any).request_id;
    const requestId = typeof echoed === 'string' && echoed.length > 0 ? echoed : undefined;
    const reqId = requestId ?? frame.id;
    if (typeof reqId === 'string') {
        id = reqId;
        entry = this.pending.get(id);
    }

    // 2. Fall back to matching by action name only for responses that carry no
    // request_id (e.g. firmware that predates this field). This is fragile under
    // concurrent same-action calls, which is exactly why (1) exists.
    if (!entry && requestId === undefined) {
        for (const [pendingId, pendingEntry] of this.pending) {
            if (pendingEntry.action === frame.action) {
                entry = pendingEntry;
                id = pendingId;
                break;
            }
        }
    }

    if (!entry || !id) {
      return;
    }

    // Streamed replies number every frame 1, 2, 3...: a gap, or an unnumbered frame
    // after numbered ones, means a lost frame. Fail closed instead of returning an
    // incomplete reply. Firmware that does not number frames is not checked.
    const frameSeq = (frame as unknown as Record<string, unknown>).frame_seq;
    const seqError = checkFrameSeq(entry, typeof frameSeq === 'number' ? frameSeq : undefined);
    if (seqError) {
      this.pending.delete(id);
      entry.reject(new DeviceCommandError('FRAME_SEQUENCE_GAP', seqError));
      return;
    }

    if (!frame.ok) {
      this.pending.delete(id);
      const error: Record<string, unknown> & { code: string; msg?: string } =
        frame.err && typeof frame.err === 'object'
          ? frame.err as Record<string, unknown> & { code: string; msg?: string }
          : {
              code: frame.error_code ?? 'DEVICE_ERROR',
              msg: frame.message ?? frame.error ?? 'Command failed'
            };
      entry.reject(new DeviceCommandError(error.code, error.msg, error));
      return;
    }

    const record = frame as unknown as Record<string, unknown>;
    const hasMore = record.has_more === true;

    if (Array.isArray(record.data)) {
      entry.chunks.data.push(...record.data);
    }
    const recordBatches = record.record_batches as { batches?: unknown[] } | undefined;
    if (recordBatches && Array.isArray(recordBatches.batches)) {
      entry.chunks.batches.push(...recordBatches.batches);
    }
    const historicalExport = record.historical_export as { entries?: unknown[] } | undefined;
    if (historicalExport && Array.isArray(historicalExport.entries)) {
      entry.chunks.exportEntries.push(...historicalExport.entries);
    }

    if (hasMore) {
      // More chunks are coming for this same request_id: keep the pending entry
      // alive and push the timeout out so a long multi-chunk stream doesn't
      // spuriously expire while the device is still actively sending.
      entry.armTimeout();
      return;
    }

    this.pending.delete(id);

    const accumulated = entry.chunks;
    if (accumulated.data.length === 0 && accumulated.batches.length === 0 && accumulated.exportEntries.length === 0) {
      entry.resolve('data' in frame && frame.data !== undefined ? frame.data : frame);
      return;
    }

    const merged: Record<string, unknown> = { ...record };
    if (accumulated.data.length > 0 || Array.isArray(record.data)) {
      merged.data = accumulated.data;
    }
    if (accumulated.batches.length > 0 || recordBatches) {
      merged.record_batches = { ...recordBatches, batches: accumulated.batches };
    }
    if (accumulated.exportEntries.length > 0 || historicalExport) {
      merged.historical_export = { ...historicalExport, entries: accumulated.exportEntries };
    }
    entry.resolve(merged);
  }

  private handleEvent(frame: EventFrame): void {
    this.emitter.emit('event', { key: frame.action, data: frame.data });
  }

  private emitError(where: string, error: unknown): void {
    this.logger?.('error', where, { error: serializeError(error), deviceId: this.descriptor.transportId });
    this.emitter.emit('error', { where, error });
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error('Device is closed');
    }
  }
}

interface PendingCommand {
  action: string;
  chunks: {
    data: unknown[];
    batches: unknown[];
    exportEntries: unknown[];
  };
  /** Highest `frame_seq` received for this reply (0: none yet). */
  lastFrameSeq: number;
  armTimeout(): void;
  resolve(value: unknown): void;
  reject(error: unknown): void;
}

function checkFrameSeq(entry: PendingCommand, frameSeq: number | undefined): string | null {
  if (frameSeq === undefined) {
    return entry.lastFrameSeq > 0 ? `unnumbered frame after frame ${entry.lastFrameSeq}` : null;
  }
  if (frameSeq !== entry.lastFrameSeq + 1) {
    return `expected frame ${entry.lastFrameSeq + 1}, received frame ${frameSeq}`;
  }
  entry.lastFrameSeq = frameSeq;
  return null;
}

function isDeviceFrame(value: unknown): value is DeviceFrame {
  if (!value || typeof value !== 'object') {
    return false;
  }

  const frame = value as Record<string, unknown>;
  return typeof frame.action === 'string';
}

export function parseInfoPayload(
  payload: unknown,
  descriptor: DeviceDescriptor,
  options: ParseInfoPayloadOptions = {}
): NormalizedInfo {
  const requireAttestation = options.requireAttestation ?? true;

  if (!payload || typeof payload !== 'object') {
    throw new Error('INFO payload is invalid');
  }

  const record = payload as Record<string, unknown>;
  const id = typeof record.id === 'string' ? record.id : undefined;
  if (!id || id.length === 0) {
    throw new Error('INFO response missing id');
  }

  const key = typeof record.key === 'string'
    ? record.key
    : (record.key instanceof Uint8Array ? bytesToBase64(record.key) : undefined);
  if (!key || key.length === 0) {
    throw new Error('INFO response missing key');
  }

  const attestationSig = typeof record.signature === 'string'
    ? record.signature
    : (record.signature instanceof Uint8Array
      ? bytesToBase64(record.signature)
      : undefined);
  if (requireAttestation && (!attestationSig || attestationSig.length === 0)) {
    throw new Error('INFO response missing attestation');
  }
  const certificateChain = assembleCertificateChain(record);

  // C code does not send capabilities, assume defaults
  const capabilities: string[] = []; 

  // The device key's Signature Algorithm Registry name (dotluku "Signature Algorithms").
  // Firmware that predates the `alg` field sends none, and its key is always ML-DSA-65.
  const attestationAlg = typeof record.alg === 'string' && record.alg.length > 0
    ? record.alg
    : LEGACY_UNDECLARED_DEVICE_ALG;

  const slac = record.slac as Record<string, unknown> | undefined;
  const lastSync = typeof slac?.valid_from === 'number' ? slac.valid_from : undefined;
  const counter = typeof record.counter === 'number' ? record.counter : 0;

  const info: DeviceInfo = {
    ...descriptor,
    id,
    key,
    alg: attestationAlg,
    capabilities,
    firmware: typeof record.firmware === 'string' ? record.firmware : undefined,
    model: typeof record.model === 'string' ? record.model : undefined,
    signature: attestationSig ?? null,
    attestation_dac_der:
      typeof record.attestation_dac_der === 'string' ? record.attestation_dac_der : null,
    attestation_manufacturer_der:
      typeof record.attestation_manufacturer_der === 'string'
        ? record.attestation_manufacturer_der
        : null,
    attestation_intermediate_der:
      typeof record.attestation_intermediate_der === 'string'
        ? record.attestation_intermediate_der
        : null,
    attestation_root_fingerprint:
      typeof record.attestation_root_fingerprint === 'string'
        ? record.attestation_root_fingerprint
        : null,
    heartbeat_slac_der:
      typeof record.heartbeat_slac_der === 'string' ? record.heartbeat_slac_der : null,
    heartbeat_der:
      typeof record.heartbeat_der === 'string' ? record.heartbeat_der : null,
    heartbeat_intermediate_der:
      typeof record.heartbeat_intermediate_der === 'string'
        ? record.heartbeat_intermediate_der
        : null,
    heartbeat_root_fingerprint:
      typeof record.heartbeat_root_fingerprint === 'string'
        ? record.heartbeat_root_fingerprint
        : null,
    name: typeof record.name === 'string' ? record.name : descriptor.name,
    verified: false,
    lastSync,
    sync_required: typeof record.sync_required === 'boolean' ? record.sync_required : false,
    counter,
    custom_heartbeat_url:
      typeof record.custom_heartbeat_url === 'string'
        ? record.custom_heartbeat_url
        : (typeof record.custom_url === 'string' ? record.custom_url : null),
    network_participation_enabled: typeof record.network_participation_enabled === 'boolean'
      ? record.network_participation_enabled
      : false,
    bio_reporting: typeof record.bio_reporting === 'boolean' ? record.bio_reporting : true,
    wifi_ssid: typeof record.wifi_ssid === 'string' ? record.wifi_ssid : null,
    wifi_password_set: typeof record.wifi_password_set === 'boolean' ? record.wifi_password_set : false,
    upload_mode: typeof record.upload_mode === 'number' ? record.upload_mode : undefined,
    upload_destination: typeof record.upload_destination === 'string' ? record.upload_destination : null,
    upload_topic: typeof record.upload_topic === 'string' ? record.upload_topic : null,
    upload_auth: typeof record.upload_auth === 'number' ? record.upload_auth : undefined,
    upload_token_type: typeof record.upload_token_type === 'number' ? record.upload_token_type : undefined,
    upload_token_key: typeof record.upload_token_key === 'string' ? record.upload_token_key : null,
    upload_frequency: typeof record.upload_frequency === 'number' ? record.upload_frequency : undefined,
    record_interval: typeof record.record_interval === 'number' ? record.record_interval : undefined,
  };

  const attestation = attestationSig
    ? {
        id,
        key,
        attestationSig,
        certificateChain,
        attestationAlg,
        attestationAlgReported: typeof record.alg === 'string' && record.alg.length > 0
      }
    : undefined;

  return { info, attestation };
}

function generateRequestId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }

  return Math.random().toString(16).slice(2) + Date.now().toString(16);
}

function serializeError(error: unknown): Record<string, unknown> {
  if (error instanceof DeviceTrustError) {
    return {
      name: error.name,
      message: error.message,
      code: error.code,
      id: error.id,
      reason: error.reason,
      attemptedKeyIds: error.attemptedKeyIds
    };
  }

  if (error instanceof Error) {
    return { name: error.name, message: error.message }; // stack intentionally omitted
  }

  return { message: String(error) };
}

interface NormalizedInfo {
  info: DeviceInfo;
  attestation?: DeviceAttestationInputs;
}

/**
 * Asks every eligible connected LukuID device to hardware-attest `manifestRaw`:
 * originating devices first, then same-root co-witnesses (attaching witness DAC chains).
 */
export async function sealArchiveWithConnectedDevices(
  manifestRaw: string,
  archiveRootFingerprint: string | undefined,
  archiveDevicePublicKeys: readonly string[],
  connectedDevices: readonly Device[]
): Promise<DeviceArchiveSeal[]> {
  if (connectedDevices.length === 0) return [];
  const manifestHash = await archiveSealManifestHash(manifestRaw);
  const originPks = new Set(archiveDevicePublicKeys.filter((pk) => pk.length > 0));
  const expectedRoot = archiveRootFingerprint?.trim().toLowerCase() || undefined;

  const ordered: Array<{ device: Device; isOrigin: boolean }> = [];
  const seenIds = new Set<string>();

  for (const dev of connectedDevices) {
    const isOrigin = !!dev.info.key && originPks.has(dev.info.key);
    if (isOrigin && !seenIds.has(dev.info.id)) {
      seenIds.add(dev.info.id);
      ordered.push({ device: dev, isOrigin: true });
    }
  }
  for (const dev of connectedDevices) {
    if (seenIds.has(dev.info.id)) continue;
    const infoRec = dev.info as unknown as Record<string, unknown>;
    const hasDac = typeof infoRec.attestation_dac_der === 'string' && infoRec.attestation_dac_der.length > 0;
    if (!hasDac) continue;
    const devRoot = typeof infoRec.attestation_root_fingerprint === 'string'
      ? infoRec.attestation_root_fingerprint.trim().toLowerCase()
      : undefined;
    const sameRoot = !expectedRoot || (!!devRoot && devRoot === expectedRoot);
    if (sameRoot) {
      seenIds.add(dev.info.id);
      ordered.push({ device: dev, isOrigin: false });
    }
  }
  if (ordered.length === 0) return [];

  const attachWitnessDac = (seal: DeviceArchiveSeal, dev: Device, isOrigin: boolean): DeviceArchiveSeal => {
    if (isOrigin) return seal;
    const infoRec = dev.info as unknown as Record<string, unknown>;
    return {
      ...seal,
      attestation_dac_der: typeof infoRec.attestation_dac_der === 'string' ? infoRec.attestation_dac_der : undefined,
      attestation_manufacturer_der: typeof infoRec.attestation_manufacturer_der === 'string' ? infoRec.attestation_manufacturer_der : undefined,
      attestation_intermediate_der: typeof infoRec.attestation_intermediate_der === 'string' ? infoRec.attestation_intermediate_der : undefined,
      attestation_root_fingerprint: typeof infoRec.attestation_root_fingerprint === 'string' ? infoRec.attestation_root_fingerprint : undefined
    };
  };

  const results: DeviceArchiveSeal[] = [];
  let sharedTs: number | undefined;
  let remainingStart = ordered.length;

  for (let i = 0; i < ordered.length; i += 1) {
    const { device, isOrigin } = ordered[i];
    try {
      const seal = await device.sealArchive(manifestHash);
      sharedTs = seal.created_at_utc;
      results.push(attachWitnessDac(seal, device, isOrigin));
      remainingStart = i + 1;
      break;
    } catch {
      // Older firmware or unsynced trusted time: skip cleanly.
    }
  }

  if (sharedTs !== undefined && remainingStart < ordered.length) {
    const settled = await Promise.allSettled(
      ordered.slice(remainingStart).map(async ({ device, isOrigin }) => {
        const seal = await device.sealArchive(manifestHash, sharedTs);
        return attachWitnessDac(seal, device, isOrigin);
      })
    );
    for (const outcome of settled) {
      if (outcome.status === 'fulfilled') results.push(outcome.value);
    }
  }

  return results;
}
