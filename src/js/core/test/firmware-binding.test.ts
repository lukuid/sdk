// SPDX-License-Identifier: Apache-2.0
// Every device-signed record binds the firmware that signed it (dotluku "Firmware Binding").
// The archives are generated ML-DSA-65 exports under a throwaway test PKI (the committed
// test-PKI samples are legacy Ed25519 evidence and are rejected, see luku.test.ts).
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createHash, webcrypto } from 'node:crypto';
import { LukuFile, type JsonObject } from '../src/index.js';
import { createTestDevice, createTestPki, exporterSigner, genesisLink, link, signRecord, type TestDevice } from './helpers/mldsa-pki.js';

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto as Crypto;
}

// Index of `firmware` in each type's canonical string, and whether it lives in `payload`.
// (dotluku 1.2.0 Algorithm Binding: `alg` follows public_key, so every index is one later.)
const SLOT: Record<string, { index: number; inPayload: boolean }> = {
  scan: { index: 10, inPayload: true },
  environment: { index: 8, inPayload: true },
  attachment: { index: 8, inPayload: false },
  custody: { index: 8, inPayload: false },
  location: { index: 7, inPayload: false }
};

// ML-DSA-65 exports shaped like the Environment card and Animal Reader exports: one native
// record (bound to its DAC/SLAC) followed by attested attachment, custody and location records.
const pki = createTestPki('lukuid-test');
const verifyOptions = { trustProfile: 'test', testOnlyTrustedRootsPem: pki.roots };
const SAMPLES = ['firmware-bound-environment', 'firmware-bound-reader', 'before-firmware-binding'];
const built = new Map<string, Uint8Array>();
const NOTE = new TextEncoder().encode('attested note');
const NOTE_SHA256 = createHash('sha256').update(NOTE).digest('hex');

function nativeRecord (device: TestDevice, name: string): JsonObject {
  const previous = genesisLink(device.key.publicKeyBase64);
  if (name === 'firmware-bound-reader') {
    return signRecord({
      type: 'scan', id: 'SCAN-1', previous_signature: previous, identity: { ...device.identity },
      payload: { ctr: 5, timestamp_utc: 1000, uptime_us: 1, profile: 'animal', nonce: '', firmware: 'v1.0.0', protocol: 'FDX-B', scan_version: '1.0.0', tag_id: '982000000000001', temperature_c: 38.5 }
    }, device);
  }
  const payload: JsonObject = { ctr: 5, timestamp_utc: 1000, uptime_us: 1, battery_percent: 80, temp_c: 21.5, tamper: false };
  if (name === 'firmware-bound-environment') payload.firmware = 'v1.0.0';
  return signRecord({ type: 'environment', id: 'ENV-1', previous_signature: previous, identity: { ...device.identity }, payload }, device);
}

async function buildSample (name: string): Promise<Uint8Array> {
  const device = createTestDevice(pki);
  const native = nativeRecord(device, name);
  const firmware = name === 'before-firmware-binding' ? {} : { firmware: 'v1.0.0' };
  const parent = { parent_id: String(native.id), parent_signature: link(String(native.signature)) };
  const records = name === 'before-firmware-binding' ? [native] : [
    native,
    signRecord({ type: 'attachment', id: 'ATT-1', ...parent, timestamp_utc: 1001, ...firmware, checksum: NOTE_SHA256, mime: 'text/plain', title: 'Note' }, device),
    signRecord({ type: 'custody', id: 'CUS-1', ...parent, timestamp_utc: 1002, ...firmware, payload: { context_ref: 'shipment-1', event: 'handoff', status: 'received' } }, device),
    signRecord({ type: 'location', ...parent, timestamp_utc: 1003, ...firmware, lat: 60.1699, lng: 24.9384 }, device)
  ];
  const block = await LukuFile.buildBlockFromRecords(0, 1000, null,
    { device_id: device.deviceId, public_key: device.key.publicKeyBase64, vendor: device.vendor }, records, device.commonCerts);
  return (await LukuFile.exportBlocksWithManifest([block], { [NOTE_SHA256]: NOTE }, name, {}, exporterSigner())).saveToBytes();
}

async function open (name: string): Promise<LukuFile> {
  if (!built.has(name)) built.set(name, await buildSample(name));
  return LukuFile.openBytes(built.get(name) as Uint8Array);
}
async function criticalCodes (luku: LukuFile): Promise<string[]> {
  return (await luku.verify(verifyOptions)).filter((i) => i.criticality === 'critical').map((i) => i.code);
}
function recordAt (luku: LukuFile, index: number): JsonObject {
  return (luku.blocks[0].batch as JsonObject[])[index];
}
function holder (record: JsonObject): JsonObject {
  return SLOT[String(record.type)].inPayload ? (record.payload as JsonObject) : record;
}
function setSlot (record: JsonObject, value: string | null): void {
  const parts = String(record.canonical_string).split(':');
  const { index } = SLOT[String(record.type)];
  if (value === null) parts.splice(index, 1); else parts[index] = value;
  record.canonical_string = parts.join(':');
}
async function tampered (name: string, index: number, edit: (record: JsonObject) => void): Promise<string[]> {
  const luku = await open(name);
  edit(recordAt(luku, index));
  return criticalCodes(luku);
}

describe('firmware binding', () => {
  it('the firmware-bound samples verify', async () => {
    for (const name of SAMPLES.slice(0, 2)) assert.deepEqual(await criticalCodes(await open(name)), [], name);
  });

  it('every record signs its firmware as the last structural-prefix field', async () => {
    const seen: string[] = [];
    for (const name of SAMPLES.slice(0, 2)) {
      for (const record of (await open(name)).blocks[0].batch as JsonObject[]) {
        const type = String(record.type);
        assert.equal(holder(record).firmware, 'v1.0.0', `${name} ${type}`);
        assert.equal(String(record.canonical_string).split(':')[SLOT[type].index], 'v1.0.0', `${name} ${type}`);
        seen.push(type);
      }
    }
    assert.deepEqual(seen.sort(), ['attachment', 'attachment', 'custody', 'custody', 'environment', 'location', 'location', 'scan']);
  });

  it('a changed or removed firmware field is a canonical mismatch', async () => {
    for (const name of SAMPLES.slice(0, 2)) {
      for (let index = 0; index < 4; index++) {
        let codes = await tampered(name, index, (r) => { holder(r).firmware = 'v9.9.9'; });
        assert.ok(codes.includes('RECORD_CANONICAL_MISMATCH'), `${name}[${index}] ${codes.join(',')}`);
        assert.ok(!codes.includes('RECORD_SIGNATURE_INVALID'), `${name}[${index}] ${codes.join(',')}`);
        codes = await tampered(name, index, (r) => { delete holder(r).firmware; });
        assert.ok(codes.includes('RECORD_CANONICAL_MISMATCH'), `${name}[${index}] removed ${codes.join(',')}`);
      }
    }
  });

  it('a firmware changed in the signed string fails the signature', async () => {
    for (const name of SAMPLES.slice(0, 2)) {
      for (let index = 0; index < 4; index++) {
        const codes = await tampered(name, index, (r) => { holder(r).firmware = 'v9.9.9'; setSlot(r, 'v9.9.9'); });
        assert.ok(codes.includes('RECORD_SIGNATURE_INVALID'), `${name}[${index}] ${codes.join(',')}`);
        assert.ok(!codes.includes('RECORD_CANONICAL_MISMATCH'), `${name}[${index}] ${codes.join(',')}`);
      }
    }
  });

  it('records from before firmware binding verify with a RECORD_FIRMWARE_MISSING warning', async () => {
    const legacy = await open('before-firmware-binding');
    const issues = await legacy.verify(verifyOptions);
    assert.deepEqual(issues.filter((i) => i.criticality === 'critical'), []);
    const warned = issues.filter((i) => i.code === 'RECORD_FIRMWARE_MISSING');
    assert.ok(warned.length > 0);
    assert.ok(warned.every((i) => i.criticality === 'warning'));
    for (const name of SAMPLES.slice(0, 2)) {
      assert.ok(!(await (await open(name)).verify(verifyOptions)).some((i) => i.code === 'RECORD_FIRMWARE_MISSING'), name);
    }
  });

  it('a firmware-bound record cannot pass as one from before the rule', async () => {
    for (const name of SAMPLES.slice(0, 2)) {
      for (let index = 0; index < 4; index++) {
        if (recordAt(await open(name), index).type === 'scan') continue; // scan has always had the slot
        const luku = await open(name);
        const record = recordAt(luku, index);
        delete holder(record).firmware;
        setSlot(record, null);
        const issues = await luku.verify(verifyOptions);
        const codes = issues.filter((i) => i.criticality === 'critical').map((i) => i.code);
        assert.ok(issues.some((i) => i.code === 'RECORD_FIRMWARE_MISSING'), `${name}[${index}]`);
        assert.ok(codes.includes('RECORD_SIGNATURE_INVALID'), `${name}[${index}] ${codes.join(',')}`);
        assert.ok(!codes.includes('RECORD_CANONICAL_MISMATCH'), `${name}[${index}] ${codes.join(',')}`);
      }
    }
  });
});
