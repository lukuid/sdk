// SPDX-License-Identifier: Apache-2.0
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { verifyDeviceAttestation } from '../src/attestation.js';
import crypto from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LukuFile, type JsonObject } from '../src/index.js';
import { createTestPki, issueDac, mldsaKey, signText } from './helpers/mldsa-pki.js';

// Polyfill webcrypto for Node test runner if needed (Node 19+ has it globally)
if (!globalThis.crypto) {
    globalThis.crypto = crypto as any;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveSamplesDir(): string {
    let current = __dirname;

    while (true) {
        for (const version of ['1.0.0', '1.0']) {
            const candidate = path.join(current, 'samples', 'dotluku', 'dev', version);
            if (existsSync(candidate)) {
                return candidate;
            }
        }

        const parent = path.dirname(current);
        if (parent === current) {
            break;
        }
        current = parent;
    }

    return path.join(__dirname, 'samples', 'dotluku', 'dev', '1.0.0');
}

const samplesDir = resolveSamplesDir();

function chunkBase64(value: string): string {
    return value.replace(/.{1,64}/g, (chunk) => `${chunk}\n`);
}

function pemFromDerBase64(value: unknown): string | undefined {
    if (typeof value !== 'string' || value.trim().length === 0) {
        return undefined;
    }
    return `-----BEGIN CERTIFICATE-----\n${chunkBase64(value.replace(/\s+/g, ''))}-----END CERTIFICATE-----\n`;
}

const pki = createTestPki('lukuid-dev');

function chainFor(dacPem: string): string {
    return [dacPem, Buffer.from(pki.manufacturerCert.der).toString('base64'), Buffer.from(pki.intermediateCert.der).toString('base64')]
        .map((value, index) => index === 0 ? value : pemFromDerBase64(value) as string)
        .join('');
}

describe('Device Attestation', () => {
    it('fails with missing signature', async () => {
        const device = mldsaKey();
        const result = await verifyDeviceAttestation({
            id: 'u1',
            key: device.publicKeyBase64,
            attestationSig: ''
        });
        assert.strictEqual(result.ok, false);
        assert.strictEqual(result.reason, 'Missing DAC certificate chain');
    });

    it('fails with invalid base64 signature', async () => {
        const device = mldsaKey();
        const result = await verifyDeviceAttestation({
            id: 'u1',
            key: device.publicKeyBase64,
            attestationSig: 'not-base64!',
            certificateChain: chainFor(issueDac(pki, device.publicKey).pem),
            trustProfile: 'dev',
            testOnlyTrustedRootsPem: pki.roots
        });
        assert.strictEqual(result.ok, false);
    });

    it('fails with wrong length signature', async () => {
        const device = mldsaKey();
        const result = await verifyDeviceAttestation({
            id: 'u1',
            key: device.publicKeyBase64,
            attestationSig: 'AAAAAA==',
            certificateChain: chainFor(issueDac(pki, device.publicKey).pem),
            trustProfile: 'dev',
            testOnlyTrustedRootsPem: pki.roots
        });
        assert.strictEqual(result.ok, false);
        assert.strictEqual(result.reason, 'Attestation signature is not a 3309-byte ML-DSA-65 signature');
    });

    it('fails verification with random signature', async () => {
        const device = mldsaKey();
        const result = await verifyDeviceAttestation({
            id: 'u1',
            key: device.publicKeyBase64,
            attestationSig: Buffer.alloc(3309).toString('base64'),
            certificateChain: chainFor(issueDac(pki, device.publicKey).pem),
            trustProfile: 'dev',
            testOnlyTrustedRootsPem: pki.roots
        });
        assert.strictEqual(result.ok, false);
        assert.strictEqual(result.reason, 'Attestation signature verification failed against the device key');
    });

    it('rejects a legacy Ed25519 key and the shipped Ed25519/ECDSA DAC sample chain', async () => {
        const samplePath = path.join(samplesDir, 'first-passable-verification-sample.luku');
        const archive = await LukuFile.openBytes(new Uint8Array(await readFile(samplePath)));
        const block = archive.blocks[0];
        const record = block.batch[0];
        const identity = record.identity as JsonObject | undefined;
        const certificateChain = [
            pemFromDerBase64(block.attestation_dac_der),
            pemFromDerBase64(block.attestation_manufacturer_der),
            pemFromDerBase64(block.attestation_intermediate_der)
        ].filter((value): value is string => Boolean(value)).join('');

        const legacy = await verifyDeviceAttestation({
            id: block.device.device_id,
            key: block.device.public_key,
            dacSerial: typeof identity?.dac_serial === 'string' ? identity.dac_serial : '',
            certificateChain,
            trustProfile: 'dev'
        });
        assert.strictEqual(legacy.ok, false);
        assert.match(legacy.reason ?? '', /RECORD_ALG_UNSUPPORTED/);

        // The legacy chain itself is rejected even for an ML-DSA-65 key: its DAC is ECDSA.
        const chainOnly = await verifyDeviceAttestation({
            id: block.device.device_id,
            key: mldsaKey().publicKeyBase64,
            dacSerial: 'ff',
            certificateChain,
            trustProfile: 'dev'
        });
        assert.strictEqual(chainOnly.ok, false);
        assert.strictEqual(chainOnly.algUnsupported, true);
    });

    it('verifies an ML-DSA-65 DAC chain and info signature in browser mode', async () => {
        const device = mldsaKey();
        const dac = issueDac(pki, device.publicKey);
        const originalProcess = (globalThis as { process?: unknown }).process;
        try {
            Object.defineProperty(globalThis, 'process', {
                value: undefined,
                configurable: true,
                writable: true
            });

            const result = await verifyDeviceAttestation({
                id: 'DEV-1',
                key: device.publicKeyBase64,
                attestationSig: signText(device.secretKey, `DEV-1:${device.publicKeyBase64}`),
                dacSerial: dac.serialHex,
                vendor: 'LUKUID',
                certificateChain: chainFor(dac.pem),
                trustProfile: 'dev',
                testOnlyTrustedRootsPem: pki.roots
            });
            assert.strictEqual(result.ok, true, result.reason);
        } finally {
            Object.defineProperty(globalThis, 'process', {
                value: originalProcess,
                configurable: true,
                writable: true
            });
        }
    });

    it('accepts DAC attestation when the DAC has since expired (DAC anchor rule)', async () => {
        const device = mldsaKey();
        // Valid for two hours from 2021: the anchor notBefore + 60 min is inside, today is not.
        const dac = issueDac(pki, device.publicKey, 'LUKUID', { notBefore: '20210101000000Z', notAfter: '20210101020000Z' });
        const result = await verifyDeviceAttestation({
            id: 'DEV-1',
            key: device.publicKeyBase64,
            dacSerial: dac.serialHex,
            vendor: 'LUKUID',
            certificateChain: chainFor(dac.pem),
            trustProfile: 'dev',
            testOnlyTrustedRootsPem: pki.roots
        });
        assert.strictEqual(result.ok, true, result.reason);
    });

    it('rejects a DAC whose serial is not the bound dac_serial', async () => {
        const device = mldsaKey();
        const dac = issueDac(pki, device.publicKey);
        const result = await verifyDeviceAttestation({
            id: 'DEV-1',
            key: device.publicKeyBase64,
            dacSerial: `${dac.serialHex}00`,
            certificateChain: chainFor(dac.pem),
            trustProfile: 'dev',
            testOnlyTrustedRootsPem: pki.roots
        });
        assert.strictEqual(result.ok, false);
        assert.match(result.reason ?? '', /does not match bound dac_serial/);
    });
});
