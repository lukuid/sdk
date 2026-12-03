import assert from 'node:assert/strict';
import { LukuFile } from '../src/index.js';
import { readFileSync } from 'fs';

// The committed sample envelope is legacy Ed25519 evidence: rejected, never verified.
const envelope = JSON.parse(readFileSync('../../../samples/envelopes/dev/1.0.0/valid_envelope.json', 'utf8'));

LukuFile.verifyEnvelope(envelope, { 
    allowUntrustedRoots: false,
    skipCertificateTemporalChecks: true,
    trustProfile: 'dev'
}).then(issues => {
    console.log('ISSUES:', issues);
    assert.ok(issues.some((issue) => issue.code === 'RECORD_ALG_UNSUPPORTED' && issue.criticality === 'critical'));
});
