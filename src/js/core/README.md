# LukuID Core for JavaScript

`@lukuid/core` exposes the low-level primitives behind the JavaScript SDK.

Use it if you are building your own transport, embedding LukuID archive verification into another runtime, or composing a custom SDK surface. If you want the batteries-included package, use `@lukuid/sdk` instead.

## Install

```bash
npm install @lukuid/core
```

## What it provides

- `.luku` parsing and verification primitives
- frame encoder and decoder helpers
- device factory and validation helpers
- shared transport and device types

## Quick start

```ts
import { parseLukuFile } from "@lukuid/core";

const result = await parseLukuFile(fileBytes);

console.log(result.verified);
console.log(result.items.length);
```

Build a validated device controller from your own transport connection:

```ts
import { createDevice } from "@lukuid/core";

const controller = createDevice({
  descriptor,
  openConnection
});

await controller.ensureValidated();
console.log(controller.device.info.id);
```

## Parse envelope

Use the core archive primitives to verify a single JSON envelope:

```ts
import { LukuFile } from "@lukuid/core";

const issues = await LukuFile.verifyEnvelope(envelopeJson, {
  trustProfile: "prod"
});

console.log(issues);
```

## Signature algorithm: ML-DSA-65 only (breaking)

Every LukuID signature this package verifies or makes is ML-DSA-65 (FIPS 204, pure, empty
context): records, envelopes, `manifest.sig`, DAC/SLAC and authority chains, the signed CRL and
LukuID-rooted external identities. Legacy Ed25519/ECDSA evidence is rejected with
`RECORD_ALG_UNSUPPORTED`; there is no fallback.

- Exporting: the exporter signer is an ML-DSA-65 key pair `{ secretKey, publicKey }` (raw
  4032/1952 bytes). Create one with `generateExporterSigner()` (or `generateExporterSigner(seed)`
  from a 32-byte ML-DSA-65 seed). The manifest always publishes `exporter_public_key` with
  `exporter_alg: "ML-DSA-65"`. The former WebCrypto Ed25519 `{ privateKey, publicKey }` signer is gone.
- `verifyRecordEd25519Signature` is replaced by `verifyRecordSignature` (ML-DSA-65);
  `spkiMatchesEd25519PublicKey` by `spkiMatchesMlDsa65PublicKey`.
- Detached `dac_signature`/`heartbeat_signature` are removed: records bind
  `identity.dac_serial`, `identity.slac_serial` and `identity.last_sync_utc` through the
  canonical string's Identity Binding Suffix. `verifyDeviceAttestation` takes `dacSerial`
  (records) or the device-info `attestationSig`; `verifyHeartbeatAttestation` takes `key`,
  `slacSerial` and `lastSyncUtc`. `buildRecordAttestationPayload`/`buildRecordHeartbeatPayload`
  are removed.
- `previous_signature`/`parent_signature` are Signature Digest Links
  (`signatureDigestLink()`), and the genesis link is `genesisLinkForPublicKey()`.
- `RevocationManager.isRevoked()` takes the certificate's SubjectPublicKeyInfo DER.
- `testOnlyTrustedRootsPem` (verify options) is for tests only; leave it unset in production.

## Documentation

- JS guide: https://github.com/lukuid/sdk/blob/main/docs/js.md
- Verification guide: https://github.com/lukuid/sdk/blob/main/docs/verification.md
