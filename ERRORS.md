# LukuID Verification Errors

This document lists the error codes produced by LukuID SDK verification functions (`verify`, `verify_envelope`, `LukuFile.verify`, etc.) and their meanings.

| Error Code | Criticality | Description |
|------------|-------------|-------------|
| `MANIFEST_SIGNATURE_MISSING` | Critical | The archive manifest is missing a signature or the `manifest.sig` file is empty. |
| `MANIFEST_SIGNATURE_INVALID` | Critical | The manifest signature failed cryptographic verification against the exporter's public key. |
| `ARCHIVE_SEALS_MISSING` | Critical | The required `seals.json` file is absent. |
| `ARCHIVE_SEALS_MALFORMED` | Critical | The seal envelope or a seal has invalid required fields. |
| `ARCHIVE_SEALS_MANIFEST_HASH_MISMATCH` | Critical | The seal envelope does not contain SHA-256 of the exact `manifest.json` bytes. |
| `ARCHIVE_SELF_SEAL_MISSING` | Critical | No valid mandatory self seal is present. |
| `ARCHIVE_SELF_SEAL_INVALID` | Critical | A self-seal signature or verification key is invalid, or the seal's `alg` is not in the Signature Algorithm Registry. |
| `ARCHIVE_PLATFORM_SEAL_INVALID` | Critical | A supported platform seal failed signature, pinned-root, chain, or attestation checks. |
| `ARCHIVE_PLATFORM_SEAL_UNSUPPORTED` | Warning | The SDK cannot independently verify this platform seal. It is not counted as trusted platform evidence. |
| `ARCHIVE_AUTHORITY_SEAL_UNSUPPORTED` | Warning | Authority seals are reserved; no authority trust policy is implemented. |
| `EXPORTER_KEY_MISSING` | Warning | The archive does not declare an `exporter_public_key`, preventing offline manifest verification. |
| `BLOCKS_HASH_MISMATCH` | Critical | The SHA-256 hash of the `blocks.jsonl` file does not match the hash recorded in the manifest. |
| `BLOCK_CHAIN_BROKEN` | Critical | A block's `previous_block_hash` field does not match the hash of the preceding block. |
| `BLOCK_BATCH_HASH_INVALID` | Critical | The block's `batch_hash` does not match the ordered concatenation of record signatures within that block. |
| `BLOCK_CANONICAL_MISMATCH` | Critical | The block's `block_canonical_string` does not match the recomputed canonical representation. |
| `BLOCK_HASH_INVALID` | Critical | The block's hash does not match the hash of its canonical string. |
| `RECORD_CHAIN_BROKEN` | Critical | A record's `previous_signature` is not the base64 SHA-256 of the raw signature of the previous record from the same device (dotluku "Signature Digest Link"). |
| `GENESIS_HASH_MISMATCH` | Critical | A device's first record (counter 0) has a `previous_signature` that doesn't match its declared `genesis_hash`; or a Genesis Record (native record whose `previous_signature` equals the base64 SHA-256 of its raw public key) whose `genesis_hash` differs from `previous_signature`, or a first record whose public key is missing or not a key of a registry signature algorithm. |
| `COUNTER_REGRESSION` | Critical | A record was found with a counter value lower than or equal to a previous record from the same device. |
| `TIME_REGRESSION` | Critical | A record's `timestamp_utc` is earlier than a previous record from the same device. |
| `CONTINUITY_GAP_EXCEEDED` | Critical | The time gap between two native records exceeds the threshold defined in the archive's continuity policy. |
| `RECORD_ALG_UNSUPPORTED` | Critical | A record, envelope, manifest or certificate uses a signature algorithm that is not in the Signature Algorithm Registry (dotluku "Signature Algorithms", `samples/algorithms/registry.json`), declares no algorithm where one is required (record `alg`, `exporter_alg` next to `exporter_public_key`), or carries a key or signature whose size does not match its declared algorithm, or whose DAC/SLAC leaf key algorithm differs from the record's `alg`. Includes legacy Ed25519/ECDSA evidence and records that still carry detached `dac_signature`/`heartbeat_signature` fields. |
| `RECORD_SIGNATURE_INVALID` | Critical | A record's native signature failed verification against the device's public key. Every SDK verifies it over the stored `canonical_string` (what the device signed), so it fires when that string was altered, not when only the payload fields were. |
| `RECORD_CANONICAL_MISMATCH` | Critical | A record's stored canonical string differs from the SDK's independently recomputed structural prefix, alphabetically ordered content fields, and structural suffix. A changed payload field alone, including a changed signed `firmware` version, gives this code (with the archive's block hash codes), not `RECORD_SIGNATURE_INVALID`; a missing `canonical_string` is `RECORD_CANONICAL_MISSING` and is never rebuilt from the payload. |
| `RECORD_SCHEMA_UNRECOGNIZED` | Critical | A record type or scan profile is not known to this SDK, so its canonical string cannot be independently reconstructed and verified. |
| `RECORD_FIRMWARE_MISSING` | Warning | A device-signed record (`scan`, `environment`, `biometric`, `attachment`, `location`, `custody`) carries no signed `firmware` version (dotluku "Firmware Binding"): it was made by firmware from before the rule. Its signature and canonical string still verify; the version that made it is not attested. |
| `ATTESTATION_FAILED` | Critical | Device attestation (DAC) failed: invalid certificate chain (including a key or signature algorithm outside the registry), DAC leaf key not equal to the record's `public_key`, or DAC serial not equal to the record's bound `identity.dac_serial`. |
| `ATTESTATION_CHAIN_MISSING` | Warning | The record binds a `dac_serial` but the required DAC certificate chain is missing. |
| `HEARTBEAT_VERIFICATION_FAILED` | Critical | The trusted-time heartbeat (SLAC) verification failed: invalid chain (including a key or signature algorithm outside the registry), SLAC leaf key not equal to the record's `public_key`, or SLAC serial not equal to the bound `identity.slac_serial`. |
| `HEARTBEAT_CHAIN_MISSING` | Warning | The record binds a `slac_serial`/`last_sync_utc` but is missing the required SLAC certificate chain. |
| `LAST_SYNC_AFTER_RECORD` | Critical | The device reports a `last_sync_utc` that is chronologically after the record's own capture time. |
| `ATTACHMENT_CORRUPT` | Critical | An attachment's actual SHA-256 hash does not match the `checksum` recorded in its parent record. |
| `ATTACHMENT_MISSING` | Critical | An attachment referenced by a record is missing from the archive's `attachments/` store. |
| `EXTERNAL_IDENTITY_VERIFICATION_FAILED` | Critical | An external identity endorsement (e.g., third-party signature) failed verification. |
| `PARENT_RECORD_MISSING` | Critical | An auxiliary record (attachment, location, custody) references a parent record ID that is not present in the archive. |
| `POLICY_NATIVE_TIME_GAP_UNSPLIT` | Warning | A block contains a native time gap exceeding the policy threshold that should have triggered a block split. |
| `RECORD_VERIFICATION_STATUS_INVALID` | Critical | An external verification record has a status outside the status values defined by the `.luku` specification. |
| `RECORD_VERIFICATION_FIELD_MISSING` | Critical | A required external verification field is absent or malformed. |
| `RECORD_VERIFICATION_RESPONSE_CHECKSUM_MISSING` | Critical | The response does not declare a valid SHA-256 checksum. |
| `RECORD_VERIFICATION_RESPONSE_SIZE_MISSING` | Critical | The response does not declare its required byte length. |
| `RECORD_VERIFICATION_RESPONSE_MIME_MISSING` | Critical | The response does not declare its required MIME type. |
| `RECORD_VERIFICATION_RESPONSE_METADATA_MISSING` | Critical | Required response size or MIME metadata is missing or malformed. |
| `RECORD_VERIFICATION_RESPONSE_DISCLOSED_MISMATCH` | Critical | Disclosed original response bytes do not match the declared checksum. |
| `RECORD_VERIFICATION_RESPONSE_SIZE_MISMATCH` | Critical | Disclosed original response length does not match the declared size. |
| `RECORD_VERIFICATION_RESPONSE_DATA_WITHOUT_DISCLOSURE` | Critical | Parsed response data is included without disclosing the original response bytes. |
| `RECORD_VERIFICATION_PROVIDER_FORMAT_UNSUPPORTED` | Warning | The SDK cannot independently verify the provider's native signed response format; it is not counted as provider-authenticated. |
| `RECORD_VERIFICATION_NATIVE_SIGNATURE_INVALID` | Critical | A supported provider-native response signature failed cryptographic verification. |
| `RECORD_VERIFICATION_COLLECTOR_ATTESTATION_INVALID` | Critical | The collector's detached signature failed cryptographic verification or its signing key could not be established. |
| `RECORD_VERIFICATION_COLLECTOR_ATTESTATION_SIGNATURE_MISMATCH` | Critical | Collector signature metadata is missing, inconsistent, or not bound to the record's collector attestation. |
| `RECORD_VERIFICATION_COLLECTOR_ATTESTATION_DEVICE_MISMATCH` | Critical | The collector attestation identifies a device other than the device key available to this verifier. |
| `RECORD_VERIFICATION_COLLECTOR_ATTESTATION_ALG_UNSUPPORTED` | Critical | The collector attestation uses a signature algorithm this SDK cannot verify. |
