# Mixed signature algorithms (conformance sample)

dotluku "Signature Algorithms": one `.luku` may carry several registry algorithms. Every SDK verifies these files (see `expected.json`).

| File | Contents |
|---|---|
| `mixed-algorithms.luku` | Records in the dotluku 1.2.0 form (record `version` `1.1`, `alg` signed inside the canonical string right after `public_key`). ML-DSA-87 exporter key (`manifest.sig`); block 0 from an ML-DSA-65 device, block 1 from an ML-DSA-87 device (3 chained FDX-B scans each). Both devices' DAC and SLAC chains run root ML-DSA-65 → intermediate ML-DSA-87 (OU `lukuid-dev`) → authorities ML-DSA-65 → device. Verifies with no critical issue under the `dev` trust profile when `test-root.crt.pem` is trusted. |
| `mixed-algorithms-wrong-alg.luku` | The same archive with block 1's first record relabelled `alg: "ML-DSA-65"` (its key and signature are ML-DSA-87). Must report `RECORD_ALG_UNSUPPORTED`. |
| `animalreader-hardware-mldsa87-exporter.luku` | Legacy-form (record `version` `1.0`, ML-DSA-65) real hardware evidence: Animal Reader `3A69C95D` (ML-DSA-65 key, provisioned on the LukuID **test** PKI) captured FDX-B tag 999-000000000040 with a challenge nonce and attested a location and a custody record over BLE (2026-12-14); exported with an ML-DSA-87 exporter key. Verifies with no critical issue under the `test` trust profile with only the pinned LukuID root; fails under `prod`. |
| `mixed-algorithms-legacy-87.luku` | The ML-DSA-87 device's records in the legacy form (record `version` `1.0`, `alg` not signed). dotluku 1.2.0 allows the legacy form only for ML-DSA-65, so verifiers must report `RECORD_ALG_UNSUPPORTED`. |
| `test-root.crt.pem` | Throwaway ML-DSA-65 root ("Test ML-DSA Root"). It is not the LukuID root: trust it only in tests (JS `testOnlyTrustedRootsPem`, Rust `additional_trusted_roots_der`, Python trusted-root override, Android/iOS `trustedRoots`). With only the pinned LukuID root the archive must fail. |

Regenerate: `node --import tsx test/helpers/generate-mixed-alg-sample.ts` in `src/js/core` (new keys each run; update `expected.json` device IDs).
