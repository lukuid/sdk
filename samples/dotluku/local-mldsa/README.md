# Local ML-DSA-65 hardware samples

`animalreader-scans-attest.luku` is a real export from an Animal Reader (device `3A69C95D`, ESP32-S3) running the ML-DSA-65 firmware, provisioned and heartbeat-synced against a locally run API with a throwaway PKI from `scripts/generate-local-mldsa-pki.sh`. It holds 9 chained scans: 3 real FDX-B reads of tag 999-000000000040 captured with host nonces, and 6 earlier synthetic-tag scans (999-0009…, a development injector) made under a previous DAC of the same key, so the block spans two DACs; plus device-attested `attachment`, `location` and `custody` records and the attached file.

`local-test-root.crt.pem` is that throwaway root ("LukuID LOCAL TEST Root CA - NOT TRUSTED"). It is not the LukuID root: verifiers only accept the archive when a test explicitly trusts this root (Rust `additional_trusted_roots_der`, JS `testOnlyTrustedRootsPem`, Python `allow_untrusted_roots` plus a root-fingerprint check). With the pinned production root it must fail.
