# JavaScript SDK

The JavaScript SDK (`@lukuid/sdk`) provides a unified, transport-agnostic API for discovering, validating,
and communicating with LukuID-compatible devices in **both browsers and Node.js**.

You send commands.  
You receive responses and events.  
The SDK handles discovery, permissions, validation, and transport differences.

The API surface is identical across environments.

On the public API, commands and responses stay JSON-like. On the device wire, the SDK now encodes those commands as firmware-compatible protobuf payloads wrapped in the `LUKUID\x01~` transport frame.

---

## Installation

```bash
npm install @lukuid/sdk
# or
pnpm add @lukuid/sdk
# or
yarn add @lukuid/sdk
```

Note: The SDK is a facade that automatically includes standard transports.

For framework-specific installs:

- React web apps use the same published package: `npm install @lukuid/sdk`

Advanced consumers can also install the lower-level published packages directly:

- `@lukuid/core`
- `@lukuid/transport-webble`
- `@lukuid/transport-webusb`
- `@lukuid/transport-serial-node`
- `@lukuid/transport-ble-node`

### Browser build (CDN)

Each SDK release publishes the browser build, with the capture and record dialogs built in, to an immutable, versioned path on the LukuID CDN:

```html
<script
  src="https://cdn.lukuid.com/sdk/js/<version>/lukuid-sdk.global.min.js"
  integrity="sha384-…"
  crossorigin="anonymous"></script>
<script>
  LukuID.default.selectRecord({ maxAgeSeconds: 600 }).then((pick) => console.log(pick.id));
</script>
```

The same folder holds `lukuid-sdk.global.js` (unminified), source maps, `SHA256SUMS` and `integrity.json` with the `integrity` values to paste. The `LukuID` global exposes the default instance (`LukuID.default`) and every named export (`LukuID.createChallengeToken`, `LukuID.LukuidSdk`, …). The same file is attached to the SDK's GitHub release as `lukuid-sdk.global-<version>.js` if you prefer to host it yourself.

---

## Supported Environments

The JS SDK automatically detects its environment and registers appropriate transports.

### Browser
- **WebUSB**: Supported in Chromium-based browsers (Chrome, Edge, Opera).
- **WebSerial**: Supported in Chromium-based browsers (Chrome, Edge, Opera).
- **WebBluetooth**: Supported in Chromium-based browsers (Chrome, Edge, Opera, Android Chrome).
- **Safari (iOS, iPadOS, macOS) & Firefox**: Do not implement WebBluetooth, WebUSB, or WebSerial; `requestDevice()` rejects with `err.code === "UNSUPPORTED"`. For Apple platforms, use the native Swift/CoreBluetooth SDK ([Apple SDK](apple.md)). Offline `.luku` parsing and verification work in all browsers.

### Node.js
- **Serial**: Supports USB CDC and UART ports.
- **BLE**: Supports Bluetooth Low Energy.

---

## Desktop Bridge (Experimental)

The JS SDK supports communicating with the LukuID Desktop App via a local bridge on port `4001`. This allows web applications to access USB and Serial devices without complex browser permissions.

### Testing the Bridge Connection
If you are developing an app that uses the bridge, you can manually test the authorization flow using `curl`:

```bash
# Request access from the Desktop App
curl -X POST http://127.0.0.1:4001/attach \
     -H "Content-Type: application/json" \
     -H "Origin: https://my-dev-app.local" \
     -d '{"friendlyName": "My Local App"}'
```

The Desktop App will prompt you to "Trust & Allow". Once accepted, the `curl` command will return a session token.

---

## Basic Usage

The SDK is exported as a singleton for convenience, but you can also instantiate `LukuidSdk`.

```ts
import lukuid from "@lukuid/sdk";

// Optional: Register custom transports or configure logger
// lukuid.registerTransport(myTransport);
```

To enable verbose discovery diagnostics while debugging a missing device, instantiate `LukuidSdk` with `debugLogging: true`:

```ts
import { LukuidSdk } from "@lukuid/sdk";

const sdk = new LukuidSdk({
  debugLogging: true
});
```

If you want to capture the logs yourself, provide `logger(level, message, context)` instead. Debug logs stay disabled by default.

### List Connected Devices

Returns devices that are already authorized (Browser) or physically connected (Node.js).

```ts
const devices = await lukuid.getConnectedDevices();

for (const device of devices) {
  console.log("Device:", device.info.id, "Verified:", device.info.verified);
}
```

### Fast Discovery

If you only need a cheap snapshot for a picker or local inventory UI, use `getDiscoveredDevices()` instead of opening validated sessions:

```ts
const discovered = await lukuid.getDiscoveredDevices();

for (const device of discovered) {
  console.log(device.transportId, device.name, device.info?.id, device.info?.verified);
}
```

Notes:
- `getDiscoveredDevices()` does not guarantee a fully validated session.
- On Node serial transports, it performs a lightweight `info` probe and can return identity details immediately.
- On BLE/Web transports, `info` may be omitted unless it was already cached from a previous validated connection.

### Requesting Device Access (Browser)

Must be triggered by a user action (e.g. click).

```ts
const connectBtn = document.querySelector("#connect");
connectBtn.addEventListener("click", async () => {
  try {
    const device = await lukuid.requestDevice({
      preferredTransports: ["webusb", "webble"]
    });
    console.log("Connected to:", device.info.id);
  } catch (err) {
    if (err.code === "UNSUPPORTED") console.log("Browser does not support WebUSB/WebBluetooth");
    if (err.code === "NO_CANDIDATES") console.log("User cancelled picker");
  }
});
```

### Parse a `.luku` archive

```ts
const result = await lukuid.parse(fileBytes);

console.log("Verified:", result.verified);
console.log("Items:", result.items.length);
console.log("Issues:", result.issues);
```

---

## Device API

Once you have a `Device` instance:

### Send Commands (Asynchronous)

`action()` sends a command and returns immediately without waiting for a response.

```ts
await device.action("SET_LED", { color: "red" });
```

### Perform RPC Calls (Synchronous)

`call()` sends a command, generates a tracking ID, and waits up to 5 seconds for the response.

```ts
const result = await device.call("MY_COMMAND", { param: 123 });
console.log("Result:", result);
```

### Send Raw Binary

Used for high-throughput data or OTA firmware updates.

```ts
await device.send(firmwareBinary);
```

**Note for Post-Quantum Certificates:**
Due to the larger size of ML-DSA-65 certificates (~3-4KB), the SDK automatically handles chunked transfers when sending or receiving certificate data over BLE, respecting the negotiated MTU. Ensure your application logic does not time out during these longer transfer windows.

### Listen for Events

Devices can push asynchronous events.

```ts
device.on("event", (ev) => {
  console.log(`Event [${ev.key}]:`, ev.data);
});
```

### Error Handling

```ts
device.on("error", ({ where, error }) => {
  console.error(`Error in ${where}:`, error);
});
```

### Heartbeat API

The public JS SDK also exposes the cloud heartbeat request directly:

```ts
const heartbeat = await lukuid.heartbeat(
  {
    deviceId: device.info.id,
    publicKey: device.info.key,
    signature,
    csr,
    attestationCertificate,
    attestationRootFingerprint: device.info.attestation_root_fingerprint ?? undefined,
    counter,
    previousState,
    source,
    telemetry
  },
  device.info.custom_heartbeat_url ?? undefined
);
```

`attestationCertificate` may be the full PEM chain from the DAC leaf through the attestation intermediate. If you have the device `info` payload, prefer sending that full chain plus `attestationRootFingerprint`.

If you pass the second argument, that URL is used as the heartbeat API base. Otherwise the SDK falls back to `apiUrl` from `LukuidSdk` options.

---

## Background Monitoring

You can watch for devices being plugged in or coming into range.

```ts
lukuid.on("device", ({ kind, device }) => {
  if (kind === "added") console.log("New device found:", device.info.id);
  if (kind === "removed") console.log("Device lost:", device.info.id);
});

await lukuid.startWatching();
```

Notes:
- Only valid devices are emitted.
- Unsupported or invalid devices are silently ignored.
- For fast, non-validating snapshots, prefer `getDiscoveredDevices()` over `getConnectedDevices()`.

---

## React Integration

The SDK works seamlessly with modern React. It is recommended to handle device lifecycle events within a `useEffect` hook to ensure proper cleanup.

```tsx
import { useState, useEffect } from 'react';
import lukuid from '@lukuid/sdk';

function App() {
  const [devices, setDevices] = useState([]);

  useEffect(() => {
    // Sync already connected/authorized devices
    lukuid.getConnectedDevices().then(setDevices);

    // Subscribe to new devices as they appear
    const off = lukuid.on('device', () => {
      lukuid.getConnectedDevices().then(setDevices);
    });

    return () => off();
  }, []);

  return (
    <div>
      <h1>LukuID Devices</h1>
      {devices.map(d => (
        <div key={d.info.id}>
          {d.info.id} - {d.info.verified ? 'Verified' : 'Unverified'}
        </div>
      ))}
      <button onClick={() => lukuid.requestDevice()}>
        Connect New Device
      </button>
      <button onClick={async () => {
        const result = await lukuid.showScanDialog();
        if (result) console.log('Scanned:', result.data);
      }}>
        Scan using Dialog
      </button>
    </div>
  );
}
```

See the [React Web Demo](../examples/react-web-demo) for a complete, production-ready example including RPC calls and logging.

---

## Capture a Record

`capture` asks a device for one signed record **now**. The device stores the record first (it stays in its history like any other), then returns that same record to the app. The Animal Reader scans for up to 60 s for a tag; the Environment card records at once.

### `lukuid.capture(options?)`

```ts
import lukuid, { createChallengeToken } from '@lukuid/sdk';

const token = createChallengeToken();          // or a token from your own backend
const result = await lukuid.capture({ token }); // shows the LukuID dialog by default

console.log(result.id, result.type, result.nonce === token);
console.log(result.record);                    // the signed record as stored on the device
```

With `ui: true` (the default in a browser) a self-contained LukuID dialog (Shadow DOM, inline CSS, no external assets) shows the wait with a 60 s countdown for the reader, offers to connect a device when none is connected, shows the result, and shows a retryable error (device busy, no tag read, time sync needed, record rejected). The CDN build (`lukuid-sdk.global.js`) includes it: `LukuID.default.capture({ token: LukuID.createChallengeToken() })`.

With `ui: false` nothing is drawn; follow progress with events:

```ts
const off = lukuid.on('capture', ({ device, event }) => {
  if (event.state === 'waiting') showSpinner(event.windowMs);   // also: 'captured', 'failed'
});
const result = await lukuid.capture({ ui: false, device, token });
off();
```

`device.capture({ token })` does the same on a single `Device` and emits `capture` events on it.

**Options:** `token` (16–31 characters from `A–Z a–z 0–9 - _ . ~ + / =`, see `createChallengeToken()`), `device` (default: first connected device), `ui` (default `true`), `title` and `instruction` (dialog text), `container` (element to attach the dialog to), `timeoutMs` (inactivity timeout; the reader sends a keepalive every 4 s).

**Checks before the promise resolves:** the record's canonical string is recomputed from its own fields, its Ed25519 signature is verified with the device key, and with a `token` the signed `nonce` must equal it. A failure rejects with a `CaptureError` (`RECORD_CANONICAL_MISMATCH`, `RECORD_SIGNATURE_INVALID`, `NONCE_MISMATCH`). Certificate chains are checked when the record is exported or verified as evidence.

**Errors:** device errors reject with `DeviceCommandError` (`BUSY` / `capture_in_progress` while another capture runs on the device, `TIMEOUT` / `no_tag_read`, `TIME_UNTRUSTED`, `INVALID_ARG` / `invalid_token`); Cancel in the dialog rejects with `CaptureError` code `CANCELLED`. A cancelled reader capture may still store a scan if a tag is read before its 60 s end. `describeCaptureError(error)` gives the dialog's plain-language text.

### `lukuid.selectRecord(options?)`

Opens the LukuID record dialog and resolves with **one checked record**, either a stored one or a fresh capture:

- the newest records from every connected device (`fetch`), filterable by device, with **+ Add device** to connect another one;
- selecting a record reads the full signed record (`get`) and checks it like a capture (canonical string, Ed25519 signature) and against `maxAgeSeconds`; the signed record time decides, not the list summary;
- **New record** captures one now (asks which device when more than one is connected).

```ts
// Accept anything up to an hour old
const pick = await lukuid.selectRecord({ maxAgeSeconds: 3600 });
console.log(pick.fresh ? 'captured now' : `stored, ${pick.ageSeconds} s old`, pick.id, pick.device.info.id);

// Accept only a fresh capture
await lukuid.selectRecord({ maxAgeSeconds: 0 });

// Require your challenge: always a fresh capture, the dialog asks which device to use
const token = createChallengeToken();
const proof = await lukuid.selectRecord({ token });   // proof.nonce === token
```

**Options:** `maxAgeSeconds` (omit for any age; `0` = fresh capture only), `token` (challenge; stored records cannot carry it, so only a fresh capture is offered), `limit` (records listed per device, default 20), `title`, `instruction`, `container`.

**Result:** the capture result (`id`, `type`, `record`, `nonce`) plus `device`, `fresh` and `ageSeconds`. Cancel rejects with `CaptureError` code `CANCELLED`; invalid options reject with `INVALID_ARG` before the dialog opens. `selectRecord` needs a browser (`NO_UI` otherwise); progress of a capture is also emitted as `capture` events.

### `lukuid.listRecords(options?)` and `device.getRecord(id, options?)`

The building blocks of the dialog, for your own UI: `listRecords({ devices, maxAgeSeconds, limit })` returns `{ records, errors }` with unsigned summaries (`device`, `id`, `type`, `timestampUtc`, `tagId`, `tempC`), newest first; `device.getRecord(id, { maxAgeSeconds })` returns the checked record or rejects with `RECORD_TOO_OLD`, `RECORD_CANONICAL_MISMATCH` or `RECORD_SIGNATURE_INVALID`.

### `lukuid.showScanDialog(options?)`

Runs `capture` with the dialog and resolves with `{ device, data }` (`data` is the record), or `null` when the user cancels. Prefer `capture`, which reports why a capture failed.

**Options:** `title`, `instruction`.

---

## Device Info Structure

`device.info` is always present on valid devices.

```ts
{
  transportId: string,
  transport: string,
  name?: string,
  meta?: Record<string, any>,

  id: string,
  key: string,
  capabilities: string[],
  firmware?: string,
  model?: string,
  verified: boolean
}
```

**Note:** `verified` indicates if the device passed the cryptographic attestation check against the LukuID root key.

All data is stored in memory only for the lifetime of the process or page.

---

## Trust & Verification (PKI)

The SDK implements an automated, offline-first verification protocol using X.509 certificates and Object Identifiers (OIDs).

### `lukuid.syncCRL()`
Downloads the latest Certificate Revocation List (CRL) from the LukuID CDN. It is recommended to call this once per session or daily in background processes.

```ts
await lukuid.syncCRL();
console.log("CRL updated, local verification now reflects latest revocations.");
```

### Local Verification Logic
When a device connects or a `.luku` file is parsed, the SDK automatically:
1.  **Chain Validation:** Verifies the device's DAC (Birth Certificate) against the LukuID Root.
2.  **OID Filtering:** Checks for required OIDs:
    - `1.3.6.1.4.1.65432.1.2` (Manufacturer): Ensures genuine hardware.
    - `1.3.6.1.4.1.65432.1.3` (Heartbeat): Validates the 30-day Trust Runway.
3.  **Revocation Check:** Matches the certificate serial number against the local CRL cache.

The `device.info.verified` property reflects the outcome of this automated protocol.

---

## Error Handling

You can listen for SDK-level errors.

```ts
lukuid.on("error", (err) => {
  console.error(err.where, err.error);
});
```

Errors are emitted for:
- Transport failures
- Validation (`INFO`) failures
- Unexpected disconnects

Invalid devices are never exposed to user code.

---

## Platform Limitations

### Browser
- WebUSB can only list devices previously authorized for the same origin.
- WebBluetooth cannot enumerate devices without a user gesture.
- Background BLE discovery is not possible on the web.

### Node.js
- Serial and BLE enumeration depends on OS permissions.
- No browser-style permission prompts exist.

---

## Design Goals

- One API across browser and Node.js
- No transport-specific logic in user applications
- No partial device objects
- Explicit permission handling
- Minimal assumptions about device commands

---

## Non-Goals

- Persisting device identity across sessions
- Hiding browser security constraints
- Providing UI components
- Hardcoding command schemas
