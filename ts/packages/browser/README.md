# wire-mesh-browser

Browser adapters and persistent client stores for [`wire-mesh-core`](../core/README.md). Designed for any browser leaf peer, static web application, or Progressive Web App that connects directly to a wire-mesh node or through a relay hub without bundling React or UI frameworks.

## Installation

```sh
pnpm add wire-mesh-core wire-mesh-browser
```

## Subpath exports

Every module is exported at its own explicit subpath (dual ESM and CommonJS with TypeScript declarations, no barrel index):

### Port adapters

- `wire-mesh-browser/adapters/websocket-transport`: `createBrowserTransport` and `wrapWebSocket` implementing `Transport` / `Connection` over browser `WebSocket` binary frames.
- `wire-mesh-browser/adapters/webtransport-transport`: `createBrowserWebTransportTransport` and `STREAM_OPEN_TIMEOUT_MS` implementing `Transport` over WebTransport using pinned server certificate SHA-256 hashes and Safari flow-control timeout detection.
- `wire-mesh-browser/adapters/webrtc-transport`: `wrapRtcDataChannel` wrapping an open `RTCDataChannel` as a `Connection`.
- `wire-mesh-browser/adapters/dial-transport`: `createDialTransport` routing pinned `https://host:port#sha256=...` addresses to WebTransport and all other addresses to WebSocket.
- `wire-mesh-browser/adapters/web-crypto-identity`: `createWebCryptoIdentity`, `createPersistedWebCryptoIdentity`, `deriveDeviceId`, `verifyWithPublicKey`, `identityFromStoredEnvelope`, `isStoredIdentityEnvelope`, and `DEFAULT_IDENTITY_STORAGE_KEY` for P-256 (ES256 + ECDH) and Ed25519 verification via `crypto.subtle`.
- `wire-mesh-browser/adapters/indexeddb-storage`: `createIndexedDbStorage` implementing `KeyValueStorage` over IndexedDB (defaults to `dbName: "wire-mesh"`).
- `wire-mesh-browser/adapters/identity-backup`: `createIdentityBackupService`, `parseIdentityBackup`, `IDENTITY_BACKUP_FORMAT`, and `IDENTITY_BACKUP_VERSION` for explicit JWK export and restore.

### Browser helpers and persistent stores

- `wire-mesh-browser/background`: `startInBackground` for explicit background promise error routing.
- `wire-mesh-browser/certificate-memory`: `createCertificateMemory` storing announced node certificate hashes.
- `wire-mesh-browser/certificate-trust`: `assessCertificates`, `presentedCertificates`, `observeCertificateChanges`, and `formatFingerprint` for trust-on-first-use and rotation checks.
- `wire-mesh-browser/dial-address`: `toDialAddress` normalising bare `host:port`, `http://`, `https://`, `ws://`, `wss://`, and pinned WebTransport URLs.
- `wire-mesh-browser/grant-store`: `createGrantStore` persisting held and issued capability tokens.
- `wire-mesh-browser/grants`: `decodeGrantClaims`, `encodeGrantCode`, `decodeGrantCode`, `grantStatus`, `describeGrantStatus`, and `GRANT_CODE_PREFIX`.
- `wire-mesh-browser/ice-servers`: `DEFAULT_ICE_SERVERS` default STUN configuration.
- `wire-mesh-browser/revocation-store`: `createRevocationStore` persisting verified revocations alongside a `RevocationCheck` view.
- `wire-mesh-browser/webrtc-negotiation`: `createWebrtcNegotiator`, `mintOfferToken`, and `DEFAULT_CHANNEL_OPEN_TIMEOUT_MS` driving `RTCPeerConnection` signalling over a `MeshSession`.

## Minimal browser leaf peer

The snippet below boots a persistent P-256 identity in IndexedDB, dials a relay or direct node, exchanges capability-domain negotiation, and consumes incoming data frames through `consumeEach`:

```ts
import { consumeEach } from "wire-mesh-core/domain/consume-incoming";
import { createMeshSession } from "wire-mesh-core/domain/mesh-session";
import { systemClock } from "wire-mesh-core/adapters/system-clock";
import { createDialTransport } from "wire-mesh-browser/adapters/dial-transport";
import { createIndexedDbStorage } from "wire-mesh-browser/adapters/indexeddb-storage";
import { createPersistedWebCryptoIdentity } from "wire-mesh-browser/adapters/web-crypto-identity";
import { startInBackground } from "wire-mesh-browser/background";
import { createCertificateMemory } from "wire-mesh-browser/certificate-memory";
import { toDialAddress } from "wire-mesh-browser/dial-address";

const storage = await createIndexedDbStorage({ dbName: "my-app" });
const identity = await createPersistedWebCryptoIdentity(storage, {
  storageKey: "my-app/identity/es256",
});
const transport = createDialTransport(createCertificateMemory(storage));
const session = createMeshSession(transport, identity, systemClock);

await session.connect(toDialAddress("wss://mesh.exadev.io/"), [
  "core/management",
]);

startInBackground(
  consumeEach(session.incomingDataFrames, async ({ fromDevice, payload }) => {
    console.log("data frame from", fromDevice, payload.byteLength);
  }),
);
```

## Progressive Web App notes (web-console setup)

Apps built with Vite that want offline shell caching while speaking live WebSocket or WebRTC sessions can follow the pattern used in `ts/packages/web-console`:

- **Generate the service worker with `vite-plugin-pwa` in `generateSW` mode:** precache built static assets and set `workbox.navigateFallback: "index.html"` for single-route SPAs so reloads work offline cleanly. Remember that offline shell availability still requires a reachable node over `ws://`, `wss://`, or WebTransport to communicate with peers.
- **Use `registerType: "prompt"` rather than `"autoUpdate"`:** an immediate service-worker reload drops open WebSocket and WebRTC sessions mid-flight. Surface a user-triggered reload banner via `virtual:pwa-register/react` (or `workbox-window`) instead.
- **Keep the manifest in one tested source module with relative paths:** export the manifest object from a single TS module with `start_url: "."` and `scope: "."` so the built app works from any origin or subpath (`/gitiverse/open/`, hub `/`, or localhost), pass it to `VitePWA({ manifest })`, and unit-test its fields directly.
- **Account for HTTPS mixed-content constraints:** browsers served over `https://` allow unencrypted `ws://` only to `localhost` and `127.0.0.1`; remote LAN peers must serve trusted `wss://` or pinned WebTransport (`https://host:port#sha256=...`).
- **Defer `apple-touch-icon` unless rasterising PNGs explicitly:** vector SVG icons (`192x192`, `512x512`) satisfy Chromium and Android installability without adding native image-rasterisation build scripts (`sharp`).
