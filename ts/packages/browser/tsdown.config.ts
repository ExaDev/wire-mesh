import { defineConfig } from "tsdown";

export default defineConfig({
  entry: [
    "src/adapters/dial-transport.ts",
    "src/adapters/identity-backup.ts",
    "src/adapters/indexeddb-storage.ts",
    "src/adapters/web-crypto-identity.ts",
    "src/adapters/webrtc-transport.ts",
    "src/adapters/websocket-transport.ts",
    "src/adapters/webtransport-transport.ts",
    "src/background.ts",
    "src/certificate-memory.ts",
    "src/certificate-trust.ts",
    "src/dial-address.ts",
    "src/grant-store.ts",
    "src/grants.ts",
    "src/ice-servers.ts",
    "src/revocation-store.ts",
    "src/webrtc-negotiation.ts",
  ],
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  exports: true,
  attw: {
    profile: "node16",
    level: "error",
  },
});
