// The console's entry point: builds this device's one shared identity/clock, then hands them to <App> as props. Kept here rather than inside App.tsx so App itself stays a plain, testable component that never touches IndexedDB/WebCrypto directly -- a test renders <App identity={fakeIdentity} clock={fixedClock} /> against fakes, exactly the same way the domain layer's own tests never touch a real adapter.

import "@mantine/core/styles.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { MantineProvider } from "@mantine/core";
import {
  CONSOLE_DB_NAME,
  CONSOLE_IDENTITY_BACKUP_FORMAT,
  CONSOLE_IDENTITY_STORAGE_KEY,
} from "./console-storage-config.js";
import { createIndexedDbStorage } from "wire-mesh-browser/adapters/indexeddb-storage";
import { createPersistedWebCryptoIdentity } from "wire-mesh-browser/adapters/web-crypto-identity";
import { createCertificateMemory } from "wire-mesh-browser/certificate-memory";
import { createIdentityBackupService } from "wire-mesh-browser/adapters/identity-backup";
import { createGrantStore } from "wire-mesh-browser/grant-store";
import { createRevocationStore } from "wire-mesh-browser/revocation-store";
import { createPreferencesStore } from "./preferences-store.js";
import { createNameStore } from "./name-store.js";
import { createMessageStore } from "./message-store.js";
import { App } from "./App.js";
import { PwaUpdatePrompt } from "./components/PwaUpdatePrompt.js";
import { defaultHubAddress } from "./default-hub-address.js";

const dbOptions = { dbName: CONSOLE_DB_NAME };
const identityStorage = await createIndexedDbStorage(dbOptions);
const identity = await createPersistedWebCryptoIdentity(identityStorage, {
  storageKey: CONSOLE_IDENTITY_STORAGE_KEY,
});
const clock = { now: () => Date.now() };
const grants = createGrantStore(await createIndexedDbStorage(dbOptions));
const revocations = await createRevocationStore({
  storage: await createIndexedDbStorage(dbOptions),
  identity,
  clock,
});
const identityBackup = createIdentityBackupService(identityStorage, {
  storageKey: CONSOLE_IDENTITY_STORAGE_KEY,
  format: CONSOLE_IDENTITY_BACKUP_FORMAT,
});
const messageStore = createMessageStore(
  await createIndexedDbStorage(dbOptions),
);
const roomStorage = await createIndexedDbStorage(dbOptions);
const certificateMemory = createCertificateMemory(
  await createIndexedDbStorage(dbOptions),
);
const nameStore = createNameStore(await createIndexedDbStorage(dbOptions));
const preferences = createPreferencesStore(
  await createIndexedDbStorage(dbOptions),
);
const address = defaultHubAddress(import.meta.env.DEV, window.location);

const container = document.getElementById("root");
if (container === null) {
  throw new Error("missing #root element");
}

createRoot(container).render(
  <StrictMode>
    <MantineProvider>
      <App
        identity={identity}
        clock={clock}
        messageStore={messageStore}
        roomStorage={roomStorage}
        certificateMemory={certificateMemory}
        nameStore={nameStore}
        preferences={preferences}
        grants={grants}
        revocations={revocations}
        identityBackup={identityBackup}
        defaultAddress={address}
      />
      <PwaUpdatePrompt />
    </MantineProvider>
  </StrictMode>,
);
