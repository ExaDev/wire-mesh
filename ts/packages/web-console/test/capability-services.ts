// The capability state a test gives the code under test: a grant store and a revocation store over in-memory storage, and the services bundle messaging takes.

import { createMemoryStorage } from "wire-mesh-core/adapters/memory-storage";
import type { Clock } from "wire-mesh-core/ports/clock";
import type { IdentityPort } from "wire-mesh-core/ports/identity";
import type { CapabilityServices } from "../src/capability-services.js";
import { createGrantStore } from "wire-mesh-browser/grant-store";
import type { GrantStore } from "wire-mesh-browser/grant-store";
import { createRevocationStore } from "wire-mesh-browser/revocation-store";
import type { RevocationStore } from "wire-mesh-browser/revocation-store";

export interface TestCapabilities {
  grants: GrantStore;
  revocations: RevocationStore;
  services: CapabilityServices;
}

export async function testCapabilities(
  identity: IdentityPort,
  clock: Readonly<Clock>,
): Promise<TestCapabilities> {
  const grants = createGrantStore(createMemoryStorage());
  const revocations = await createRevocationStore({
    storage: createMemoryStorage(),
    identity,
    clock,
  });

  return {
    grants,
    revocations,
    services: { revocation: revocations.view, grants },
  };
}
