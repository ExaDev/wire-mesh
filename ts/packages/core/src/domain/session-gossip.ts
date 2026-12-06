// Internal helpers for peer-advert verification, directory freshness application and self-advert construction inside MeshSession.

import type {
  DeviceId,
  GossipFrame,
  PeerAdvert,
  TopologyPeers,
} from "../generated/protocol.js";
import type { Clock } from "../ports/clock.js";
import type { IdentityPort } from "../ports/identity.js";
import { deviceIdToHex } from "./device-id.js";
import {
  TOPOLOGY_PEERS_GOSSIP_KEY,
  validateGossipExtensions,
} from "./gossip-extensions.js";
import { CORE_VERSION_GOSSIP_KEY, OWN_VERSION } from "./own-version.js";
import { signPeerAdvert, verifyPeerAdvert } from "./peer-advert.js";

const MS_PER_SECOND = 1000;

export async function applyVerifiedGossip(
  options: Readonly<{
    identity: Readonly<IdentityPort>;
    peers: readonly PeerAdvert[];
    directory: Map<string, { device: DeviceId; advert: PeerAdvert }>;
    recordAdvert: (device: DeviceId) => void;
    onPeerAdvert?: (advert: PeerAdvert) => void;
  }>,
): Promise<void> {
  const { identity, peers, directory, recordAdvert, onPeerAdvert } = options;
  // Verified here, never taken on the sender's word: an advert reaching this session was very often forwarded by a hub or a gateway rather than sent by the device it names, and a hub is a facilitator for the directory rather than an authority over it (wire-mesh#225). An advert that fails is dropped on its own; the frame's remaining entries are unaffected, since one forged entry says nothing about the others.
  const verdicts = await Promise.all(
    peers.map(async (advert) => verifyPeerAdvert(identity, advert)),
  );
  for (const advert of peers.filter((_, i) => verdicts[i] === true)) {
    // Newest advert per device wins, order preserved by first insertion -- a re-advert updates in place. Newest is by the device's own signed `snapshot-seconds`, never by arrival: a hub or gateway forwards adverts it holds from earlier, so an older one can arrive after a newer one, and applying it would roll the device back (and, on every later event, the same device alternates between its two versions).
    const deviceHex = deviceIdToHex(advert.device);
    const held = directory.get(deviceHex)?.advert["snapshot-seconds"];
    if (held !== undefined && advert["snapshot-seconds"] < held) continue;
    directory.set(deviceHex, { device: advert.device, advert });
    recordAdvert(advert.device);
    onPeerAdvert?.(advert);
  }
}

export async function createSignedSelfAdvert(
  options: Readonly<{
    identity: Readonly<IdentityPort>;
    clock: Readonly<Clock>;
    addresses: readonly string[];
    topologyPeers: TopologyPeers;
    extensions?: Record<string, unknown>;
  }>,
): Promise<GossipFrame> {
  const { identity, clock, addresses, topologyPeers, extensions } = options;
  if (extensions !== undefined) {
    validateGossipExtensions(extensions);
  }
  const advert = await signPeerAdvert(identity, {
    ...extensions,
    [CORE_VERSION_GOSSIP_KEY]: OWN_VERSION,
    [TOPOLOGY_PEERS_GOSSIP_KEY]: topologyPeers,
    device: identity.deviceId,
    addresses: [...addresses],
    "snapshot-seconds": Math.floor(clock.now() / MS_PER_SECOND),
    "identity-key": identity.identityKey,
  });

  return { type: "gossip", peers: [advert] };
}
