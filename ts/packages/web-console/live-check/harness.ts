// Browser-side driver for scripts/live-check.mjs. Loaded via harness.html under the vite dev server, this exposes a small window.harness API the Playwright script calls with page.evaluate -- real createWebCryptoIdentity, createMeshSession, createWebrtcNegotiator, and wrapRtcDataChannel, exercised against a real RTCPeerConnection and a real WebSocket connection to a real wire-mesh relay (see scripts/live-check.mjs's own header for why a real relay, not a bespoke broadcast one, is what this check now boots). Not part of the production console UI or its built bundle (vite's default build entry is index.html at the project root; this page is never referenced from there).

import type { Frame } from "wire-mesh-core/generated/protocol";
import type { Connection } from "wire-mesh-core/ports/transport";
import { createWebCryptoIdentity } from "wire-mesh-browser/adapters/web-crypto-identity";
import { createBrowserTransport } from "wire-mesh-browser/adapters/websocket-transport";
import {
  createMeshSession,
  type SessionEvent,
} from "wire-mesh-core/domain/mesh-session";
import { createWebrtcNegotiator } from "wire-mesh-browser/webrtc-negotiation";
import type { WireGossip } from "./wire-gossip.js";

/** Every byte of the advert survives this round trip unaltered, including the signature and the key it verifies under (wire-mesh#225): an advert that came back subtly different would be refused by whoever it was handed to next, exactly as a tampered one would. */
function gossipFrameFromWire(wire: Readonly<WireGossip>): Frame {
  return {
    type: "gossip",
    peers: wire.peers.map((peer) => ({
      device: Uint8Array.from(peer.device),
      addresses: peer.addresses,
      "snapshot-seconds": peer["snapshot-seconds"],
      "identity-key": {
        alg: peer["identity-key"].alg,
        "public-key": Uint8Array.from(peer["identity-key"]["public-key"]),
      },
      signature: Uint8Array.from(peer.signature),
    })),
  };
}

function wireFromGossipFrame(frame: Readonly<Frame>): WireGossip {
  if (frame.type !== "gossip") {
    throw new Error(`expected a gossip frame, got ${frame.type}`);
  }

  return {
    type: "gossip",
    peers: frame.peers.map((peer) => ({
      device: Array.from(peer.device),
      addresses: peer.addresses,
      "snapshot-seconds": peer["snapshot-seconds"],
      "identity-key": {
        alg: peer["identity-key"].alg,
        "public-key": Array.from(peer["identity-key"]["public-key"]),
      },
      signature: Array.from(peer.signature),
    })),
  };
}

let negotiatorRef: ReturnType<typeof createWebrtcNegotiator> | null = null;
let latestSessionEvent: SessionEvent | null = null;
const connections = new Map<string, Connection>();
let nextConnectionId = 0;
const incomingConnectionIds: string[] = [];
const incomingWaiters: ((id: string) => void)[] = [];
// Remote tracks received on any peer connection this session's negotiator manages -- one negotiator per harness session, so a flat list (not keyed by connection id) is enough for what the e2e test needs to prove: that media rides the same offer/answer/ICE exchange as the data channel.
const remoteTrackKinds: string[] = [];

/** A frame-log entry reduced to what scripts/live-check.mjs needs to verify the signaling exchange actually completed via the relay, independent of whether the resulting RTCPeerConnection's own ICE handshake ever reaches "connected" -- see the module-level comment on ICE's own sandbox limitation. */
interface FrameSummaryEntry {
  direction: "sent" | "received";
  type: string;
  verb?: string;
  result?: string;
}

function summarizeFrame(
  entry: SessionEvent["frameLog"][number],
): FrameSummaryEntry {
  const { direction, frame } = entry;
  if (frame.type === "manage-request") {
    // Most ManageCommandParams variants carry a literal verb string, but the generic namespaced-verb fallback (an open catchall object, mirroring Rust's ManageParams::Json) types it as unknown -- narrow before use rather than assume every variant agrees.
    const { params } = frame.command;
    const verb =
      "verb" in params && typeof params.verb === "string"
        ? params.verb
        : undefined;

    return {
      direction,
      type: frame.type,
      ...(verb !== undefined ? { verb } : {}),
    };
  }
  if (frame.type === "manage-response") {
    return { direction, type: frame.type, result: frame.outcome.result };
  }

  return { direction, type: frame.type };
}

function registerConnection(connection: Readonly<Connection>): string {
  const id = String(nextConnectionId);
  nextConnectionId += 1;
  connections.set(id, connection);

  return id;
}

function requireConnection(id: string): Connection {
  const connection = connections.get(id);
  if (connection === undefined) {
    throw new Error(`unknown connection id ${id}`);
  }

  return connection;
}

declare global {
  interface Window {
    harness: {
      /** Connects to the relay and returns this session's own device-id (a plain number array -- page.evaluate's return value must be JSON-serialisable), so the caller can hand it to the OTHER context's initiate() call as the peer to dial. withMedia acquires a local audio+video MediaStream via getUserMedia (synthetic, under Chromium's --use-fake-device-for-media-stream flag) before connecting, so every peer connection this session's negotiator subsequently creates carries it -- omit or pass false for a data-channel-only session, exactly the pre-media-support default. */
      connect: (address: string, withMedia?: boolean) => Promise<number[]>;
      /** Offers a WebRTC data channel to targetDevice (this session's own device-id array from another context's connect()), routed via a relay-connect pairing to that specific peer since a real relay hub drops manage-request/manage-response frames sent to it directly. */
      initiate: (targetDevice: readonly number[]) => Promise<string>;
      /** This session's frame log, reduced to a JSON-serialisable summary -- lets the driving script confirm the offer/answer/ice-candidate manage-requests actually round-tripped through the relay's real relay-data forwarding, independent of whether the underlying RTCPeerConnection's own ICE handshake ever reaches "connected". */
      frameSummary: () => FrameSummaryEntry[];
      waitForIncoming: () => Promise<string>;
      /** The kind ("audio"/"video") of every remote track received so far on any peer connection this session's negotiator manages, in arrival order. */
      remoteTrackKinds: () => string[];
      sendGossip: (connectionId: string, wire: WireGossip) => Promise<void>;
      receiveGossip: (connectionId: string) => Promise<WireGossip>;
      closeConnection: (connectionId: string) => Promise<void>;
    };
  }
}

window.harness = {
  async connect(address: string, withMedia = false): Promise<number[]> {
    const clock = { now: () => Date.now() };
    const identity = await createWebCryptoIdentity();
    const session = createMeshSession(
      createBrowserTransport(),
      identity,
      clock,
    );
    const localTracks = withMedia
      ? (
          await navigator.mediaDevices.getUserMedia({
            audio: true,
            video: true,
          })
        ).getTracks()
      : [];
    const negotiator = createWebrtcNegotiator(session, {
      identity,
      clock,
      revocation: { entriesFor: async () => Promise.resolve([]) },
      // Both browsers of the check run on one machine, where host candidates are all that is needed, and the check must not depend on reaching an outside server.
      iceServers: [],
      onIncomingConnection: (connection) => {
        const id = registerConnection(connection);
        const waiter = incomingWaiters.shift();
        if (waiter) {
          waiter(id);
        } else {
          incomingConnectionIds.push(id);
        }
      },
      localTracks,
      onRemoteTrack: (event) => {
        remoteTrackKinds.push(event.track.kind);
      },
    });
    negotiatorRef = negotiator;
    (async (): Promise<void> => {
      for await (const event of session.events) {
        latestSessionEvent = event;
      }
    })().catch(() => undefined);
    await session.connect(address, []);

    return Array.from(identity.deviceId);
  },
  async initiate(targetDevice: readonly number[]): Promise<string> {
    if (negotiatorRef === null) {
      throw new Error("not connected");
    }
    const connection = await negotiatorRef.initiate(
      Uint8Array.from(targetDevice),
    );

    return registerConnection(connection);
  },
  frameSummary(): FrameSummaryEntry[] {
    return latestSessionEvent === null
      ? []
      : latestSessionEvent.frameLog.map(summarizeFrame);
  },
  async waitForIncoming(): Promise<string> {
    const existing = incomingConnectionIds.shift();
    if (existing !== undefined) {
      return existing;
    }

    return new Promise((resolve) => {
      incomingWaiters.push(resolve);
    });
  },
  remoteTrackKinds(): string[] {
    return [...remoteTrackKinds];
  },
  async sendGossip(connectionId: string, wire: WireGossip): Promise<void> {
    await requireConnection(connectionId).send(gossipFrameFromWire(wire));
  },
  async receiveGossip(connectionId: string): Promise<WireGossip> {
    const iterator = requireConnection(connectionId)
      .receive()
      [Symbol.asyncIterator]();
    const result = await iterator.next();
    if (result.done === true) {
      throw new Error("connection ended before a frame arrived");
    }

    return wireFromGossipFrame(result.value);
  },
  async closeConnection(connectionId: string): Promise<void> {
    await requireConnection(connectionId).close();
  },
};
