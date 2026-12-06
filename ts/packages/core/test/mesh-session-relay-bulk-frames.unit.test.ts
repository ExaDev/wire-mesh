// How MeshSession and createSessionBulkConnection carry core/bulk transfers directly or through a relay pairing (spec/secure-channel.cddl, spec/bulk.cddl): sealed on the channel with the addressed device, attributed on arrival to the identity that channel authenticated.

import { describe, expect, it } from "vitest";
import { messageFromFrame } from "../src/adapters/frame-codec.js";
import { createMemoryStorage } from "../src/adapters/memory-storage.js";
import {
  BULK_READ_CAPABILITY,
  BULK_WRITE_CAPABILITY,
  createBulkReceiver,
  createBulkSender,
  createSessionBulkConnection,
  type BulkReceiveResult,
} from "../src/domain/bulk.js";
import { consumeEach } from "../src/domain/consume-incoming.js";
import {
  createMeshSession,
  type BulkDomainFrame,
  type IncomingBulkFrame,
} from "../src/domain/mesh-session.js";
import type { CapabilityScope } from "../src/generated/protocol.js";
import { InteropHub } from "./interop-hub.js";
import {
  deviceA,
  deviceB,
  fakeTransport,
  identityA,
  identityB,
  testClock,
  testIdentity,
} from "./mesh-session-fixtures.js";
import { RelayPeer } from "./relay-peer.js";
import { generateEd25519Identity } from "./tokens-fixtures.js";

const SETTLE_MS = 30;
const HEX_RADIX = 16;
const TRANSFER_ID_BYTE_LENGTH = 16;
const FILL_TRANSFER = "42";
const TEST_WINDOW_BYTES = 1024;
const BULK_SCOPE: CapabilityScope = { kind: "folder", path: "/bulk" };

function transferIdFromFillHex(fillHex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(TRANSFER_ID_BYTE_LENGTH);
  bytes.fill(Number.parseInt(fillHex, HEX_RADIX));

  return bytes;
}

const bulkChunk: BulkDomainFrame = {
  type: "bulk-data",
  "transfer-id": transferIdFromFillHex(FILL_TRANSFER),
  seq: 0,
  bytes: new TextEncoder().encode("bulk-chunk-one"),
};

const bulkAck: BulkDomainFrame = {
  type: "bulk-ack",
  "transfer-id": transferIdFromFillHex(FILL_TRANSFER),
  "ack-seq": 1,
  window: TEST_WINDOW_BYTES,
};

async function settle(): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, SETTLE_MS);
  });
}

async function connectedSession(): Promise<{
  session: ReturnType<typeof createMeshSession>;
  connection: ReturnType<typeof fakeTransport>["connection"];
  incoming: IncomingBulkFrame[];
}> {
  const { transport, connection } = fakeTransport();
  const session = createMeshSession(transport, testIdentity, testClock);
  await session.connect("ws://node", ["core/bulk", "core/management"]);
  const incoming: IncomingBulkFrame[] = [];
  void consumeEach(session.incomingBulkFrames, (received) => {
    incoming.push(received);
  });

  return { session, connection, incoming };
}

describe("core/bulk frames through a MeshSession", () => {
  it("seals a relayed bulk frame so it never appears on the wire in the clear", async () => {
    const { session, connection } = await connectedSession();
    const peer = new RelayPeer(identityA, testIdentity, connection);

    const sent = session.sendBulkFrame(bulkChunk, deviceA);
    await peer.answerHello();
    await sent;

    expect(await peer.received()).toEqual([bulkChunk]);
    expect(connection.sent.map((frame) => frame.type)).not.toContain(
      "bulk-data",
    );
    expect(connection.sent.map((frame) => frame.type)).toContain(
      "relay-connect",
    );
    await session.close();
  });

  it("sends directly without a relay pairing when no target device is given", async () => {
    const { session, connection } = await connectedSession();

    await session.sendBulkFrame(bulkChunk);

    expect(connection.sent).toContainEqual(bulkChunk);
    expect(connection.sent.map((frame) => frame.type)).not.toContain(
      "relay-connect",
    );
    await session.close();
  });

  it("delivers a relayed bulk frame with the channel-authenticated fromDevice and echoed toDevice", async () => {
    const { session, connection, incoming } = await connectedSession();
    const peerA = new RelayPeer(identityA, testIdentity, connection);
    const peerB = new RelayPeer(identityB, testIdentity, connection);
    await peerA.openTowardSession();
    await peerB.openTowardSession();

    await peerA.deliver(bulkAck, { stampedFrom: deviceB });
    await peerA.deliver(bulkChunk, { toDevice: testIdentity.deviceId });
    await peerA.deliver(bulkAck);
    await settle();

    expect(incoming).toEqual([
      {
        frame: bulkChunk,
        fromDevice: deviceA,
        toDevice: testIdentity.deviceId,
      },
      { frame: bulkAck, fromDevice: deviceA },
    ]);
    await session.close();
  });

  it("drops a core/bulk frame delivered in the clear inside relay-data", async () => {
    const { session, connection, incoming } = await connectedSession();
    const peer = new RelayPeer(identityA, testIdentity, connection);
    await peer.openTowardSession();

    connection.push({
      type: "relay-data",
      payload: messageFromFrame(bulkChunk),
      "from-device": deviceA,
    });
    await settle();

    expect(incoming).toEqual([]);
    await session.close();
  });

  it("delivers a direct core/bulk frame with no fromDevice", async () => {
    const { session, connection, incoming } = await connectedSession();

    connection.push(bulkChunk);
    await settle();

    expect(incoming).toEqual([{ frame: bulkChunk }]);
    await session.close();
  });

  it("streams a full BulkSender -> BulkReceiver transfer through a relay hub using createSessionBulkConnection", async () => {
    const senderIdentity = await generateEd25519Identity();
    const receiverIdentity = await generateEd25519Identity();
    const hub = new InteropHub();

    const senderLink = fakeTransport();
    hub.attach(senderIdentity.deviceId, senderLink.connection);
    const senderSession = createMeshSession(
      senderLink.transport,
      senderIdentity,
      testClock,
    );
    await senderSession.connect("ws://node", ["core/management", "core/bulk"]);

    const receiverLink = fakeTransport();
    hub.attach(receiverIdentity.deviceId, receiverLink.connection);
    const receiverSession = createMeshSession(
      receiverLink.transport,
      receiverIdentity,
      testClock,
    );
    await receiverSession.connect("ws://node", [
      "core/management",
      "core/bulk",
    ]);

    const payloadChunks = [
      new TextEncoder().encode("chunk-one"),
      new TextEncoder().encode("chunk-two"),
    ];
    const senderBulkConn = createSessionBulkConnection(
      senderSession,
      receiverIdentity.deviceId,
    );
    const receiverBulkConn = createSessionBulkConnection(
      receiverSession,
      senderIdentity.deviceId,
    );
    const transferId = transferIdFromFillHex(FILL_TRANSFER);
    const sender = createBulkSender({
      source: (fromSeq) => ({
        [Symbol.asyncIterator]: () => {
          let index = fromSeq;

          return {
            next: async () => {
              const value = payloadChunks[index];
              if (value === undefined) {
                return Promise.resolve({ value: undefined, done: true });
              }
              index += 1;

              return Promise.resolve({ value, done: false });
            },
          };
        },
      }),
    });
    const receiverStorage = createMemoryStorage();
    const receiver = createBulkReceiver({ storage: receiverStorage });

    const completionPromise = new Promise<BulkReceiveResult>((resolve) => {
      const openHandler = receiver.createOpenHandler(
        senderIdentity.deviceId,
        receiverBulkConn,
        (offer) => {
          void offer.decide({
            kind: "accept",
            window: TEST_WINDOW_BYTES,
            onComplete: resolve,
          });
        },
      );
      const cancelHandler = receiver.createCancelHandler();
      void consumeEach(receiverSession.incomingManageRequests, async (req) => {
        if (req.command.verb === BULK_WRITE_CAPABILITY) {
          await openHandler(req);

          return;
        }
        if (req.command.verb === BULK_READ_CAPABILITY) {
          await cancelHandler(req);
        }
      });
    });

    void consumeEach(senderSession.incomingBulkFrames, (received) => {
      sender.onFrame(senderBulkConn, received.frame);
    });
    void consumeEach(receiverSession.incomingBulkFrames, async (received) => {
      await receiver.onFrame(receiverBulkConn, received.frame);
    });

    const outcome = await sender.open(
      senderBulkConn,
      senderSession,
      BULK_SCOPE,
      {
        transferId,
        targetDevice: receiverIdentity.deviceId,
      },
    );
    const received = await completionPromise;

    expect(outcome).toEqual({
      status: "complete",
      ackedCount: payloadChunks.length,
    });
    expect(received).toEqual({ ok: true, chunkCount: payloadChunks.length });

    await senderSession.close();
    await receiverSession.close();
  });
});
