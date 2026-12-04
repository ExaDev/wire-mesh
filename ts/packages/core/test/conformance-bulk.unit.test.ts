/* Checks every case of conformance/bulk.v1.json against the TypeScript core's bulk domain implementation and generated frame schemas. */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { cdeDecodeOptions, cdeEncodeOptions, decode, encode } from "cbor2";
import { createMemoryStorage } from "../src/adapters/memory-storage.js";
import {
  buildBulkCancelCommand,
  buildBulkOpenCommand,
  buildBulkResumeCommand,
  createBulkReceiver,
  createBulkSender,
  storedTransferSource,
  type BulkReceiveResult,
} from "../src/domain/bulk.js";
import { bytesToHex } from "../src/domain/device-id.js";
import type {
  IncomingManageRequest,
  ManageOutcome,
  MeshSession,
} from "../src/domain/mesh-session.js";
import { eachInOrder } from "../src/domain/sequential.js";
import {
  frameSchema,
  manageRequestFrameSchema,
  type CapabilityScope,
  type Frame,
  type ManageCommand,
} from "../src/generated/protocol.js";
import type { Connection } from "../src/ports/transport.js";
import { bytesFromHex } from "./hex.js";

const LAYOUT_VERSION = 1;
const hexString = z.string().regex(/^(?:[0-9a-f]{2})*$/);
const storeSchema = z.record(z.string(), hexString);

const commandBuilderSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    name: z.string(),
    kind: z.literal("open"),
    transfer_id_hex: hexString,
    total_size: z.number().int().nonnegative().nullable(),
    content_type: z.string().nullable(),
    vector: z.string(),
  }),
  z.strictObject({
    name: z.string(),
    kind: z.literal("resume"),
    transfer_id_hex: hexString,
    ack_seq: z.number().int().nonnegative(),
    vector: z.string(),
  }),
  z.strictObject({
    name: z.string(),
    kind: z.literal("cancel"),
    transfer_id_hex: hexString,
    capability: z.enum(["bulk:write", "bulk:read"]),
    reason: z.string().nullable(),
    vector: z.string(),
  }),
]);

const decisionSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("accept"),
    window: z.number().int().nonnegative(),
  }),
  z.strictObject({
    kind: z.literal("reject"),
    reason: z.string().nullable(),
  }),
]);

const receiverStepSchema = z.discriminatedUnion("op", [
  z.strictObject({
    op: z.literal("open"),
    vector: z.string(),
    decision: decisionSchema,
    returns: z.enum(["ok", "error"]),
    code: z.string().nullable(),
    ack_vector: z.string().nullable(),
    store: storeSchema,
  }),
  z.strictObject({
    op: z.literal("data"),
    vector: z.string(),
    ack_vector: z.string().nullable(),
    store: storeSchema,
  }),
  z.strictObject({
    op: z.literal("end"),
    vector: z.string(),
    complete: z
      .strictObject({
        ok: z.boolean(),
        chunk_count: z.number().int().nonnegative(),
      })
      .nullable(),
    store: storeSchema,
  }),
  z.strictObject({
    op: z.literal("cancel"),
    vector: z.string(),
    returns: z.enum(["ok", "error"]),
    code: z.string().nullable(),
    store: storeSchema,
  }),
  z.strictObject({
    op: z.literal("stored_source"),
    from_seq: z.number().int().nonnegative(),
    chunks_hex: z.array(hexString),
    store: storeSchema,
  }),
]);

const file = z
  .object({
    vectors: z.array(
      z.object({
        name: z.string(),
        wire_hex: hexString,
      }),
    ),
    bulk: z.strictObject({
      layout_version: z.literal(LAYOUT_VERSION),
      command_builders: z.array(commandBuilderSchema),
      storage_keys: z.array(
        z.strictObject({
          name: z.string(),
          transfer_id_hex: hexString,
          seq: z.number().int().nonnegative(),
          opener_key: z.string(),
          ack_seq_key: z.string(),
          window_key: z.string(),
          chunk_key: z.string(),
        }),
      ),
      digest_cases: z.array(
        z.strictObject({
          name: z.string(),
          chunks_hex: z.array(hexString),
          digest_hex: hexString,
        }),
      ),
      receiver_scenarios: z.array(
        z.strictObject({
          name: z.string(),
          opener_device_hex: hexString,
          transfer_id_hex: hexString,
          store: storeSchema,
          steps: z.array(receiverStepSchema),
        }),
      ),
      sender_command_cases: z.array(
        z.strictObject({
          name: z.string(),
          rust_only: z.boolean(),
          open_transfer_id_hex: hexString.nullable(),
          open_target_device_hex: hexString.nullable(),
          command_wire_hex: hexString,
          requester_device_hex: hexString.nullable(),
          expected_outcome: z.enum(["ok", "error"]),
          expected_code: z.string().nullable(),
        }),
      ),
      counts: z.strictObject({
        command_builders: z.number().int().nonnegative(),
        storage_keys: z.number().int().nonnegative(),
        digest_cases: z.number().int().nonnegative(),
        receiver_scenarios: z.number().int().nonnegative(),
        sender_command_cases: z.number().int().nonnegative(),
      }),
    }),
  })
  .parse(
    JSON.parse(
      readFileSync(
        fileURLToPath(
          new URL("../../../../conformance/bulk.v1.json", import.meta.url),
        ),
        "utf8",
      ),
    ),
  );

const section = file.bulk;

function frameOf(name: string): Frame {
  const vector = file.vectors.find((entry) => entry.name === name);
  if (vector === undefined) {
    throw new Error(`bulk.v1.json has no vector named ${name}`);
  }
  const bytes = bytesFromHex(vector.wire_hex);

  return frameSchema.parse(decode(bytes, cdeDecodeOptions));
}

async function snapshot(
  storage: Readonly<ReturnType<typeof createMemoryStorage>>,
): Promise<Record<string, string>> {
  const keys = (await storage.keys("")).sort();
  const entries = await Promise.all(
    keys.map(async (key) => {
      const value = await storage.get(key);
      if (value === undefined) {
        throw new Error(`key ${key} listed but missing`);
      }

      return [key, bytesToHex(value)] as const;
    }),
  );

  return Object.fromEntries(entries);
}

describe("bulk.v1.json accounting and vector round-trips", () => {
  it("matches every recorded count", () => {
    expect(section.command_builders).toHaveLength(
      section.counts.command_builders,
    );
    expect(section.storage_keys).toHaveLength(section.counts.storage_keys);
    expect(section.digest_cases).toHaveLength(section.counts.digest_cases);
    expect(section.receiver_scenarios).toHaveLength(
      section.counts.receiver_scenarios,
    );
    expect(section.sender_command_cases).toHaveLength(
      section.counts.sender_command_cases,
    );
  });

  for (const vector of file.vectors) {
    it(`round-trips ${vector.name}`, () => {
      const bytes = bytesFromHex(vector.wire_hex);
      const parsed = frameSchema.parse(decode(bytes, cdeDecodeOptions));
      const reEncoded = bytesToHex(encode(parsed, cdeEncodeOptions));
      expect(reEncoded).toBe(vector.wire_hex);
    });
  }
});

describe("bulk command builders", () => {
  for (const item of section.command_builders) {
    it(item.name, () => {
      const frame = frameOf(item.vector);
      expect(frame.type).toBe("manage-request");
      if (frame.type !== "manage-request") return;
      const transferId = bytesFromHex(item.transfer_id_hex);
      let built: ManageCommand;
      if (item.kind === "open") {
        built = buildBulkOpenCommand(transferId, {
          ...(item.total_size !== null ? { totalSize: item.total_size } : {}),
          ...(item.content_type !== null
            ? { contentType: item.content_type }
            : {}),
        });
      } else if (item.kind === "resume") {
        built = buildBulkResumeCommand(transferId, item.ack_seq);
      } else {
        built = buildBulkCancelCommand(
          transferId,
          item.capability,
          item.reason ?? undefined,
        );
      }
      expect(built).toEqual(frame.command);
    });
  }
});

describe("bulk digest cases", () => {
  for (const item of section.digest_cases) {
    it(item.name, async () => {
      const chunks = item.chunks_hex.map((h) => bytesFromHex(h));
      const total = chunks.reduce((sum, c) => sum + c.length, 0);
      const combined = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        combined.set(c, offset);
        offset += c.length;
      }
      const digest = new Uint8Array(
        await crypto.subtle.digest("SHA-256", combined),
      );
      expect(bytesToHex(digest)).toBe(item.digest_hex);
    });
  }
});

describe("bulk receiver scenarios", () => {
  for (const scenario of section.receiver_scenarios) {
    it(scenario.name, async () => {
      const storage = createMemoryStorage();
      await eachInOrder(
        Object.entries(scenario.store),
        async ([key, value]) => {
          await storage.set(key, bytesFromHex(value));
        },
      );
      const receiver = createBulkReceiver({ storage });
      const sent: Frame[] = [];
      const conn: Connection = {
        send: async (frame) => {
          sent.push(frame);

          return Promise.resolve();
        },
        receive: () => ({
          [Symbol.asyncIterator]: () => ({
            next: async () => Promise.resolve({ value: undefined, done: true }),
          }),
        }),
        close: async () => Promise.resolve(),
      };
      const completions: BulkReceiveResult[] = [];
      const openerDevice = bytesFromHex(scenario.opener_device_hex);
      const transferId = bytesFromHex(scenario.transfer_id_hex);

      await eachInOrder(scenario.steps, async (step) => {
        sent.length = 0;
        if (step.op === "open") {
          const frame = frameOf(step.vector);
          if (frame.type !== "manage-request") {
            throw new Error(`${step.vector} is not manage-request`);
          }
          let outcome: ManageOutcome | undefined;
          let resolved: () => void = () => undefined;
          const responded = new Promise<void>((resolve) => {
            resolved = resolve;
          });
          let decideDone: Promise<void> = Promise.resolve();
          const handler = receiver.createOpenHandler(
            openerDevice,
            conn,
            (event) => {
              decideDone = event.decide(
                step.decision.kind === "accept"
                  ? {
                      kind: "accept",
                      window: step.decision.window,
                      onComplete: (res) => {
                        completions.push(res);
                      },
                    }
                  : {
                      kind: "reject",
                      ...(step.decision.reason !== null
                        ? { reason: step.decision.reason }
                        : {}),
                    },
              );
            },
          );
          await handler({
            requestId: frame["request-id"],
            command: frame.command,
            scope: frame.scope,
            respond: async (o) => {
              outcome = o;
              resolved();

              return Promise.resolve();
            },
          });
          await Promise.all([responded, decideDone]);
          expect(outcome?.result).toBe(step.returns);
          if (outcome?.result === "error") {
            expect(outcome.code).toBe(step.code);
          } else {
            expect(step.code).toBeNull();
          }
          expect(sent).toEqual(
            step.ack_vector === null ? [] : [frameOf(step.ack_vector)],
          );
        } else if (step.op === "data") {
          await receiver.onFrame(conn, frameOf(step.vector));
          expect(sent).toEqual(
            step.ack_vector === null ? [] : [frameOf(step.ack_vector)],
          );
        } else if (step.op === "end") {
          completions.length = 0;
          await receiver.onFrame(conn, frameOf(step.vector));
          if (step.complete === null) {
            expect(completions).toEqual([]);
          } else {
            expect(completions).toEqual([
              {
                ok: step.complete.ok,
                chunkCount: step.complete.chunk_count,
              },
            ]);
          }
        } else if (step.op === "cancel") {
          const frame = frameOf(step.vector);
          if (frame.type !== "manage-request") {
            throw new Error(`${step.vector} is not manage-request`);
          }
          let outcome: ManageOutcome | undefined;
          const handler = receiver.createCancelHandler();
          await handler({
            requestId: frame["request-id"],
            command: frame.command,
            scope: frame.scope,
            respond: async (o) => {
              outcome = o;

              return Promise.resolve();
            },
          });
          expect(outcome?.result).toBe(step.returns);
          if (outcome?.result === "error") {
            expect(outcome.code).toBe(step.code);
          }
        } else {
          const source = storedTransferSource({ storage, transferId });
          const readBack: string[] = [];
          for await (const chunk of source(step.from_seq)) {
            readBack.push(bytesToHex(chunk));
          }
          expect(readBack).toEqual(step.chunks_hex);
        }
        expect(await snapshot(storage)).toEqual(step.store);
      });
    });
  }
});

describe("bulk sender command cases", () => {
  for (const item of section.sender_command_cases) {
    if (item.rust_only) continue;
    it(item.name, async () => {
      const sender = createBulkSender({
        source: () => ({
          [Symbol.asyncIterator]: () => ({
            next: async () => Promise.resolve({ value: undefined, done: true }),
          }),
        }),
      });
      const conn: Connection = {
        send: async () => Promise.resolve(),
        receive: () => ({
          [Symbol.asyncIterator]: () => ({
            next: async () => Promise.resolve({ value: undefined, done: true }),
          }),
        }),
        close: async () => Promise.resolve(),
      };
      if (item.open_transfer_id_hex !== null) {
        sender.onConnectionEnd(conn);
        const session = {
          sendManageRequest: async () => Promise.resolve({ result: "ok" }),
        } as unknown as MeshSession;
        await sender.open(
          conn,
          session,
          { kind: "folder", path: "/transfers" } satisfies CapabilityScope,
          { transferId: bytesFromHex(item.open_transfer_id_hex) },
        );
      }
      const reqFrame = manageRequestFrameSchema.parse(
        decode(bytesFromHex(item.command_wire_hex), cdeDecodeOptions),
      );
      const conn2: Connection = {
        send: async () => Promise.resolve(),
        receive: () => ({
          [Symbol.asyncIterator]: () => ({
            next: async () => Promise.resolve({ value: undefined, done: true }),
          }),
        }),
        close: async () => Promise.resolve(),
      };
      // Prevent resume from waiting for acks on conn2 after responding ok.
      sender.onConnectionEnd(conn2);
      let outcome: ManageOutcome | undefined;
      const incoming: IncomingManageRequest = {
        requestId: reqFrame["request-id"],
        command: reqFrame.command,
        scope: reqFrame.scope,
        respond: async (o) => {
          outcome = o;

          return Promise.resolve();
        },
      };
      if (reqFrame.command.params.verb === "bulk.resume") {
        await sender.createResumeHandler(conn2)(incoming);
      } else {
        await sender.createCancelHandler()(incoming);
      }
      expect(outcome?.result).toBe(item.expected_outcome);
      if (outcome?.result === "error") {
        expect(outcome.code).toBe(item.expected_code);
      }
    });
  }
});
