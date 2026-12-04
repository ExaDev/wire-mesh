/* bulk.v1.json: core/bulk (spec/bulk.cddl) conformance vectors and deterministic scenarios.

   The top-level `vectors` array holds valid manage-request frames (bulk.open, bulk.resume, bulk.cancel) and bulk data/ack/end frames, round-tripped like any other vector file. The `bulk` section pins what a wire round-trip alone cannot: command builders, the exact storage key layout (`bulk/<transfer-id-hex>/...`), chunked SHA-256 digests computed independently with node:crypto, receiver state-machine scenarios, and sender command obligations. */

import { createHash } from "node:crypto";
import { hex, type JsonWire, type Vector } from "@exadev/wire-mesh-conformance";
import { wireHex } from "./secure-channel-crypto.ts";

export const BULK_LAYOUT_VERSION = 1;

const DEVICE_ID_BYTES = 32;
const TRANSFER_ID_BYTES = 16;
const SHA256_BYTES = 32;
const DEFAULT_WINDOW = 4096;
const MEDIUM_WINDOW = 2048;
const SMALL_WINDOW = 1024;
const SAMPLE_TOTAL_SIZE = 16;
const SAMPLE_ACK_SEQ = 3;
const SAMPLE_SEQ = 12;
const SENDER_REQUEST_ID_START = 100;

const OPENER_HEX = "11".repeat(DEVICE_ID_BYTES);
const TARGET_HEX = "22".repeat(DEVICE_ID_BYTES);
const WRONG_DEVICE_HEX = "33".repeat(DEVICE_ID_BYTES);
const TRANSFER_A_HEX = "aa".repeat(TRANSFER_ID_BYTES);
const TRANSFER_B_HEX = "bb".repeat(TRANSFER_ID_BYTES);
const TRANSFER_C_HEX = "cc".repeat(TRANSFER_ID_BYTES);
const TRANSFER_D_HEX = "dd".repeat(TRANSFER_ID_BYTES);
const TRANSFER_E_HEX = "ee".repeat(TRANSFER_ID_BYTES);

const SCOPE: JsonWire = { kind: "folder", path: "/transfers" };

function textHex(text: string): string {
  return Buffer.from(text, "utf8").toString("hex");
}

function sha256Hex(chunksHex: readonly string[]): string {
  const hash = createHash("sha256");
  for (const chunkHex of chunksHex) {
    hash.update(Buffer.from(chunkHex, "hex"));
  }

  return hash.digest("hex");
}

function sorted(
  store: Readonly<Record<string, string>>,
): Record<string, string> {
  return Object.fromEntries(
    Object.entries(store).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  );
}

function openerKey(idHex: string): string {
  return `bulk/${idHex}/opener`;
}

function ackSeqKey(idHex: string): string {
  return `bulk/${idHex}/ack-seq`;
}

function windowKey(idHex: string): string {
  return `bulk/${idHex}/window`;
}

function chunkKey(idHex: string, seq: number): string {
  return `bulk/${idHex}/chunk/${String(seq)}`;
}

function manageReq(
  requestId: number,
  verb: string,
  params: JsonWire,
): JsonWire {
  return {
    type: "manage-request",
    "request-id": requestId,
    command: { verb, params },
    scope: SCOPE,
  };
}

function bulkAckMsg(idHex: string, ackSeq: number, window: number): JsonWire {
  return {
    type: "bulk-ack",
    "transfer-id": hex(idHex),
    "ack-seq": ackSeq,
    window,
  };
}

function bulkDataMsg(idHex: string, seq: number, bytesHex: string): JsonWire {
  return {
    type: "bulk-data",
    "transfer-id": hex(idHex),
    seq,
    bytes: hex(bytesHex),
  };
}

function bulkEndMsg(idHex: string, digestHex: string): JsonWire {
  return {
    type: "bulk-end",
    "transfer-id": hex(idHex),
    digest: hex(digestHex),
  };
}

const CHUNK_0_HEX = textHex("hello ");
const CHUNK_1_HEX = textHex("bulk ");
const CHUNK_2_HEX = textHex("world");
const PAYLOAD_A_DIGEST_HEX = sha256Hex([CHUNK_0_HEX, CHUNK_1_HEX, CHUNK_2_HEX]);
const SINGLE_CHUNK_HEX = textHex("payload");
const EMPTY_DIGEST_HEX = sha256Hex([]);
const WRONG_DIGEST_HEX = "ff".repeat(SHA256_BYTES);

let nextReqId = 1;
function nextRequestId(): number {
  const id = nextReqId;
  nextReqId += 1;

  return id;
}

const FRAME_DEFINITIONS: readonly { name: string; message: JsonWire }[] = [
  {
    name: "manage_request_v1_bulk_open_minimal",
    message: manageReq(nextRequestId(), "bulk:write", {
      verb: "bulk.open",
      "transfer-id": hex(TRANSFER_A_HEX),
    }),
  },
  {
    name: "manage_request_v1_bulk_open_full",
    message: manageReq(nextRequestId(), "bulk:write", {
      verb: "bulk.open",
      "transfer-id": hex(TRANSFER_A_HEX),
      "total-size": SAMPLE_TOTAL_SIZE,
      "content-type": "application/octet-stream",
    }),
  },
  {
    name: "manage_request_v1_bulk_open_with_extension",
    message: manageReq(nextRequestId(), "bulk:write", {
      verb: "bulk.open",
      "transfer-id": hex(TRANSFER_B_HEX),
      "total-size": 0,
      "custom-hint": true,
    }),
  },
  {
    name: "manage_request_v1_bulk_open_c",
    message: manageReq(nextRequestId(), "bulk:write", {
      verb: "bulk.open",
      "transfer-id": hex(TRANSFER_C_HEX),
    }),
  },
  {
    name: "manage_request_v1_bulk_open_d",
    message: manageReq(nextRequestId(), "bulk:write", {
      verb: "bulk.open",
      "transfer-id": hex(TRANSFER_D_HEX),
    }),
  },
  {
    name: "manage_request_v1_bulk_open_e",
    message: manageReq(nextRequestId(), "bulk:write", {
      verb: "bulk.open",
      "transfer-id": hex(TRANSFER_E_HEX),
    }),
  },
  {
    name: "manage_request_v1_bulk_resume_a",
    message: manageReq(nextRequestId(), "bulk:read", {
      verb: "bulk.resume",
      "transfer-id": hex(TRANSFER_A_HEX),
      "ack-seq": SAMPLE_ACK_SEQ,
    }),
  },
  {
    name: "manage_request_v1_bulk_cancel_a_write",
    message: manageReq(nextRequestId(), "bulk:write", {
      verb: "bulk.cancel",
      "transfer-id": hex(TRANSFER_A_HEX),
    }),
  },
  {
    name: "manage_request_v1_bulk_cancel_e_reason",
    message: manageReq(nextRequestId(), "bulk:read", {
      verb: "bulk.cancel",
      "transfer-id": hex(TRANSFER_E_HEX),
      reason: "no longer needed",
    }),
  },
  {
    name: "bulk_ack_v1_a_initial",
    message: bulkAckMsg(TRANSFER_A_HEX, 0, DEFAULT_WINDOW),
  },
  {
    name: "bulk_data_v1_a_seq0",
    message: bulkDataMsg(TRANSFER_A_HEX, 0, CHUNK_0_HEX),
  },
  {
    name: "bulk_ack_v1_a_seq1",
    message: bulkAckMsg(TRANSFER_A_HEX, 1, DEFAULT_WINDOW),
  },
  {
    name: "bulk_data_v1_a_seq1",
    message: bulkDataMsg(TRANSFER_A_HEX, 1, CHUNK_1_HEX),
  },
  {
    name: "bulk_ack_v1_a_seq2",
    message: bulkAckMsg(TRANSFER_A_HEX, 2, DEFAULT_WINDOW),
  },
  {
    name: "bulk_data_v1_a_seq2",
    message: bulkDataMsg(TRANSFER_A_HEX, 2, CHUNK_2_HEX),
  },
  {
    name: "bulk_ack_v1_a_seq3",
    message: bulkAckMsg(TRANSFER_A_HEX, SAMPLE_ACK_SEQ, DEFAULT_WINDOW),
  },
  {
    name: "bulk_end_v1_a_valid",
    message: bulkEndMsg(TRANSFER_A_HEX, PAYLOAD_A_DIGEST_HEX),
  },
  {
    name: "bulk_ack_v1_b_initial",
    message: bulkAckMsg(TRANSFER_B_HEX, 0, SMALL_WINDOW),
  },
  {
    name: "bulk_end_v1_b_empty",
    message: bulkEndMsg(TRANSFER_B_HEX, EMPTY_DIGEST_HEX),
  },
  {
    name: "bulk_ack_v1_c_initial",
    message: bulkAckMsg(TRANSFER_C_HEX, 0, DEFAULT_WINDOW),
  },
  {
    name: "bulk_data_v1_c_seq0",
    message: bulkDataMsg(TRANSFER_C_HEX, 0, SINGLE_CHUNK_HEX),
  },
  {
    name: "bulk_ack_v1_c_seq1",
    message: bulkAckMsg(TRANSFER_C_HEX, 1, DEFAULT_WINDOW),
  },
  {
    name: "bulk_end_v1_c_mismatch",
    message: bulkEndMsg(TRANSFER_C_HEX, WRONG_DIGEST_HEX),
  },
  {
    name: "bulk_ack_v1_e_initial",
    message: bulkAckMsg(TRANSFER_E_HEX, 0, MEDIUM_WINDOW),
  },
  {
    name: "bulk_data_v1_e_seq0",
    message: bulkDataMsg(TRANSFER_E_HEX, 0, SINGLE_CHUNK_HEX),
  },
  {
    name: "bulk_ack_v1_e_seq1",
    message: bulkAckMsg(TRANSFER_E_HEX, 1, MEDIUM_WINDOW),
  },
  {
    name: "bulk_data_v1_e_seq1",
    message: bulkDataMsg(TRANSFER_E_HEX, 1, textHex("after-cancel")),
  },
];

const COMMAND_BUILDERS: readonly JsonWire[] = [
  {
    name: "open_minimal",
    kind: "open",
    transfer_id_hex: TRANSFER_A_HEX,
    total_size: null,
    content_type: null,
    vector: "manage_request_v1_bulk_open_minimal",
  },
  {
    name: "open_full",
    kind: "open",
    transfer_id_hex: TRANSFER_A_HEX,
    total_size: SAMPLE_TOTAL_SIZE,
    content_type: "application/octet-stream",
    vector: "manage_request_v1_bulk_open_full",
  },
  {
    name: "resume_seq_3",
    kind: "resume",
    transfer_id_hex: TRANSFER_A_HEX,
    ack_seq: SAMPLE_ACK_SEQ,
    vector: "manage_request_v1_bulk_resume_a",
  },
  {
    name: "cancel_minimal",
    kind: "cancel",
    transfer_id_hex: TRANSFER_A_HEX,
    capability: "bulk:write",
    reason: null,
    vector: "manage_request_v1_bulk_cancel_a_write",
  },
  {
    name: "cancel_with_reason",
    kind: "cancel",
    transfer_id_hex: TRANSFER_E_HEX,
    capability: "bulk:read",
    reason: "no longer needed",
    vector: "manage_request_v1_bulk_cancel_e_reason",
  },
];

const STORAGE_KEYS: readonly JsonWire[] = [
  {
    name: "transfer_a_seq_0",
    transfer_id_hex: TRANSFER_A_HEX,
    seq: 0,
    opener_key: openerKey(TRANSFER_A_HEX),
    ack_seq_key: ackSeqKey(TRANSFER_A_HEX),
    window_key: windowKey(TRANSFER_A_HEX),
    chunk_key: chunkKey(TRANSFER_A_HEX, 0),
  },
  {
    name: "transfer_e_seq_12",
    transfer_id_hex: TRANSFER_E_HEX,
    seq: SAMPLE_SEQ,
    opener_key: openerKey(TRANSFER_E_HEX),
    ack_seq_key: ackSeqKey(TRANSFER_E_HEX),
    window_key: windowKey(TRANSFER_E_HEX),
    chunk_key: chunkKey(TRANSFER_E_HEX, SAMPLE_SEQ),
  },
];

const DIGEST_CASES: readonly JsonWire[] = [
  {
    name: "empty_chunks",
    chunks_hex: [],
    digest_hex: EMPTY_DIGEST_HEX,
  },
  {
    name: "empty_single_chunk",
    chunks_hex: [""],
    digest_hex: EMPTY_DIGEST_HEX,
  },
  {
    name: "hello_bulk_world",
    chunks_hex: [CHUNK_0_HEX, CHUNK_1_HEX, CHUNK_2_HEX],
    digest_hex: PAYLOAD_A_DIGEST_HEX,
  },
  {
    name: "binary_with_zeros_and_high_bytes",
    chunks_hex: ["00ff", "01020304", "fe00"],
    digest_hex: sha256Hex(["00ff", "01020304", "fe00"]),
  },
];

const STORE_A_0 = sorted({
  [openerKey(TRANSFER_A_HEX)]: OPENER_HEX,
  [ackSeqKey(TRANSFER_A_HEX)]: textHex("0"),
  [windowKey(TRANSFER_A_HEX)]: textHex(String(DEFAULT_WINDOW)),
});
const STORE_A_1 = sorted({
  ...STORE_A_0,
  [ackSeqKey(TRANSFER_A_HEX)]: textHex("1"),
  [chunkKey(TRANSFER_A_HEX, 0)]: CHUNK_0_HEX,
});
const STORE_A_2 = sorted({
  ...STORE_A_1,
  [ackSeqKey(TRANSFER_A_HEX)]: textHex("2"),
  [chunkKey(TRANSFER_A_HEX, 1)]: CHUNK_1_HEX,
});
const STORE_A_3 = sorted({
  ...STORE_A_2,
  [ackSeqKey(TRANSFER_A_HEX)]: textHex("3"),
  [chunkKey(TRANSFER_A_HEX, 2)]: CHUNK_2_HEX,
});

const STORE_B_0 = sorted({
  [openerKey(TRANSFER_B_HEX)]: OPENER_HEX,
  [ackSeqKey(TRANSFER_B_HEX)]: textHex("0"),
  [windowKey(TRANSFER_B_HEX)]: textHex(String(SMALL_WINDOW)),
});

const STORE_C_0 = sorted({
  [openerKey(TRANSFER_C_HEX)]: OPENER_HEX,
  [ackSeqKey(TRANSFER_C_HEX)]: textHex("0"),
  [windowKey(TRANSFER_C_HEX)]: textHex(String(DEFAULT_WINDOW)),
});
const STORE_C_1 = sorted({
  ...STORE_C_0,
  [ackSeqKey(TRANSFER_C_HEX)]: textHex("1"),
  [chunkKey(TRANSFER_C_HEX, 0)]: SINGLE_CHUNK_HEX,
});

const STORE_E_0 = sorted({
  [openerKey(TRANSFER_E_HEX)]: OPENER_HEX,
  [ackSeqKey(TRANSFER_E_HEX)]: textHex("0"),
  [windowKey(TRANSFER_E_HEX)]: textHex(String(MEDIUM_WINDOW)),
});
const STORE_E_1 = sorted({
  ...STORE_E_0,
  [ackSeqKey(TRANSFER_E_HEX)]: textHex("1"),
  [chunkKey(TRANSFER_E_HEX, 0)]: SINGLE_CHUNK_HEX,
});

const RECEIVER_SCENARIOS: readonly JsonWire[] = [
  {
    name: "multi_chunk_transfer_completes_and_reads_back_via_stored_source",
    opener_device_hex: OPENER_HEX,
    transfer_id_hex: TRANSFER_A_HEX,
    store: {},
    steps: [
      {
        op: "open",
        vector: "manage_request_v1_bulk_open_full",
        decision: { kind: "accept", window: DEFAULT_WINDOW },
        returns: "ok",
        code: null,
        ack_vector: "bulk_ack_v1_a_initial",
        store: STORE_A_0,
      },
      {
        op: "open",
        vector: "manage_request_v1_bulk_open_minimal",
        decision: { kind: "accept", window: DEFAULT_WINDOW },
        returns: "error",
        code: "already_exists",
        ack_vector: null,
        store: STORE_A_0,
      },
      {
        op: "data",
        vector: "bulk_data_v1_a_seq1",
        ack_vector: null,
        store: STORE_A_0,
      },
      {
        op: "data",
        vector: "bulk_data_v1_a_seq0",
        ack_vector: "bulk_ack_v1_a_seq1",
        store: STORE_A_1,
      },
      {
        op: "data",
        vector: "bulk_data_v1_a_seq1",
        ack_vector: "bulk_ack_v1_a_seq2",
        store: STORE_A_2,
      },
      {
        op: "data",
        vector: "bulk_data_v1_a_seq2",
        ack_vector: "bulk_ack_v1_a_seq3",
        store: STORE_A_3,
      },
      {
        op: "end",
        vector: "bulk_end_v1_a_valid",
        complete: { ok: true, chunk_count: SAMPLE_ACK_SEQ },
        store: STORE_A_3,
      },
      {
        op: "stored_source",
        from_seq: 0,
        chunks_hex: [CHUNK_0_HEX, CHUNK_1_HEX, CHUNK_2_HEX],
        store: STORE_A_3,
      },
      {
        op: "stored_source",
        from_seq: 1,
        chunks_hex: [CHUNK_1_HEX, CHUNK_2_HEX],
        store: STORE_A_3,
      },
      {
        op: "stored_source",
        from_seq: SAMPLE_ACK_SEQ,
        chunks_hex: [],
        store: STORE_A_3,
      },
    ],
  },
  {
    name: "empty_transfer_with_extension_open_verifies_empty_sha256",
    opener_device_hex: OPENER_HEX,
    transfer_id_hex: TRANSFER_B_HEX,
    store: {},
    steps: [
      {
        op: "open",
        vector: "manage_request_v1_bulk_open_with_extension",
        decision: { kind: "accept", window: SMALL_WINDOW },
        returns: "ok",
        code: null,
        ack_vector: "bulk_ack_v1_b_initial",
        store: STORE_B_0,
      },
      {
        op: "end",
        vector: "bulk_end_v1_b_empty",
        complete: { ok: true, chunk_count: 0 },
        store: STORE_B_0,
      },
    ],
  },
  {
    name: "digest_mismatch_on_bulk_end_is_reported_corrupt",
    opener_device_hex: OPENER_HEX,
    transfer_id_hex: TRANSFER_C_HEX,
    store: {},
    steps: [
      {
        op: "open",
        vector: "manage_request_v1_bulk_open_c",
        decision: { kind: "accept", window: DEFAULT_WINDOW },
        returns: "ok",
        code: null,
        ack_vector: "bulk_ack_v1_c_initial",
        store: STORE_C_0,
      },
      {
        op: "data",
        vector: "bulk_data_v1_c_seq0",
        ack_vector: "bulk_ack_v1_c_seq1",
        store: STORE_C_1,
      },
      {
        op: "end",
        vector: "bulk_end_v1_c_mismatch",
        complete: { ok: false, chunk_count: 1 },
        store: STORE_C_1,
      },
    ],
  },
  {
    name: "rejected_open_writes_nothing_and_ignores_subsequent_data",
    opener_device_hex: OPENER_HEX,
    transfer_id_hex: TRANSFER_D_HEX,
    store: {},
    steps: [
      {
        op: "open",
        vector: "manage_request_v1_bulk_open_d",
        decision: { kind: "reject", reason: "no thanks" },
        returns: "error",
        code: "denied",
        ack_vector: null,
        store: {},
      },
      {
        op: "data",
        vector: "bulk_data_v1_a_seq0",
        ack_vector: null,
        store: {},
      },
    ],
  },
  {
    name: "cancel_deregisters_connection_while_preserving_persisted_chunks",
    opener_device_hex: OPENER_HEX,
    transfer_id_hex: TRANSFER_E_HEX,
    store: {},
    steps: [
      {
        op: "open",
        vector: "manage_request_v1_bulk_open_e",
        decision: { kind: "accept", window: MEDIUM_WINDOW },
        returns: "ok",
        code: null,
        ack_vector: "bulk_ack_v1_e_initial",
        store: STORE_E_0,
      },
      {
        op: "data",
        vector: "bulk_data_v1_e_seq0",
        ack_vector: "bulk_ack_v1_e_seq1",
        store: STORE_E_1,
      },
      {
        op: "cancel",
        vector: "manage_request_v1_bulk_cancel_e_reason",
        returns: "ok",
        code: null,
        store: STORE_E_1,
      },
      {
        op: "data",
        vector: "bulk_data_v1_e_seq1",
        ack_vector: null,
        store: STORE_E_1,
      },
    ],
  },
];

interface RawSenderCase {
  name: string;
  rust_only: boolean;
  open_transfer_id_hex: string | null;
  open_target_device_hex: string | null;
  verb: string;
  params: JsonWire;
  requester_device_hex: string | null;
  expected_outcome: "ok" | "error";
  expected_code: string | null;
}

const RAW_SENDER_CASES: readonly RawSenderCase[] = [
  {
    name: "malformed_resume_with_short_transfer_id_is_refused",
    rust_only: false,
    open_transfer_id_hex: TRANSFER_A_HEX,
    open_target_device_hex: TARGET_HEX,
    verb: "bulk:read",
    params: { verb: "bulk.resume", "transfer-id": hex("aa"), "ack-seq": 0 },
    requester_device_hex: TARGET_HEX,
    expected_outcome: "error",
    expected_code: "malformed",
  },
  {
    name: "malformed_resume_with_negative_ack_seq_is_refused",
    rust_only: false,
    open_transfer_id_hex: TRANSFER_A_HEX,
    open_target_device_hex: TARGET_HEX,
    verb: "bulk:read",
    params: {
      verb: "bulk.resume",
      "transfer-id": hex(TRANSFER_A_HEX),
      "ack-seq": -1,
    },
    requester_device_hex: TARGET_HEX,
    expected_outcome: "error",
    expected_code: "malformed",
  },
  {
    name: "resume_for_unknown_transfer_is_refused",
    rust_only: false,
    open_transfer_id_hex: TRANSFER_B_HEX,
    open_target_device_hex: TARGET_HEX,
    verb: "bulk:read",
    params: {
      verb: "bulk.resume",
      "transfer-id": hex(TRANSFER_A_HEX),
      "ack-seq": 1,
    },
    requester_device_hex: TARGET_HEX,
    expected_outcome: "error",
    expected_code: "unknown_transfer",
  },
  {
    name: "obligation_2_resume_from_wrong_peer_device_is_refused",
    rust_only: true,
    open_transfer_id_hex: TRANSFER_A_HEX,
    open_target_device_hex: TARGET_HEX,
    verb: "bulk:read",
    params: {
      verb: "bulk.resume",
      "transfer-id": hex(TRANSFER_A_HEX),
      "ack-seq": 1,
    },
    requester_device_hex: WRONG_DEVICE_HEX,
    expected_outcome: "error",
    expected_code: "denied",
  },
  {
    name: "obligation_2_resume_from_unauthenticated_peer_is_refused",
    rust_only: true,
    open_transfer_id_hex: TRANSFER_A_HEX,
    open_target_device_hex: TARGET_HEX,
    verb: "bulk:read",
    params: {
      verb: "bulk.resume",
      "transfer-id": hex(TRANSFER_A_HEX),
      "ack-seq": 1,
    },
    requester_device_hex: null,
    expected_outcome: "error",
    expected_code: "denied",
  },
  {
    name: "resume_from_matching_target_device_succeeds",
    rust_only: false,
    open_transfer_id_hex: TRANSFER_A_HEX,
    open_target_device_hex: TARGET_HEX,
    verb: "bulk:read",
    params: {
      verb: "bulk.resume",
      "transfer-id": hex(TRANSFER_A_HEX),
      "ack-seq": 1,
    },
    requester_device_hex: TARGET_HEX,
    expected_outcome: "ok",
    expected_code: null,
  },
  {
    name: "malformed_cancel_is_refused",
    rust_only: false,
    open_transfer_id_hex: null,
    open_target_device_hex: null,
    verb: "bulk:write",
    params: { verb: "bulk.cancel", "transfer-id": hex("0102") },
    requester_device_hex: null,
    expected_outcome: "error",
    expected_code: "malformed",
  },
  {
    name: "valid_cancel_succeeds",
    rust_only: false,
    open_transfer_id_hex: TRANSFER_A_HEX,
    open_target_device_hex: TARGET_HEX,
    verb: "bulk:write",
    params: {
      verb: "bulk.cancel",
      "transfer-id": hex(TRANSFER_A_HEX),
      reason: "done",
    },
    requester_device_hex: null,
    expected_outcome: "ok",
    expected_code: null,
  },
];

const SENDER_COMMAND_CASES: readonly JsonWire[] = RAW_SENDER_CASES.map(
  (entry, index) => ({
    name: entry.name,
    rust_only: entry.rust_only,
    open_transfer_id_hex: entry.open_transfer_id_hex,
    open_target_device_hex: entry.open_target_device_hex,
    command_wire_hex: wireHex(
      manageReq(SENDER_REQUEST_ID_START + index, entry.verb, entry.params),
    ),
    requester_device_hex: entry.requester_device_hex,
    expected_outcome: entry.expected_outcome,
    expected_code: entry.expected_code,
  }),
);

export function bulkFile(): {
  vectors: Vector[];
  extra: Record<string, JsonWire>;
} {
  const vectors: Vector[] = FRAME_DEFINITIONS.map(({ name, message }) => ({
    name,
    message,
    wire_hex: wireHex(message),
  }));

  return {
    vectors,
    extra: {
      bulk: {
        layout_version: BULK_LAYOUT_VERSION,
        command_builders: [...COMMAND_BUILDERS],
        storage_keys: [...STORAGE_KEYS],
        digest_cases: [...DIGEST_CASES],
        receiver_scenarios: [...RECEIVER_SCENARIOS],
        sender_command_cases: [...SENDER_COMMAND_CASES],
        counts: {
          command_builders: COMMAND_BUILDERS.length,
          storage_keys: STORAGE_KEYS.length,
          digest_cases: DIGEST_CASES.length,
          receiver_scenarios: RECEIVER_SCENARIOS.length,
          sender_command_cases: SENDER_COMMAND_CASES.length,
        },
      },
    },
  };
}
