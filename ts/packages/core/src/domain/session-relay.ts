// Internal helper for decoding and dispatching relay-data payloads across hello and sealed core frames inside MeshSession.

import { tryDecodeFrame } from "../adapters/frame-codec.js";
import type {
  BulkAckFrame,
  BulkDataFrame,
  BulkEndFrame,
  DataEntriesFrame,
  DataHaveFrame,
  DataRequestFrame,
  DeviceId,
  Frame,
  ManageRequestFrame,
  ManageResponseFrame,
  RelayDataFrame,
  SecureDataFrame,
  SecureHelloFrame,
} from "../generated/protocol.js";
import { isDataFrame } from "./hub-mailbox.js";

type DataFrame = DataHaveFrame | DataRequestFrame | DataEntriesFrame;
type BulkFrame = BulkDataFrame | BulkAckFrame | BulkEndFrame;

function isBulkPayload(frame: Readonly<Frame>): frame is BulkFrame {
  return (
    frame.type === "bulk-data" ||
    frame.type === "bulk-ack" ||
    frame.type === "bulk-end"
  );
}

export async function dispatchRelayedFrame(
  options: Readonly<{
    frame: Readonly<RelayDataFrame>;
    applyHello: (
      hello: Readonly<SecureHelloFrame>,
      from?: DeviceId,
    ) => Promise<void>;
    openSecureData: (
      sealed: Readonly<SecureDataFrame>,
      from?: DeviceId,
    ) => Promise<{ frame: Frame; from: DeviceId } | undefined>;
    recordReceived: (frame: Frame) => void;
    onManageResponse: (frame: ManageResponseFrame, from: DeviceId) => void;
    onManageRequest: (
      frame: ManageRequestFrame,
      origin: Readonly<{ fromDevice: DeviceId; toDevice?: DeviceId }>,
    ) => void;
    onDataFrame: (
      entry: Readonly<{
        frame: DataFrame;
        fromDevice: DeviceId;
        toDevice?: DeviceId;
      }>,
    ) => void;
    onBulkFrame: (
      entry: Readonly<{
        frame: BulkFrame;
        fromDevice: DeviceId;
        toDevice?: DeviceId;
      }>,
    ) => void;
  }>,
): Promise<void> {
  const { frame } = options;
  const inner = tryDecodeFrame(frame.payload);
  if (inner?.type === "secure-hello") {
    options.recordReceived(inner);
    await options.applyHello(inner, frame["from-device"]);

    return;
  }
  if (inner?.type === "secure-data") {
    const opened = await options.openSecureData(inner, frame["from-device"]);
    const toDevice = frame["to-device"];
    if (opened?.frame.type === "manage-response") {
      options.recordReceived(opened.frame);
      options.onManageResponse(opened.frame, opened.from);
    } else if (opened !== undefined && isDataFrame(opened.frame)) {
      options.recordReceived(opened.frame);
      options.onDataFrame({
        frame: opened.frame,
        fromDevice: opened.from,
        ...(toDevice !== undefined ? { toDevice } : {}),
      });
    } else if (opened !== undefined && isBulkPayload(opened.frame)) {
      options.recordReceived(opened.frame);
      options.onBulkFrame({
        frame: opened.frame,
        fromDevice: opened.from,
        ...(toDevice !== undefined ? { toDevice } : {}),
      });
    } else if (opened?.frame.type === "manage-request") {
      options.recordReceived(opened.frame);
      options.onManageRequest(opened.frame, {
        fromDevice: opened.from,
        ...(toDevice !== undefined ? { toDevice } : {}),
      });
    }

    return;
  }
  options.recordReceived(frame);
}
