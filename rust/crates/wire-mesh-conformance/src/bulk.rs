//! The `bulk` section of `bulk.v1.json`: command builders, storage key layout, chunked SHA-256 digests, receiver scenarios against `BulkReceiver` + `MemoryStorage` + `StoredTransferSource`, and sender command/obligation checks against `BulkSender`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use wire_mesh_kernel::adapters::MemoryStorage;
use wire_mesh_kernel::domain::path_trace::ManageRequestSender;
use wire_mesh_kernel::domain::room_path::bytes_to_hex;
use wire_mesh_kernel::ports::{CoreError, KeyValueStorage};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageCommand, ManageOk, ManageOutcome};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CoseSign1};
use wire_mesh_kernel::wire::{decode_frame, Frame};
use wire_mesh_tokio::domain::bulk::{
    build_bulk_cancel_command, build_bulk_open_command, build_bulk_resume_command,
    bulk_ack_seq_key, bulk_chunk_key, bulk_opener_key, bulk_window_key, sha256_chunks,
    BulkCompleteCallback, BulkConnection, BulkLink, BulkOfferDecision, BulkOpenOptions,
    BulkOpenParams, BulkReceiveResult, BulkReceiver, BulkSender, BulkSenderOptions, BulkSource,
    SliceBulkSource, StoredTransferSource, TransferId,
};

use super::decode_hex;
use super::obj::{Check, Obj};

const LAYOUT_VERSION: i64 = 1;

type Store = BTreeMap<String, Vec<u8>>;
type Wires = HashMap<String, Vec<u8>>;

fn store_of(mut obj: Obj) -> Result<Store, String> {
    let keys: Vec<String> = obj.map.keys().cloned().collect();
    let mut store = Store::new();
    for key in keys {
        let value = obj.hex(&key)?;
        store.insert(key, value);
    }
    obj.finish()?;
    Ok(store)
}

async fn snapshot(storage: &MemoryStorage) -> Result<Store, String> {
    let mut store = Store::new();
    for key in storage.keys("").await.map_err(|e| e.to_string())? {
        let value = storage
            .get(&key)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("key {key} listed but not held"))?;
        store.insert(key, value);
    }
    Ok(store)
}

fn frame_from(wires: &Wires, name: &str) -> Result<Frame, String> {
    let wire = wires
        .get(name)
        .ok_or_else(|| format!("no vector named {name}"))?;
    decode_frame(wire).map_err(|e| format!("{name} does not decode: {e}"))
}

struct RecordingLink {
    sent: Mutex<Vec<Frame>>,
}

impl RecordingLink {
    fn new() -> Self {
        Self {
            sent: Mutex::new(Vec::new()),
        }
    }

    fn take_sent(&self) -> Vec<Frame> {
        let mut guard = self.sent.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }
}

#[async_trait::async_trait]
impl BulkLink for RecordingLink {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(frame);
        Ok(())
    }
}

struct AcceptOpenSender;

#[async_trait::async_trait]
impl ManageRequestSender for AcceptOpenSender {
    async fn send_manage_request(
        &self,
        _command: ManageCommand,
        _scope: CapabilityScope,
        _token: Option<CoseSign1>,
        _timeout: Option<Duration>,
    ) -> Result<ManageOutcome, CoreError> {
        Ok(ManageOutcome::Ok(ManageOk::default()))
    }
}

enum BuilderCase {
    Open {
        name: String,
        transfer_id: TransferId,
        total_size: Option<u64>,
        content_type: Option<String>,
        vector: String,
    },
    Resume {
        name: String,
        transfer_id: TransferId,
        ack_seq: u64,
        vector: String,
    },
    Cancel {
        name: String,
        transfer_id: TransferId,
        capability: String,
        reason: Option<String>,
        vector: String,
    },
}

struct StorageKeyCase {
    name: String,
    transfer_id: TransferId,
    seq: u64,
    opener_key: String,
    ack_seq_key: String,
    window_key: String,
    chunk_key: String,
}

struct DigestCase {
    name: String,
    chunks: Vec<Vec<u8>>,
    digest: [u8; 32],
}

enum DecisionSpec {
    Accept { window: u64 },
    Reject { reason: Option<String> },
}

enum ReceiverOp {
    Open {
        vector: String,
        decision: DecisionSpec,
        returns: String,
        code: Option<String>,
        ack_vector: Option<String>,
    },
    Data {
        vector: String,
        ack_vector: Option<String>,
    },
    End {
        vector: String,
        complete: Option<BulkReceiveResult>,
    },
    Cancel {
        vector: String,
        returns: String,
        code: Option<String>,
    },
    StoredSource {
        from_seq: u64,
        chunks: Vec<Vec<u8>>,
    },
}

struct ReceiverStep {
    op: ReceiverOp,
    store: Store,
}

struct ReceiverScenario {
    name: String,
    opener_device: DeviceId,
    transfer_id: TransferId,
    store: Store,
    steps: Vec<ReceiverStep>,
}

struct SenderCommandCase {
    name: String,
    rust_only: bool,
    open_transfer_id: Option<TransferId>,
    open_target_device: Option<DeviceId>,
    command_wire: Vec<u8>,
    requester_device: Option<DeviceId>,
    expected_outcome: String,
    expected_code: Option<String>,
}

struct Section {
    command_builders: Vec<BuilderCase>,
    storage_keys: Vec<StorageKeyCase>,
    digest_cases: Vec<DigestCase>,
    receiver_scenarios: Vec<ReceiverScenario>,
    sender_command_cases: Vec<SenderCommandCase>,
}

fn builder_of(mut obj: Obj) -> Result<BuilderCase, String> {
    let name = obj.string("name")?;
    let kind = obj.string("kind")?;
    let transfer_id = obj.fixed::<16>("transfer_id_hex")?;
    let case = match kind.as_str() {
        "open" => BuilderCase::Open {
            name,
            transfer_id,
            total_size: obj.optional_unsigned("total_size")?,
            content_type: obj.optional_string("content_type")?,
            vector: obj.string("vector")?,
        },
        "resume" => BuilderCase::Resume {
            name,
            transfer_id,
            ack_seq: obj.unsigned("ack_seq")?,
            vector: obj.string("vector")?,
        },
        "cancel" => BuilderCase::Cancel {
            name,
            transfer_id,
            capability: obj.string("capability")?,
            reason: obj.optional_string("reason")?,
            vector: obj.string("vector")?,
        },
        other => return Err(format!("unknown builder kind {other}")),
    };
    obj.finish()?;
    Ok(case)
}

fn decision_of(mut obj: Obj) -> Result<DecisionSpec, String> {
    let kind = obj.string("kind")?;
    let spec = match kind.as_str() {
        "accept" => DecisionSpec::Accept {
            window: obj.unsigned("window")?,
        },
        "reject" => DecisionSpec::Reject {
            reason: obj.optional_string("reason")?,
        },
        other => return Err(format!("unknown decision kind {other}")),
    };
    obj.finish()?;
    Ok(spec)
}

fn receiver_step_of(mut obj: Obj) -> Result<ReceiverStep, String> {
    let op_name = obj.string("op")?;
    let op = match op_name.as_str() {
        "open" => ReceiverOp::Open {
            vector: obj.string("vector")?,
            decision: decision_of(obj.object("decision")?)?,
            returns: obj.string("returns")?,
            code: obj.optional_string("code")?,
            ack_vector: obj.optional_string("ack_vector")?,
        },
        "data" => ReceiverOp::Data {
            vector: obj.string("vector")?,
            ack_vector: obj.optional_string("ack_vector")?,
        },
        "end" => {
            let vector = obj.string("vector")?;
            let complete = match obj.optional_object("complete")? {
                None => None,
                Some(mut c) => {
                    let res = BulkReceiveResult {
                        ok: c.boolean("ok")?,
                        chunk_count: c.unsigned("chunk_count")?,
                    };
                    c.finish()?;
                    Some(res)
                }
            };
            ReceiverOp::End { vector, complete }
        }
        "cancel" => ReceiverOp::Cancel {
            vector: obj.string("vector")?,
            returns: obj.string("returns")?,
            code: obj.optional_string("code")?,
        },
        "stored_source" => {
            let from_seq = obj.unsigned("from_seq")?;
            let chunks = obj
                .strings("chunks_hex")?
                .iter()
                .map(|s| decode_hex(s))
                .collect::<Result<Vec<_>, _>>()?;
            ReceiverOp::StoredSource { from_seq, chunks }
        }
        other => return Err(format!("unknown receiver step op {other}")),
    };
    let store = store_of(obj.object("store")?)?;
    obj.finish()?;
    Ok(ReceiverStep { op, store })
}

fn parse_optional_transfer_id(obj: &mut Obj, key: &str) -> Result<Option<TransferId>, String> {
    obj.optional_hex(key)?
        .map(|bytes| {
            <[u8; 16]>::try_from(bytes.as_slice())
                .map_err(|_| format!("{}.{key} is not 16 bytes", obj.path))
        })
        .transpose()
}

fn parse_optional_device_id(obj: &mut Obj, key: &str) -> Result<Option<DeviceId>, String> {
    obj.optional_hex(key)?
        .map(|bytes| {
            <[u8; 32]>::try_from(bytes.as_slice())
                .map(DeviceId)
                .map_err(|_| format!("{}.{key} is not 32 bytes", obj.path))
        })
        .transpose()
}

fn parse(value: &Value) -> Result<Section, String> {
    let mut root = Obj::new(value, "bulk")?;
    if root.integer("layout_version")? != LAYOUT_VERSION {
        return Err(format!("bulk.layout_version is not {LAYOUT_VERSION}"));
    }
    let command_builders = root
        .objects("command_builders")?
        .into_iter()
        .map(builder_of)
        .collect::<Result<Vec<_>, _>>()?;

    let mut storage_keys = Vec::new();
    for mut obj in root.objects("storage_keys")? {
        storage_keys.push(StorageKeyCase {
            name: obj.string("name")?,
            transfer_id: obj.fixed::<16>("transfer_id_hex")?,
            seq: obj.unsigned("seq")?,
            opener_key: obj.string("opener_key")?,
            ack_seq_key: obj.string("ack_seq_key")?,
            window_key: obj.string("window_key")?,
            chunk_key: obj.string("chunk_key")?,
        });
        obj.finish()?;
    }

    let mut digest_cases = Vec::new();
    for mut obj in root.objects("digest_cases")? {
        let chunks = obj
            .strings("chunks_hex")?
            .iter()
            .map(|h| decode_hex(h))
            .collect::<Result<Vec<_>, _>>()?;
        digest_cases.push(DigestCase {
            name: obj.string("name")?,
            chunks,
            digest: obj.fixed::<32>("digest_hex")?,
        });
        obj.finish()?;
    }

    let mut receiver_scenarios = Vec::new();
    for mut obj in root.objects("receiver_scenarios")? {
        let scenario = ReceiverScenario {
            name: obj.string("name")?,
            opener_device: DeviceId(obj.fixed::<32>("opener_device_hex")?),
            transfer_id: obj.fixed::<16>("transfer_id_hex")?,
            store: store_of(obj.object("store")?)?,
            steps: obj
                .objects("steps")?
                .into_iter()
                .map(receiver_step_of)
                .collect::<Result<Vec<_>, _>>()?,
        };
        obj.finish()?;
        receiver_scenarios.push(scenario);
    }

    let mut sender_command_cases = Vec::new();
    for mut obj in root.objects("sender_command_cases")? {
        let case = SenderCommandCase {
            name: obj.string("name")?,
            rust_only: obj.boolean("rust_only")?,
            open_transfer_id: parse_optional_transfer_id(&mut obj, "open_transfer_id_hex")?,
            open_target_device: parse_optional_device_id(&mut obj, "open_target_device_hex")?,
            command_wire: obj.hex("command_wire_hex")?,
            requester_device: parse_optional_device_id(&mut obj, "requester_device_hex")?,
            expected_outcome: obj.string("expected_outcome")?,
            expected_code: obj.optional_string("expected_code")?,
        };
        obj.finish()?;
        sender_command_cases.push(case);
    }

    let mut counts = root.object("counts")?;
    let recorded = [
        (
            "command_builders",
            counts.unsigned("command_builders")?,
            command_builders.len(),
        ),
        (
            "storage_keys",
            counts.unsigned("storage_keys")?,
            storage_keys.len(),
        ),
        (
            "digest_cases",
            counts.unsigned("digest_cases")?,
            digest_cases.len(),
        ),
        (
            "receiver_scenarios",
            counts.unsigned("receiver_scenarios")?,
            receiver_scenarios.len(),
        ),
        (
            "sender_command_cases",
            counts.unsigned("sender_command_cases")?,
            sender_command_cases.len(),
        ),
    ];
    counts.finish()?;
    root.finish()?;
    for (name, said, held) in recorded {
        if said != held as u64 {
            return Err(format!(
                "bulk.counts.{name} says {said} and the list holds {held}"
            ));
        }
    }
    Ok(Section {
        command_builders,
        storage_keys,
        digest_cases,
        receiver_scenarios,
        sender_command_cases,
    })
}

fn check_builder(case: &BuilderCase, wires: &Wires) -> Check {
    let (built, vector) = match case {
        BuilderCase::Open {
            transfer_id,
            total_size,
            content_type,
            vector,
            ..
        } => (
            build_bulk_open_command(
                transfer_id,
                BulkOpenParams {
                    total_size: *total_size,
                    content_type: content_type.clone(),
                },
            ),
            vector,
        ),
        BuilderCase::Resume {
            transfer_id,
            ack_seq,
            vector,
            ..
        } => (build_bulk_resume_command(transfer_id, *ack_seq), vector),
        BuilderCase::Cancel {
            transfer_id,
            capability,
            reason,
            vector,
            ..
        } => (
            build_bulk_cancel_command(transfer_id, capability, reason.as_deref()),
            vector,
        ),
    };
    let Frame::ManageRequest(req) = frame_from(wires, vector)? else {
        return Err(format!("{vector} is not a manage-request"));
    };
    if built == req.command {
        Ok(())
    } else {
        Err(format!("expected {:?}, got {built:?}", req.command))
    }
}

fn check_storage_keys(case: &StorageKeyCase) -> Check {
    let opener = bulk_opener_key(&case.transfer_id);
    let ack_seq = bulk_ack_seq_key(&case.transfer_id);
    let window = bulk_window_key(&case.transfer_id);
    let chunk = bulk_chunk_key(&case.transfer_id, case.seq);
    if opener != case.opener_key {
        return Err(format!("opener key {opener} != {}", case.opener_key));
    }
    if ack_seq != case.ack_seq_key {
        return Err(format!("ack-seq key {ack_seq} != {}", case.ack_seq_key));
    }
    if window != case.window_key {
        return Err(format!("window key {window} != {}", case.window_key));
    }
    if chunk != case.chunk_key {
        return Err(format!("chunk key {chunk} != {}", case.chunk_key));
    }
    Ok(())
}

fn check_digest(case: &DigestCase) -> Check {
    let got = sha256_chunks(case.chunks.iter().map(Vec::as_slice));
    if got == case.digest {
        Ok(())
    } else {
        Err(format!(
            "digest mismatch: expected {}, got {}",
            bytes_to_hex(&case.digest),
            bytes_to_hex(&got)
        ))
    }
}

async fn run_receiver_scenario(scenario: &ReceiverScenario, wires: &Wires) -> Check {
    let storage = Arc::new(MemoryStorage::new());
    for (key, value) in &scenario.store {
        storage
            .set(key, value.clone())
            .await
            .map_err(|e| e.to_string())?;
    }
    let receiver = BulkReceiver::new(storage.clone());
    let link = Arc::new(RecordingLink::new());
    let conn = BulkConnection::from_link(link.clone());
    let completions: Arc<Mutex<Vec<BulkReceiveResult>>> = Arc::new(Mutex::new(Vec::new()));

    for (index, step) in scenario.steps.iter().enumerate() {
        let at = |what: String| format!("step {index}: {what}");
        let _ = link.take_sent();
        match &step.op {
            ReceiverOp::Open {
                vector,
                decision,
                returns,
                code,
                ack_vector,
            } => {
                let Frame::ManageRequest(req) = frame_from(wires, vector)? else {
                    return Err(at(format!("{vector} is not a manage-request")));
                };
                let completions_cb = Arc::clone(&completions);
                let on_complete: BulkCompleteCallback = Arc::new(move |res| {
                    completions_cb
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(res);
                });
                let outcome = receiver
                    .handle_open(scenario.opener_device, &conn, &req.command, |event| {
                        let d = match decision {
                            DecisionSpec::Accept { window } => BulkOfferDecision::Accept {
                                window: *window,
                                on_complete: Some(on_complete),
                            },
                            DecisionSpec::Reject { reason } => BulkOfferDecision::Reject {
                                reason: reason.clone(),
                            },
                        };
                        event.decide(d);
                    })
                    .await
                    .map_err(|e| at(e.to_string()))?;
                match (returns.as_str(), outcome) {
                    ("ok", ManageOutcome::Ok(_)) if code.is_none() => {}
                    ("error", ManageOutcome::Error(err)) if code.as_deref() == Some(&err.code) => {}
                    other => {
                        return Err(at(format!(
                            "expected outcome {returns}/{code:?}, got {other:?}"
                        )));
                    }
                }
                let sent = link.take_sent();
                let expected = match ack_vector {
                    None => Vec::new(),
                    Some(v) => vec![frame_from(wires, v)?],
                };
                if sent != expected {
                    return Err(at(format!("expected sent {expected:?}, got {sent:?}")));
                }
            }
            ReceiverOp::Data { vector, ack_vector } => {
                let frame = frame_from(wires, vector)?;
                receiver
                    .on_frame(&conn, &frame)
                    .await
                    .map_err(|e| at(e.to_string()))?;
                let sent = link.take_sent();
                let expected = match ack_vector {
                    None => Vec::new(),
                    Some(v) => vec![frame_from(wires, v)?],
                };
                if sent != expected {
                    return Err(at(format!("expected sent {expected:?}, got {sent:?}")));
                }
            }
            ReceiverOp::End { vector, complete } => {
                completions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear();
                let frame = frame_from(wires, vector)?;
                receiver
                    .on_frame(&conn, &frame)
                    .await
                    .map_err(|e| at(e.to_string()))?;
                let got = {
                    let mut guard = completions.lock().unwrap_or_else(|e| e.into_inner());
                    std::mem::take(&mut *guard)
                };
                let expected: Vec<BulkReceiveResult> = complete.iter().copied().collect();
                if got != expected {
                    return Err(at(format!(
                        "expected completions {expected:?}, got {got:?}"
                    )));
                }
            }
            ReceiverOp::Cancel {
                vector,
                returns,
                code,
            } => {
                let Frame::ManageRequest(req) = frame_from(wires, vector)? else {
                    return Err(at(format!("{vector} is not a manage-request")));
                };
                let outcome = receiver.handle_cancel(&req.command);
                match (returns.as_str(), outcome) {
                    ("ok", ManageOutcome::Ok(_)) if code.is_none() => {}
                    ("error", ManageOutcome::Error(err)) if code.as_deref() == Some(&err.code) => {}
                    other => {
                        return Err(at(format!(
                            "expected cancel outcome {returns}/{code:?}, got {other:?}"
                        )));
                    }
                }
            }
            ReceiverOp::StoredSource { from_seq, chunks } => {
                let src = StoredTransferSource::new(storage.clone(), scenario.transfer_id);
                let mut stream = src
                    .open_from(*from_seq)
                    .await
                    .map_err(|e| at(e.to_string()))?;
                let mut got = Vec::new();
                while let Some(chunk) = stream.next_chunk().await.map_err(|e| at(e.to_string()))? {
                    got.push(chunk);
                }
                if got != *chunks {
                    return Err(at(format!(
                        "stored_source expected {chunks:?}, got {got:?}"
                    )));
                }
            }
        }
        let held = snapshot(&storage).await.map_err(at)?;
        if held != step.store {
            return Err(at(format!(
                "store mismatch: expected {:?}, got {:?}",
                step.store, held
            )));
        }
    }
    Ok(())
}

async fn run_sender_command_case(case: &SenderCommandCase) -> Check {
    let _ = case.rust_only;
    let sender = BulkSender::new(BulkSenderOptions::new(Arc::new(
        SliceBulkSource::from_chunks(Vec::new()),
    )));
    let conn = BulkConnection::from_link(Arc::new(RecordingLink::new()));
    if let Some(tid) = case.open_transfer_id {
        sender.on_connection_end(&conn);
        let scope = CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("/transfers".to_owned()),
        };
        let _ = sender
            .open(
                &conn,
                &AcceptOpenSender,
                scope,
                BulkOpenOptions {
                    transfer_id: Some(tid),
                    target_device: case.open_target_device,
                    ..BulkOpenOptions::default()
                },
            )
            .await
            .map_err(|e| e.to_string())?;
    }
    let Frame::ManageRequest(req) =
        decode_frame(&case.command_wire).map_err(|e| format!("command_wire decode: {e}"))?
    else {
        return Err("command_wire is not a manage-request".to_owned());
    };
    let conn2 = BulkConnection::from_link(Arc::new(RecordingLink::new()));
    let outcome = if req.command.params.command_verb() == "bulk.resume" {
        sender
            .handle_resume(&conn2, case.requester_device, &req.command)
            .0
    } else {
        sender.handle_cancel(&req.command)
    };
    match (case.expected_outcome.as_str(), outcome) {
        ("ok", ManageOutcome::Ok(_)) if case.expected_code.is_none() => Ok(()),
        ("error", ManageOutcome::Error(err))
            if case.expected_code.as_deref() == Some(&err.code) =>
        {
            Ok(())
        }
        other => Err(format!(
            "expected {}/{:?}, got {other:?}",
            case.expected_outcome, case.expected_code
        )),
    }
}

/// Runs every check in the `bulk` section of `bulk.v1.json`.
pub async fn check_section(value: &Value, wires: &Wires) -> Vec<(String, Check)> {
    let section = match parse(value) {
        Ok(section) => section,
        Err(e) => panic!("bulk.v1.json is not a valid vector file: {e}"),
    };
    let mut results = Vec::new();
    for case in &section.command_builders {
        let name = match case {
            BuilderCase::Open { name, .. }
            | BuilderCase::Resume { name, .. }
            | BuilderCase::Cancel { name, .. } => name,
        };
        results.push((
            format!("bulk:command_builder:{name}"),
            check_builder(case, wires),
        ));
    }
    for case in &section.storage_keys {
        results.push((
            format!("bulk:storage_keys:{}", case.name),
            check_storage_keys(case),
        ));
    }
    for case in &section.digest_cases {
        results.push((format!("bulk:digest:{}", case.name), check_digest(case)));
    }
    for scenario in &section.receiver_scenarios {
        results.push((
            format!("bulk:receiver_scenario:{}", scenario.name),
            run_receiver_scenario(scenario, wires).await,
        ));
    }
    for case in &section.sender_command_cases {
        results.push((
            format!("bulk:sender_command:{}", case.name),
            run_sender_command_case(case).await,
        ));
    }
    results
}
