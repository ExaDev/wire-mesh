//! The answering role: a peer that serves every module over TLS, over a relay pairing and over the kernel transport, and answers the check's questions about what reached it.

use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use fabric_schema::identity::HostId;
use fabric_traits::{MeshTransport, TransportEvent};
use frost_ed25519::keys::KeyPackage;
use wire_mesh_group::{
    Credential, Exchange, ExchangeHandler, Federation, Freshness, Gate, GateRefusal, Group,
    GroupId, GroupStore, Record, Right, Rules, Signer, Source, GROUP_RECORDS_VERB,
};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::data_sync::{
    handle_data_entries, handle_data_have, handle_data_request, head_seq_for, read_entries,
    DataEntriesOutcome,
};
use wire_mesh_kernel::domain::mint::{mint_capability_token, MintCapabilityToken};
use wire_mesh_kernel::domain::revocation::{RevocationStore, RevocationView};
use wire_mesh_kernel::domain::tokens::{verdict_authorises, verify_capability_token, TokenVerdict};
use wire_mesh_kernel::ports::{Clock, Connection, CoreError, Identity, KeyValueStorage, Transport};
use wire_mesh_kernel::wire::data::DataRequestFrame;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageCommand, ManageOutcome, ManageParams};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_kernel::wire::Frame;
use wire_mesh_receipt::{
    Judge, LedgerStore, OfferHandler, Receipt, Usage, UsageRequest, Usages, USAGE_RECEIPT_VERB,
};
use wire_mesh_threshold::keygen_network::{
    handle_keygen_confirm, handle_keygen_round1, handle_keygen_round2, run_fresh_threshold_dkg,
    KeygenRoundCollectors, RunFreshThresholdDkg,
};
use wire_mesh_threshold::network::{
    handle_threshold_commit, handle_threshold_sign, ManageRequestSender, SigningSessionState,
    THRESHOLD_KEYGEN_VERB, THRESHOLD_SIGN_VERB,
};
use wire_mesh_threshold::nonce_store::InMemoryNonceStore;
use wire_mesh_tokio::adapters::tls_transport::TlsIdentity;
use wire_mesh_tokio::adapters::{TcpTransport, TlsTransport};
use wire_mesh_tokio::domain::bulk::{
    bulk_ack_seq_key, transfer_id_from_slice, verify_stored_transfer_digest, BulkConnection,
    BulkOfferDecision, BulkOfferHandler, BulkReceiver, SessionBulkLink, BULK_WRITE_CAPABILITY,
};
use wire_mesh_tokio::domain::session::{
    BulkFrame, DataFrame, HandlerRegistry, IncomingManageRequest, ManageRequestHandler, Session,
    SessionEvent,
};
use wire_mesh_tokio::domain::stream::{ByteStream, StreamError, StreamEvent, StreamExit};
use wire_mesh_tokio::stream_token::sign_stream_token;
use wire_mesh_tokio::TokioMeshTransport;

use crate::support::{
    device_from, direct_session, eventually, join_hub, node_scope, ok, refused, sha256, shifted,
    Events, Fields, Outcome, DRIVE_VERB, STEP,
};

/// Offsets from the node's port: plain TCP on the port itself, then these.
pub const TLS_OFFSET: u16 = 1;
pub const KERNEL_OFFSET: u16 = 2;

/// The verb and scope of the root token a node grants on request.
pub const GRANTED_VERB: &str = "exec:proc";
pub const GRANTED_ROOT: &str = "/work";
pub const TOKEN_LIFETIME_MS: u64 = 600_000;

/// How many entries of a log one answer carries.
pub const LOG_BATCH: u64 = 64;

/// The credit each end of a stream gives the other: far less than a check sends on one, so that it runs out.
pub const STREAM_WINDOW: u64 = 32 * 1024;

/// The bytes a bulk sender may have unacknowledged.
const BULK_WINDOW: u64 = 1024 * 1024;

/// The region both ends of the kernel transport state, which its relay policy reads.
pub const REGION: &str = "check";

/// How long after its statement a device goes by the group records it holds.
const FRESHNESS_WINDOW: Duration = Duration::from_secs(60 * 60);

type Slot = Arc<OnceLock<Arc<Session>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// A group that a device keeps, and passes on.
#[derive(Clone)]
pub struct KeptGroup {
    pub freshness: Arc<Freshness>,
    pub exchange: Arc<Exchange>,
    /// The groups it is kept with, when it deals with another.
    federation: Option<Arc<Federation>>,
}

/// What the owner of a node lets a member do on the word of a group that the check founded.
pub fn pooled_work() -> Right {
    Right {
        capability: CapabilityVerb("example.com/pool:work".to_owned()),
        scope: CapabilityScope {
            kind: "example.com/pool".to_owned(),
            path: None,
        },
    }
}

/// What the device `identity` keeps of the group that `founding` founds.
async fn kept(identity: &Arc<NodeIdentity>, founding: Record) -> Outcome<Arc<Freshness>> {
    let verifier = Arc::clone(identity) as Arc<dyn Identity>;
    let storage = Arc::new(MemoryStorage::new());
    let store = GroupStore::found(storage, verifier, founding.group(), founding).await?;
    let freshness = Freshness::open(Arc::new(store), Arc::new(SystemClock)).await?;
    Ok(Arc::new(freshness))
}

fn exchange_of(identity: &Arc<NodeIdentity>, freshness: &Arc<Freshness>) -> Exchange {
    let key = Arc::clone(identity) as Arc<dyn Identity>;
    Exchange::new(
        Arc::clone(freshness),
        Arc::new(RevocationView::new()),
        Some(Signer::new(key, Arc::clone(freshness), FRESHNESS_WINDOW)),
    )
}

impl KeptGroup {
    /// Keeps the group that `founding` founds for the device `identity`, which signs for it if the group says so.
    pub async fn new(identity: &Arc<NodeIdentity>, founding: Record) -> Outcome<Self> {
        let freshness = kept(identity, founding).await?;
        let exchange = exchange_of(identity, &freshness);
        Ok(KeptGroup {
            freshness,
            exchange: Arc::new(exchange),
            federation: None,
        })
    }

    /// Keeps two groups that deal with each other. The device shows `grant`, by which the second shows its records to the first.
    pub async fn dealing(
        identity: &Arc<NodeIdentity>,
        foundings: [Record; 2],
        grant: Credential,
    ) -> Outcome<[Self; 2]> {
        let [ours, theirs] = foundings;
        let groups = [kept(identity, ours).await?, kept(identity, theirs).await?];
        let federation = Arc::new(Federation::new(
            groups.iter().cloned(),
            Arc::clone(identity) as Arc<dyn Identity>,
            Arc::new(SystemClock),
            Arc::new(RevocationView::new()),
        ));
        let dealing = groups.map(|freshness| KeptGroup {
            exchange: Arc::new(exchange_of(identity, &freshness).across(Arc::clone(&federation))),
            freshness,
            federation: Some(Arc::clone(&federation)),
        });
        dealing[1].exchange.show_grant(grant).await;
        Ok(dealing)
    }
}

struct Participant {
    group: DeviceId,
    key_package: KeyPackage,
    nonces: InMemoryNonceStore,
    signing: Mutex<HashMap<u64, SigningSessionState>>,
}

#[derive(Default)]
struct Counters {
    echoes: u64,
    gaps: u64,
}

/// The hardware that the usage receipts of a check are about.
pub const CHECKED_HARDWARE: &str = "cross-host check";

/// How long a request in a check may be waited for.
const REQUEST_LIFETIME_MS: u64 = 60_000;

/// Time on [`CHECKED_HARDWARE`].
pub fn held_for(milliseconds: u64) -> Outcome<Usages> {
    Ok(Usages::new([Usage::Hardware {
        hardware: CHECKED_HARDWARE.to_owned(),
        milliseconds,
    }])?)
}

/// Asks `host` for work that holds the hardware for `limit` milliseconds at most.
pub async fn ask_for_work(
    identity: &NodeIdentity,
    host: DeviceId,
    limit: u64,
) -> Outcome<UsageRequest> {
    let now = SystemClock.now_unix_ms();
    let expires = now + REQUEST_LIFETIME_MS;
    Ok(UsageRequest::sign(identity, None, host, held_for(limit)?, now, expires).await?)
}

/// The receipt of `identity`, which `request` asked, for work that held the hardware for `used` milliseconds.
pub async fn did_work(
    identity: &NodeIdentity,
    request: UsageRequest,
    used: u64,
) -> Outcome<Receipt> {
    let now = SystemClock.now_unix_ms();
    request
        .verify(identity, &RevocationView::new(), *identity.device_id(), now)
        .await?;
    Ok(Receipt::sign(identity, None, request, now, now, held_for(used)?).await?)
}

/// What a device that asked for work measured of it, by the hash of the request.
#[derive(Default)]
struct Measured(Mutex<HashMap<[u8; 32], u64>>);

#[async_trait::async_trait]
impl Judge for Measured {
    async fn agrees(&self, receipt: &Receipt) -> bool {
        let measured = lock(&self.0).get(&receipt.request_hash().0).copied();
        measured
            .and_then(|measured| held_for(measured).ok())
            .is_some_and(|measured| receipt.claims().used == measured)
    }
}

struct Node {
    identity: Arc<NodeIdentity>,
    ledger_storage: Arc<MemoryStorage>,
    ledger: Arc<LedgerStore>,
    measured: Arc<Measured>,
    hub: String,
    logs: MemoryStorage,
    revocations: RevocationStore,
    bulk_storage: Arc<MemoryStorage>,
    receiver: BulkReceiver,
    counters: Mutex<Counters>,
    hub_session: Slot,
    /// The bulk connection of each device this node receives from through the relay: a transfer's frames must arrive on the one its `bulk.open` did.
    relayed_bulk: Mutex<HashMap<DeviceId, BulkConnection>>,
    ceremonies: Mutex<HashMap<u64, Arc<KeygenRoundCollectors>>>,
    participants: Mutex<HashMap<u64, Result<Arc<Participant>, String>>>,
    groups: Mutex<HashMap<GroupId, KeptGroup>>,
    kernel: TokioMeshTransport,
    kernel_events: Mutex<Vec<TransportEvent>>,
    /// Signs the tokens that open kernel streams here, under this node's own id.
    kernel_issuer: SigningKey,
}

/// Sends threshold requests to each participant through the relay.
pub struct RelaySender(pub Arc<Session>);

#[async_trait::async_trait]
impl ManageRequestSender for RelaySender {
    async fn send_manage_request(
        &self,
        target: DeviceId,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
    ) -> Result<ManageOutcome, CoreError> {
        self.0
            .send_manage_request_via(target, command, scope, token, Some(STEP))
            .await
    }
}

/// Delivers one keygen message from `from` into the ceremony it names.
pub fn deliver_keygen(
    collectors: impl Fn(u64) -> Arc<KeygenRoundCollectors>,
    from: DeviceId,
    params: ManageParams,
) -> ManageOutcome {
    match params {
        ManageParams::ThresholdKeygenRound1(p) => {
            handle_keygen_round1(&collectors(p.session_id), p.session_id, from, p)
        }
        ManageParams::ThresholdKeygenRound2(p) => {
            handle_keygen_round2(&collectors(p.session_id), p.session_id, from, p)
        }
        ManageParams::ThresholdKeygenConfirm(p) => {
            handle_keygen_confirm(&collectors(p.session_id), p.session_id, from, p)
        }
        _ => refused("malformed", "not a keygen message".to_owned()),
    }
}

/// Accepts every transfer offered.
fn accept_all() -> BulkOfferHandler {
    Arc::new(|offer| {
        offer.decide(BulkOfferDecision::Accept {
            window: BULK_WINDOW,
            on_complete: None,
        });
    })
}

impl Node {
    fn offers(&self) -> OfferHandler {
        OfferHandler::new(
            Arc::clone(&self.ledger),
            Arc::clone(&self.identity) as Arc<dyn Identity>,
            Arc::clone(&self.measured) as Arc<dyn Judge>,
        )
    }

    fn hub_session(&self) -> Outcome<Arc<Session>> {
        Ok(Arc::clone(self.hub_session.get().ok_or("not on the hub")?))
    }

    fn relayed_bulk(&self, peer: DeviceId) -> Outcome<BulkConnection> {
        let session = self.hub_session()?;
        Ok(lock(&self.relayed_bulk)
            .entry(peer)
            .or_insert_with(|| {
                BulkConnection::from_link(Arc::new(SessionBulkLink::with_session(
                    session,
                    Some(peer),
                )))
            })
            .clone())
    }

    /// Everything the kernel transport has reported since the node started.
    async fn kernel_events(&self) -> Outcome<Vec<TransportEvent>> {
        let new = self.kernel.poll_events().await?;
        let mut held = lock(&self.kernel_events);
        held.extend(new);
        Ok(held.clone())
    }

    fn collectors(&self, session_id: u64) -> Arc<KeygenRoundCollectors> {
        Arc::clone(lock(&self.ceremonies).entry(session_id).or_default())
    }

    /// The answer to a `core/data` frame, if it needs one. An applied or refused run is followed by a request from the head, so a log longer than one answer, or one offered from the wrong place, still converges.
    async fn on_data(&self, frame: DataFrame) -> Outcome<Option<DataFrame>> {
        Ok(match frame {
            DataFrame::Have(have) => handle_data_have(&self.logs, &have)
                .await?
                .map(DataFrame::Request),
            DataFrame::Request(request) => handle_data_request(&self.logs, &request, LOG_BATCH)
                .await?
                .map(DataFrame::Entries),
            DataFrame::Entries(entries) => {
                let outcome = handle_data_entries(&self.logs, &entries).await?;
                if outcome == DataEntriesOutcome::Gap {
                    lock(&self.counters).gaps += 1;
                }
                Some(DataFrame::Request(DataRequestFrame {
                    peer: entries.peer,
                    from_seq: head_seq_for(&self.logs, &entries.peer).await?,
                }))
            }
        })
    }

    async fn on_event(
        &self,
        session: &Session,
        bulk: Option<&BulkConnection>,
        event: SessionEvent,
    ) -> Outcome<()> {
        match event {
            SessionEvent::Data { frame } => {
                if let Some(answer) = self.on_data(frame).await? {
                    session.send_data_frame(answer).await?;
                }
            }
            SessionEvent::RelayedData { from, frame, .. } => {
                if let Some(answer) = self.on_data(frame).await? {
                    session.send_data_frame_via(from, answer).await?;
                }
            }
            SessionEvent::Bulk { from, frame, .. } => {
                let connection = match from {
                    Some(peer) => self.relayed_bulk(peer)?,
                    None => bulk
                        .ok_or("a direct bulk frame on a relay session")?
                        .clone(),
                };
                let frame = match frame {
                    BulkFrame::Data(f) => Frame::BulkData(f),
                    BulkFrame::Ack(f) => Frame::BulkAck(f),
                    BulkFrame::End(f) => Frame::BulkEnd(f),
                };
                self.receiver.on_frame(&connection, &frame).await?;
            }
            SessionEvent::RevocationAnnounced { entries } => {
                for entry in entries {
                    self.revocations
                        .admit_and_persist(self.identity.as_ref(), entry)
                        .await?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn log_state(&self, peer: &DeviceId) -> Outcome<(u64, Vec<u8>)> {
        let entries = read_entries(&self.logs, peer, 0).await?;
        Ok((head_seq_for(&self.logs, peer).await?, sha256(&entries)))
    }

    fn kept_group(&self, id: Vec<u8>) -> Outcome<KeptGroup> {
        let id = GroupId(id.as_slice().try_into()?);
        let groups = lock(&self.groups);
        Ok(groups.get(&id).ok_or("it does not keep the group")?.clone())
    }

    /// The members of the group `id`, one device-id after another, by the records in `peer`'s log, and how many of those the group refused.
    async fn group_members(&self, peer: &DeviceId, id: Vec<u8>) -> Outcome<(Vec<u8>, u64)> {
        let id = GroupId(id.as_slice().try_into()?);
        let mut records = read_entries(&self.logs, peer, 0).await?.into_iter();
        let founding = Record::decode(&records.next().ok_or("the log is empty")?)?;
        let mut group = Group::found(self.identity.as_ref(), id, founding).await?;
        let mut refused = 0;
        for record in records {
            let record = Record::decode(&record)?;
            if group.accept(self.identity.as_ref(), record).await.is_err() {
                refused += 1;
            }
        }
        let members = group.members().iter().flat_map(|member| member.0).collect();
        Ok((members, refused))
    }

    /// Reads `owner`'s log out of the hub's mailbox as a device the hub has never seen, on a connection of its own.
    async fn fetch_mailbox(&self, owner: DeviceId) -> Outcome<(u64, Vec<u8>)> {
        let reader = Arc::new(NodeIdentity::generate_ed25519());
        let mut hub = join_hub(&self.hub, &reader, HandlerRegistry::new()).await?;
        let mut held = Vec::new();
        loop {
            hub.session
                .send_data_frame(DataFrame::Request(DataRequestFrame {
                    peer: owner,
                    from_seq: held.len() as u64,
                }))
                .await?;
            // A mailbox holding nothing further does not answer, so silence ends the read.
            let answered = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                while let Some(event) = hub.events.recv().await {
                    if let SessionEvent::Data {
                        frame: DataFrame::Entries(entries),
                    } = event
                    {
                        return Some(entries.entries);
                    }
                }
                None
            })
            .await;
            match answered {
                Ok(Some(entries)) => held.extend(entries),
                Ok(None) => return Err("the hub closed the connection".into()),
                Err(_) => break,
            }
        }
        hub.session.close().await?;
        Ok((held.len() as u64, sha256(&held)))
    }

    async fn check_token(
        &self,
        token: Option<&CoseSign1>,
        bearer: DeviceId,
        path: String,
    ) -> Outcome<ManageOutcome> {
        let token = token.ok_or("no token presented")?;
        let verdict = verify_capability_token(
            self.identity.as_ref(),
            &SystemClock,
            &self.revocations,
            token,
            Some(bearer),
        )
        .await;
        match &verdict {
            TokenVerdict::Invalid(rejection) => {
                Ok(refused(rejection.reason_code(), rejection.to_string()))
            }
            TokenVerdict::Valid { root_issuer, .. } if root_issuer != self.identity.device_id() => {
                Ok(refused("foreign_root", "not rooted at this node".into()))
            }
            TokenVerdict::Valid { .. } => {
                let asked = CapabilityScope {
                    kind: "folder".to_owned(),
                    path: Some(path),
                };
                if verdict_authorises(&verdict, GRANTED_VERB, &asked) {
                    ok(vec![])
                } else {
                    Ok(refused(
                        "not_authorised",
                        "outside the token's scope".into(),
                    ))
                }
            }
        }
    }

    async fn keygen(self: Arc<Self>, session_id: u64, threshold: u16, others: Vec<DeviceId>) {
        let outcome: Outcome<Arc<Participant>> = async {
            let sender = RelaySender(self.hub_session()?);
            let collectors = self.collectors(session_id);
            let (key_package, public) = run_fresh_threshold_dkg(RunFreshThresholdDkg {
                sender: &sender,
                collectors: &collectors,
                own_device_id: *self.identity.device_id(),
                other_participants: others,
                threshold,
                session_id,
                scope: node_scope(),
                token: None,
            })
            .await?;
            Ok(Arc::new(Participant {
                group: self
                    .identity
                    .derive_device_id(&public.verifying_key().serialize()?),
                key_package,
                nonces: InMemoryNonceStore::new(),
                signing: Mutex::default(),
            }))
        }
        .await;
        lock(&self.participants).insert(session_id, outcome.map_err(|e| e.to_string()));
    }

    async fn sign(&self, params: ManageParams) -> Outcome<ManageOutcome> {
        let of_group = |group: &DeviceId| {
            lock(&self.participants)
                .values()
                .filter_map(|p| p.as_ref().ok())
                .find(|p| p.group == *group)
                .cloned()
        };
        match params {
            ManageParams::ThresholdCommit(p) => {
                let member = of_group(&p.group).ok_or("not a member of that group")?;
                let (response, state) = handle_threshold_commit(
                    &p,
                    *self.identity.device_id(),
                    |_| Some(member.key_package.clone()),
                    &member.nonces,
                    SystemClock.now_unix_ms(),
                    |_| None,
                )
                .map_err(|e| e.to_string())?;
                lock(&member.signing).insert(p.session_id, state);
                ok(vec![
                    (
                        "participant",
                        CborValue::Bytes(response.participant.0.to_vec()),
                    ),
                    ("hiding", CborValue::Bytes(response.hiding)),
                    ("binding", CborValue::Bytes(response.binding)),
                ])
            }
            ManageParams::ThresholdSign(p) => {
                let (member, state) = lock(&self.participants)
                    .values()
                    .filter_map(|m| m.as_ref().ok())
                    .find_map(|m| {
                        let state = lock(&m.signing).remove(&p.session_id)?;
                        Some((Arc::clone(m), state))
                    })
                    .ok_or("no such signing session")?;
                let envelope = handle_threshold_sign(
                    &p,
                    &state,
                    &member.key_package,
                    &member.nonces,
                    self.identity.as_ref(),
                    member.group,
                )
                .await
                .map_err(|e| e.to_string())?;
                ok(vec![("share", CborValue::Bytes(envelope.encode_to_vec()))])
            }
            _ => Err("not a signing message".into()),
        }
    }
}

/// Answers the drive commands of one connection.
struct Driver {
    node: Arc<Node>,
    /// The peer the transport authenticated, if it does.
    peer: Option<DeviceId>,
    session: Slot,
    bulk: Option<BulkConnection>,
}

/// Sends what arrives on `in` back on `out`, and finishes once `in` ends.
async fn echo(stream: ByteStream) -> Result<(), StreamError> {
    loop {
        match stream.recv().await? {
            StreamEvent::Data { bytes, .. } => stream.send("out", &bytes).await?,
            StreamEvent::ChannelEnd { .. } => return stream.end(StreamExit::Code(0)).await,
            StreamEvent::End(_) => return Ok(()),
        }
    }
}

impl Driver {
    async fn answer(&self, request: IncomingManageRequest) -> Outcome<ManageOutcome> {
        let node = &self.node;
        let peer = request.from_device.or(self.peer);
        let ManageParams::Json(params) = request.command.params else {
            return Err("not a drive command".into());
        };
        let fields = Fields(params);
        let bytes = CborValue::Bytes;
        match fields.text("verb")?.as_str() {
            "whoami" => {
                let mut answer = vec![("device", bytes(node.identity.device_id().0.to_vec()))];
                if let Some(peer) = peer {
                    answer.push(("peer", bytes(peer.0.to_vec())));
                }
                ok(answer)
            }
            "echo" => {
                lock(&node.counters).echoes += 1;
                let peer = peer.ok_or("the caller is not authenticated")?;
                ok(vec![
                    ("payload", bytes(fields.bytes("payload")?)),
                    ("peer", bytes(peer.0.to_vec())),
                ])
            }
            "stream-echo" => {
                let stream = request.streams.open(STREAM_WINDOW)?;
                let session = stream.session().0;
                tokio::spawn(async move {
                    if let Err(error) = echo(stream).await {
                        eprintln!("stream: {error}");
                    }
                });
                ok(vec![("session", CborValue::UInt(session))])
            }
            "counters" => {
                let counters = lock(&node.counters);
                ok(vec![
                    ("echoes", CborValue::UInt(counters.echoes)),
                    ("gaps", CborValue::UInt(counters.gaps)),
                ])
            }
            "grant" => {
                let token = mint_capability_token(MintCapabilityToken {
                    identity: node.identity.as_ref(),
                    clock: &SystemClock,
                    token_id: wire_mesh_tokio::domain::bulk::random_transfer_id().to_vec(),
                    bearer: peer.ok_or("the caller is not authenticated")?,
                    capability: CapabilityVerb(GRANTED_VERB.to_owned()),
                    scope: CapabilityScope {
                        kind: "folder".to_owned(),
                        path: Some(GRANTED_ROOT.to_owned()),
                    },
                    expires: SystemClock.now_unix_ms() + TOKEN_LIFETIME_MS,
                    not_before: None,
                    delegations_remaining: Some(1),
                    parent: None,
                    conditions: None,
                    authorised_by: None,
                    grants_capability: None,
                    requests_capability: None,
                })
                .await
                .map_err(|e| format!("{e:?}"))?;
                ok(vec![("token", bytes(token.encode_to_vec()))])
            }
            "use" => {
                node.check_token(
                    request.token.as_ref(),
                    peer.ok_or("the caller is not authenticated")?,
                    fields.text("path")?,
                )
                .await
            }
            "revocations" => ok(vec![(
                "count",
                CborValue::UInt(node.revocations.view_snapshot().await.len() as u64),
            )]),
            "knows" => {
                let device = fields.device("device")?;
                let known = node
                    .hub_session()?
                    .directory()
                    .await
                    .iter()
                    .any(|entry| entry.device == device);
                ok(vec![("known", CborValue::UInt(u64::from(known)))])
            }
            "log-state" => {
                let (head, digest) = node.log_state(&fields.device("peer")?).await?;
                ok(vec![
                    ("head", CborValue::UInt(head)),
                    ("digest", bytes(digest)),
                ])
            }
            // What this node makes of the group records in `peer`'s log, taken in the order the log has them.
            "group-members" => {
                let (members, refused) = node
                    .group_members(&fields.device("peer")?, fields.bytes("group")?)
                    .await?;
                ok(vec![
                    ("members", bytes(members)),
                    ("refused", CborValue::UInt(refused)),
                ])
            }
            "group-keep" => {
                let founding = Record::decode(&fields.bytes("founding")?)?;
                let id = founding.group();
                let kept = KeptGroup::new(&node.identity, founding).await?;
                lock(&node.groups).insert(id, kept);
                ok(vec![])
            }
            "groups-keep" => {
                let foundings = [
                    Record::decode(&fields.bytes("ours")?)?,
                    Record::decode(&fields.bytes("theirs")?)?,
                ];
                let ids = foundings.each_ref().map(Record::group);
                let grant = Credential::decode(&fields.bytes("grant")?)?;
                let kept = KeptGroup::dealing(&node.identity, foundings, grant).await?;
                lock(&node.groups).extend(ids.into_iter().zip(kept));
                ok(vec![])
            }
            // Whether this node, whose owner honours what the group grants, would work for `member` by the credential.
            "grant-admits" => {
                let kept = node.kept_group(fields.bytes("group")?)?;
                let federation = kept.federation.ok_or("it deals with no other group")?;
                let source = Source::Group(kept.freshness.store().group().await.id());
                let rules = Rules {
                    honours: [(source, vec![pooled_work()])].into(),
                    blocked: [].into(),
                };
                let credential = Credential::decode(&fields.bytes("credential")?)?;
                let mut wanted = pooled_work();
                wanted.scope.path = Some("models/small".to_owned());
                match federation
                    .check(&credential, fields.device("member")?, &wanted, &rules)
                    .await
                {
                    Ok(_) => ok(vec![]),
                    Err(refusal) => Ok(refused(refusal.code(), String::new())),
                }
            }
            // Signs, as the group's only signer, that the records held here are the last.
            "group-state" => {
                let kept = node.kept_group(fields.bytes("group")?)?;
                kept.exchange.state(&[]).await?;
                ok(vec![])
            }
            // Whether this node would work for `member`.
            "group-admits" => {
                let kept = node.kept_group(fields.bytes("group")?)?;
                let gate = Gate::new(kept.freshness, Arc::new(RevocationView::new()));
                match gate.member(fields.device("member")?).await {
                    Ok(_) => ok(vec![]),
                    Err(GateRefusal::NoStatement) => Ok(refused("no_statement", String::new())),
                    Err(GateRefusal::NotAMember) => Ok(refused("not_a_member", String::new())),
                    Err(other) => Err(other.into()),
                }
            }
            // Asks the check's device for work, of which this node then finds that it held the hardware for `measured` milliseconds.
            "usage-ask" => {
                let (host, limit) = (fields.device("host")?, fields.uint("limit")?);
                let request = ask_for_work(&node.identity, host, limit).await?;
                lock(&node.measured.0).insert(request.hash().0, fields.uint("measured")?);
                ok(vec![("request", bytes(request.encode()))])
            }
            // Does the work of a request for this node.
            "usage-work" => {
                let request = UsageRequest::decode(&fields.bytes("request")?)?;
                let receipt = did_work(&node.identity, request, fields.uint("used")?).await?;
                node.ledger.record(receipt.clone()).await?;
                ok(vec![("receipt", bytes(receipt.encode()))])
            }
            "usage-record" => {
                node.ledger
                    .record(Receipt::decode(&fields.bytes("receipt")?)?)
                    .await?;
                ok(vec![])
            }
            // The balance with `peer`, read afresh from what this node stored.
            "usage-balance" => {
                let ledger = LedgerStore::open(
                    Arc::clone(&node.ledger_storage) as Arc<dyn KeyValueStorage>,
                    Arc::clone(&node.identity) as Arc<dyn Identity>,
                    *node.identity.device_id(),
                )
                .await?;
                let balance = ledger.ledger().await.balance(&fields.device("peer")?);
                ok(vec![("balance", CborValue::Text(balance.to_string()))])
            }
            "fetch-mailbox" => {
                let (head, digest) = node.fetch_mailbox(fields.device("owner")?).await?;
                ok(vec![
                    ("head", CborValue::UInt(head)),
                    ("digest", bytes(digest)),
                ])
            }
            "bulk-state" => {
                let id = transfer_id_from_slice(&fields.bytes("transfer")?)
                    .ok_or("not a transfer id")?;
                let known = node
                    .bulk_storage
                    .get(&bulk_ack_seq_key(&id))
                    .await?
                    .is_some();
                let held = verify_stored_transfer_digest(
                    node.bulk_storage.as_ref(),
                    &id,
                    &fields.bytes("digest")?,
                )
                .await?;
                ok(vec![
                    ("known", CborValue::UInt(u64::from(known))),
                    ("chunks", CborValue::UInt(held.chunk_count)),
                    ("matches", CborValue::UInt(u64::from(held.ok))),
                ])
            }
            "bulk-resume" => {
                let id = transfer_id_from_slice(&fields.bytes("transfer")?)
                    .ok_or("not a transfer id")?;
                let session = self.session.get().ok_or("the session is not ready")?;
                let bulk = self.bulk.as_ref().ok_or("not a direct connection")?;
                let outcome = node
                    .receiver
                    .request_resume(bulk, session.as_ref(), id, node_scope(), None, Some(STEP))
                    .await?;
                ok(vec![("outcome", CborValue::Text(format!("{outcome:?}")))])
            }
            "keygen" => {
                let others = fields
                    .bytes("others")?
                    .chunks(32)
                    .map(device_from)
                    .collect::<Outcome<Vec<_>>>()?;
                let threshold = u16::try_from(fields.uint("threshold")?)?;
                tokio::spawn(Arc::clone(node).keygen(fields.uint("session")?, threshold, others));
                ok(vec![])
            }
            "keygen-state" => {
                let state = lock(&node.participants)
                    .get(&fields.uint("session")?)
                    .cloned();
                match state {
                    None => ok(vec![("done", CborValue::UInt(0))]),
                    Some(Ok(member)) => ok(vec![
                        ("done", CborValue::UInt(1)),
                        ("group", bytes(member.group.0.to_vec())),
                    ]),
                    Some(Err(error)) => Err(error.into()),
                }
            }
            // A token that lets `host` open one kernel stream here.
            "kernel-grant" => {
                let token = sign_stream_token(
                    node.kernel.local_host_id(),
                    &node.kernel_issuer,
                    HostId(fields.device("host")?.0),
                    &fields.text("domain")?,
                    SystemClock.now_unix_ms() + TOKEN_LIFETIME_MS,
                )?;
                ok(vec![("token", bytes(minicbor::to_vec(&token)?))])
            }
            "kernel-opened" => {
                let wanted = fields.bytes("stream")?;
                let held = node.kernel_events().await?;
                let opened = held.iter().any(|event| {
                    matches!(event, TransportEvent::StreamOpened { stream, .. }
                        if stream.stream_id[..] == wanted[..])
                });
                ok(vec![("opened", CborValue::UInt(u64::from(opened)))])
            }
            // The host whose kernel stream delivered `payload`, whoever that is.
            "kernel-received" => {
                let events = node.kernel_events().await?;
                let payload = fields.bytes("payload")?;
                let Some(stream) = events.iter().find_map(|event| match event {
                    TransportEvent::StreamData {
                        stream_id,
                        payload: held,
                        ..
                    } if *held == payload => Some(*stream_id),
                    _ => None,
                }) else {
                    return ok(vec![("delivered", CborValue::UInt(0))]);
                };
                let host = events.iter().find_map(|event| match event {
                    TransportEvent::StreamOpened { stream: opened, .. }
                        if opened.stream_id == stream =>
                    {
                        Some(opened.peer_id)
                    }
                    _ => None,
                });
                let mut answer = vec![("delivered", CborValue::UInt(1))];
                answer.extend(host.map(|host| ("host", bytes(host.0.to_vec()))));
                ok(answer)
            }
            "kernel-queue" => {
                node.kernel.queue_kernel_outbound(
                    fields.bytes("stream")?.as_slice().try_into()?,
                    fields.uint("seq")?,
                    fields.bytes("payload")?,
                )?;
                ok(vec![])
            }
            other => Err(format!("unknown action {other}").into()),
        }
    }
}

#[async_trait::async_trait]
impl ManageRequestHandler for Driver {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        self.answer(request)
            .await
            .unwrap_or_else(|e| refused("failed", e.to_string()))
    }
}

/// Passes on the groups the node keeps when it is asked, to `peer` on a direct connection.
struct GroupRecords {
    node: Arc<Node>,
    peer: Option<DeviceId>,
}

#[async_trait::async_trait]
impl ManageRequestHandler for GroupRecords {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let groups = lock(&self.node.groups)
            .values()
            .map(|kept| Arc::clone(&kept.exchange))
            .collect();
        let peer = self.peer;
        ExchangeHandler { groups, peer }.handle(request).await
    }
}

/// The handlers of the relay session, which need the device the secure channel authenticated.
struct Relayed(Arc<Node>);

#[async_trait::async_trait]
impl ManageRequestHandler for Relayed {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let node = &self.0;
        let Some(from) = request.from_device else {
            return refused("failed", "not relayed".to_owned());
        };
        match request.command.verb.0.as_str() {
            BULK_WRITE_CAPABILITY => match node.relayed_bulk(from) {
                Ok(connection) => {
                    node.receiver
                        .write_handler(None, connection, accept_all())
                        .handle(request)
                        .await
                }
                Err(error) => refused("failed", error.to_string()),
            },
            THRESHOLD_KEYGEN_VERB => {
                deliver_keygen(|id| node.collectors(id), from, request.command.params)
            }
            THRESHOLD_SIGN_VERB => node
                .sign(request.command.params)
                .await
                .unwrap_or_else(|e| refused("failed", e.to_string())),
            other => refused("failed", format!("unexpected verb {other}")),
        }
    }
}

/// Applies a session's events until it ends, and returns why it did.
async fn pump(
    node: Arc<Node>,
    session: Arc<Session>,
    bulk: Option<BulkConnection>,
    mut events: Events,
) -> String {
    while let Some(event) = events.recv().await {
        if let SessionEvent::Disconnected { reason } = event {
            return reason;
        }
        if let Err(error) = node.on_event(&session, bulk.as_ref(), event).await {
            eprintln!("event: {error}");
        }
    }
    "the session was dropped".to_owned()
}

async fn serve_direct(node: Arc<Node>, connection: Box<dyn Connection>) -> Outcome<()> {
    let peer = connection.peer_device_id();
    let link = SessionBulkLink::direct();
    let bulk = BulkConnection::from_link(Arc::new(link.clone()));
    let slot = Slot::default();
    let registry = HandlerRegistry::new()
        .register(
            DRIVE_VERB,
            Arc::new(Driver {
                node: Arc::clone(&node),
                peer,
                session: Arc::clone(&slot),
                bulk: Some(bulk.clone()),
            }),
        )
        .register(
            BULK_WRITE_CAPABILITY,
            node.receiver
                .write_handler(peer, bulk.clone(), accept_all()),
        )
        .register(
            GROUP_RECORDS_VERB,
            Arc::new(GroupRecords {
                node: Arc::clone(&node),
                peer,
            }),
        );
    let registry = match peer {
        Some(peer) => {
            registry.register(USAGE_RECEIPT_VERB, Arc::new(node.offers().with_peer(peer)))
        }
        None => registry,
    };
    let (session, events) = direct_session(connection, registry).await?;
    link.attach(Arc::clone(&session));
    // The slot was made in this call, so nothing has set it.
    let _ = slot.set(Arc::clone(&session));
    pump(node, session, Some(bulk), events).await;
    Ok(())
}

/// Serves a node on `listen` and joins `hub`, until the process is stopped.
pub async fn run(listen: &str, hub: &str) -> Outcome<()> {
    let identity = Arc::new(NodeIdentity::generate_es256());
    let tls = TlsIdentity::from_p256_secret(identity.export_secret().as_slice())?;
    let bulk_storage = Arc::new(MemoryStorage::new());
    let kernel = TokioMeshTransport::new(tls.clone(), REGION, [REGION.to_owned()])?;
    let kernel_issuer = SigningKey::from_bytes(&NodeIdentity::generate_ed25519().export_secret());
    kernel.trust_issuer(kernel.local_host_id(), kernel_issuer.verifying_key())?;
    let ledger_storage = Arc::new(MemoryStorage::new());
    let ledger = LedgerStore::open(
        Arc::clone(&ledger_storage) as Arc<dyn KeyValueStorage>,
        Arc::clone(&identity) as Arc<dyn Identity>,
        *identity.device_id(),
    )
    .await?;
    let node = Arc::new(Node {
        ledger_storage,
        ledger: Arc::new(ledger),
        measured: Arc::default(),
        hub: hub.to_owned(),
        logs: MemoryStorage::new(),
        revocations: RevocationStore::load(Arc::new(MemoryStorage::new()), identity.as_ref())
            .await?,
        receiver: BulkReceiver::new(Arc::clone(&bulk_storage) as Arc<dyn KeyValueStorage>),
        bulk_storage,
        counters: Mutex::default(),
        hub_session: Slot::default(),
        relayed_bulk: Mutex::default(),
        ceremonies: Mutex::default(),
        participants: Mutex::default(),
        groups: Mutex::default(),
        kernel: kernel.clone(),
        kernel_events: Mutex::default(),
        kernel_issuer,
        identity: Arc::clone(&identity),
    });

    let serve = |node: &Arc<Node>| {
        let node = Arc::clone(node);
        Arc::new(move |connection: Box<dyn Connection>| {
            let node = Arc::clone(&node);
            tokio::spawn(async move {
                if let Err(error) = serve_direct(node, connection).await {
                    eprintln!("connection: {error}");
                }
            });
        })
    };
    let plain = TcpTransport::new().listen(listen, serve(&node)).await?;
    let tls_listening = TlsTransport::new(tls)
        .require_client_cert(true)
        .listen(&shifted(listen, TLS_OFFSET)?, serve(&node))
        .await?;
    let kernel_address = shifted(listen, KERNEL_OFFSET)?
        .to_socket_addrs()?
        .next()
        .ok_or("the address resolves to nothing")?;
    kernel.bind_and_serve(kernel_address).await?;

    let relayed = Arc::new(Relayed(Arc::clone(&node)));
    let registry = HandlerRegistry::new()
        .register(
            DRIVE_VERB,
            Arc::new(Driver {
                node: Arc::clone(&node),
                peer: None,
                session: Arc::clone(&node.hub_session),
                bulk: None,
            }),
        )
        .register(BULK_WRITE_CAPABILITY, Arc::clone(&relayed) as Arc<_>)
        .register(THRESHOLD_KEYGEN_VERB, Arc::clone(&relayed) as Arc<_>)
        .register(THRESHOLD_SIGN_VERB, relayed)
        .register(
            GROUP_RECORDS_VERB,
            Arc::new(GroupRecords {
                node: Arc::clone(&node),
                peer: None,
            }),
        )
        .register(USAGE_RECEIPT_VERB, Arc::new(node.offers()));
    // The hub may be starting at the same time as this node.
    let joined = eventually("reaching the hub", || async {
        match TcpTransport::new().connect(hub).await {
            Ok(mut probe) => {
                probe.close().await?;
                Ok(Some(()))
            }
            Err(_) => Ok(None),
        }
    });
    joined.await?;
    let hub = join_hub(hub, &identity, registry).await?;
    let _ = node.hub_session.set(Arc::clone(&hub.session));
    println!("READY node {listen}");
    let kernel_stopped = kernel.stopped();
    tokio::select! {
        reason = pump(node, hub.session, None, hub.events) => Err(format!("the hub connection ended: {reason}").into()),
        reason = plain.stopped() => Err(reason.into()),
        reason = tls_listening.stopped() => Err(reason.into()),
        reason = kernel_stopped => Err(reason.into()),
    }
}
