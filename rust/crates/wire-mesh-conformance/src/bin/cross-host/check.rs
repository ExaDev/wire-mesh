//! The asking role: drives a hub and two nodes through every module and reports what worked.
//!
//! Each check proves the module does its job between the processes, and that it refuses what it must. A module known not to work is still run, and a run fails when one starts to pass, until its entry in [`KNOWN_FAILURES`] is removed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{MeshTransport, QosClass, TransportEvent};
use tokio::task::JoinHandle;
use wire_mesh_group::{
    records_right, Action, Admin, AdminClaims, Claims, Completion, Credential, EntryClaims,
    GroupGrant, GroupId, PassOn, Record, Right, Terms,
};
use wire_mesh_invite::Via;
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::cose::sign_cose_sign1;
use wire_mesh_kernel::domain::data_sync::{append_own_entry, handle_data_request, read_entries};
use wire_mesh_kernel::domain::mint::{
    mint_capability_token, mint_revocation_entry, MintCapabilityToken,
};
use wire_mesh_kernel::domain::peer_advert::sign_peer_advert;
use wire_mesh_kernel::frame::FramePayload;
use wire_mesh_kernel::ports::{Clock, CoreError, Identity, Transport};
use wire_mesh_kernel::wire::data::DataEntriesFrame;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageOutcome, ManageRequestFrame};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1, TokenClaims};
use wire_mesh_kernel::wire::transport::{
    GossipFrame, PeerAdvert, RelayConnectFrame, RelayDataFrame,
};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::{encode_frame, Frame};
use wire_mesh_receipt::{offer, LedgerStore, Receipt, Tally, Unit, UsageRequest};
use wire_mesh_threshold::identifiers::identifier_for_device;
use wire_mesh_threshold::identity::ThresholdCoordinator;
use wire_mesh_threshold::keygen_network::{
    run_fresh_threshold_dkg, KeygenRoundCollectors, RunFreshThresholdDkg,
};
use wire_mesh_threshold::network::{NetworkThresholdCoordinator, THRESHOLD_KEYGEN_VERB};
use wire_mesh_threshold::signing::{aggregate, build_signing_package};
use wire_mesh_threshold::subject::{to_be_signed, ThresholdSubject};
use wire_mesh_tokio::adapters::tls_transport::TlsIdentity;
use wire_mesh_tokio::adapters::{AuthenticatedStream, TcpTransport, TlsTransport};
use wire_mesh_tokio::domain::bulk::{
    compute_source_digest, random_transfer_id, BulkConnection, BulkLink, BulkOpenOptions,
    BulkSendOutcome, BulkSendStatus, BulkSender, BulkSenderOptions, BulkSource,
    RelayedManageSender, SessionBulkLink, SliceBulkSource, TransferId, BULK_READ_CAPABILITY,
};
use wire_mesh_tokio::domain::session::{
    BulkFrame, DataFrame, HandlerRegistry, IncomingManageRequest, ManageRequestHandler, Session,
    SessionEvent,
};
use wire_mesh_tokio::domain::stream::{ByteStream, StreamError, StreamEvent, StreamExit};
use wire_mesh_tokio::{read_kernel_frame, write_kernel_frame, TokioMeshTransport, TrafficLane};

use crate::hub::AUDIT_OFFSET;
use crate::node::{
    ask_for_work, deliver_keygen, did_work, pooled_work, KeptGroup, RelaySender, CHECKED_HARDWARE,
    GRANTED_ROOT, GRANTED_VERB, KERNEL_OFFSET, LOG_BATCH, REGION, STREAM_WINDOW, TLS_OFFSET,
    TOKEN_LIFETIME_MS,
};
use crate::support::{
    direct_session, drive, drive_command, eventually, hex, join_hub, node_scope, sha256, shifted,
    tap, Events, Fields, HubSession, Outcome, MARKER, QUIET, STEP,
};

/// The checks expected to fail, each with the issue that tracks making it pass.
const KNOWN_FAILURES: [(&str, &str); 0] = [];

/// The domain the kernel checks open streams in.
const KERNEL_DOMAIN: &str = "core/data";

struct Context {
    hub: String,
    node: String,
    second: String,
    node_id: DeviceId,
    second_id: DeviceId,
    identity: Arc<NodeIdentity>,
}

fn bytes(value: impl Into<Vec<u8>>) -> CborValue {
    CborValue::Bytes(value.into())
}

fn ensure(condition: bool, otherwise: impl Into<String>) -> Outcome<()> {
    if condition {
        Ok(())
    } else {
        Err(otherwise.into().into())
    }
}

/// Requires `result` to be a refusal with `code`.
fn refused_with<T>(result: Outcome<T>, code: &str, what: &str) -> Outcome<()> {
    match result {
        Ok(_) => Err(format!("{what} was accepted").into()),
        Err(error) if error.to_string().starts_with(code) => Ok(()),
        Err(error) => Err(format!("{what} was refused with {error}, not {code}").into()),
    }
}

fn tls_of(identity: &NodeIdentity) -> Outcome<TlsTransport> {
    Ok(TlsTransport::new(TlsIdentity::from_p256_secret(
        identity.export_secret().as_slice(),
    )?))
}

/// A mutual-TLS session with the node at `address`, pinned to `expected`.
async fn tls_session(
    identity: &NodeIdentity,
    address: &str,
    expected: DeviceId,
    registry: HandlerRegistry,
) -> Outcome<(Arc<Session>, Events)> {
    let connection = tls_of(identity)?
        .with_expected_server_peer(Some(expected))
        .connect(&shifted(address, TLS_OFFSET)?)
        .await?;
    direct_session(connection, registry).await
}

/// How many of the hub's frames held `needle`.
async fn hub_saw(cx: &Context, needle: &[u8]) -> Outcome<(u64, u64)> {
    let connection = TcpTransport::new()
        .connect(&shifted(&cx.hub, AUDIT_OFFSET)?)
        .await?;
    let (session, _events) = direct_session(connection, HandlerRegistry::new()).await?;
    let seen = drive(
        &session,
        None,
        "seen",
        vec![("needle", bytes(needle))],
        None,
    )
    .await?;
    session.close().await?;
    Ok((seen.uint("hits")?, seen.uint("bytes")?))
}

async fn echo_count(session: &Session, via: DeviceId) -> Outcome<u64> {
    drive(session, Some(via), "counters", vec![], None)
        .await?
        .uint("echoes")
}

async fn signed_advert(identity: &NodeIdentity) -> Outcome<PeerAdvert> {
    let mut advert = PeerAdvert {
        device: *identity.device_id(),
        addresses: Vec::new(),
        snapshot_seconds: i64::try_from(SystemClock.now_unix_ms() / 1_000)?,
        identity_key: identity.identity_key().clone(),
        signature: Vec::new(),
        extra: CanonicalMap::new(),
    };
    sign_peer_advert(identity, &mut advert).await?;
    Ok(advert)
}

async fn identity(cx: &Context) -> Outcome<String> {
    let (session, _events) =
        tls_session(&cx.identity, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    ensure(
        session.peer_device_id() == Some(cx.node_id),
        "TLS did not authenticate the node",
    )?;
    let seen = drive(&session, None, "whoami", vec![], None)
        .await?
        .device("peer")?;
    ensure(
        seen == *cx.identity.device_id(),
        "the node authenticated somebody else",
    )?;
    session.close().await?;
    ensure(
        tls_session(&cx.identity, &cx.node, cx.second_id, HandlerRegistry::new())
            .await
            .is_err(),
        "a node holding another key was accepted",
    )?;
    Ok("mutual TLS gives each side the other's device-id; another key is refused".to_owned())
}

/// The scope of a folder on the node.
fn folder(path: &str) -> CapabilityScope {
    CapabilityScope {
        kind: "folder".to_owned(),
        path: Some(path.to_owned()),
    }
}

async fn granted(session: &Session) -> Outcome<CoseSign1> {
    let token = drive(session, None, "grant", vec![], None)
        .await?
        .bytes("token")?;
    Ok(CoseSign1::decode_bytes(&token)?)
}

/// Uses `token` at `path` on the node `session` reaches.
async fn use_token(session: &Session, token: &CoseSign1, path: &str) -> Outcome<()> {
    drive(
        session,
        None,
        "use",
        vec![("path", CborValue::Text(path.to_owned()))],
        Some(token.clone()),
    )
    .await
    .map(|_| ())
}

async fn delegate(
    cx: &Context,
    parent: &CoseSign1,
    bearer: DeviceId,
    path: &str,
) -> Outcome<CoseSign1> {
    mint_capability_token(MintCapabilityToken {
        identity: cx.identity.as_ref(),
        clock: &SystemClock,
        token_id: random_transfer_id().to_vec(),
        bearer,
        capability: CapabilityVerb(GRANTED_VERB.to_owned()),
        scope: folder(path),
        expires: SystemClock.now_unix_ms() + TOKEN_LIFETIME_MS / 2,
        not_before: None,
        delegations_remaining: Some(0),
        parent: Some(parent),
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
    .map_err(|e| format!("{e:?}").into())
}

/// Re-signs `token` with its claims altered, which a minter refuses to do.
async fn forge(
    cx: &Context,
    token: &CoseSign1,
    alter: impl FnOnce(&mut TokenClaims),
) -> Outcome<CoseSign1> {
    let mut claims = token.decode_claims()?;
    alter(&mut claims);
    Ok(sign_cose_sign1(cx.identity.as_ref(), &claims.encode_to_vec()).await?)
}

async fn tokens(cx: &Context) -> Outcome<String> {
    let delegate_identity = NodeIdentity::generate_es256();
    let bearer = *delegate_identity.device_id();
    let (own, _events) =
        tls_session(&cx.identity, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    let (theirs, _their_events) = tls_session(
        &delegate_identity,
        &cx.node,
        cx.node_id,
        HandlerRegistry::new(),
    )
    .await?;
    let inside = format!("{GRANTED_ROOT}/a/file");
    let outside = format!("{GRANTED_ROOT}/b");

    let root = granted(&own).await?;
    use_token(&own, &root, &inside).await?;
    let child = delegate(cx, &root, bearer, &format!("{GRANTED_ROOT}/a")).await?;
    use_token(&theirs, &child, &inside).await?;

    refused_with(
        use_token(&theirs, &child, &outside).await,
        "not_authorised",
        "a path outside the delegation",
    )?;
    ensure(
        use_token(&own, &child, &inside).await.is_err(),
        "a token was accepted from a device that is not its bearer",
    )?;
    let widened = forge(cx, &child, |claims| claims.scope = folder("/")).await?;
    ensure(
        use_token(&theirs, &widened, &inside).await.is_err(),
        "a delegation wider than its parent was accepted",
    )?;
    let expired = forge(cx, &child, |claims| claims.expires = 1).await?;
    ensure(
        use_token(&theirs, &expired, &inside).await.is_err(),
        "an expired delegation was accepted",
    )?;
    own.close().await?;
    theirs.close().await?;
    Ok("granted on one host, delegated on another and used there; wrong bearer, wrong path, widened and expired are refused".to_owned())
}

async fn revocation(cx: &Context) -> Outcome<String> {
    let delegate_identity = NodeIdentity::generate_es256();
    let (own, _events) =
        tls_session(&cx.identity, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    let (theirs, _their_events) = tls_session(
        &delegate_identity,
        &cx.node,
        cx.node_id,
        HandlerRegistry::new(),
    )
    .await?;
    let root = granted(&own).await?;
    let child = delegate(cx, &root, *delegate_identity.device_id(), GRANTED_ROOT).await?;
    let token_id = child.decode_claims()?.token_id;
    use_token(&theirs, &child, GRANTED_ROOT).await?;

    let revoked = |count: u64| {
        let own = Arc::clone(&own);
        async move {
            let held = drive(&own, None, "revocations", vec![], None)
                .await?
                .uint("count")?;
            Ok((held >= count).then_some(held))
        }
    };
    let before = revoked(0).await?.ok_or("no count")?;
    let now = SystemClock.now_unix_ms();
    let stranger = NodeIdentity::generate_ed25519();
    own.send_revocation_announce(vec![
        mint_revocation_entry(&stranger, token_id.clone(), now).await?,
    ])
    .await?;
    eventually("the stranger's entry", || revoked(before + 1)).await?;
    use_token(&theirs, &child, GRANTED_ROOT)
        .await
        .map_err(|e| format!("a stranger revoked the token: {e}"))?;

    own.send_revocation_announce(vec![
        mint_revocation_entry(cx.identity.as_ref(), token_id, now).await?,
    ])
    .await?;
    eventually("the issuer's entry", || revoked(before + 2)).await?;
    refused_with(
        use_token(&theirs, &child, GRANTED_ROOT).await,
        "revoked",
        "a revoked token",
    )?;
    own.close().await?;
    theirs.close().await?;
    Ok("a token accepted before its issuer's announcement is refused after it; a stranger's announcement changes nothing".to_owned())
}

async fn gossip(cx: &Context) -> Outcome<String> {
    let hub = join_hub(&cx.hub, &cx.identity, HandlerRegistry::new()).await?;
    let session = &hub.session;
    for device in [cx.node_id, cx.second_id] {
        eventually("both nodes in the directory", || async move {
            Ok(session
                .directory()
                .await
                .iter()
                .any(|entry| entry.device == device)
                .then_some(()))
        })
        .await?;
    }
    let knows = |device: DeviceId| async move {
        Ok(drive(
            session,
            Some(cx.node_id),
            "knows",
            vec![("device", bytes(device.0))],
            None,
        )
        .await?
        .uint("known")?
            == 1)
    };

    // A tampered advert goes first, so once the honest one behind it has arrived the tampered one would have too.
    let (honest, tampered) = (
        NodeIdentity::generate_ed25519(),
        NodeIdentity::generate_ed25519(),
    );
    let mut altered = signed_advert(&tampered).await?;
    altered.addresses.push("192.0.2.1:1".to_owned());
    let mut raw = TcpTransport::new().connect(&cx.hub).await?;
    for advert in [altered, signed_advert(&honest).await?] {
        raw.send(Frame::Gossip(GossipFrame {
            peers: vec![advert],
        }))
        .await?;
    }
    let (honest, tampered) = (*honest.device_id(), *tampered.device_id());
    eventually("the honest advert reaching the node", || async {
        Outcome::Ok(knows(honest).await?.then_some(()))
    })
    .await?;
    let spread: Outcome<bool> = knows(tampered).await;
    ensure(!spread?, "a tampered advert reached the node")?;
    raw.close().await?;
    session.close().await?;
    Ok(
        "adverts spread through the hub to every peer; one altered after signing is dropped"
            .to_owned(),
    )
}

/// Answers the node's requests for this side's own log until the session ends.
fn serve_log(session: Arc<Session>, mut events: Events, log: MemoryStorage, via: Option<DeviceId>) {
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            let request = match event {
                SessionEvent::Data {
                    frame: DataFrame::Request(request),
                }
                | SessionEvent::RelayedData {
                    frame: DataFrame::Request(request),
                    ..
                } => request,
                SessionEvent::Disconnected { .. } => break,
                _ => continue,
            };
            let answered = async {
                if let Some(entries) = handle_data_request(&log, &request, LOG_BATCH).await? {
                    let frame = DataFrame::Entries(entries);
                    match via {
                        Some(target) => session.send_data_frame_via(target, frame).await?,
                        None => session.send_data_frame(frame).await?,
                    }
                }
                Outcome::Ok(())
            };
            if let Err(error) = answered.await {
                eprintln!("log: {error}");
            }
        }
    });
}

/// A log of `owner` longer than one answer, with the frame announcing it.
async fn long_log(owner: &DeviceId) -> Outcome<(MemoryStorage, DataFrame)> {
    let log = MemoryStorage::new();
    let mut have = None;
    for seq in 0..LOG_BATCH * 2 + 1 {
        let entry = [MARKER, format!(" entry {seq}").as_bytes()].concat();
        have = Some(append_own_entry(&log, owner, entry).await?.1);
    }
    Ok((log, DataFrame::Have(have.ok_or("an empty log")?)))
}

async fn same_log(
    session: &Session,
    via: Option<DeviceId>,
    owner: &DeviceId,
    log: &MemoryStorage,
) -> Outcome<()> {
    let own = read_entries(log, owner, 0).await?;
    let digest = sha256(&own);
    eventually("the whole log reaching the node", || async {
        let held = drive(
            session,
            via,
            "log-state",
            vec![("peer", bytes(owner.0))],
            None,
        )
        .await?;
        Ok(
            (held.uint("head")? == own.len() as u64 && held.bytes("digest")? == digest)
                .then_some(()),
        )
    })
    .await
}

async fn data_sync(cx: &Context) -> Outcome<String> {
    let owner = *NodeIdentity::generate_ed25519().device_id();
    let (log, have) = long_log(&owner).await?;
    let (session, events) =
        tls_session(&cx.identity, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    serve_log(Arc::clone(&session), events, log.clone(), None);

    let gaps = || async {
        drive(&session, None, "counters", vec![], None)
            .await?
            .uint("gaps")
    };
    let before = gaps().await?;
    session
        .send_data_frame(DataFrame::Entries(DataEntriesFrame {
            peer: owner,
            from_seq: 10,
            entries: vec![b"out of place".to_vec()],
        }))
        .await?;
    session.send_data_frame(have).await?;
    same_log(&session, None, &owner, &log).await?;
    ensure(
        gaps().await? > before,
        "a run that left a gap was not refused",
    )?;
    session.close().await?;
    Ok("a log longer than one answer arrives whole and in order; a run that leaves a gap is refused".to_owned())
}

async fn mailbox(cx: &Context) -> Outcome<String> {
    let owner = Arc::new(NodeIdentity::generate_ed25519());
    let owner_id = *owner.device_id();
    let (log, have) = long_log(&owner_id).await?;
    let expected = sha256(&read_entries(&log, &owner_id, 0).await?);
    let depositing = join_hub(&cx.hub, &owner, HandlerRegistry::new()).await?;
    serve_log(
        Arc::clone(&depositing.session),
        depositing.events,
        log,
        None,
    );
    // The hub asks for one answer's worth at a time, so it is offered the log until it has nothing left to ask for.
    for _ in 0..3 {
        depositing.session.send_data_frame(have.clone()).await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let intruder = Arc::new(NodeIdentity::generate_ed25519());
    let intruding = join_hub(&cx.hub, &intruder, HandlerRegistry::new()).await?;
    intruding
        .session
        .send_data_frame(DataFrame::Entries(DataEntriesFrame {
            peer: owner_id,
            from_seq: LOG_BATCH * 2 + 1,
            entries: vec![b"forged".to_vec()],
        }))
        .await?;
    depositing.session.close().await?;

    let asking = join_hub(&cx.hub, &cx.identity, HandlerRegistry::new()).await?;
    let held = drive(
        &asking.session,
        Some(cx.node_id),
        "fetch-mailbox",
        vec![("owner", bytes(owner_id.0))],
        None,
    )
    .await?;
    ensure(
        held.bytes("digest")? == expected,
        format!(
            "the mailbox gave {} entries, not the log",
            held.uint("head")?
        ),
    )?;
    asking.session.close().await?;
    intruding.session.close().await?;
    Ok("a log left at the hub is read whole by a device that connects after its owner has gone; another device cannot add to it".to_owned())
}

async fn relay(cx: &Context) -> Outcome<String> {
    let hub = join_hub(&cx.hub, &cx.identity, HandlerRegistry::new()).await?;
    for target in [cx.node_id, cx.second_id] {
        let answer = drive(
            &hub.session,
            Some(target),
            "echo",
            vec![("payload", bytes(*b"ping"))],
            None,
        )
        .await?;
        ensure(answer.bytes("payload")? == b"ping", "the echo differs")?;
        ensure(
            answer.device("peer")? == *cx.identity.device_id(),
            "the node saw another device",
        )?;
    }
    let absent = *NodeIdentity::generate_ed25519().device_id();
    let answer = hub
        .session
        .send_manage_request_via(
            absent,
            drive_command("whoami", vec![])?,
            node_scope(),
            None,
            Some(QUIET),
        )
        .await?;
    ensure(
        matches!(&answer, ManageOutcome::Error(e) if e.code == "timeout"),
        "a request to an absent device was answered",
    )?;
    hub.session.close().await?;
    Ok("one hub carries requests to two nodes and answers back; a request to an absent device times out".to_owned())
}

async fn secure_channel(cx: &Context) -> Outcome<String> {
    let hub = join_hub(&cx.hub, &cx.identity, HandlerRegistry::new()).await?;
    let secret = [MARKER, b" sealed ", hex(&random_transfer_id()).as_bytes()].concat();
    let answer = drive(
        &hub.session,
        Some(cx.node_id),
        "echo",
        vec![("payload", bytes(secret.clone()))],
        None,
    )
    .await?;
    ensure(answer.bytes("payload")? == secret, "the echo differs")?;
    let owner = *NodeIdentity::generate_ed25519().device_id();
    let (log, have) = long_log(&owner).await?;
    let HubSession {
        session, events, ..
    } = hub;
    serve_log(Arc::clone(&session), events, log.clone(), Some(cx.node_id));
    session.send_data_frame_via(cx.node_id, have).await?;
    same_log(&session, Some(cx.node_id), &owner, &log).await?;

    // The same request unsealed: the hub forwards it, and the node must not act on it. That the hub is seen to hold this one is also what shows the search below can find anything.
    let echoes = echo_count(&session, cx.node_id).await?;
    let clear = [MARKER, b" clear ", hex(&random_transfer_id()).as_bytes()].concat();
    let outsider = NodeIdentity::generate_ed25519();
    let mut raw = TcpTransport::new().connect(&cx.hub).await?;
    raw.send(Frame::Gossip(GossipFrame {
        peers: vec![signed_advert(&outsider).await?],
    }))
    .await?;
    raw.send(Frame::RelayConnect(RelayConnectFrame {
        target_device: cx.node_id,
        source_device: None,
    }))
    .await?;
    raw.send(Frame::RelayData(RelayDataFrame {
        payload: encode_frame(&Frame::ManageRequest(Box::new(ManageRequestFrame {
            request_id: 1,
            command: drive_command("echo", vec![("payload", bytes(clear.clone()))])?,
            scope: node_scope(),
            token: None,
        }))),
        to_device: Some(cx.node_id),
        from_device: None,
    }))
    .await?;
    tokio::time::sleep(QUIET).await;
    ensure(
        echo_count(&session, cx.node_id).await? == echoes,
        "the node acted on an unsealed request",
    )?;
    raw.close().await?;
    session.close().await?;

    ensure(
        hub_saw(cx, &clear).await?.0 > 0,
        "the hub's record does not hold a payload sent in the clear",
    )?;
    let (hits, total) = hub_saw(cx, &secret).await?;
    ensure(hits == 0, "the hub saw a sealed payload in the clear")?;
    Ok(format!("a request, its answer and a log crossed the hub, which recorded {total} bytes and none of the sealed text; an unsealed request is dropped"))
}

/// A transfer of many windows, so it is still running when it is cut.
const BULK_CHUNK: usize = 64 * 1024;
const BULK_CHUNKS: usize = 256;

/// How many frames the first connection carries before it is cut: well over one window, so the node has acknowledged some of them, and well under the whole.
const CUT_AFTER: u64 = 100;

/// A sender's link that closes its session after [`CUT_AFTER`] frames, so the cut always falls inside the transfer.
struct Cutting {
    link: SessionBulkLink,
    session: Arc<OnceLock<Arc<Session>>>,
    sent: AtomicU64,
}

#[async_trait::async_trait]
impl BulkLink for Cutting {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        if self.sent.fetch_add(1, Ordering::SeqCst) == CUT_AFTER {
            if let Some(session) = self.session.get() {
                session.close().await?;
            }
        }
        self.link.send(frame).await
    }

    fn peer_device_id(&self) -> Option<DeviceId> {
        self.link.peer_device_id()
    }
}

fn bulk_source() -> Outcome<Arc<SliceBulkSource>> {
    let data: Vec<u8> = MARKER
        .iter()
        .copied()
        .cycle()
        .take(BULK_CHUNK * BULK_CHUNKS)
        .collect();
    Ok(Arc::new(SliceBulkSource::new(data, BULK_CHUNK)?))
}

/// One end of a sending session, with the outcome of a transfer the node resumes on it.
struct Sending {
    session: Arc<Session>,
    connection: BulkConnection,
    resumed: tokio::sync::mpsc::UnboundedReceiver<BulkSendOutcome>,
}

async fn sending(cx: &Context, sender: &BulkSender, cut: bool) -> Outcome<Sending> {
    let link = SessionBulkLink::direct();
    let slot = Arc::new(OnceLock::new());
    let connection = BulkConnection::from_link(if cut {
        Arc::new(Cutting {
            link: link.clone(),
            session: Arc::clone(&slot),
            sent: AtomicU64::new(0),
        }) as Arc<dyn BulkLink>
    } else {
        Arc::new(link.clone())
    });
    let (tell, resumed) = tokio::sync::mpsc::unbounded_channel();
    let registry = HandlerRegistry::new().register(
        BULK_READ_CAPABILITY,
        sender.read_handler(
            connection.clone(),
            Some(Arc::new(move |outcome| {
                // The receiver is dropped only when the check is over.
                let _ = tell.send(outcome);
            })),
        ),
    );
    let (session, events) = tls_session(&cx.identity, &cx.node, cx.node_id, registry).await?;
    link.attach(Arc::clone(&session));
    // The slot was made in this call, so nothing has set it.
    let _ = slot.set(Arc::clone(&session));
    feed_acks(sender.clone(), connection.clone(), events);
    Ok(Sending {
        session,
        connection,
        resumed,
    })
}

/// Passes the node's acknowledgements to the sender until the session ends.
fn feed_acks(sender: BulkSender, connection: BulkConnection, mut events: Events) {
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                SessionEvent::Bulk {
                    frame: BulkFrame::Ack(ack),
                    ..
                } => sender.on_frame(&connection, &Frame::BulkAck(ack)),
                SessionEvent::Disconnected { .. } => {
                    sender.on_connection_end(&connection);
                    break;
                }
                _ => {}
            }
        }
    });
}

/// How many chunks of `transfer` the node holds, and whether they are the whole source.
async fn bulk_state(
    session: &Session,
    via: Option<DeviceId>,
    transfer: &TransferId,
    source: &dyn BulkSource,
) -> Outcome<(u64, bool)> {
    let digest = compute_source_digest(source).await?;
    let state = drive(
        session,
        via,
        "bulk-state",
        vec![("transfer", bytes(*transfer)), ("digest", bytes(digest))],
        None,
    )
    .await?;
    Ok((state.uint("chunks")?, state.uint("matches")? == 1))
}

async fn bulk(cx: &Context) -> Outcome<String> {
    let source = bulk_source()?;
    let sender = BulkSender::new(BulkSenderOptions::new(
        Arc::clone(&source) as Arc<dyn BulkSource>
    ));
    let transfer = random_transfer_id();

    let first = sending(cx, &sender, true).await?;
    let cut = sender
        .open(
            &first.connection,
            first.session.as_ref(),
            node_scope(),
            BulkOpenOptions {
                transfer_id: Some(transfer),
                ..BulkOpenOptions::default()
            },
        )
        .await?;
    ensure(
        cut.status == BulkSendStatus::Incomplete,
        format!("the cut transfer ended {:?}", cut.status),
    )?;

    let mut second = sending(cx, &sender, false).await?;
    let (held, whole) = bulk_state(&second.session, None, &transfer, source.as_ref()).await?;
    ensure(
        held > 0 && !whole,
        format!("the node held {held} chunks, whole: {whole}, after the cut"),
    )?;
    let outcome = drive(
        &second.session,
        None,
        "bulk-resume",
        vec![("transfer", bytes(transfer))],
        None,
    )
    .await?
    .text("outcome")?;
    ensure(outcome == "Ok", format!("the resume was {outcome}"))?;
    let resumed = tokio::time::timeout(STEP, second.resumed.recv())
        .await?
        .ok_or("the resumed transfer reported nothing")?;
    ensure(
        resumed.status == BulkSendStatus::Complete,
        format!("the resumed transfer ended {:?}", resumed.status),
    )?;
    let (chunks, whole) = bulk_state(&second.session, None, &transfer, source.as_ref()).await?;
    ensure(
        whole,
        format!("the {chunks} chunks held differ from the source"),
    )?;
    second.session.close().await?;
    Ok(format!("a transfer of {BULK_CHUNKS} chunks cut after {held} resumed on a new connection and matches its digest"))
}

/// Sends a whole transfer to `target` through the hub, and requires the node to hold all of it.
async fn relayed_transfer(session: &Arc<Session>, events: Events, target: DeviceId) -> Outcome<()> {
    let source = bulk_source()?;
    let sender = BulkSender::new(BulkSenderOptions::new(
        Arc::clone(&source) as Arc<dyn BulkSource>
    ));
    let connection = BulkConnection::from_link(Arc::new(SessionBulkLink::with_session(
        Arc::clone(session),
        Some(target),
    )));
    feed_acks(sender.clone(), connection.clone(), events);
    let transfer = random_transfer_id();
    let outcome = sender
        .open(
            &connection,
            &RelayedManageSender::new(Arc::clone(session), target),
            node_scope(),
            BulkOpenOptions {
                transfer_id: Some(transfer),
                target_device: Some(target),
                ..BulkOpenOptions::default()
            },
        )
        .await?;
    ensure(
        outcome.status == BulkSendStatus::Complete,
        format!("the transfer ended {:?}", outcome.status),
    )?;
    // The end of a transfer is not acknowledged, so the last chunk may still be on its way when the sender finishes.
    eventually("the whole transfer at the node", || async {
        Ok(
            bulk_state(session, Some(target), &transfer, source.as_ref())
                .await?
                .1
                .then_some(()),
        )
    })
    .await
}

async fn bulk_over_relay(cx: &Context) -> Outcome<String> {
    let before = hub_saw(cx, MARKER).await?.0;
    let HubSession {
        session, events, ..
    } = join_hub(&cx.hub, &cx.identity, HandlerRegistry::new()).await?;
    relayed_transfer(&session, events, cx.second_id).await?;
    session.close().await?;
    ensure(
        hub_saw(cx, MARKER).await?.0 == before,
        "the hub saw the transfer in the clear",
    )?;
    Ok(format!(
        "{BULK_CHUNKS} chunks crossed the hub sealed and match their digest"
    ))
}

/// How many bytes each stream of a check carries each way: many times its window.
const STREAM_BYTES: usize = 1024 * 1024;

/// Opens a stream that sends back what it is given, to the session's own peer or through a relay pairing with `via`.
async fn echo_stream(session: &Session, via: Option<DeviceId>) -> Outcome<Arc<ByteStream>> {
    let command = drive_command("stream-echo", vec![])?;
    let (scope, wait) = (node_scope(), Some(STEP));
    let opened = match via {
        Some(target) => {
            session
                .open_stream_via(target, command, scope, None, wait, STREAM_WINDOW)
                .await
        }
        None => {
            session
                .open_stream(command, scope, None, wait, STREAM_WINDOW)
                .await
        }
    };
    Ok(Arc::new(opened?.1))
}

/// Reads `stream` to its end and requires it to be `sent`, finished cleanly.
async fn expect_echo(stream: &ByteStream, sent: &[u8]) -> Outcome<()> {
    let mut held = Vec::new();
    loop {
        match stream.recv().await? {
            StreamEvent::Data { bytes, .. } => held.extend(bytes),
            StreamEvent::ChannelEnd { .. } => {}
            StreamEvent::End(StreamExit::Code(0)) => break,
            StreamEvent::End(exit) => return Err(format!("the stream ended {exit:?}").into()),
        }
    }
    ensure(held == sent, "the stream came back changed")
}

fn send_all(stream: &Arc<ByteStream>, bytes: Vec<u8>) -> JoinHandle<Result<(), StreamError>> {
    let stream = Arc::clone(stream);
    tokio::spawn(async move {
        stream.send("in", &bytes).await?;
        stream.end_channel("in").await
    })
}

/// Text that repeats the marker, different for each `letter`.
fn marked_text(letter: u8, length: usize) -> Vec<u8> {
    let line = [MARKER, b" ", &[letter], b"\n"].concat();
    line.into_iter().cycle().take(length).collect()
}

/// Runs two streams at once, one of which is not read until the other is done, and requires both to carry everything.
async fn two_streams(session: &Session, via: Option<DeviceId>) -> Outcome<()> {
    let unread = echo_stream(session, via).await?;
    let read = echo_stream(session, via).await?;
    let (first, second) = (
        marked_text(b'a', STREAM_BYTES),
        marked_text(b'b', STREAM_BYTES),
    );
    let held_back = send_all(&unread, first.clone());
    let flowing = send_all(&read, second.clone());
    expect_echo(&read, &second).await?;
    flowing.await??;
    ensure(
        !held_back.is_finished(),
        "a stream nobody read took more than its credit",
    )?;
    expect_echo(&unread, &first).await?;
    held_back.await??;
    Ok(())
}

async fn streams(cx: &Context) -> Outcome<String> {
    let (session, _events) =
        tls_session(&cx.identity, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    two_streams(&session, None).await?;
    let cut = echo_stream(&session, None).await?;
    session.close().await?;
    ensure(
        matches!(cut.recv().await, Err(StreamError::Disconnected(_))),
        "a stream outlived its connection",
    )?;
    Ok(format!("two streams carried {STREAM_BYTES} bytes each way at once, one held back by its reader without holding back the other, and one is cut off with its connection"))
}

async fn streams_over_relay(cx: &Context) -> Outcome<String> {
    let before = hub_saw(cx, MARKER).await?;
    let HubSession {
        session, events, ..
    } = join_hub(&cx.hub, &cx.identity, HandlerRegistry::new()).await?;
    let (streamed, transferred) = tokio::join!(
        two_streams(&session, Some(cx.node_id)),
        relayed_transfer(&session, events, cx.node_id)
    );
    streamed?;
    transferred?;
    session.close().await?;

    let after = hub_saw(cx, MARKER).await?;
    let crossed = after.1 - before.1;
    ensure(
        crossed > (4 * STREAM_BYTES + BULK_CHUNK * BULK_CHUNKS) as u64,
        format!("the hub recorded {crossed} bytes, fewer than were sent"),
    )?;
    ensure(
        after.0 == before.0,
        "the hub saw a stream or the transfer in the clear",
    )?;
    Ok(format!("two streams and a transfer of {BULK_CHUNKS} chunks crossed the hub to one node at once and arrived whole, and the hub recorded {crossed} bytes and none of their text"))
}

fn trace() -> W3cTraceContext {
    W3cTraceContext {
        trace_id: [1; 16],
        span_id: [1; 8],
        trace_flags: 1,
        tracestate: None,
        baggage: Vec::new(),
    }
}

fn kernel_address(cx: &Context) -> Outcome<SocketAddr> {
    Ok(shifted(&cx.node, KERNEL_OFFSET)?
        .to_socket_addrs()?
        .next()
        .ok_or("the node's address resolves to nothing")?)
}

/// Asks the node something about its kernel transport.
async fn kernel_drive(
    cx: &Context,
    action: &str,
    fields: Vec<(&str, CborValue)>,
) -> Outcome<Fields> {
    let (session, _events) =
        tls_session(&cx.identity, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    let answer = drive(&session, None, action, fields, None).await?;
    session.close().await?;
    Ok(answer)
}

/// The token the node issues `host` for one kernel stream.
async fn kernel_token(cx: &Context, host: HostId) -> Outcome<CoseSign1Envelope> {
    let fields = vec![
        ("host", bytes(host.0)),
        ("domain", CborValue::Text(KERNEL_DOMAIN.to_owned())),
    ];
    let answer = kernel_drive(cx, "kernel-grant", fields).await?;
    Ok(minicbor::decode(&answer.bytes("token")?)?)
}

/// A kernel client with a stream open to the node, reached at `address`.
async fn kernel_stream(
    cx: &Context,
    address: SocketAddr,
) -> Outcome<(TokioMeshTransport, fabric_traits::StreamHandle)> {
    let client =
        TokioMeshTransport::new(TlsIdentity::generate_p256(), REGION, [REGION.to_owned()])?;
    let node = HostId(cx.node_id.0);
    client.register_peer_addr(node, address).await;
    let token = kernel_token(cx, client.local_host_id()).await?;
    let qos = QosClass::P1InteractiveRpc;
    let stream = client
        .open_stream(node, KERNEL_DOMAIN, qos, &token, trace())
        .await?;
    Ok((client, stream))
}

/// The host the node says sent `payload` over a kernel stream: `None` when nobody did.
async fn kernel_sender(cx: &Context, payload: &[u8]) -> Outcome<Option<DeviceId>> {
    let answer = kernel_drive(cx, "kernel-received", vec![("payload", bytes(payload))]).await?;
    match answer.uint("delivered")? {
        0 => Ok(None),
        _ => Ok(Some(answer.device("host")?)),
    }
}

/// Has the node queue `payload` on `stream`, for its peer to collect by resuming it.
async fn kernel_queue(cx: &Context, stream: [u8; 16], payload: &[u8]) -> Outcome<()> {
    let fields = vec![
        ("stream", bytes(stream)),
        ("seq", CborValue::UInt(1)),
        ("payload", bytes(payload)),
    ];
    // The stream may still be on its way there, and queueing on one that is not open fails.
    eventually("the stream at the node", || async {
        let opened = kernel_drive(cx, "kernel-opened", vec![("stream", bytes(stream))]).await?;
        Ok((opened.uint("opened")? == 1).then_some(()))
    })
    .await?;
    kernel_drive(cx, "kernel-queue", fields).await?;
    Ok(())
}

async fn kernel_streams(cx: &Context) -> Outcome<String> {
    let node = HostId(cx.node_id.0);
    let (tapped, recorded) = tap(kernel_address(cx)?).await?;
    let (client, stream) = kernel_stream(cx, tapped).await?;
    let sent = [MARKER, b" ", hex(&random_transfer_id()).as_bytes()].concat();
    client
        .send_stream_data(stream.stream_id, sent.clone(), true)
        .await?;
    let sender = eventually("stream data at the node", || kernel_sender(cx, &sent)).await?;
    ensure(
        sender.0 == client.local_host_id().0,
        "the node took stream data for another host's",
    )?;

    let queued = [MARKER, b" kept while away"].concat();
    kernel_queue(cx, stream.stream_id, &queued).await?;
    client
        .simulate_nat_drop_lane(node, TrafficLane::Lane1Interactive)
        .await;
    let mac = client.resume_mac_for(stream.stream_id, 0)?;
    client.resume_stream(stream.stream_id, &mac, 0).await?;
    let replayed = client.poll_events().await?.iter().any(
        |event| matches!(event, TransportEvent::StreamData { payload, .. } if *payload == queued),
    );
    ensure(replayed, "the resumed stream replayed nothing")?;

    let recorded = recorded.lock().unwrap_or_else(|e| e.into_inner());
    ensure(
        recorded.len() > sent.len() + queued.len(),
        "the tap recorded less than was sent",
    )?;
    ensure(
        !recorded.windows(MARKER.len()).any(|held| held == MARKER),
        "a tap on the connection read the stream's payload",
    )?;
    Ok(format!("stream data arrives, a stream resumed on a new connection is given what it missed, and a tap that recorded {} bytes saw none of the payload", recorded.len()))
}

/// A peer that proves a key of its own and then writes kernel frames by hand.
struct RawKernelPeer {
    id: HostId,
    connection: AuthenticatedStream,
}

impl RawKernelPeer {
    /// Connects, and says in `HELLO` to be `named`, or itself.
    async fn greet(cx: &Context, named: Option<HostId>) -> Outcome<Self> {
        let identity = TlsIdentity::generate_p256();
        let id = HostId(identity.device_id()?.0);
        let mut connection = TlsTransport::new(identity)
            .connect_authenticated(kernel_address(cx)?, cx.node_id)
            .await?;
        let hello = FramePayload::Hello {
            version: 1,
            cipher_suites: Vec::new(),
            capabilities_bits: 0,
            node_id: named.unwrap_or(id).0,
            region: REGION.to_owned(),
        };
        write_kernel_frame(&mut connection, &hello).await?;
        let greeting = read_kernel_frame(&mut connection).await?;
        ensure(
            matches!(greeting, FramePayload::Hello { .. }),
            format!("the node began with {greeting:?}"),
        )?;
        Ok(Self { id, connection })
    }

    /// Opens a stream with `token` and sends `payload` on it. The node may close the connection at any point, so a failed write is not an error.
    async fn send(&mut self, token: &CoseSign1Envelope, payload: &[u8]) -> Outcome<()> {
        let mut stream_id = random_transfer_id();
        stream_id[..8].copy_from_slice(&self.id.0[..8]);
        let open = FramePayload::StreamOpen {
            stream_id,
            qos_class: 1,
            domain_id: KERNEL_DOMAIN.to_owned(),
            cap_cose1_cbor: minicbor::to_vec(token)?,
            traceparent: None,
        };
        let data = FramePayload::StreamData {
            stream_id,
            seq: 1,
            digest: None,
            payload: payload.to_vec(),
        };
        for frame in [open, data] {
            let _ = write_kernel_frame(&mut self.connection, &frame).await;
        }
        Ok(())
    }

    /// The node's next frame, if it sends one while the connection is held open.
    async fn answer(&mut self) -> Option<FramePayload> {
        tokio::time::timeout(QUIET, read_kernel_frame(&mut self.connection))
            .await
            .ok()?
            .ok()
    }
}

async fn kernel_authentication(cx: &Context) -> Outcome<String> {
    // The second node's id: this process holds no key for it.
    let other = HostId(cx.second_id.0);
    let marked = || [MARKER, b" ", hex(&random_transfer_id()).as_bytes()].concat();

    // The same peer with nothing wrong, so that a refusal below is for the reason given.
    let payload = marked();
    let mut peer = RawKernelPeer::greet(cx, None).await?;
    let token = kernel_token(cx, peer.id).await?;
    peer.send(&token, &payload).await?;
    let sender = eventually("a raw peer's stream data", || kernel_sender(cx, &payload)).await?;
    ensure(sender.0 == peer.id.0, "its data went to another host")?;

    for case in [
        "another host's id",
        "a token nobody signed",
        "another host's token",
    ] {
        let payload = marked();
        let named = (case == "another host's id").then_some(other);
        let mut peer = RawKernelPeer::greet(cx, named).await?;
        let mut token = kernel_token(cx, peer.id).await?;
        match case {
            "a token nobody signed" => token.signature = vec![0; 64],
            "another host's token" => token = kernel_token(cx, other).await?,
            _ => {}
        }
        peer.send(&token, &payload).await?;
        tokio::time::sleep(QUIET).await;
        ensure(
            kernel_sender(cx, &payload).await?.is_none(),
            format!("the node delivered stream data from a peer with {case}"),
        )?;
    }
    Ok(
        "a peer without the key it claims, or without a signed token of its own, opens no stream"
            .to_owned(),
    )
}

async fn kernel_resumption(cx: &Context) -> Outcome<String> {
    let (client, stream) = kernel_stream(cx, kernel_address(cx)?).await?;
    let secret = [MARKER, b" ", hex(&random_transfer_id()).as_bytes()].concat();
    kernel_queue(cx, stream.stream_id, &secret).await?;

    // A third party on a connection of its own, given even the owner's own resume code.
    let mut third = RawKernelPeer::greet(cx, None).await?;
    let resume = FramePayload::StreamResume {
        stream_id: stream.stream_id,
        resume_mac: client.resume_mac_for(stream.stream_id, 0)?,
        ack_seq: 0,
    };
    write_kernel_frame(&mut third.connection, &resume).await?;
    let answer = third.answer().await;
    ensure(
        matches!(answer, Some(FramePayload::Close { .. })),
        format!("a third party's resume was answered with {answer:?}"),
    )?;

    client
        .simulate_nat_drop_lane(HostId(cx.node_id.0), TrafficLane::Lane1Interactive)
        .await;
    let mac = client.resume_mac_for(stream.stream_id, 0)?;
    client.resume_stream(stream.stream_id, &mac, 0).await?;
    let replayed = client.poll_events().await?.iter().any(
        |event| matches!(event, TransportEvent::StreamData { payload, .. } if *payload == secret),
    );
    ensure(replayed, "the stream's own peer could not resume it")?;
    Ok("only a stream's own peer can resume it".to_owned())
}

struct Keygen(Arc<Mutex<HashMap<u64, Arc<KeygenRoundCollectors>>>>);

impl Keygen {
    fn collectors(&self, session_id: u64) -> Arc<KeygenRoundCollectors> {
        Arc::clone(
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(session_id)
                .or_default(),
        )
    }
}

#[async_trait::async_trait]
impl ManageRequestHandler for Keygen {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        match request.from_device {
            Some(from) => deliver_keygen(|id| self.collectors(id), from, request.command.params),
            None => crate::support::refused("failed", "not relayed".to_owned()),
        }
    }
}

async fn threshold(cx: &Context) -> Outcome<String> {
    let ceremonies = Arc::new(Keygen(Arc::default()));
    let hub = join_hub(
        &cx.hub,
        &cx.identity,
        HandlerRegistry::new().register(THRESHOLD_KEYGEN_VERB, Arc::clone(&ceremonies) as Arc<_>),
    )
    .await?;
    let own = *cx.identity.device_id();
    let nodes = [cx.node_id, cx.second_id];
    // The time, so a node that has run an earlier check's ceremony starts another.
    let session_id = SystemClock.now_unix_ms();
    for (target, other) in [(nodes[0], nodes[1]), (nodes[1], nodes[0])] {
        drive(
            &hub.session,
            Some(target),
            "keygen",
            vec![
                ("others", bytes([own.0, other.0].concat())),
                ("threshold", CborValue::UInt(2)),
                ("session", CborValue::UInt(session_id)),
            ],
            None,
        )
        .await?;
    }
    let sender = RelaySender(Arc::clone(&hub.session));
    let collectors = ceremonies.collectors(session_id);
    let (_own_share, public) = tokio::time::timeout(
        STEP,
        run_fresh_threshold_dkg(RunFreshThresholdDkg {
            sender: &sender,
            collectors: &collectors,
            own_device_id: own,
            other_participants: nodes.to_vec(),
            threshold: 2,
            session_id,
            scope: node_scope(),
            token: None,
        }),
    )
    .await??;
    let group = cx
        .identity
        .derive_device_id(&public.verifying_key().serialize()?);
    for target in nodes {
        let session = &hub.session;
        let theirs = eventually("the node's own key share", || async move {
            let state = drive(
                session,
                Some(target),
                "keygen-state",
                vec![("session", CborValue::UInt(session_id))],
                None,
            )
            .await?;
            Ok(if state.uint("done")? == 1 {
                Some(state.device("group")?)
            } else {
                None
            })
        })
        .await?;
        ensure(theirs == group, "the hosts made different group keys")?;
    }

    let coordinator = NetworkThresholdCoordinator::new(
        sender,
        group,
        Arc::clone(&cx.identity) as Arc<dyn Identity>,
    );
    let subject = ThresholdSubject {
        kind: "capability-token".to_owned(),
        protected: vec![0xa0],
        payload: vec![0xa0],
    };
    let message = to_be_signed(&subject);
    let deadline = SystemClock.now_unix_ms() + TOKEN_LIFETIME_MS;
    let commitments = coordinator
        .commit_round(1, &nodes, &subject, deadline)
        .await
        .map_err(|e| e.to_string())?;
    let shares = coordinator
        .sign_round(1, &commitments)
        .await
        .map_err(|e| e.to_string())?;
    let package = build_signing_package(commitments.into_iter().collect(), &message);
    let mut shares: BTreeMap<_, _> = shares.into_iter().collect();
    let signature = aggregate(&package, &shares, &public).map_err(|e| e.to_string())?;
    public.verifying_key().verify(&message, &signature)?;

    shares.remove(&identifier_for_device(&nodes[1])?);
    ensure(
        aggregate(&package, &shares, &public).is_err(),
        "one share of the two required made a signature",
    )?;
    hub.session.close().await?;
    Ok("three hosts made one group key, two of them signed for it, and one share alone makes no signature".to_owned())
}

/// The entry `admin` adds to its log after `after`.
async fn log_entry(
    group: GroupId,
    admin: &NodeIdentity,
    after: Option<&Record>,
    member: DeviceId,
    action: Action,
) -> Outcome<Record> {
    let number = match after.map(Record::claims) {
        Some(Claims::Entry(entry)) => entry.number + 1,
        _ => 0,
    };
    let claims = EntryClaims {
        group,
        admin: *admin.device_id(),
        number,
        previous: after.map(Record::hash),
        member,
        action,
    };
    Ok(Record::sign(admin, claims.into()).await?)
}

/// Each node is sent the same records in an order of its own, passed on by a device that is no admin.
async fn groups(cx: &Context) -> Outcome<String> {
    let admins: [NodeIdentity; 3] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let [admitted, on_a_branch, removed]: [DeviceId; 3] =
        std::array::from_fn(|_| *NodeIdentity::generate_ed25519().device_id());
    let keys = || admins.iter().map(|admin| admin.identity_key().clone());
    let terms = Terms::new(keys(), 2, [*admins[0].device_id()]);
    let nonce = std::array::from_fn(|i| admins[0].device_id().0[i]);
    let founding = Claims::Admin(AdminClaims::founding(nonce, terms.clone()));
    let mut founding_record = Record::sign(&admins[0], founding.clone()).await?;
    founding_record.merge(&Record::sign(&admins[1], founding).await?);
    let group = founding_record.group();
    let admit = || Action::Admit {
        removals: BTreeSet::new(),
    };
    let first = log_entry(group, &admins[0], None, admitted, admit()).await?;
    let removal = log_entry(group, &admins[0], Some(&first), removed, Action::Remove).await?;
    let branch = log_entry(group, &admins[0], Some(&first), on_a_branch, admit()).await?;
    let concurrent = log_entry(group, &admins[1], None, removed, admit()).await?;
    // One admin alone, who would have nobody else's admissions count.
    let mut own_terms = terms;
    own_terms.member_threshold = 3;
    let alone = wire_mesh_group::Group::found(&admins[0], group, founding_record.clone())
        .await?
        .propose(own_terms, BTreeMap::new());
    let alone = Record::sign(&admins[0], alone.into()).await?;

    let expected: BTreeSet<DeviceId> = BTreeSet::from([admitted, on_a_branch]);
    let expected: Vec<u8> = expected.iter().flat_map(|member| member.0).collect();
    for (address, id, order) in [
        (
            &cx.node,
            cx.node_id,
            [&alone, &first, &removal, &branch, &concurrent],
        ),
        (
            &cx.second,
            cx.second_id,
            [&concurrent, &first, &branch, &removal, &alone],
        ),
    ] {
        let carrier = *NodeIdentity::generate_ed25519().device_id();
        let log = MemoryStorage::new();
        let mut have = append_own_entry(&log, &carrier, founding_record.encode())
            .await?
            .1;
        for record in order {
            have = append_own_entry(&log, &carrier, record.encode()).await?.1;
        }
        let (session, events) =
            tls_session(&cx.identity, address, id, HandlerRegistry::new()).await?;
        serve_log(Arc::clone(&session), events, log.clone(), None);
        session.send_data_frame(DataFrame::Have(have)).await?;
        same_log(&session, None, &carrier, &log).await?;
        let seen = drive(
            &session,
            None,
            "group-members",
            vec![("peer", bytes(carrier.0)), ("group", bytes(group.0))],
            None,
        )
        .await?;
        ensure(
            seen.bytes("members")? == expected,
            "a node made other members of the records",
        )?;
        ensure(
            seen.uint("refused")? == 1,
            "a node took a change that one admin of three signed",
        )?;
        session.close().await?;
    }
    Ok("two nodes sent a forked log in opposite orders agree who is a member; one admin of three cannot change the group".to_owned())
}

/// Whether the node that `session` reaches, directly or as `via`, would work for `member`.
async fn admits(
    session: &Session,
    via: Option<DeviceId>,
    group: GroupId,
    member: DeviceId,
) -> Outcome<()> {
    let asked = vec![("group", bytes(group.0)), ("member", bytes(member.0))];
    drive(session, via, "group-admits", asked, None)
        .await
        .map(|_| ())
}

/// The check is the admin and the first node the only signer. The second node, a member, hears of everything from the check alone, over the relay.
async fn group_removal(cx: &Context) -> Outcome<String> {
    let member = *NodeIdentity::generate_ed25519().device_id();
    let terms = Terms::new([cx.identity.identity_key().clone()], 1, [cx.node_id]);
    let nonce = std::array::from_fn(|i| member.0[i]);
    let founding = AdminClaims::founding(nonce, terms);
    let founding = Record::sign(cx.identity.as_ref(), founding.into()).await?;
    let group = founding.group();

    let (node, _events) =
        tls_session(&cx.identity, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    let hub = join_hub(&cx.hub, &cx.identity, HandlerRegistry::new()).await?;
    let second = Some(cx.second_id);
    let to_node = Via {
        session: &node,
        through_relay_to: None,
    };
    let to_second = Via {
        session: &hub.session,
        through_relay_to: second,
    };
    let keep = || vec![("founding", bytes(founding.encode()))];
    drive(&node, None, "group-keep", keep(), None).await?;
    drive(&hub.session, second, "group-keep", keep(), None).await?;

    let own = KeptGroup::new(&cx.identity, founding.clone()).await?;
    let admin = Admin::new(
        Arc::clone(&cx.identity) as Arc<dyn Identity>,
        Arc::clone(own.freshness.store()),
    );
    for admitted in [cx.second_id, member] {
        admin.admit(admitted, &BTreeSet::new()).await?;
    }
    own.exchange.exchange(cx.node_id, &to_node).await?;
    own.exchange.exchange(cx.second_id, &to_second).await?;
    refused_with(
        admits(&hub.session, second, group, member).await,
        "no_statement",
        "a member whom no statement vouches for",
    )?;
    let of_group = vec![("group", bytes(group.0))];
    drive(&node, None, "group-state", of_group, None).await?;
    own.exchange.exchange(cx.node_id, &to_node).await?;
    own.exchange.exchange(cx.second_id, &to_second).await?;
    admits(&hub.session, second, group, member).await?;

    let removal = admin.remove(member).await?.hash();
    ensure(
        own.freshness.incomplete_removals().await == [removal],
        "a removal that no signer has seen is not shown as incomplete",
    )?;
    own.exchange.exchange(cx.node_id, &to_node).await?;
    ensure(
        own.freshness.completion(&removal).await == Some(Completion::Complete),
        "the signer did not acknowledge the removal",
    )?;
    own.exchange.exchange(cx.second_id, &to_second).await?;
    refused_with(
        admits(&hub.session, second, group, member).await,
        "not_a_member",
        "a removed member",
    )?;

    let stranger = Arc::new(NodeIdentity::generate_es256());
    let (session, _stranger_events) =
        tls_session(&stranger, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    let theirs = KeptGroup::new(&stranger, founding).await?;
    let via = Via {
        session: &session,
        through_relay_to: None,
    };
    theirs.exchange.exchange(cx.node_id, &via).await?;
    ensure(
        theirs.freshness.store().group().await.records().len() == 1,
        "a stranger was shown the group's records",
    )?;
    for session in [&session, &node, &hub.session] {
        session.close().await?;
    }
    Ok("a removal acknowledged by the signer on one host is complete, and another host that hears of it over the relay refuses the member; a stranger is shown nothing".to_owned())
}

/// Has `kept`, of which the check is the only admin, grant exactly `grants`.
async fn grants(admin: &Admin, kept: &KeptGroup, grants: &[&GroupGrant]) -> Outcome<Record> {
    let store = kept.freshness.store();
    let group = store.group().await;
    let mut terms = group.terms().clone();
    terms.grants = grants.iter().map(|grant| grant.hash()).collect();
    let shown: Vec<GroupGrant> = grants.iter().map(|grant| (*grant).clone()).collect();
    let proposal = group.propose(terms, std::collections::BTreeMap::new());
    let record = admin.sign_granting(&proposal, &shown).await?;
    store.accept(&record.encode()).await?;
    Ok(record)
}

/// Two groups whose admin is the check and whose signer is the first node. The second node is a member of ours, and is to work for a member of theirs. It hears of both groups from the check alone, over the relay.
async fn group_grants(cx: &Context) -> Outcome<String> {
    let members: [NodeIdentity; 4] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let [bob, eve, cat, dan] = &members;
    let mut foundings = Vec::new();
    for named_after in [bob, eve] {
        let terms = Terms::new([cx.identity.identity_key().clone()], 1, [cx.node_id]);
        let nonce = std::array::from_fn(|i| named_after.device_id().0[i]);
        let founding = AdminClaims::founding(nonce, terms);
        foundings.push(Record::sign(cx.identity.as_ref(), founding.into()).await?);
    }
    let foundings: [Record; 2] = foundings.try_into().map_err(|_| "two groups")?;
    let [ours, theirs] = foundings.each_ref().map(Record::group);
    let expires = SystemClock.now_unix_ms() + TOKEN_LIFETIME_MS;
    let granting = |group, to: GroupId, right: Right, depth| GroupGrant {
        group,
        nonce: [1; 16],
        bearer: DeviceId(to.0),
        capability: right.capability,
        scope: right.scope,
        delegations_remaining: depth,
        expires,
        parent: None,
    };
    let sees = granting(theirs, ours, records_right(theirs), 0);
    let mut models = pooled_work();
    models.scope.path = Some("models".to_owned());
    let work = granting(ours, theirs, models.clone(), 1);

    let (node, _events) =
        tls_session(&cx.identity, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    let hub = join_hub(&cx.hub, &cx.identity, HandlerRegistry::new()).await?;
    let second = Some(cx.second_id);
    let to_node = Via {
        session: &node,
        through_relay_to: None,
    };
    let to_second = Via {
        session: &hub.session,
        through_relay_to: second,
    };
    for founding in &foundings {
        let keep = vec![("founding", bytes(founding.encode()))];
        drive(&node, None, "group-keep", keep, None).await?;
    }
    let keep = vec![
        ("ours", bytes(foundings[0].encode())),
        ("theirs", bytes(foundings[1].encode())),
        ("grant", bytes(sees.encode())),
    ];
    drive(&hub.session, second, "groups-keep", keep, None).await?;
    let kept = KeptGroup::dealing(&cx.identity, foundings, sees.clone().into()).await?;
    let [our_admin, their_admin] = kept.each_ref().map(|kept| {
        Admin::new(
            Arc::clone(&cx.identity) as Arc<dyn Identity>,
            Arc::clone(kept.freshness.store()),
        )
    });
    our_admin.admit(cx.second_id, &BTreeSet::new()).await?;
    for member in [bob, eve] {
        their_admin
            .admit(*member.device_id(), &BTreeSet::new())
            .await?;
    }
    grants(&our_admin, &kept[0], &[&work]).await?;
    grants(&their_admin, &kept[1], &[&sees]).await?;

    let shown = |credential: &Credential, member: &NodeIdentity| {
        let asked = vec![
            ("group", bytes(ours.0)),
            ("credential", bytes(credential.encode())),
            ("member", bytes(member.device_id().0)),
        ];
        let session = &hub.session;
        async move {
            drive(session, second, "grant-admits", asked, None)
                .await
                .map(|_| ())
        }
    };
    let work = Credential::from(work);
    let to_cat = work
        .pass_on(
            bob,
            &SystemClock,
            PassOn {
                token_id: vec![1; 16],
                bearer: *cat.device_id(),
                scope: models.scope,
                delegations_remaining: 0,
                expires,
            },
        )
        .await?;
    let to_cat = Credential::from(to_cat);
    // A statement of ours alone is not enough.
    for (group, kept) in [ours, theirs].into_iter().zip(&kept) {
        kept.exchange.exchange(cx.node_id, &to_node).await?;
        let of_group = vec![("group", bytes(group.0))];
        drive(&node, None, "group-state", of_group, None).await?;
        kept.exchange.exchange(cx.node_id, &to_node).await?;
        refused_with(
            shown(&work, bob).await,
            "not-current",
            "a grant without a statement of both groups",
        )?;
        kept.exchange.exchange(cx.second_id, &to_second).await?;
    }
    for (credential, member) in [(&work, bob), (&work, eve), (&to_cat, cat)] {
        shown(credential, member).await?;
    }
    refused_with(shown(&work, dan).await, "not-a-member", "a stranger")?;
    refused_with(
        shown(&to_cat, dan).await,
        "not-the-bearer",
        "another than the bearer",
    )?;

    their_admin.remove(*bob.device_id()).await?;
    kept[1].exchange.exchange(cx.second_id, &to_second).await?;
    for (credential, member) in [(&work, bob), (&to_cat, cat)] {
        refused_with(
            shown(credential, member).await,
            "not-a-member",
            "what a removed member held or passed on",
        )?;
    }
    shown(&work, eve).await?;

    let withdrawal = grants(&our_admin, &kept[0], &[]).await?.hash();
    kept[0].exchange.exchange(cx.node_id, &to_node).await?;
    ensure(
        kept[0].freshness.completion(&withdrawal).await == Some(Completion::Complete),
        "the signer did not acknowledge the withdrawal",
    )?;
    kept[0].exchange.exchange(cx.second_id, &to_second).await?;
    refused_with(shown(&work, eve).await, "not-in-force", "a withdrawn grant")?;
    for session in [&node, &hub.session] {
        session.close().await?;
    }
    Ok("a host works for a member of another group by a grant once it has a statement of each, and for whom the member passed it on to; a removal there, heard of over the relay, ends both, and a withdrawal ends the rest".to_owned())
}

/// The check works for each node and each node for it. The first node is asked directly, the second over the relay.
async fn usage_receipts(cx: &Context) -> Outcome<String> {
    let own = *cx.identity.device_id();
    let ledger = LedgerStore::open(
        Arc::new(MemoryStorage::new()),
        Arc::clone(&cx.identity) as Arc<dyn Identity>,
        own,
    )
    .await?;
    let (node, _events) =
        tls_session(&cx.identity, &cx.node, cx.node_id, HandlerRegistry::new()).await?;
    let hub = join_hub(&cx.hub, &cx.identity, HandlerRegistry::new()).await?;
    let unit = Unit::HardwareMilliseconds(CHECKED_HARDWARE.to_owned());
    for (session, via, peer) in [
        (&node, None, cx.node_id),
        (&hub.session, Some(cx.second_id), cx.second_id),
    ] {
        // Each a limit, what the node measured, what the check says it used and whether the node signs that.
        for (limit, measured, used, agreed) in [
            (1_000, 400, 400, true),
            (1_000, 30, 90, false),
            (1_000, 5_000, 5_000, false),
        ] {
            let asked = vec![
                ("host", bytes(own.0)),
                ("limit", CborValue::UInt(limit)),
                ("measured", CborValue::UInt(measured)),
            ];
            let request = drive(session, via, "usage-ask", asked, None)
                .await?
                .bytes("request")?;
            let receipt = did_work(&cx.identity, UsageRequest::decode(&request)?, used).await?;
            let settled = offer(&ledger, session, via, receipt).await?;
            ensure(
                settled.is_disputed() != agreed,
                format!("{used} ms of {limit}, measured as {measured}, came back signed: {agreed}"),
            )?;
        }
        // Work the other way, first with the node's signature alone.
        for (used, signs) in [(200, true), (7_000, false)] {
            let request = ask_for_work(&cx.identity, peer, 300).await?;
            let work = vec![
                ("request", bytes(request.encode())),
                ("used", CborValue::UInt(used)),
            ];
            let receipt = drive(session, via, "usage-work", work, None)
                .await?
                .bytes("receipt")?;
            let receipt = Receipt::decode(&receipt)?;
            ledger.record(receipt.clone()).await?;
            if signs {
                let signed = receipt.countersign(cx.identity.as_ref()).await?;
                ledger.record(signed.clone()).await?;
                let signed = vec![("receipt", bytes(signed.encode()))];
                drive(session, via, "usage-record", signed, None).await?;
            }
        }
        // Nobody else can do the work asked of the node.
        let request = ask_for_work(&cx.identity, peer, 1).await?;
        let stranger = NodeIdentity::generate_es256();
        ensure(
            did_work(&stranger, request, 1).await.is_err(),
            "a device did the work asked of another",
        )?;

        let balance = ledger.ledger().await.balance(&peer);
        let tally = |total, disputed| Some(Tally { total, disputed });
        ensure(
            balance.lent.get(&unit).copied() == tally(1_490, 1_090)
                && balance.borrowed.get(&unit).copied() == tally(500, 300),
            format!("the balance is not what was agreed and capped: {balance}"),
        )?;
        let of_check = vec![("peer", bytes(own.0))];
        let theirs = drive(session, via, "usage-balance", of_check, None)
            .await?
            .text("balance")?;
        let ours = balance.mirrored().to_string();
        ensure(
            theirs == ours,
            format!("the two sides disagree: {theirs} is not {ours}"),
        )?;
    }
    Ok("each side reads the same balance from its own store, directly and over the relay; what the requester would not sign is disputed and counts up to the limit it signed".to_owned())
}

/// Runs every check against the hub and the nodes, printing a line for each, and returns whether all went as expected.
pub async fn run(hub: &str, node: &str, second: &str) -> Outcome<bool> {
    let mut ids = Vec::new();
    for address in [node, second] {
        // Told by the node over plain TCP, which proves nothing; the identity check is what proves it.
        let id = eventually(&format!("reaching {address}"), || async move {
            let Ok(connection) = TcpTransport::new().connect(address).await else {
                return Ok(None);
            };
            let (session, _events) = direct_session(connection, HandlerRegistry::new()).await?;
            let id = drive(&session, None, "whoami", vec![], None)
                .await?
                .device("device")?;
            session.close().await?;
            Ok(Some(id))
        })
        .await?;
        ids.push(id);
    }
    static CONTEXT: OnceLock<Context> = OnceLock::new();
    let cx = CONTEXT.get_or_init(|| Context {
        hub: hub.to_owned(),
        node: node.to_owned(),
        second: second.to_owned(),
        node_id: ids[0],
        second_id: ids[1],
        identity: Arc::new(NodeIdentity::generate_es256()),
    });

    let mut as_expected = true;
    macro_rules! check {
        ($name:literal, $check:ident) => {
            let known = KNOWN_FAILURES
                .iter()
                .find(|(name, _)| *name == $name)
                .map(|(_, issue)| *issue);
            let result = match tokio::time::timeout(STEP * 2, $check(cx)).await {
                Ok(result) => result,
                Err(_) => Err("no result in time".into()),
            };
            match (result, known) {
                (Ok(detail), None) => println!("PASS   {}: {detail}", $name),
                (Err(error), Some(issue)) => println!("KNOWN  {}: {error} ({issue})", $name),
                (Err(error), None) => {
                    as_expected = false;
                    println!("FAIL   {}: {error}", $name);
                }
                (Ok(detail), Some(issue)) => {
                    as_expected = false;
                    println!(
                        "FIXED  {}: {detail}; remove it from KNOWN_FAILURES ({issue})",
                        $name
                    );
                }
            }
        };
    }
    check!("identity", identity);
    check!("tokens and delegation", tokens);
    check!("revocation", revocation);
    check!("gossip", gossip);
    check!("data sync", data_sync);
    check!("hub mailbox", mailbox);
    check!("relay hub and client", relay);
    check!("secure channel", secure_channel);
    check!("bulk", bulk);
    check!("bulk over a relay", bulk_over_relay);
    check!("streams", streams);
    check!("streams over a relay", streams_over_relay);
    check!("kernel streams", kernel_streams);
    check!("kernel stream authentication", kernel_authentication);
    check!("kernel stream resumption", kernel_resumption);
    check!("threshold signing", threshold);
    check!("groups", groups);
    check!("group removal", group_removal);
    check!("group grants", group_grants);
    check!("usage receipts", usage_receipts);
    Ok(as_expected)
}
