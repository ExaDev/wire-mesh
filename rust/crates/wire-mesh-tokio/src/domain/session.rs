//! The Rust node/session runtime (wire-mesh#173): the concurrent
//! counterpart to the TypeScript core's `mesh-session.ts`, built on
//! Rust's own idiom for a stateful, event-driven dispatch loop -- tasks
//! and channels -- rather than a port of `mesh-session.ts`'s
//! async-iterable shape. See wire-mesh#173's own issue body for the
//! design decision and why the two sides deliberately diverge in API
//! shape while matching protocol behaviour: same frames sent and
//! received, same state machine.
//!
//! Scope, matching the issue: wrap an already-established [`Connection`]
//! (dialled or accepted -- the post-connect protocol handshake is
//! symmetric either way, so this has no dial/reconnect logic of its own),
//! perform the handshake exchange, dispatch incoming manage-requests to
//! handlers registered per capability verb, emit connection lifecycle
//! events, and support sending a manage-request (awaiting its correlated
//! response, with an optional timeout) and sending a data frame. A
//! session over a connection to a relay hub also reaches devices through
//! relay pairings (`Session::accept_relayed`). Gossip directory and
//! revocation-announcement handling are deliberately out of scope -- #171's threshold coordinator/participant
//! handlers, this issue's own stated consumer, need none of them.

use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;
use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};

use futures_core::Stream;
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Semaphore};
use tokio::task::AbortHandle;
use wire_mesh_kernel::wire::bulk::{BulkAckFrame, BulkDataFrame, BulkEndFrame};
use wire_mesh_kernel::wire::data::DataResetFrame;
use wire_mesh_kernel::wire::handshake::{DomainId, HandshakeFrame, ProtocolVersion};
use wire_mesh_kernel::wire::introspection::TopologyGetOk;
use wire_mesh_kernel::wire::management::{
    ManageCommand, ManageError, ManageOk, ManageOutcome, ManageParams, ManageRequestFrame,
    ManageResponseFrame, RevocationAnnounceFrame,
};
use wire_mesh_kernel::wire::streaming::StreamSession;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CoseSign1};
use wire_mesh_kernel::wire::transport::CoordinatorFrame;
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::{Extra, Frame};

use wire_mesh_kernel::wire::identity::DeviceId;

use crate::domain::direct_paths::{DirectInput, DirectOptions, DirectPaths, INPUT_QUEUE};
use crate::domain::relay_channels::SealPurpose;
use crate::domain::relay_client::{HubLink, RelayClient, RelayEvent};
use crate::domain::stream::{ByteStream, StreamError, StreamHost, StreamRoute, StreamTable};
use wire_mesh_kernel::domain::device_proof::prove_device;
use wire_mesh_kernel::domain::gossip_directory::{AdvertOutcome, GossipDirectory};
use wire_mesh_kernel::domain::handshake::{negotiate, SUPPORTED_PROTOCOL_VERSION};
use wire_mesh_kernel::domain::mint::MAX_EXACT_INTEGER;
use wire_mesh_kernel::domain::path_trace::{
    build_path_trace_response, is_path_trace, ManageRequestSender,
};
use wire_mesh_kernel::domain::self_advert::{
    build_self_advert, compute_topology_peers, SelfAdvertError, TopologyInputs, OWN_VERSION,
};
use wire_mesh_kernel::domain::topology::DirectoryEntry;
use wire_mesh_kernel::ports::{Clock, Connection, CoreError, Identity, Transport};

/// A connection shared between the dispatch loop (which reads frames)
/// and every caller of `send_manage_request`/`send_data_frame` (which
/// write them) -- `send`/`close` only need shared, not exclusive, logical
/// ownership of the connection's *lifetime*, but `Connection::close` is
/// `&mut self`, so a lock is the simplest correct way to share one
/// `Box<dyn Connection>` across tasks without unsafe aliasing.
type SharedConnection = Arc<Shared>;

struct Shared {
    connection: AsyncMutex<Box<dyn Connection>>,
    /// Whether the connection is being closed.
    closing: watch::Sender<bool>,
}

impl Shared {
    fn new(connection: Box<dyn Connection>) -> Self {
        Self {
            connection: AsyncMutex::new(connection),
            closing: watch::Sender::new(false),
        }
    }

    /// Closes the connection. A frame still waiting to be sent is given up, since a peer that takes nothing would hold the lock for good.
    async fn close(&self) -> Result<(), CoreError> {
        self.closing.send_replace(true);
        self.connection.lock().await.close().await
    }
}

/// A caller awaiting one `send_manage_request`'s correlated response, or
/// being told the connection ended (or was closed locally) before one
/// arrived -- see `send_manage_request`'s own doc comment for why this is
/// `Result` rather than always resolving an outcome: a disconnect is a
/// transport-level failure (surfaced as `Err`), while a timeout is a
/// protocol-level, expected outcome (surfaced as
/// `Ok(ManageOutcome::Error { code: "timeout", .. })`), mirroring
/// `mesh-session.ts`'s own reject-on-disconnect/resolve-on-timeout split.
type PendingReply = Result<ManageOutcome, String>;
/// A request waiting for its answer, with the device the answer must come from: `None` for a request sent directly over the connection, and the target for one sent through a relay pairing, so a peer cannot answer a request meant for another (as the TypeScript `applyManageResponse` checks).
struct PendingEntry {
    reply: oneshot::Sender<PendingReply>,
    via: Option<DeviceId>,
}

type PendingMap = Arc<StdMutex<HashMap<u64, PendingEntry>>>;
type CloseAfterResponseSet = Arc<StdMutex<HashSet<u64>>>;

/// One manage-request this session received from its peer, handed to
/// whichever [`ManageRequestHandler`] is registered for its command's
/// verb.
#[derive(Debug)]
pub struct IncomingManageRequest {
    pub request_id: u64,
    pub command: ManageCommand,
    pub scope: CapabilityScope,
    pub token: Option<CoseSign1>,
    /// The remote device-id authenticated by a relay secure channel when this
    /// request arrived through a hub pairing, or `None` for a direct request.
    pub from_device: Option<DeviceId>,
    /// The local fronted device-id addressed by `relay-data.to-device` when
    /// relayed, or `None`.
    pub to_device: Option<DeviceId>,
    /// Opens a stream to the peer that sent this request, for an answer that starts one.
    pub streams: StreamHost,
}

/// A handler for every manage-request whose command carries one specific
/// capability verb, registered against a [`HandlerRegistry`]. Returning
/// an outcome directly (rather than TS's callback-style `respond()`) is
/// possible because Rust handlers are registered up front rather than
/// pulled one at a time off an iterator -- the real registration
/// mechanism `mesh-session.ts` itself never had, and the gap wire-mesh#173
/// exists to close.
#[async_trait::async_trait]
pub trait ManageRequestHandler: Send + Sync {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome;
}

/// Maps a capability verb (`ManageCommand.verb`, e.g.
/// `"exadev.io/threshold:sign"`) to the handler that owns every command
/// shape carried under it. A manage-request whose verb has no registered
/// handler gets an explicit `manage-error { code: "unknown-verb" }`
/// response -- loud and immediate, never a silently-dropped frame the
/// sender is left waiting forever for.
#[derive(Default)]
pub struct HandlerRegistry {
    handlers: HashMap<String, Arc<dyn ManageRequestHandler>>,
    registered_only: bool,
    fallback: Option<Arc<dyn ManageRequestHandler>>,
}

impl HandlerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `handler` for `verb`, replacing whatever was previously
    /// registered for that same verb. Consuming/returning `Self` gives a
    /// builder-style call chain (`HandlerRegistry::new().register(...).register(...)`).
    #[must_use]
    pub fn register(
        mut self,
        verb: impl Into<String>,
        handler: Arc<dyn ManageRequestHandler>,
    ) -> Self {
        self.handlers.insert(verb.into(), handler);
        self
    }

    /// Disables implicit built-in handlers, so requests for `version.get`, `path.trace` and `topology.get` use the registry like any other request.
    ///
    /// Without it a session answers those three to whoever asks, and `topology.get` names every device it is paired with through a relay. Anyone who can reach the relay can ask, so a node that tells strangers nothing sets this. The adverts of a session that gossips then name none of those devices either.
    #[must_use]
    pub fn registered_only(mut self) -> Self {
        self.registered_only = true;
        self
    }

    /// Registers the handler used when neither a registered verb nor an enabled built-in handles a request.
    #[must_use]
    pub fn fallback(mut self, handler: Arc<dyn ManageRequestHandler>) -> Self {
        self.fallback = Some(handler);
        self
    }

    fn get(&self, verb: &str) -> Option<Arc<dyn ManageRequestHandler>> {
        self.handlers.get(verb).cloned()
    }
}

/// The core/version domain's version-get verb (issue #179), answered with this crate's actual, currently-compiled version: `CARGO_PKG_VERSION` is resolved from `Cargo.toml`'s own `version.workspace = true` at compile time, so there is no build-versus-publish staleness risk, unlike the TypeScript core, which has to read its `package.json` at run time.
///
/// Every session whose registry is not [`HandlerRegistry::registered_only`] answers a manage-request whose params carry the verb `version.get` itself, bypassing the registry's handlers, as the TypeScript `applyManageRequest` does. This handler is for a consumer that registers the version under a capability verb of its own (`HandlerRegistry::new().register("core:version", Arc::new(VersionHandler))`); it answers every request it is given with the same version.
pub struct VersionHandler;

#[async_trait::async_trait]
impl ManageRequestHandler for VersionHandler {
    async fn handle(&self, _request: IncomingManageRequest) -> ManageOutcome {
        let mut extra = CanonicalMap::new();
        // A single insert into a map that was just created empty can never hit CanonicalMap::insert's own only failure case (a duplicate key), so there is nothing for this to meaningfully handle -- discarded rather than unwrapped/expected, since this crate denies both outside tests.
        let _ = extra.insert(
            "version".to_owned(),
            CborValue::Text(env!("CARGO_PKG_VERSION").to_owned()),
        );
        ManageOutcome::Ok(ManageOk { extra })
    }
}

/// A `core/data` frame `send_data_frame` can send directly over a
/// session's own connection -- the transport half of an application's
/// own noticeboard replication policy, mirroring
/// `mesh-session.ts`'s own `sendDataFrame` union parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataFrame {
    Have(wire_mesh_kernel::wire::data::DataHaveFrame),
    Request(wire_mesh_kernel::wire::data::DataRequestFrame),
    Entries(wire_mesh_kernel::wire::data::DataEntriesFrame),
}

impl DataFrame {
    fn into_frame(self) -> Frame {
        match self {
            DataFrame::Have(f) => Frame::DataHave(f),
            DataFrame::Request(f) => Frame::DataRequest(f),
            DataFrame::Entries(f) => Frame::DataEntries(f),
        }
    }
}

/// A `core/bulk` payload, ack or completion frame carried directly or through
/// a relay pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BulkFrame {
    Data(BulkDataFrame),
    Ack(BulkAckFrame),
    End(BulkEndFrame),
}

impl BulkFrame {
    fn into_frame(self) -> Frame {
        match self {
            BulkFrame::Data(f) => Frame::BulkData(f),
            BulkFrame::Ack(f) => Frame::BulkAck(f),
            BulkFrame::End(f) => Frame::BulkEnd(f),
        }
    }
}

/// Default cap on concurrent incoming `manage-request` handler tasks per
/// session so a peer cannot exhaust memory by flooding requests.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 64;

/// A connection/session lifecycle event, delivered on the receiver
/// `Session::accept` hands back alongside the `Session` itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// The peer's handshake negotiated successfully.
    HandshakeNegotiated {
        version: u64,
        shared_domains: Vec<String>,
    },
    /// The peer's handshake was received but negotiation failed (version
    /// this implementation cannot support, or an invalid domain on
    /// either side).
    HandshakeRejected { reason: String },
    /// A `core/data` frame that arrived directly over the session's connection.
    Data { frame: DataFrame },
    /// A `core/data` frame that arrived through a relay pairing and opened under the channel of `from`, the device that channel authenticated. `to_device` is the device the `relay-data` was explicitly addressed to, for a caller fronting several local devices behind one hub connection. A data frame that arrives directly over the connection is not delivered here.
    RelayedData {
        from: DeviceId,
        to_device: Option<DeviceId>,
        frame: DataFrame,
    },
    /// A `core/bulk` frame arriving directly (`from: None`) or through a relay
    /// pairing (`from: Some(device)`).
    Bulk {
        from: Option<DeviceId>,
        to_device: Option<DeviceId>,
        frame: BulkFrame,
    },
    /// A `revocation-announce` frame received from the peer.
    RevocationAnnounced {
        entries: Vec<wire_mesh_kernel::wire::management::RevocationEntry>,
    },
    /// A `coordinator` election claim received from the peer.
    CoordinatorClaimed { frame: CoordinatorFrame },
    /// A gossiped advert entered the peer directory (as a new device, or in place of an older advert).
    DirectoryChanged { device: DeviceId },
    /// What this session exchanges with `peer`, until now through the relay, goes over a direct path from here on.
    DirectPathOpened { peer: DeviceId },
    /// The direct path with `peer` ended and the relay carries its traffic again. What was on its way over the path may be lost, so every request to the peer still waiting for its answer has failed and every stream with it was cut off. A bulk transfer with the peer stands still until its ack timeout, unless the caller tells its sender with [`BulkSender::on_connection_end`](crate::domain::bulk::BulkSender::on_connection_end), and can then be resumed.
    DirectPathClosed { peer: DeviceId },
    /// The channel with `peer`, reached through the relay, ended: the peer dropped it, or something on its way was lost or altered. As when a direct path ends, every request to the peer still waiting for its answer has failed and every stream with it was cut off. The next frame sent to the peer makes a new channel.
    ChannelLost { peer: DeviceId },
    /// Adverts of one gossip frame were refused: one did not verify, its time or size is out of range, or the directory is full. One refused advert says nothing about the others of its frame, which are applied. A frame produces one event whatever its number of refusals (a hub can put thousands of forged adverts in a frame at no cost to itself, and an event per advert would grow this session's unbounded queue with them): `first` and `reason` are those of the first refusal and `count` is how many the frame had.
    AdvertsRefused {
        first: DeviceId,
        reason: &'static str,
        count: usize,
    },
    /// The peer sent no handshake within the handshake timeout. A relay-only hub never sends one, which is a state to report and not an error: the session carries on.
    HandshakeUnanswered,
    /// The connection ended, whether the peer closed it, the underlying
    /// transport failed, or `Session::close` was called locally.
    Disconnected { reason: String },
}

/// How long a session waits for the peer's handshake before it reports [`SessionEvent::HandshakeUnanswered`]: the same 3 s the TypeScript session waits.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// What a session needs to take part in gossip: to sign its own advert, read the time, say where it can be reached and whether the connection was accepted. Without it a session ignores gossip frames, as the runtime did before.
pub struct GossipConfig {
    /// Signs this node's own advert and verifies the adverts it receives.
    pub identity: Arc<dyn Identity>,
    /// The time the advert's `snapshot-seconds` is read from: a wall clock (Unix milliseconds). A clock that reads before 2001, such as a monotonic one, fails the session's first advert with an error instead of producing adverts every hub ignores.
    pub clock: Arc<dyn Clock>,
    /// The `host:port` addresses this node can be reached on directly; none for a node that cannot accept connections.
    pub addresses: Vec<String>,
    /// Whether this connection was accepted and not dialled, which decides whether the first advertised peer may be taken as the direct peer.
    pub accepted: bool,
    /// How long to wait for the peer's handshake. [`HANDSHAKE_TIMEOUT`] unless a test needs another.
    pub handshake_timeout: Duration,
}

/// Builds the relay client of a session from the link the session sends through.
type RelayBuilder = Box<dyn FnOnce(Arc<dyn HubLink>) -> Arc<RelayClient> + Send>;

/// What a session is built from besides its connection, domains and handlers.
pub struct SessionOptions {
    relay: Option<RelayBuilder>,
    gossip: Option<GossipConfig>,
    max_concurrent_requests: usize,
    hub_address: Option<String>,
    proving: Option<Arc<dyn Identity>>,
    direct: Option<DirectOptions>,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            relay: None,
            gossip: None,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            hub_address: None,
            proving: None,
            direct: None,
        }
    }
}

impl SessionOptions {
    /// Options for a plain session.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A session over a connection to a relay hub: `relay` is given the link the session sends through and returns the relay client the session then drives.
    #[must_use]
    pub fn relayed(
        mut self,
        relay: impl FnOnce(Arc<dyn HubLink>) -> Arc<RelayClient> + Send + 'static,
    ) -> Self {
        self.relay = Some(Box::new(relay));
        self
    }

    /// A session that takes part in gossip.
    #[must_use]
    pub fn gossiping(mut self, gossip: GossipConfig) -> Self {
        self.gossip = Some(gossip);
        self
    }

    /// Maximum number of concurrent incoming `manage-request` handler tasks
    /// allowed on this session (defaults to [`DEFAULT_MAX_CONCURRENT_REQUESTS`]).
    #[must_use]
    pub fn max_concurrent_requests(mut self, limit: usize) -> Self {
        self.max_concurrent_requests = limit.max(1);
        self
    }

    /// The hub address this session dialled, reported in `path.trace` replies
    /// when incoming requests arrive via a relay pairing. The session never proves its device to it: that takes a connection that says what it dialled ([`Connection::dialled_address`]).
    #[must_use]
    pub fn hub_address(mut self, address: impl Into<String>) -> Self {
        self.hub_address = Some(address.into());
        self
    }

    /// The identity that answers when a hub asks the session to prove which device it speaks for. A session that gossips over a connection it dialled answers for its own identity without this; one that announces itself with [`Session::announce`] needs it. No session answers over a connection that was accepted or does not say what it dialled ([`Connection::dialled_address`]): the answer would name a hub the session cannot know it is talking to.
    #[must_use]
    pub fn proving(mut self, identity: Arc<dyn Identity>) -> Self {
        self.proving = Some(identity);
        self
    }

    /// Tries for a direct path with each peer this session sends to through its relay, and answers a peer that does, where `direct` allows the peer. Traffic moves to the path once it is open, sealed as before, and back to the relay if it ends. The session must be [`SessionOptions::relayed`].
    #[must_use]
    pub fn direct_paths(mut self, direct: DirectOptions) -> Self {
        self.direct = Some(direct);
        self
    }
}

/// What a session answers a hub's challenge with.
struct Prover {
    identity: Arc<dyn Identity>,
    address: String,
}

/// The gossip state of a session: its configuration, the directory it builds, and the first peer an advert named.
struct GossipState {
    config: GossipConfig,
    directory: AsyncMutex<GossipDirectory>,
    first_advertised: StdMutex<Option<DeviceId>>,
    /// Whether the topology leaves out the devices this node is paired with through its relay, those it has since found a direct path to included.
    pairings_private: bool,
}

impl GossipState {
    fn topology_peers(
        &self,
        authenticated_peer: Option<DeviceId>,
        relay: Option<&Arc<RelayClient>>,
    ) -> wire_mesh_kernel::wire::introspection::TopologyPeers {
        let first = *self
            .first_advertised
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let relay = relay.filter(|_| !self.pairings_private);
        compute_topology_peers(&TopologyInputs {
            authenticated_peer,
            first_advertised_peer: first,
            accepted: self.config.accepted,
            relayed: relay.map(|relay| relay.paired()).unwrap_or_default(),
            punched: relay.map(|relay| relay.direct()).unwrap_or_default(),
        })
    }

    async fn self_advert(
        &self,
        authenticated_peer: Option<DeviceId>,
        relay: Option<&Arc<RelayClient>>,
        extensions: &[(String, CborValue)],
    ) -> Result<wire_mesh_kernel::wire::transport::PeerAdvert, SelfAdvertError> {
        let topology = self.topology_peers(authenticated_peer, relay);
        let seconds = self.config.clock.now_unix_ms() / 1_000;
        build_self_advert(
            &*self.config.identity,
            &self.config.addresses,
            seconds,
            extensions,
            &topology,
        )
        .await
    }
}

async fn next_frame(stream: &mut Pin<Box<dyn Stream<Item = Frame> + Send>>) -> Option<Frame> {
    poll_fn(|cx| stream.as_mut().poll_next(cx)).await
}

async fn send_frame(connection: &SharedConnection, frame: Frame) -> Result<(), CoreError> {
    let mut closing = connection.closing.subscribe();
    tokio::select! {
        biased;
        _ = closing.wait_for(|closing| *closing) => {
            Err(CoreError::Transport("connection is closed".to_owned()))
        }
        sent = async { connection.connection.lock().await.send(frame).await } => sent,
    }
}

fn reject_all_pending(pending: &PendingMap, reason: &str) {
    let mut entries: Vec<PendingEntry> = {
        let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
        map.drain().map(|(_, entry)| entry).collect()
    };
    for entry in entries.drain(..) {
        let _ = entry.reply.send(Err(reason.to_owned()));
    }
}

/// Fails every request to `peer` still waiting for its answer.
fn reject_pending_to(pending: &PendingMap, peer: DeviceId, reason: &str) {
    let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
    for (_, entry) in map.extract_if(|_, entry| entry.via == Some(peer)) {
        let _ = entry.reply.send(Err(reason.to_owned()));
    }
}

/// Resolves the request `request_id` with `outcome`, if it is waiting for an answer from where this one came: `from` is `None` for a response that arrived directly and the device the secure channel authenticated for one that arrived through a relay pairing. A response from anywhere else leaves the request waiting.
fn resolve_pending(
    pending: &PendingMap,
    request_id: u64,
    from: Option<DeviceId>,
    outcome: ManageOutcome,
) {
    let entry = {
        let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&request_id) {
            Some(held) if held.via == from => map.remove(&request_id),
            _ => None,
        }
    };
    if let Some(entry) = entry {
        let _ = entry.reply.send(Ok(outcome));
    }
}

/// Removes a request's entry from the pending map when the call that made it ends, however it ends: an answer, a timeout, an error, or the caller dropping the future. Without it a cancelled call leaves its entry behind for the life of the session.
struct PendingGuard {
    pending: PendingMap,
    request_id: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&self.request_id);
    }
}

/// The connection of a session as the relay's link to the hub.
struct ConnectionLink(SharedConnection);

#[async_trait::async_trait]
impl HubLink for ConnectionLink {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        send_frame(&self.0, frame).await
    }
}

#[async_trait::async_trait]
impl StreamRoute for ConnectionLink {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        send_frame(&self.0, frame).await
    }
}

/// The way to a peer reached through a relay pairing: a reply on a stream that peer asked for, a request on one this side did.
struct RelayedRoute {
    relay: Arc<RelayClient>,
    peer: DeviceId,
    purpose: SealPurpose,
}

#[async_trait::async_trait]
impl StreamRoute for RelayedRoute {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.relay
            .send_to(self.peer, &frame, self.purpose)
            .await
            .map_err(|error| CoreError::Transport(error.to_string()))
    }
}

/// How many refusals of requests beyond the concurrency limit may be on their way at once. Past it a refused request gets no answer, so a peer that floods requests without reading cannot pile up tasks.
const MAX_PENDING_REFUSALS: usize = 64;

/// Tells a peer that its request is one too many, on a task of its own: the dispatch loop is what completes a relayed peer's channel and reads the connection, so it must not wait for either.
fn refuse_overload<F>(refusals: &Arc<Semaphore>, request_id: u64, send: impl FnOnce(Frame) -> F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let Ok(permit) = Arc::clone(refusals).try_acquire_owned() else {
        return;
    };
    let sending = send(Frame::ManageResponse(ManageResponseFrame {
        request_id,
        outcome: ManageOutcome::Error(ManageError {
            code: "overloaded".to_owned(),
            message: Some("too many concurrent manage requests".to_owned()),
        }),
    }));
    tokio::spawn(async move {
        let _permit = permit;
        sending.await;
    });
}

/// The params verb of the core/version domain's version-get command.
const VERSION_GET_VERB: &str = "version.get";

/// Answers one incoming manage-request with built-in protocol queries (`version.get`, `path.trace`, `topology.get`), unless the registry is [`HandlerRegistry::registered_only`], or the handler registered for its verb, or `unknown-verb`.
#[allow(clippy::too_many_arguments)]
async fn answer(
    registry: &HandlerRegistry,
    request_id: u64,
    command: ManageCommand,
    scope: CapabilityScope,
    token: Option<CoseSign1>,
    from_device: Option<DeviceId>,
    to_device: Option<DeviceId>,
    relayed: bool,
    hub_address: Option<&str>,
    authenticated_peer: Option<DeviceId>,
    relay: Option<&Arc<RelayClient>>,
    gossip: Option<&Arc<GossipState>>,
    streams: StreamHost,
) -> ManageOutcome {
    let built_in = !registry.registered_only;
    // The core/version domain's version-get is answered by every session that answers the built-in queries, and bypasses the registry's handlers, as in the TypeScript: it is deliberately unauthenticated and carries nothing but this crate's own version.
    if let ManageParams::Json(params) = &command.params {
        if built_in
            && params.get(&"verb".to_owned()) == Some(&CborValue::Text(VERSION_GET_VERB.to_owned()))
        {
            let mut extra = CanonicalMap::new();
            let _ = extra.insert(
                "version".to_owned(),
                CborValue::Text(OWN_VERSION.to_owned()),
            );
            return ManageOutcome::Ok(ManageOk { extra });
        }
    }
    if built_in && is_path_trace(&command.params) {
        return build_path_trace_response(relayed, hub_address);
    }
    let verb = command.verb.0.clone();
    match registry.get(&verb) {
        Some(handler) => {
            handler
                .handle(IncomingManageRequest {
                    request_id,
                    command,
                    scope,
                    token,
                    from_device,
                    to_device,
                    streams,
                })
                .await
        }
        None if built_in && matches!(command.params, ManageParams::TopologyGet(_)) => {
            let peers = match gossip {
                Some(gossip) => gossip.topology_peers(authenticated_peer, relay),
                None => compute_topology_peers(&TopologyInputs {
                    authenticated_peer,
                    first_advertised_peer: None,
                    accepted: false,
                    relayed: relay.map(|r| r.paired()).unwrap_or_default(),
                    punched: relay.map(|r| r.direct()).unwrap_or_default(),
                }),
            };
            ManageOutcome::Ok(
                TopologyGetOk {
                    peers,
                    extra: Extra::new(),
                }
                .into_ok(),
            )
        }
        None => match &registry.fallback {
            Some(handler) => {
                handler
                    .handle(IncomingManageRequest {
                        request_id,
                        command,
                        scope,
                        token,
                        from_device,
                        to_device,
                        streams,
                    })
                    .await
            }
            None => ManageOutcome::Error(ManageError {
                code: "unknown-verb".to_owned(),
                message: Some(verb),
            }),
        },
    }
}

/// What acting on a frame that opened under a peer's secure channel needs, whichever way the frame came.
struct Relayed {
    relay: Arc<RelayClient>,
    direct_paths: Option<Arc<DirectPaths>>,
    pending: PendingMap,
    registry: Arc<HandlerRegistry>,
    events_tx: mpsc::UnboundedSender<SessionEvent>,
    gossip: Option<Arc<GossipState>>,
    request_semaphore: Arc<Semaphore>,
    refusals: Arc<Semaphore>,
    hub_address: Option<String>,
    authenticated_peer: Option<DeviceId>,
    streams: Arc<StreamTable>,
}

impl Relayed {
    /// Acts on `frame`, which the channel with `from` authenticated. `relayed` says whether it came through the hub and not over a direct path. It never waits, since the dispatch loop calls it.
    fn act(&self, from: DeviceId, to_device: Option<DeviceId>, relayed: bool, frame: Frame) {
        match frame {
            Frame::ManageResponse(ManageResponseFrame {
                request_id,
                outcome,
            }) => resolve_pending(&self.pending, request_id, Some(from), outcome),
            Frame::ManageRequest(request) => {
                let ManageRequestFrame {
                    request_id,
                    command,
                    scope,
                    token,
                } = *request;
                let Ok(permit) = Arc::clone(&self.request_semaphore).try_acquire_owned() else {
                    let relay = Arc::clone(&self.relay);
                    refuse_overload(&self.refusals, request_id, |refusal| async move {
                        let _ = relay.send_to(from, &refusal, SealPurpose::Reply).await;
                    });
                    return;
                };
                let registry = Arc::clone(&self.registry);
                let relay_for_task = Arc::clone(&self.relay);
                let hub_address = self.hub_address.clone();
                let gossip = self.gossip.clone();
                let authenticated_peer = self.authenticated_peer;
                let route = Arc::new(RelayedRoute {
                    relay: Arc::clone(&self.relay),
                    peer: from,
                    purpose: SealPurpose::Reply,
                });
                let host = StreamHost::new(Arc::clone(&self.streams), Some(from), route);
                tokio::spawn(async move {
                    let _permit = permit;
                    let outcome = answer(
                        &registry,
                        request_id,
                        command,
                        scope,
                        token,
                        Some(from),
                        to_device,
                        relayed,
                        hub_address.as_deref(),
                        authenticated_peer,
                        Some(&relay_for_task),
                        gossip.as_ref(),
                        host,
                    )
                    .await;
                    let response = Frame::ManageResponse(ManageResponseFrame {
                        request_id,
                        outcome,
                    });
                    // A reply answers a frame the peer sent, so it never makes the peer chosen.
                    let _ = relay_for_task
                        .send_to(from, &response, SealPurpose::Reply)
                        .await;
                });
            }
            Frame::DataHave(f) => {
                let _ = self.events_tx.send(SessionEvent::RelayedData {
                    from,
                    to_device,
                    frame: DataFrame::Have(f),
                });
            }
            Frame::DataRequest(f) => {
                let _ = self.events_tx.send(SessionEvent::RelayedData {
                    from,
                    to_device,
                    frame: DataFrame::Request(f),
                });
            }
            Frame::DataEntries(f) => {
                let _ = self.events_tx.send(SessionEvent::RelayedData {
                    from,
                    to_device,
                    frame: DataFrame::Entries(f),
                });
            }
            Frame::BulkData(f) => {
                let _ = self.events_tx.send(SessionEvent::Bulk {
                    from: Some(from),
                    to_device,
                    frame: BulkFrame::Data(f),
                });
            }
            Frame::BulkAck(f) => {
                let _ = self.events_tx.send(SessionEvent::Bulk {
                    from: Some(from),
                    to_device,
                    frame: BulkFrame::Ack(f),
                });
            }
            Frame::BulkEnd(f) => {
                let _ = self.events_tx.send(SessionEvent::Bulk {
                    from: Some(from),
                    to_device,
                    frame: BulkFrame::End(f),
                });
            }
            Frame::StreamData(_) | Frame::StreamAck(_) | Frame::StreamEnd(_) => {
                self.streams.on_frame(Some(from), frame);
            }
            Frame::Candidates(_) | Frame::SyncPunch(_) => {
                if let Some(paths) = &self.direct_paths {
                    paths.on_signal(from, frame);
                }
            }
            _ => {}
        }
    }
}

/// Drives the dispatch loop for as long as the connection's inbound
/// stream yields frames: negotiates the handshake (once, ignoring a second
/// handshake frame as `mesh-session.ts` does), resolves pending
/// `send_manage_request` calls against a matching `manage-response`, and
/// spawns one semaphore-bounded task per incoming `manage-request` so a slow
/// handler never blocks reading further frames off the same connection.
#[allow(clippy::too_many_arguments)]
async fn run_dispatch_loop(
    mut inbound: Pin<Box<dyn Stream<Item = Frame> + Send>>,
    connection: SharedConnection,
    pending: PendingMap,
    registry: Arc<HandlerRegistry>,
    events_tx: mpsc::UnboundedSender<SessionEvent>,
    local_handshake: HandshakeFrame,
    closed: Arc<AtomicBool>,
    relay: Option<Arc<RelayClient>>,
    gossip: Option<Arc<GossipState>>,
    handshake_settled_flag: Arc<AtomicBool>,
    request_semaphore: Arc<Semaphore>,
    hub_address: Option<String>,
    authenticated_peer: Option<DeviceId>,
    streams: Arc<StreamTable>,
    direct_paths: Option<Arc<DirectPaths>>,
    mut direct_input: mpsc::Receiver<DirectInput>,
    prover: Option<Prover>,
    close_after_response: CloseAfterResponseSet,
) {
    let direct: Arc<dyn StreamRoute> = Arc::new(ConnectionLink(Arc::clone(&connection)));
    let refusals = Arc::new(Semaphore::new(MAX_PENDING_REFUSALS));
    let relayed = relay.as_ref().map(|relay| Relayed {
        relay: Arc::clone(relay),
        direct_paths: direct_paths.clone(),
        pending: Arc::clone(&pending),
        registry: Arc::clone(&registry),
        events_tx: events_tx.clone(),
        gossip: gossip.clone(),
        request_semaphore: Arc::clone(&request_semaphore),
        refusals: Arc::clone(&refusals),
        hub_address: hub_address.clone(),
        authenticated_peer,
        streams: Arc::clone(&streams),
    });
    let mut handshake_settled = false;
    loop {
        let frame = tokio::select! {
            frame = next_frame(&mut inbound) => match frame {
                Some(frame) => frame,
                None => break,
            },
            Some(input) = direct_input.recv() => {
                match (input, &relayed, &direct_paths) {
                    (DirectInput::Data(peer, data), Some(relayed), _) => {
                        if let Some(frame) = relayed.relay.open_direct(peer, &data) {
                            if let Some(paths) = &direct_paths {
                                paths.on_delivered(peer);
                            }
                            relayed.act(peer, None, false, frame);
                        }
                    }
                    (DirectInput::Ended(peer, path), _, Some(paths)) => paths.on_ended(peer, path),
                    _ => {}
                }
                continue;
            }
        };
        match frame {
            Frame::Handshake(remote) => {
                if handshake_settled {
                    continue;
                }
                handshake_settled = true;
                handshake_settled_flag.store(true, Ordering::SeqCst);
                match negotiate(&local_handshake, &remote) {
                    Ok(result) => {
                        let _ = events_tx.send(SessionEvent::HandshakeNegotiated {
                            version: result.version,
                            shared_domains: result.shared_domains,
                        });
                    }
                    Err(error) => {
                        let _ = events_tx.send(SessionEvent::HandshakeRejected {
                            reason: error.to_string(),
                        });
                    }
                }
            }
            Frame::ManageResponse(ManageResponseFrame {
                request_id,
                outcome,
            }) => resolve_pending(&pending, request_id, None, outcome),
            Frame::ManageRequest(request) => {
                let ManageRequestFrame {
                    request_id,
                    command,
                    scope,
                    token,
                } = *request;
                let Ok(permit) = Arc::clone(&request_semaphore).try_acquire_owned() else {
                    let connection = Arc::clone(&connection);
                    refuse_overload(&refusals, request_id, |refusal| async move {
                        let _ = send_frame(&connection, refusal).await;
                    });
                    continue;
                };
                let registry = Arc::clone(&registry);
                let connection = Arc::clone(&connection);
                let hub_address = hub_address.clone();
                let relay = relay.clone();
                let gossip = gossip.clone();
                let host = StreamHost::new(Arc::clone(&streams), None, Arc::clone(&direct));
                let close_after_response = Arc::clone(&close_after_response);
                tokio::spawn(async move {
                    let _permit = permit;
                    let outcome = answer(
                        &registry,
                        request_id,
                        command,
                        scope,
                        token,
                        None,
                        None,
                        false,
                        hub_address.as_deref(),
                        authenticated_peer,
                        relay.as_ref(),
                        gossip.as_ref(),
                        host,
                    )
                    .await;
                    let response = Frame::ManageResponse(ManageResponseFrame {
                        request_id,
                        outcome,
                    });
                    let _ = send_frame(&connection, response).await;
                    let close = close_after_response
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&request_id);
                    if close {
                        let _ = connection.close().await;
                    }
                });
            }
            Frame::DataHave(f) => {
                let _ = events_tx.send(SessionEvent::Data {
                    frame: DataFrame::Have(f),
                });
            }
            Frame::DataRequest(f) => {
                let _ = events_tx.send(SessionEvent::Data {
                    frame: DataFrame::Request(f),
                });
            }
            Frame::DataEntries(f) => {
                let _ = events_tx.send(SessionEvent::Data {
                    frame: DataFrame::Entries(f),
                });
            }
            Frame::BulkData(f) => {
                let _ = events_tx.send(SessionEvent::Bulk {
                    from: None,
                    to_device: None,
                    frame: BulkFrame::Data(f),
                });
            }
            Frame::BulkAck(f) => {
                let _ = events_tx.send(SessionEvent::Bulk {
                    from: None,
                    to_device: None,
                    frame: BulkFrame::Ack(f),
                });
            }
            Frame::BulkEnd(f) => {
                let _ = events_tx.send(SessionEvent::Bulk {
                    from: None,
                    to_device: None,
                    frame: BulkFrame::End(f),
                });
            }
            Frame::StreamData(_) | Frame::StreamAck(_) | Frame::StreamEnd(_) => {
                streams.on_frame(None, frame);
            }
            Frame::RevocationAnnounce(RevocationAnnounceFrame { entries }) => {
                let _ = events_tx.send(SessionEvent::RevocationAnnounced { entries });
            }
            Frame::Coordinator(claim) => {
                let _ = events_tx.send(SessionEvent::CoordinatorClaimed { frame: claim });
            }
            Frame::Gossip(gossiped) => {
                let Some(gossip) = gossip.as_ref() else {
                    continue;
                };
                // Verified here, never taken on the sender's word: an advert reaching this session was very often forwarded by a hub or a gateway.
                let outcomes = gossip
                    .directory
                    .lock()
                    .await
                    .apply(&*gossip.config.identity, &gossiped)
                    .await;
                // One event per distinct device changed and one for all the refusals, so a frame's size does not set the number of events.
                let mut changed: Vec<DeviceId> = Vec::new();
                let mut refused: Option<(DeviceId, &'static str, usize)> = None;
                for outcome in outcomes {
                    match outcome {
                        AdvertOutcome::Admitted(device) => {
                            gossip
                                .first_advertised
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get_or_insert(device);
                            if !changed.contains(&device) {
                                changed.push(device);
                            }
                        }
                        AdvertOutcome::Older(_) => {}
                        AdvertOutcome::Refused(device, why) => {
                            refused = Some(match refused {
                                None => (device, why.as_str(), 1),
                                Some((first, reason, count)) => (first, reason, count + 1),
                            });
                        }
                    }
                }
                for device in changed {
                    let _ = events_tx.send(SessionEvent::DirectoryChanged { device });
                }
                if let Some((first, reason, count)) = refused {
                    let _ = events_tx.send(SessionEvent::AdvertsRefused {
                        first,
                        reason,
                        count,
                    });
                }
            }
            Frame::RelayInbound(_) | Frame::RelayData(_) => {
                let Some(relayed) = relayed.as_ref() else {
                    continue;
                };
                match relayed.relay.on_frame(&frame) {
                    None => {}
                    Some(RelayEvent::Lost { peer, error }) => {
                        let why = format!("the channel with the peer ended: {error}");
                        reject_pending_to(&pending, peer, &why);
                        streams.cut_off(peer, &why);
                        let _ = events_tx.send(SessionEvent::ChannelLost { peer });
                    }
                    // Losing a path fails the requests that wait for the peer, so an answer is taken before it, and a request after it, whose own answer then goes through the relay.
                    Some(RelayEvent::Frame {
                        from,
                        to_device,
                        frame,
                    }) => {
                        let is_answer = matches!(frame, Frame::ManageResponse(_));
                        if is_answer {
                            relayed.act(from, to_device, true, frame);
                            if let Some(paths) = &direct_paths {
                                paths.on_relayed(from);
                            }
                        } else {
                            if let Some(paths) = &direct_paths {
                                paths.on_relayed(from);
                            }
                            relayed.act(from, to_device, true, frame);
                        }
                    }
                }
            }
            // Every one of them: a hub that has lost what it knew of the connection asks again.
            Frame::DeviceChallenge(challenge) => {
                let Some(Prover { identity, address }) = &prover else {
                    continue;
                };
                // Without an answer the hub serves the session as one that never proves itself.
                if let Ok(proof) = prove_device(&**identity, &challenge, address).await {
                    let _ = send_frame(&connection, Frame::DeviceProof(proof)).await;
                }
            }
            // Out of scope for this runtime (ping/pong, close, unsealed candidates)
            // -- observed so the stream keeps advancing, never acted on.
            _ => {}
        }
    }
    closed.store(true, Ordering::SeqCst);
    reject_all_pending(&pending, "connection closed before a response arrived");
    streams.disconnect("the connection ended");
    if let Some(paths) = &direct_paths {
        paths.shut_down();
    }
    if let Some(relay) = &relay {
        relay.reset("the connection ended");
    }
    let _ = events_tx.send(SessionEvent::Disconnected {
        reason: "the peer's connection ended".to_owned(),
    });
}

/// A live session over one [`Connection`]: the runtime this crate
/// otherwise lacked (wire-mesh#173). Built by [`Session::accept`], which
/// works identically whether the connection was dialled
/// (`Transport::connect`) or accepted (a `Transport::listen` callback) --
/// the post-connect protocol handshake is symmetric either way, and this
/// runtime has no dial/reconnect logic of its own to distinguish the two.
pub struct Session {
    connection: SharedConnection,
    next_request_id: AtomicU64,
    pending: PendingMap,
    close_after_response: CloseAfterResponseSet,
    dispatch_abort: AbortHandle,
    events_tx: mpsc::UnboundedSender<SessionEvent>,
    closed: Arc<AtomicBool>,
    relay: Option<Arc<RelayClient>>,
    gossip: Option<Arc<GossipState>>,
    authenticated_peer: Option<DeviceId>,
    streams: Arc<StreamTable>,
    direct_paths: Option<Arc<DirectPaths>>,
}

/// Why [`Session::open_stream`] opened nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenStreamError {
    /// The request could not be sent, or the connection ended before its answer.
    Request(CoreError),
    /// The peer refused the request.
    Refused(ManageError),
    /// The peer accepted the request and its answer names no stream.
    NoSession,
    /// The stream could not be attached to.
    Stream(StreamError),
}

impl std::fmt::Display for OpenStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenStreamError::Request(error) => write!(f, "{error}"),
            OpenStreamError::Refused(error) => match &error.message {
                Some(message) => write!(f, "{}: {message}", error.code),
                None => f.write_str(&error.code),
            },
            OpenStreamError::NoSession => f.write_str("the answer names no stream"),
            OpenStreamError::Stream(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for OpenStreamError {}

impl Session {
    /// Wires up an already-established connection: sends this side's own
    /// handshake, then starts the dispatch loop (spawned as a background
    /// task) that negotiates the peer's answering handshake, dispatches
    /// incoming manage-requests to `registry`, and resolves outstanding
    /// `send_manage_request` calls. Returns the session together with
    /// the receiver its lifecycle events arrive on.
    pub async fn accept(
        connection: Box<dyn Connection>,
        local_domains: impl IntoIterator<Item = String>,
        registry: HandlerRegistry,
    ) -> Result<(Session, mpsc::UnboundedReceiver<SessionEvent>), CoreError> {
        Self::accept_with(connection, local_domains, registry, SessionOptions::new()).await
    }

    /// [`Session::accept`] for a connection to a relay hub: `relay` is given the link the session sends through and returns the relay client the session then drives. Frames that arrive as `relay-inbound` or `relay-data` go to it, and [`Session::send_manage_request_via`] and [`Session::send_data_frame_via`] send through it.
    ///
    /// # Errors
    ///
    /// As [`Session::accept`].
    pub async fn accept_relayed(
        connection: Box<dyn Connection>,
        local_domains: impl IntoIterator<Item = String>,
        registry: HandlerRegistry,
        relay: impl FnOnce(Arc<dyn HubLink>) -> Arc<RelayClient> + Send + 'static,
    ) -> Result<(Session, mpsc::UnboundedReceiver<SessionEvent>), CoreError> {
        Self::accept_with(
            connection,
            local_domains,
            registry,
            SessionOptions::new().relayed(relay),
        )
        .await
    }

    /// [`Session::accept`] with every option: a relay client, gossip, or both. A session that gossips sends its own signed advert right after its handshake, verifies and keeps the adverts it receives in a directory ([`Session::directory`]), and sends a fresh advert with caller extensions on [`Session::send_gossip_update`].
    ///
    /// # Errors
    ///
    /// As [`Session::accept`], a [`CoreError::Crypto`] when the first advert could not be built or signed, and a [`CoreError::Transport`] when direct paths were asked for without a relay to arrange them through.
    pub async fn accept_with(
        connection: Box<dyn Connection>,
        local_domains: impl IntoIterator<Item = String>,
        registry: HandlerRegistry,
        options: SessionOptions,
    ) -> Result<(Session, mpsc::UnboundedReceiver<SessionEvent>), CoreError> {
        let SessionOptions {
            relay,
            gossip,
            max_concurrent_requests,
            hub_address,
            proving,
            direct,
        } = options;
        if direct.is_some() && relay.is_none() {
            return Err(CoreError::Transport(
                "direct paths are arranged through a relay, and this session has none".to_owned(),
            ));
        }
        let mut connection = connection;
        let authenticated_peer = connection.peer_device_id();
        let accepted = gossip.as_ref().is_some_and(|gossip| gossip.accepted);
        let prover = proving
            .or_else(|| Some(Arc::clone(&gossip.as_ref()?.identity)))
            .zip(connection.dialled_address().map(str::to_owned))
            .filter(|_| !accepted)
            .map(|(identity, address)| Prover { identity, address });
        let inbound = connection.receive()?;
        let shared: SharedConnection = Arc::new(Shared::new(connection));
        let relay = relay.map(|make| make(Arc::new(ConnectionLink(Arc::clone(&shared)))));

        let local_handshake = HandshakeFrame {
            version: ProtocolVersion(SUPPORTED_PROTOCOL_VERSION),
            domains: local_domains.into_iter().map(DomainId).collect(),
            params: None,
        };
        send_frame(&shared, Frame::Handshake(local_handshake.clone())).await?;

        let gossip = gossip.map(|config| {
            Arc::new(GossipState {
                config,
                directory: AsyncMutex::new(GossipDirectory::new()),
                first_advertised: StdMutex::new(None),
                pairings_private: registry.registered_only,
            })
        });
        if let Some(gossip) = &gossip {
            // The node's own advert follows its handshake, as in the TypeScript, so a hub can route to it.
            let advert = gossip
                .self_advert(authenticated_peer, relay.as_ref(), &[])
                .await
                .map_err(|error| CoreError::Crypto(error.to_string()))?;
            send_frame(
                &shared,
                Frame::Gossip(wire_mesh_kernel::wire::transport::GossipFrame {
                    peers: vec![advert],
                }),
            )
            .await?;
        }

        let pending: PendingMap = Arc::new(StdMutex::new(HashMap::new()));
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let handshake_settled = Arc::new(AtomicBool::new(false));
        let request_semaphore = Arc::new(Semaphore::new(max_concurrent_requests));
        let streams = Arc::new(StreamTable::default());
        let (input_tx, direct_input) = mpsc::channel(INPUT_QUEUE);
        let direct_paths = direct.zip(relay.as_ref()).map(|(options, relay)| {
            let events = events_tx.clone();
            let pending = Arc::clone(&pending);
            let streams = Arc::clone(&streams);
            DirectPaths::new(
                options,
                Arc::clone(relay),
                input_tx,
                Box::new(move |peer, open| {
                    let event = if open {
                        SessionEvent::DirectPathOpened { peer }
                    } else {
                        const LOST: &str = "the direct path to the peer ended";
                        reject_pending_to(&pending, peer, LOST);
                        streams.cut_off(peer, LOST);
                        SessionEvent::DirectPathClosed { peer }
                    };
                    let _ = events.send(event);
                }),
            )
        });

        if let Some(gossip) = &gossip {
            // A relay-only hub never sends a handshake: that is a state to report, not an error.
            let waiting = Arc::clone(&handshake_settled);
            let ended = Arc::clone(&closed);
            let events = events_tx.clone();
            let timeout = gossip.config.handshake_timeout;
            tokio::spawn(async move {
                tokio::time::sleep(timeout).await;
                if !waiting.load(Ordering::SeqCst) && !ended.load(Ordering::SeqCst) {
                    let _ = events.send(SessionEvent::HandshakeUnanswered);
                }
            });
        }

        let close_after_response = CloseAfterResponseSet::default();
        let task = tokio::spawn(run_dispatch_loop(
            inbound,
            Arc::clone(&shared),
            Arc::clone(&pending),
            Arc::new(registry),
            events_tx.clone(),
            local_handshake,
            Arc::clone(&closed),
            relay.clone(),
            gossip.clone(),
            handshake_settled,
            request_semaphore,
            hub_address,
            authenticated_peer,
            Arc::clone(&streams),
            direct_paths.clone(),
            direct_input,
            prover,
            Arc::clone(&close_after_response),
        ));

        Ok((
            Session {
                connection: shared,
                next_request_id: AtomicU64::new(0),
                pending,
                close_after_response,
                dispatch_abort: task.abort_handle(),
                events_tx,
                closed,
                relay,
                gossip,
                authenticated_peer,
                streams,
                direct_paths,
            },
            events_rx,
        ))
    }

    /// The authenticated peer device-id reported by the underlying transport
    /// adapter, if any (present for mutual-TLS connections, `None` for plain TCP).
    #[must_use]
    pub fn peer_device_id(&self) -> Option<DeviceId> {
        self.authenticated_peer
    }

    /// Whether what this session sends `peer` through its relay pairing goes over a direct path instead, which the relay sees nothing of.
    #[must_use]
    pub fn is_direct(&self, peer: &DeviceId) -> bool {
        self.relay
            .as_ref()
            .is_some_and(|relay| relay.is_direct(peer))
    }

    /// Tries for a direct path with `peer` if there is reason to, now that it was sent to.
    fn consider_direct(&self, peer: DeviceId) {
        if let Some(paths) = &self.direct_paths {
            paths.consider(peer);
        }
    }

    /// The peer directory built from the gossip received so far: the latest verified advert per device, in the order devices were first heard. Empty for a session that does not gossip.
    pub async fn directory(&self) -> Vec<DirectoryEntry> {
        match &self.gossip {
            Some(gossip) => gossip.directory.lock().await.entries().to_vec(),
            None => Vec::new(),
        }
    }

    /// Sends a fresh signed advert of this node with `extensions` merged in, the way a gossiped fact (a presence status, a policy) is kept live over a connection's lifetime. Every key is validated first ([`wire_mesh_kernel::domain::gossip_extensions`]): none may shadow a mandatory field, the topology or the version.
    ///
    /// # Errors
    ///
    /// A [`CoreError::Crypto`] naming a refused extension key or an advert that could not be built, a [`CoreError::Transport`] when the session is closed, has no gossip, or the frame could not be sent.
    pub async fn send_gossip_update(
        &self,
        extensions: Vec<(String, CborValue)>,
    ) -> Result<(), CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        let gossip = self
            .gossip
            .as_ref()
            .ok_or_else(|| CoreError::Transport("this session does not gossip".to_owned()))?;
        let advert = gossip
            .self_advert(self.authenticated_peer, self.relay.as_ref(), &extensions)
            .await
            .map_err(|error| match error {
                SelfAdvertError::Extension(refused) => CoreError::Crypto(refused.to_string()),
                other => CoreError::Crypto(other.to_string()),
            })?;
        send_frame(
            &self.connection,
            Frame::Gossip(wire_mesh_kernel::wire::transport::GossipFrame {
                peers: vec![advert],
            }),
        )
        .await
    }

    /// Sends a manage-request and resolves with the matching
    /// manage-response's outcome, correlated by request-id. When
    /// `timeout` is given, elapsing it resolves
    /// `Ok(ManageOutcome::Error { code: "timeout", .. })` rather than
    /// waiting forever, mirroring `sendManageRequest`'s own `timeoutMs`.
    /// A connection that ends (peer disconnect, or a local
    /// [`Session::close`]) before a response arrives resolves `Err`, not
    /// an outcome -- unlike a timeout, a lost connection is not an
    /// ordinary protocol-level answer the peer chose to give.
    pub async fn send_manage_request(
        &self,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
        timeout: Option<Duration>,
    ) -> Result<ManageOutcome, CoreError> {
        self.request(None, command, scope, token, timeout).await
    }

    /// [`Session::send_manage_request`] to `target`, a device reached through a relay pairing: the request is sealed on `target`'s secure channel and sent as `relay-data`, and only an answer that arrives through that same channel resolves it, so a peer cannot answer a request meant for another. A timeout also forgets the pairing and the channel, since the hub gives no notice when a pairing is lost and a request that timed out is the only sign this side has. Dropping the returned future cancels the request: its entry is removed, and an answer that arrives later is ignored.
    ///
    /// # Errors
    ///
    /// As [`Session::send_manage_request`], and a [`CoreError::Transport`] when the session was accepted without a relay or the request could not be sealed or sent.
    pub async fn send_manage_request_via(
        &self,
        target: DeviceId,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
        timeout: Option<Duration>,
    ) -> Result<ManageOutcome, CoreError> {
        self.request(Some(target), command, scope, token, timeout)
            .await
    }

    /// Sends a manage-request whose answer opens a stream (the answer names it as `session`), and attaches to that stream, giving the peer `window` bytes of credit. Returns the answer with the stream. A stream lasts no longer than the connection.
    ///
    /// # Errors
    ///
    /// [`OpenStreamError`]. A timeout is a refusal with the code `timeout`.
    pub async fn open_stream(
        &self,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
        timeout: Option<Duration>,
        window: u64,
    ) -> Result<(ManageOk, ByteStream), OpenStreamError> {
        let route = Arc::new(ConnectionLink(Arc::clone(&self.connection)));
        self.open_on(None, route, command, scope, token, timeout, window)
            .await
    }

    /// [`Session::open_stream`] to `target`, a device reached through a relay pairing: the stream's frames are sealed on `target`'s secure channel, and only frames that open under it act on the stream. A stream with `target` is also cut off when a request to it times out, since that forgets the channel.
    ///
    /// # Errors
    ///
    /// As [`Session::open_stream`] and [`Session::send_manage_request_via`].
    #[allow(clippy::too_many_arguments)]
    pub async fn open_stream_via(
        &self,
        target: DeviceId,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
        timeout: Option<Duration>,
        window: u64,
    ) -> Result<(ManageOk, ByteStream), OpenStreamError> {
        let relay = self.relay.as_ref().ok_or_else(|| {
            OpenStreamError::Request(CoreError::Transport("this session has no relay".to_owned()))
        })?;
        let route = Arc::new(RelayedRoute {
            relay: Arc::clone(relay),
            peer: target,
            purpose: SealPurpose::Request,
        });
        self.open_on(Some(target), route, command, scope, token, timeout, window)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_on(
        &self,
        target: Option<DeviceId>,
        route: Arc<dyn StreamRoute>,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
        timeout: Option<Duration>,
        window: u64,
    ) -> Result<(ManageOk, ByteStream), OpenStreamError> {
        let answer = self
            .request(target, command, scope, token, timeout)
            .await
            .map_err(OpenStreamError::Request)?;
        let ok = match answer {
            ManageOutcome::Ok(ok) => ok,
            ManageOutcome::Error(error) => return Err(OpenStreamError::Refused(error)),
        };
        let Some(CborValue::UInt(session)) = ok.extra.get(&"session".to_owned()) else {
            return Err(OpenStreamError::NoSession);
        };
        let stream = self
            .streams
            .attach(target, StreamSession(*session), route, window)
            .map_err(OpenStreamError::Stream)?;
        Ok((ok, stream))
    }

    async fn request(
        &self,
        target: Option<DeviceId>,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
        timeout: Option<Duration>,
    ) -> Result<ManageOutcome, CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        let relay = match target {
            Some(_) => Some(
                self.relay
                    .as_ref()
                    .ok_or_else(|| CoreError::Transport("this session has no relay".to_owned()))?,
            ),
            None => None,
        };
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        // A request-id above 2^53 - 1 is not one a TypeScript peer can hold exactly, so none is minted.
        if request_id > MAX_EXACT_INTEGER {
            return Err(CoreError::Transport(
                "the session has used every request-id a peer can hold".to_owned(),
            ));
        }
        let (tx, rx) = oneshot::channel::<PendingReply>();
        {
            let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                request_id,
                PendingEntry {
                    reply: tx,
                    via: target,
                },
            );
        }
        let _guard = PendingGuard {
            pending: Arc::clone(&self.pending),
            request_id,
        };
        let frame = Frame::ManageRequest(Box::new(ManageRequestFrame {
            request_id,
            command,
            scope,
            token,
        }));
        // Sending can itself wait (a relayed request waits for its secure channel), so the timeout covers the send and the wait for the answer together, as the TypeScript `Promise.race` does.
        let exchange = async {
            let sent = match (target, relay) {
                (Some(target), Some(relay)) => relay
                    .send_to(target, &frame, SealPurpose::Request)
                    .await
                    .map_err(|error| CoreError::Transport(error.to_string())),
                _ => send_frame(&self.connection, frame).await,
            };
            match sent {
                Ok(()) => Ok(rx.await),
                Err(error) => Err(error),
            }
        };
        let outcome = match timeout {
            None => exchange.await,
            Some(duration) => match tokio::time::timeout(duration, exchange).await {
                Ok(result) => result,
                Err(_elapsed) => {
                    let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                    map.remove(&request_id);
                    drop(map);
                    if let (Some(target), Some(relay)) = (target, relay) {
                        if let Some(paths) = &self.direct_paths {
                            paths.forget(target);
                        }
                        relay.forget(&target);
                        self.streams
                            .cut_off(target, "a request to the peer timed out");
                    }
                    return Ok(ManageOutcome::Error(ManageError {
                        code: "timeout".to_owned(),
                        message: None,
                    }));
                }
            },
        };
        let outcome = match outcome {
            Ok(received) => received,
            Err(error) => {
                let mut map = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&request_id);
                return Err(error);
            }
        };

        match outcome {
            Ok(Ok(outcome)) => {
                if let Some(target) = target {
                    self.consider_direct(target);
                }
                Ok(outcome)
            }
            Ok(Err(reason)) => Err(CoreError::Transport(reason)),
            // The sender was dropped without sending -- this runtime
            // always sends a reply on disconnect (see
            // `reject_all_pending`) and on a resolved response, so this
            // arm is only reachable if the dispatch task itself panicked.
            Err(_recv_error) => Err(CoreError::Transport(
                "connection closed before a response arrived".to_owned(),
            )),
        }
    }

    /// Announces this node to the hub the connection reaches: sends a `gossip` frame carrying `advert`, which the caller built for its own device and signed with `sign_peer_advert`. A hub ignores a `relay-connect` and a `relay-data` from a connection that has not announced itself, so a node that dials or is dialled through a hub announces first.
    ///
    /// # Errors
    ///
    /// A [`CoreError::Transport`] when the session is closed or the frame could not be sent.
    pub async fn announce(
        &self,
        advert: wire_mesh_kernel::wire::transport::PeerAdvert,
    ) -> Result<(), CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        send_frame(
            &self.connection,
            Frame::Gossip(wire_mesh_kernel::wire::transport::GossipFrame {
                peers: vec![advert],
            }),
        )
        .await
    }

    /// Sends one `core/data` frame to `target`, a device reached through a relay pairing, sealed on its secure channel. The call waits for the channel to exist, as the TypeScript `sendDataFrame` does, and has no timeout of its own: a caller that must not wait without limit wraps it in one.
    ///
    /// # Errors
    ///
    /// A [`CoreError::Transport`] when the session is closed, was accepted without a relay, or the frame could not be sealed or sent.
    pub async fn send_data_frame_via(
        &self,
        target: DeviceId,
        frame: DataFrame,
    ) -> Result<(), CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        let relay = self
            .relay
            .as_ref()
            .ok_or_else(|| CoreError::Transport("this session has no relay".to_owned()))?;
        relay
            .send_to(target, &frame.into_frame(), SealPurpose::Request)
            .await
            .map_err(|error| CoreError::Transport(error.to_string()))?;
        self.consider_direct(target);
        Ok(())
    }

    /// Sends one `core/data` frame directly over this session's own
    /// connection.
    pub async fn send_data_frame(&self, frame: DataFrame) -> Result<(), CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        send_frame(&self.connection, frame.into_frame()).await
    }

    /// Asks the hub this session is connected to to remove what it holds of the log of `device`, which the session must have proven it speaks for, so that the device can write it anew. The hub answers with a `data-have` that gives the log's head as 0 ([`SessionEvent::Data`]). One that does not know the request passes over it, and one that bounds how much its clients have it write may leave it unanswered until it is sent again later.
    ///
    /// # Errors
    ///
    /// A [`CoreError::Transport`] when the session has ended.
    pub async fn reset_log(&self, device: DeviceId) -> Result<(), CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        send_frame(
            &self.connection,
            Frame::DataReset(DataResetFrame { peer: device }),
        )
        .await
    }

    /// Sends one `core/bulk` frame directly over this session's own connection.
    pub async fn send_bulk_frame(&self, frame: BulkFrame) -> Result<(), CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        send_frame(&self.connection, frame.into_frame()).await
    }

    /// Sends one `core/bulk` frame to `target` through a relay pairing, sealed
    /// on its secure channel.
    pub async fn send_bulk_frame_via(
        &self,
        target: DeviceId,
        frame: BulkFrame,
    ) -> Result<(), CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        let relay = self
            .relay
            .as_ref()
            .ok_or_else(|| CoreError::Transport("this session has no relay".to_owned()))?;
        relay
            .send_to(target, &frame.into_frame(), SealPurpose::Request)
            .await
            .map_err(|error| CoreError::Transport(error.to_string()))?;
        self.consider_direct(target);
        Ok(())
    }

    /// Announces signed revocation entries over this session's connection.
    pub async fn send_revocation_announce(
        &self,
        entries: Vec<wire_mesh_kernel::wire::management::RevocationEntry>,
    ) -> Result<(), CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        send_frame(
            &self.connection,
            Frame::RevocationAnnounce(RevocationAnnounceFrame { entries }),
        )
        .await
    }

    /// Sends a gossiped coordinator election claim over this session's connection.
    pub async fn send_coordinator_claim(&self, frame: CoordinatorFrame) -> Result<(), CoreError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("session is closed".to_owned()));
        }
        send_frame(&self.connection, Frame::Coordinator(frame)).await
    }

    /// Closes the direct connection after sending the response to an in-flight direct request.
    pub fn close_after_response(&self, request_id: u64) {
        self.close_after_response
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(request_id);
    }

    /// Closes the underlying connection, rejects every
    /// `send_manage_request` call still awaiting a response, and stops
    /// the dispatch loop. Idempotent: closing an already-closed session
    /// is a no-op.
    pub async fn close(&self) -> Result<(), CoreError> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.dispatch_abort.abort();
        reject_all_pending(&self.pending, "connection closed before a response arrived");
        self.streams.disconnect("the session was closed");
        if let Some(paths) = &self.direct_paths {
            paths.shut_down();
        }
        if let Some(relay) = &self.relay {
            relay.reset("the session closed before the channel was ready");
        }
        let _ = self.events_tx.send(SessionEvent::Disconnected {
            reason: "closed locally".to_owned(),
        });
        self.connection.close().await
    }
}

/// Exponential backoff settings for [`dial_with_reconnect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectPolicy {
    pub initial_delay: Duration,
    pub max_delay: Duration,
    /// `None` retries indefinitely until the stop watch fires or a session connects.
    pub max_attempts: Option<u32>,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(30),
            max_attempts: None,
        }
    }
}

impl ReconnectPolicy {
    /// Computes the backoff delay for a 0-indexed attempt number, capping cleanly
    /// at `max_delay` without overflowing `u32` shifts.
    #[must_use]
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let shift = attempt.min(30);
        let multiplier = 1u32 << shift;
        self.initial_delay
            .saturating_mul(multiplier)
            .min(self.max_delay)
    }
}

/// Dials `address` on `transport` and accepts a [`Session`], retrying transport
/// connection failures according to `policy` until one succeeds, `max_attempts`
/// is exhausted, or `stop` resolves to `true`.
pub async fn dial_with_reconnect(
    transport: &dyn Transport,
    address: &str,
    local_domains: Vec<String>,
    build_registry: impl Fn() -> HandlerRegistry + Send + Sync,
    build_options: impl Fn() -> SessionOptions + Send + Sync,
    policy: &ReconnectPolicy,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(Session, mpsc::UnboundedReceiver<SessionEvent>), CoreError> {
    let mut attempt: u32 = 0;
    loop {
        if *stop.borrow() {
            return Err(CoreError::Transport("reconnect stopped".to_owned()));
        }
        match transport.connect(address).await {
            Ok(conn) => {
                return Session::accept_with(
                    conn,
                    local_domains.clone(),
                    build_registry(),
                    build_options(),
                )
                .await;
            }
            Err(err) => {
                if policy.max_attempts.is_some_and(|max| attempt >= max) {
                    return Err(err);
                }
                let delay = policy.delay_for_attempt(attempt);
                attempt = attempt.saturating_add(1);
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return Err(CoreError::Transport("reconnect stopped".to_owned()));
                        }
                    }
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl ManageRequestSender for Session {
    async fn send_manage_request(
        &self,
        command: ManageCommand,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
        timeout: Option<Duration>,
    ) -> Result<ManageOutcome, CoreError> {
        Session::send_manage_request(self, command, scope, token, timeout).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::TcpTransport;
    use std::net::SocketAddr;
    use tokio::sync::mpsc as tokio_mpsc;
    use wire_mesh_kernel::ports::{OnConnection, Transport};
    use wire_mesh_kernel::wire::data::DataHaveFrame;
    use wire_mesh_kernel::wire::identity::DeviceId;
    use wire_mesh_kernel::wire::management::ManageOk;
    use wire_mesh_kernel::wire::tokens::CapabilityVerb;
    use wire_mesh_kernel::wire::value::CanonicalMap;

    /// Binds a fresh TCP loopback pair -- one side accepted via
    /// `Transport::listen`, the other dialled via `Transport::connect` --
    /// so every test below exercises the runtime over a real connection,
    /// never a hand-rolled test double.
    async fn tcp_pair() -> (Box<dyn Connection>, Box<dyn Connection>) {
        let transport = TcpTransport::new();
        let (accepted_tx, mut accepted_rx) = tokio_mpsc::unbounded_channel::<Box<dyn Connection>>();
        let on_connection: OnConnection = Arc::new(move |connection| {
            let _ = accepted_tx.send(connection);
        });
        let guard = transport
            .listen("127.0.0.1:0", on_connection)
            .await
            .expect("listen");
        let bound = guard
            .address()
            .parse::<SocketAddr>()
            .expect("tcp reports a parseable host:port address");
        let dialled = transport
            .connect(&format!("127.0.0.1:{}", bound.port()))
            .await
            .expect("connect");
        let accepted = accepted_rx.recv().await.expect("accepted connection");
        (dialled, accepted)
    }

    fn scope() -> CapabilityScope {
        CapabilityScope {
            kind: "folder".to_owned(),
            path: None,
        }
    }

    #[tokio::test]
    async fn a_registered_only_session_answers_its_own_verbs_and_no_built_in_query() {
        let named = |verb: &str| {
            let mut params = CanonicalMap::new();
            params
                .insert(
                    "verb".to_owned(),
                    wire_mesh_kernel::wire::value::CborValue::Text(verb.to_owned()),
                )
                .expect("one key");
            ManageParams::Json(params)
        };
        for registered_only in [false, true] {
            let (dialled, accepted) = tcp_pair().await;
            let mut registry = HandlerRegistry::new().register("echo", Arc::new(EchoHandler));
            if registered_only {
                registry = registry.registered_only();
            }
            let domains = || ["core/management".to_owned()];
            let (_answering, _events) = Session::accept(accepted, domains(), registry)
                .await
                .expect("answering session");
            let (asking, _asking_events) =
                Session::accept(dialled, domains(), HandlerRegistry::new())
                    .await
                    .expect("asking session");
            for (verb, params, built_in) in [
                ("echo", named("anything"), false),
                ("x", named(VERSION_GET_VERB), true),
                ("x", ManageParams::PathTrace(Default::default()), true),
                ("x", ManageParams::TopologyGet(Default::default()), true),
            ] {
                let outcome = asking
                    .send_manage_request(
                        ManageCommand {
                            verb: CapabilityVerb(verb.to_owned()),
                            params: params.clone(),
                        },
                        scope(),
                        None,
                        Some(Duration::from_secs(5)),
                    )
                    .await
                    .expect("an answer");
                let answered = matches!(outcome, ManageOutcome::Ok(_));
                assert_eq!(
                    answered,
                    !(built_in && registered_only),
                    "{params:?}: {outcome:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn fallback_handler_receives_unregistered_verbs() {
        let (a, b) = tcp_pair().await;
        let registry = HandlerRegistry::new().fallback(Arc::new(EchoHandler));
        let (session_a, _events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");
        let (session_b, _events_b) = Session::accept(b, [], registry).await.expect("accept b");

        let outcome = session_a
            .send_manage_request(
                json_command("example.com/unregistered:fallback"),
                scope(),
                None,
                None,
            )
            .await
            .expect("send_manage_request");
        match outcome {
            ManageOutcome::Ok(ok) => {
                assert!(ok.extra.get(&"echoed-request-id".to_owned()).is_some());
            }
            ManageOutcome::Error(error) => panic!("expected ok, got {error:?}"),
        }

        session_a.close().await.expect("close a");
        session_b.close().await.expect("close b");
    }

    struct RefuseAndCloseHandler {
        session: Arc<std::sync::OnceLock<Arc<Session>>>,
    }

    #[async_trait::async_trait]
    impl ManageRequestHandler for RefuseAndCloseHandler {
        async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
            if let Some(session) = self.session.get() {
                session.close_after_response(request.request_id);
            }
            ManageOutcome::Error(ManageError {
                code: "not_approved".to_owned(),
                message: Some("closing now".to_owned()),
            })
        }
    }

    #[tokio::test]
    async fn close_after_response_flushes_reply_and_closes_connection() {
        let (a, b) = tcp_pair().await;
        let slot = Arc::new(std::sync::OnceLock::new());
        let registry = HandlerRegistry::new().fallback(Arc::new(RefuseAndCloseHandler {
            session: Arc::clone(&slot),
        }));
        let (session_a, mut events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");
        let (session_b, mut events_b) = Session::accept(b, [], registry).await.expect("accept b");
        let _ = slot.set(Arc::new(session_b));

        let outcome = session_a
            .send_manage_request(
                json_command("example.com/forbidden:op"),
                scope(),
                None,
                None,
            )
            .await
            .expect("send_manage_request must observe response before close");
        match outcome {
            ManageOutcome::Error(err) => {
                assert_eq!(err.code, "not_approved");
                assert_eq!(err.message.as_deref(), Some("closing now"));
            }
            ManageOutcome::Ok(ok) => panic!("expected not_approved error, got {ok:?}"),
        }

        let mut saw_disconnected_a = false;
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), events_a.recv()).await
        {
            if matches!(ev, SessionEvent::Disconnected { .. }) {
                saw_disconnected_a = true;
                break;
            }
        }
        assert!(saw_disconnected_a, "peer must observe Disconnected");

        let mut saw_disconnected_b = false;
        while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), events_b.recv()).await
        {
            if matches!(ev, SessionEvent::Disconnected { .. }) {
                saw_disconnected_b = true;
                break;
            }
        }
        assert!(
            saw_disconnected_b,
            "server session must observe Disconnected"
        );
    }

    struct EchoHandler;

    #[async_trait::async_trait]
    impl ManageRequestHandler for EchoHandler {
        async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
            let mut extra = CanonicalMap::new();
            extra
                .insert(
                    "echoed-request-id".to_owned(),
                    wire_mesh_kernel::wire::value::CborValue::UInt(request.request_id),
                )
                .expect("unique key");
            ManageOutcome::Ok(ManageOk { extra })
        }
    }

    /// Builds a `ManageCommand` whose params are the open `Json` catch-all
    /// -- which itself requires an inner `"verb"` key (`manage_params_from`
    /// looks for one to pick a decode arm, and the closed arms all fail to
    /// match an arbitrary test verb), distinct from `command.verb` itself,
    /// the outer *capability* verb this session dispatches handlers by.
    fn json_command(verb: &str) -> ManageCommand {
        let mut params = CanonicalMap::new();
        params
            .insert(
                "verb".to_owned(),
                wire_mesh_kernel::wire::value::CborValue::Text(verb.to_owned()),
            )
            .expect("unique key");
        ManageCommand {
            verb: CapabilityVerb(verb.to_owned()),
            params: wire_mesh_kernel::wire::management::ManageParams::Json(params),
        }
    }

    #[tokio::test]
    async fn accepting_both_sides_negotiates_the_shared_domain() {
        let (a, b) = tcp_pair().await;
        let (session_a, mut events_a) = Session::accept(
            a,
            ["core/management".to_owned(), "core/exec".to_owned()],
            HandlerRegistry::new(),
        )
        .await
        .expect("accept a");
        let (session_b, mut events_b) = Session::accept(
            b,
            ["core/exec".to_owned(), "core/data".to_owned()],
            HandlerRegistry::new(),
        )
        .await
        .expect("accept b");

        let event_a = events_a.recv().await.expect("event a");
        let event_b = events_b.recv().await.expect("event b");
        assert_eq!(
            event_a,
            SessionEvent::HandshakeNegotiated {
                version: 1,
                shared_domains: vec!["core/exec".to_owned()],
            }
        );
        assert_eq!(event_a, event_b);

        session_a.close().await.expect("close a");
        session_b.close().await.expect("close b");
    }

    #[tokio::test]
    async fn a_manage_request_with_no_registered_handler_gets_an_explicit_unknown_verb_error() {
        let (a, b) = tcp_pair().await;
        let (session_a, _events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");
        let (_session_b, mut _events_b) = Session::accept(b, [], HandlerRegistry::new())
            .await
            .expect("accept b");

        let outcome = session_a
            .send_manage_request(
                json_command("example.com/nothing:here"),
                scope(),
                None,
                None,
            )
            .await
            .expect("send_manage_request");
        match outcome {
            ManageOutcome::Error(error) => assert_eq!(error.code, "unknown-verb"),
            ManageOutcome::Ok(_) => panic!("expected an unknown-verb error"),
        }
    }

    #[tokio::test]
    async fn a_registered_handler_dispatches_and_the_caller_receives_its_outcome() {
        let (a, b) = tcp_pair().await;
        let registry =
            HandlerRegistry::new().register("example.com/echo:ping", Arc::new(EchoHandler));
        let (session_a, _events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");
        let (_session_b, _events_b) = Session::accept(b, [], registry).await.expect("accept b");

        let outcome = session_a
            .send_manage_request(json_command("example.com/echo:ping"), scope(), None, None)
            .await
            .expect("send_manage_request");
        match outcome {
            ManageOutcome::Ok(ok) => {
                assert!(ok.extra.get(&"echoed-request-id".to_owned()).is_some());
            }
            ManageOutcome::Error(error) => panic!("expected ok, got {error:?}"),
        }
    }

    #[tokio::test]
    async fn a_registered_version_handler_answers_with_this_crate_s_own_compiled_version() {
        let (a, b) = tcp_pair().await;
        let registry = HandlerRegistry::new().register("core:version", Arc::new(VersionHandler));
        let (session_a, _events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");
        let (_session_b, _events_b) = Session::accept(b, [], registry).await.expect("accept b");

        let outcome = session_a
            .send_manage_request(json_command("core:version"), scope(), None, None)
            .await
            .expect("send_manage_request");
        match outcome {
            ManageOutcome::Ok(ok) => {
                assert_eq!(
                    ok.extra.get(&"version".to_owned()),
                    Some(&CborValue::Text(env!("CARGO_PKG_VERSION").to_owned())),
                );
            }
            ManageOutcome::Error(error) => panic!("expected ok, got {error:?}"),
        }
    }

    /// A handler that never resolves -- `send_manage_request`'s own
    /// timeout is the only thing that can end the wait, proving the
    /// timeout is real and not merely returned instantly by coincidence.
    struct NeverRespondsHandler;

    #[async_trait::async_trait]
    impl ManageRequestHandler for NeverRespondsHandler {
        async fn handle(&self, _request: IncomingManageRequest) -> ManageOutcome {
            std::future::pending::<()>().await;
            unreachable!("pending() never resolves")
        }
    }

    #[tokio::test]
    async fn send_manage_request_times_out_when_no_response_arrives() {
        let (a, b) = tcp_pair().await;
        let registry = HandlerRegistry::new()
            .register("example.com/silence:ping", Arc::new(NeverRespondsHandler));
        let (session_a, _events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");
        let (_session_b, _events_b) = Session::accept(b, [], registry).await.expect("accept b");

        let outcome = session_a
            .send_manage_request(
                json_command("example.com/silence:ping"),
                scope(),
                None,
                Some(Duration::from_millis(50)),
            )
            .await
            .expect("send_manage_request");
        match outcome {
            ManageOutcome::Error(error) => assert_eq!(error.code, "timeout"),
            ManageOutcome::Ok(_) => panic!("expected a timeout error"),
        }
    }

    #[tokio::test]
    async fn closing_a_session_rejects_a_pending_request_and_emits_disconnected() {
        let (a, b) = tcp_pair().await;
        let registry = HandlerRegistry::new()
            .register("example.com/silence:ping", Arc::new(NeverRespondsHandler));
        let (session_a, mut events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");
        let (session_b, _events_b) = Session::accept(b, [], registry).await.expect("accept b");

        let pending = tokio::spawn({
            let session_a = std::sync::Arc::new(session_a);
            let session_a_for_request = std::sync::Arc::clone(&session_a);
            async move {
                let outcome = session_a_for_request
                    .send_manage_request(
                        json_command("example.com/silence:ping"),
                        scope(),
                        None,
                        None,
                    )
                    .await;
                (outcome, session_a)
            }
        });

        // Give the request time to actually be in flight before closing.
        tokio::time::sleep(Duration::from_millis(50)).await;
        session_b.close().await.expect("close b");

        let (result, session_a) = pending.await.expect("join");
        assert!(
            result.is_err(),
            "expected the disconnect to reject the pending request"
        );
        session_a.close().await.expect("close a");

        let mut saw_disconnected = false;
        while let Ok(event) = events_a.try_recv() {
            if matches!(event, SessionEvent::Disconnected { .. }) {
                saw_disconnected = true;
            }
        }
        assert!(
            saw_disconnected,
            "expected a Disconnected event on session a"
        );
    }

    #[tokio::test]
    async fn send_data_frame_delivers_the_frame_directly() {
        let (a, mut b) = tcp_pair().await;
        let (session_a, _events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");

        // b is not wrapped as a Session here -- reading its raw frame stream directly proves send_data_frame puts the frame on the wire unmodified, with no manage-request/response envelope.
        let mut raw = b.receive().expect("receive");
        // Consume b's own inbound handshake frame (sent by session_a's accept) before asserting on the data frame.
        let _ = next_frame(&mut raw).await;

        let peer = DeviceId::from_bytes([7u8; 32]);
        session_a
            .send_data_frame(DataFrame::Have(DataHaveFrame { peer, head_seq: 42 }))
            .await
            .expect("send_data_frame");

        match next_frame(&mut raw).await {
            Some(Frame::DataHave(frame)) => {
                assert_eq!(frame.peer, peer);
                assert_eq!(frame.head_seq, 42);
            }
            other => panic!("expected data-have, got {other:?}"),
        }

        session_a.close().await.expect("close a");
    }

    #[tokio::test]
    async fn direct_data_bulk_revocation_and_coordinator_frames_emit_events() {
        let (a, b) = tcp_pair().await;
        let (session_a, _events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");
        let (session_b, mut events_b) = Session::accept(b, [], HandlerRegistry::new())
            .await
            .expect("accept b");

        let peer = DeviceId::from_bytes([5u8; 32]);
        session_a
            .send_data_frame(DataFrame::Have(DataHaveFrame { peer, head_seq: 7 }))
            .await
            .expect("send data");
        session_a
            .send_bulk_frame(BulkFrame::Ack(BulkAckFrame {
                transfer_id: vec![0xaa; 16],
                ack_seq: 2,
                window: 1024,
            }))
            .await
            .expect("send bulk");
        session_a
            .send_revocation_announce(vec![])
            .await
            .expect("send revocation");
        session_a
            .send_coordinator_claim(CoordinatorFrame {
                term: 3,
                coordinator: peer,
                capacity_hint: None,
            })
            .await
            .expect("send coordinator");

        let mut saw_data = false;
        let mut saw_bulk = false;
        let mut saw_revocation = false;
        let mut saw_coordinator = false;
        while !(saw_data && saw_bulk && saw_revocation && saw_coordinator) {
            match tokio::time::timeout(Duration::from_secs(2), events_b.recv())
                .await
                .expect("event timeout")
                .expect("event")
            {
                SessionEvent::Data {
                    frame: DataFrame::Have(h),
                } if h.head_seq == 7 => saw_data = true,
                SessionEvent::Bulk {
                    from: None,
                    frame: BulkFrame::Ack(ack),
                    ..
                } if ack.ack_seq == 2 => saw_bulk = true,
                SessionEvent::RevocationAnnounced { entries } if entries.is_empty() => {
                    saw_revocation = true;
                }
                SessionEvent::CoordinatorClaimed { frame } if frame.term == 3 => {
                    saw_coordinator = true;
                }
                _ => {}
            }
        }
        session_a.close().await.expect("close a");
        session_b.close().await.expect("close b");
    }

    #[tokio::test]
    async fn built_in_path_trace_and_overload_limit_work() {
        let (a, b) = tcp_pair().await;
        let registry =
            HandlerRegistry::new().register("example.com/slow:op", Arc::new(NeverRespondsHandler));
        let (session_a, _events_a) = Session::accept(a, [], HandlerRegistry::new())
            .await
            .expect("accept a");
        let (session_b, _events_b) = Session::accept_with(
            b,
            [],
            registry,
            SessionOptions::new().max_concurrent_requests(1),
        )
        .await
        .expect("accept b");

        // Built-in path.trace answers without needing any registry entry.
        let trace = wire_mesh_kernel::domain::path_trace::trace_path(
            wire_mesh_kernel::domain::path_trace::TracePath {
                sender: &session_a,
                clock: &wire_mesh_kernel::adapters::SystemClock,
                scope: None,
                token: None,
                timeout: Some(Duration::from_secs(2)),
                relayed: false,
                local_hub_address: None,
            },
        )
        .await
        .expect("trace");
        assert!(!trace.remote.expect("remote").relayed);

        // Hold the 1 concurrency slot open, then confirm the second request gets "overloaded".
        let a_arc = Arc::new(session_a);
        let holder = tokio::spawn({
            let a_arc = Arc::clone(&a_arc);
            async move {
                a_arc
                    .send_manage_request(
                        json_command("example.com/slow:op"),
                        scope(),
                        None,
                        Some(Duration::from_millis(300)),
                    )
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let overloaded = a_arc
            .send_manage_request(json_command("example.com/slow:op"), scope(), None, None)
            .await
            .expect("overloaded response");
        match overloaded {
            ManageOutcome::Error(err) => assert_eq!(err.code, "overloaded"),
            ManageOutcome::Ok(_) => panic!("expected overloaded error"),
        }
        let _ = holder.await;
        a_arc.close().await.expect("close a");
        session_b.close().await.expect("close b");
    }

    #[tokio::test]
    async fn dial_with_reconnect_retries_until_listener_starts() {
        let transport = TcpTransport::new();
        let probe = transport
            .listen("127.0.0.1:0", Arc::new(|_| {}))
            .await
            .expect("probe");
        let addr = probe.address();
        let stopped = probe.stopped();
        drop(probe);
        // Until its task has let go of the socket, a dial could still reach this listener and never the next one.
        stopped.await;

        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let (accepted_tx, mut accepted_rx) = tokio_mpsc::unbounded_channel::<Box<dyn Connection>>();

        let delayed_listen = tokio::spawn({
            let addr = addr.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let t = TcpTransport::new();
                t.listen(
                    &addr,
                    Arc::new(move |c| {
                        let _ = accepted_tx.send(c);
                    }),
                )
                .await
                .expect("delayed listen")
            }
        });

        let policy = ReconnectPolicy {
            initial_delay: Duration::from_millis(20),
            max_delay: Duration::from_millis(50),
            max_attempts: Some(10),
        };
        let (session, _events) = dial_with_reconnect(
            &transport,
            &addr,
            vec!["core/management".to_owned()],
            HandlerRegistry::new,
            SessionOptions::new,
            &policy,
            stop_rx,
        )
        .await
        .expect("reconnected");
        let _guard = delayed_listen.await.expect("guard");
        let _server_conn = accepted_rx.recv().await.expect("accepted");
        session.close().await.expect("close");
    }

    /// A connection whose peer takes nothing.
    struct Stuck(Arc<AtomicBool>);

    #[async_trait::async_trait]
    impl Connection for Stuck {
        async fn send(&self, _frame: Frame) -> Result<(), CoreError> {
            std::future::pending().await
        }

        fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
            Err(CoreError::Transport("nothing comes".to_owned()))
        }

        async fn close(&mut self) -> Result<(), CoreError> {
            self.0.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_close_does_not_wait_for_a_send_that_never_ends() {
        let ping = || Frame::Ping(wire_mesh_kernel::wire::transport::PingFrame);
        let closed = Arc::new(AtomicBool::new(false));
        let shared: SharedConnection = Arc::new(Shared::new(Box::new(Stuck(Arc::clone(&closed)))));
        let sender = Arc::clone(&shared);
        let sending = tokio::spawn(async move { send_frame(&sender, ping()).await });
        tokio::task::yield_now().await;
        assert!(!sending.is_finished());
        tokio::time::timeout(Duration::from_secs(1), shared.close())
            .await
            .expect("in time")
            .expect("close");
        assert!(closed.load(Ordering::SeqCst));
        assert!(sending.await.expect("the task").is_err());
        assert!(send_frame(&shared, ping()).await.is_err());
    }
}

#[cfg(test)]
#[path = "session_direct_tests.rs"]
mod direct_tests;
#[cfg(test)]
#[path = "session_relay_tests.rs"]
mod relay_tests;

#[cfg(test)]
#[path = "session_gossip_tests.rs"]
mod gossip_tests;
