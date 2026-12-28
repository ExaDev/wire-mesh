#![forbid(unsafe_code)]
//! `wire-mesh-tokio` — Async Tokio Adapter Over Sans-I/O `wire-mesh-kernel`
//!
//! Provides:
//! - 3-lane HoL-isolated TCP framing per peer (`Lane 0: P0UrgentControl`, `Lane 1: P1/P2`, `Lane 2: P3–P5`)
//! - Mutual TLS on every lane: a peer is the host id its certificate's key hashes to, and may act only on its own streams
//! - A signed capability token, issued by a host this one trusts, for every stream a peer opens
//! - Limits on what a peer can make this host hold and how long it can make it wait
//! - Wire-level 1-RTT `0x0A STREAM_RESUME` reconnection after simulated NAT drops
//! - Physical-underlay-only `PSK_*` transport guard refusing `"wg-*"` interfaces
//! - UDP hole-punch candidate exchange & loopback echo probing
//! - Circuits through a relay, on which two peers run the same TLS connection as over TCP
//! - Implementation of `fabric_traits::MeshTransport`

pub mod adapters;
mod circuit;
pub mod cluster_rpc;
mod connection;
#[cfg(feature = "direct-links")]
mod direct_links;
pub mod domain;
mod events;
mod lane;
#[cfg(test)]
mod limit_tests;
mod patience;
pub mod psk_oob;
mod record_log;
pub mod stream_token;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use crate::adapters::listener::{accept_until_fatal, ListenerStatus};
use crate::adapters::{AuthenticatedAcceptor, PeerAead, TlsIdentity, TlsTransport};
use async_trait::async_trait;
use circuit::Circuits;
use connection::{suite_of, Outbox, Shared};
use events::Events;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{
    FabricError, FabricResult, MeshTransport, QosClass, StreamHandle, TransportEvent,
};
use lane::{Lane, Reading};
use patience::{read_body, write_frame, Limits, Probation, STRANGER_FRAME_LEN};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use wire_mesh_domains::DomainMux;
use wire_mesh_kernel::adapters::SystemClock;
use wire_mesh_kernel::cose::{CapabilityVerifier, CoseSign1, PublicKey, VerificationParams};
use wire_mesh_kernel::frame::{
    BinaryFrameHeader, FramePayload, GossipSubFrame, Greeting, Opcode, FRAME_HEADER_LEN,
};
use wire_mesh_kernel::ports::Stopped;
use wire_mesh_kernel::ports::{Clock, CoreError};
use wire_mesh_kernel::state::{
    compute_resume_mac, KernelAction, KernelEvent, MeshKernel, RELAY_AUDIENCE,
};
use wire_mesh_kernel::wire::identity::DeviceId;

/// How far ahead of this host's clock a token's start may be, since the two hosts' clocks differ.
const MAX_CLOCK_SKEW_MS: u64 = 30_000;

/// The code of the `CLOSE` that tells a peer its frame was refused.
const CLOSE_REFUSED: u16 = 1;

/// The exporter label of the key that authenticates resuming a stream. Only the two ends of the connection it was opened on can derive it.
const RESUME_KEY_LABEL: &[u8] = b"EXPORTER-wire-mesh-stream-resume";

/// The most connections kept from one peer. It needs one for each lane, and those it has replaced may not have been seen to end.
const MAX_CONNECTIONS_PER_PEER: usize = 16;

/// The longest encoded `PSK_*` message, with room to spare over the largest the driver writes.
const MAX_PSK_MESSAGE_LEN: usize = 256;

/// The most `PSK_*` messages kept from one peer until the driver reads them. The oldest makes way, since a later one supersedes it.
const MAX_PSK_MESSAGES_PER_PEER: usize = 16;

/// How many leading bytes of a stream id are its opener's host id, so no peer can take an id another would use.
const STREAM_ID_OPENER_LEN: usize = 8;

/// Map `QosClass` onto 3 HoL-isolated TCP transport lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrafficLane {
    /// P0 urgent control (`Hello`, `Ping/Pong`, `Close`, OOB `PSK_*` metadata).
    Lane0Control = 0,
    /// P1 interactive RPC & P2 foreground streams.
    Lane1Interactive = 1,
    /// P3 replication, P4 telemetry batch, P5 scrub.
    Lane2Bulk = 2,
}

impl TrafficLane {
    pub fn from_qos(qos: QosClass) -> Self {
        match qos {
            QosClass::P0UrgentControl => Self::Lane0Control,
            QosClass::P1InteractiveRpc | QosClass::P2ForegroundStream => Self::Lane1Interactive,
            QosClass::P3Replication | QosClass::P4TelemetryBatch | QosClass::P5BackgroundScrub => {
                Self::Lane2Bulk
            }
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Lane0Control,
            1 | 2 => Self::Lane1Interactive,
            _ => Self::Lane2Bulk,
        }
    }
}

fn qos_to_u8(qos: QosClass) -> u8 {
    match qos {
        QosClass::P0UrgentControl => 0,
        QosClass::P1InteractiveRpc => 1,
        QosClass::P2ForegroundStream => 2,
        QosClass::P3Replication => 3,
        QosClass::P4TelemetryBatch => 4,
        QosClass::P5BackgroundScrub => 5,
    }
}

/// Write a single fixed-binary `wire-mesh-kernel` frame over any async stream. Fails when the far end takes no byte of it for 30 seconds.
pub async fn write_kernel_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    frame: &FramePayload,
) -> FabricResult<()> {
    let encoded = frame
        .encode_frame()
        .map_err(|e| FabricError::InvalidState(format!("frame encode: {e}")))?;
    write_frame(stream, &encoded).await
}

/// Read one complete fixed-binary `wire-mesh-kernel` frame from an async stream. Waits as long as it takes for one to start, and fails when no byte of its body comes for 30 seconds.
pub async fn read_kernel_frame<S: AsyncRead + Unpin>(stream: &mut S) -> FabricResult<FramePayload> {
    read_kernel_frame_if(stream, |_| Ok(())).await
}

/// [`read_kernel_frame`], taking the body only once `admit` has allowed the header.
async fn read_kernel_frame_if<S: AsyncRead + Unpin>(
    stream: &mut S,
    admit: impl FnOnce(&BinaryFrameHeader) -> FabricResult<()>,
) -> FabricResult<FramePayload> {
    let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
    stream
        .read_exact(&mut hdr_buf)
        .await
        .map_err(|e| FabricError::Transport(format!("tcp header read: {e}")))?;
    let hdr = BinaryFrameHeader::from_bytes(&hdr_buf)
        .map_err(|e| FabricError::InvalidState(format!("header decode: {e}")))?;
    admit(&hdr)?;
    let mut full = hdr_buf.to_vec();
    read_body(stream, &mut full, hdr.body_len as usize).await?;
    let (frame, consumed) = FramePayload::decode_frame(&full)
        .map_err(|e| FabricError::InvalidState(format!("body decode: {e}")))?;
    if consumed != full.len() {
        return Err(FabricError::InvalidState(
            "trailing frame bytes on tcp read".into(),
        ));
    }
    Ok(frame)
}

#[derive(Debug, Clone)]
struct StreamMeta {
    peer_id: HostId,
    domain_id: String,
    qos_class: QosClass,
    next_seq: u64,
}

type Streams = Arc<StdMutex<BTreeMap<[u8; 16], StreamMeta>>>;

/// Where what arrives on a dialled lane goes.
#[derive(Debug)]
struct Inbox {
    kernel: Arc<StdMutex<MeshKernel>>,
    streams: Streams,
    events: Arc<Events>,
    circuits: Arc<Circuits>,
}

impl Inbox {
    /// Acts on a frame from `peer` about a stream, waiting for room for its data. Fails when the stream is not `peer`'s.
    async fn take(&self, peer: HostId, frame: FramePayload) -> FabricResult<()> {
        let actions = lock_kernel(&self.kernel)?.handle_event(KernelEvent::FrameReceived {
            from_peer: peer.0,
            frame,
        });
        for action in actions {
            match action {
                KernelAction::DeliverStreamData {
                    stream_id,
                    seq,
                    payload,
                } => self.events.data(stream_id, seq, payload).await,
                KernelAction::StreamClosed { stream_id, .. } => {
                    lock_streams(&self.streams)?.remove(&stream_id);
                }
                KernelAction::StreamRejected { reason, .. } => {
                    return Err(FabricError::Denied(reason));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn lock_kernel(
    kernel: &StdMutex<MeshKernel>,
) -> FabricResult<std::sync::MutexGuard<'_, MeshKernel>> {
    kernel
        .lock()
        .map_err(|_| FabricError::InvalidState("kernel mutex poisoned".into()))
}

fn lock_streams(
    streams: &StdMutex<BTreeMap<[u8; 16], StreamMeta>>,
) -> FabricResult<std::sync::MutexGuard<'_, BTreeMap<[u8; 16], StreamMeta>>> {
    streams
        .lock()
        .map_err(|_| FabricError::InvalidState("streams mutex poisoned".into()))
}

/// One lane's connection, if it has one. It is locked for as long as a dial takes, so that callers share the connection it makes.
type LaneSlot = Arc<AsyncMutex<Option<Arc<Lane>>>>;

#[derive(Debug)]
struct PeerLanes {
    addr: SocketAddr,
    lanes: [LaneSlot; 3],
}

impl PeerLanes {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            lanes: Default::default(),
        }
    }

    fn slot(&self, lane: TrafficLane) -> LaneSlot {
        Arc::clone(&self.lanes[lane as usize])
    }
}

/// Whose capability tokens open a stream here. It starts empty, and an empty one admits nobody.
#[derive(Debug, Default)]
struct StreamAdmission {
    issuers: BTreeMap<[u8; 32], PublicKey>,
    revoked: BTreeSet<[u8; 16]>,
    verifier: CapabilityVerifier,
}

fn core_error(error: CoreError) -> FabricError {
    FabricError::Transport(error.to_string())
}

/// A connection being served.
#[derive(Debug)]
struct Served {
    /// Notified when the connection is to end.
    ended: Notify,
    outbox: Outbox,
    /// The peer sent a `RELAY` frame on it, which no probe does.
    relays: AtomicBool,
}

/// What was seen of the peer on a connection that was served.
#[derive(Debug, Default)]
struct Seen {
    /// This host [knew](TokioMeshTransport::knows) it at some point.
    known: bool,
    /// It sent more than its `HELLO` and `PING`s, which is all that a probe of an address sends.
    busy: bool,
}

/// How a peer being served is reached.
enum Way<'a> {
    Direct(&'a Arc<Served>),
    /// Through a relay. Callers here use the connection too, and the [`Reading`] is told what they wait for.
    Circuit(&'a Reading),
}

/// The connections being served from each peer, oldest first.
type Connections = BTreeMap<HostId, VecDeque<Arc<Served>>>;

/// The one of a peer's connections that its circuits run on: the oldest it sent a `RELAY` frame on, or the oldest of all when it has sent none.
fn for_circuits(from_peer: &VecDeque<Arc<Served>>) -> Option<&Arc<Served>> {
    from_peer
        .iter()
        .find(|connection| connection.relays.load(Ordering::Relaxed))
        .or_else(|| from_peer.front())
}

type OobPskQueue = Arc<StdMutex<VecDeque<(HostId, Vec<u8>)>>>;

/// Async Tokio transport wrapper around `MeshKernel` and `DomainMux`.
#[derive(Debug, Clone)]
pub struct TokioMeshTransport {
    local_host_id: HostId,
    local_region: String,
    tls: TlsTransport,
    /// What `tls` offers in a handshake, which `HELLO` lists.
    aeads: Vec<PeerAead>,
    admission: Arc<StdMutex<StreamAdmission>>,
    kernel: Arc<StdMutex<MeshKernel>>,
    domains: Arc<StdMutex<DomainMux>>,
    peers: Arc<StdMutex<BTreeMap<HostId, PeerLanes>>>,
    connections: Arc<StdMutex<Connections>>,
    streams: Streams,
    events: Arc<Events>,
    circuits: Arc<Circuits>,
    inbound_psk_oob: OobPskQueue,
    udp_socket: Arc<AsyncMutex<Option<Arc<UdpSocket>>>>,
    notify: Arc<Notify>,
    listening: ListenerStatus,
    limits: Limits,
}

impl TokioMeshTransport {
    /// Construct a new transport driving a sans-I/O `MeshKernel` + `DomainMux`. This host's id is the device-id of `identity`, which it proves to every peer. No peer can open a stream here until [`Self::trust_issuer`] names whose tokens to accept, nor advertise itself, offer to relay or stand for election until [`Self::trust_peer`] names it. Fails when `identity` holds no readable certificate.
    pub fn new(
        identity: TlsIdentity,
        local_region: impl Into<String>,
        allowed_relay_regions: impl IntoIterator<Item = String>,
    ) -> FabricResult<Self> {
        let local_host_id = HostId(identity.device_id().map_err(core_error)?.0);
        let region_s = local_region.into();
        let kernel = MeshKernel::new(local_host_id.0, 1024, allowed_relay_regions);
        Ok(Self {
            local_host_id,
            local_region: region_s,
            tls: TlsTransport::new(identity),
            aeads: PeerAead::ALL.to_vec(),
            admission: Arc::default(),
            kernel: Arc::new(StdMutex::new(kernel)),
            domains: Arc::new(StdMutex::new(DomainMux::with_standard_domains())),
            peers: Arc::default(),
            connections: Arc::default(),
            streams: Arc::new(StdMutex::new(BTreeMap::new())),
            events: Arc::default(),
            circuits: Arc::default(),
            inbound_psk_oob: Arc::new(StdMutex::new(VecDeque::new())),
            udp_socket: Arc::new(AsyncMutex::new(None)),
            notify: Arc::new(Notify::new()),
            listening: ListenerStatus::default(),
            limits: Limits::default(),
        })
    }

    /// Runs streams only on `aeads`. A peer with none of them in common cannot connect.
    #[must_use]
    pub fn with_aeads(mut self, aeads: &[PeerAead]) -> Self {
        self.tls = self.tls.with_aeads(aeads);
        self.aeads = aeads.to_vec();
        self
    }

    /// Lets `peer` change what this host shares with others: advertise itself, offer to relay and stand for election. Such frames from any other peer are ignored.
    pub fn trust_peer(&self, peer: HostId) -> FabricResult<()> {
        self.kernel()?.trust_peer(peer.0);
        Ok(())
    }

    /// Accepts capability tokens `issuer` signs with `key` for opening streams here.
    pub fn trust_issuer(&self, issuer: HostId, key: impl Into<PublicKey>) -> FabricResult<()> {
        self.admission()?.issuers.insert(issuer.0, key.into());
        Ok(())
    }

    /// Refuses the capability token `token_id` from now on. A stream it already opened stays open.
    pub fn revoke_token(&self, token_id: [u8; 16]) -> FabricResult<()> {
        self.admission()?.revoked.insert(token_id);
        Ok(())
    }

    fn admission(&self) -> FabricResult<std::sync::MutexGuard<'_, StreamAdmission>> {
        self.admission
            .lock()
            .map_err(|_| FabricError::InvalidState("admission mutex poisoned".into()))
    }

    fn kernel(&self) -> FabricResult<std::sync::MutexGuard<'_, MeshKernel>> {
        lock_kernel(&self.kernel)
    }

    fn peers(&self) -> std::sync::MutexGuard<'_, BTreeMap<HostId, PeerLanes>> {
        // No code panics while it holds this.
        self.peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether this host has a reason to keep a connection from `peer`: it was told of the peer or asked for a circuit to it, or has a stream with it or a circuit for it.
    fn knows(&self, peer: HostId) -> bool {
        self.peers().contains_key(&peer)
            || self.circuits.seeks(peer)
            || self.kernel().is_ok_and(|k| {
                k.is_trusted(&peer.0)
                    || k.has_stream_with(&peer.0)
                    || k.relay_hub.has_circuit(&peer.0)
            })
    }

    fn connections(&self) -> std::sync::MutexGuard<'_, Connections> {
        // No code panics while it holds this.
        self.connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Counts a connection from `peer`, which `outbox` writes to, ending its oldest if it now has too many.
    fn connection_started(&self, peer: HostId, outbox: Outbox) -> FabricResult<Arc<Served>> {
        let started = Arc::new(Served {
            ended: Notify::new(),
            outbox,
            relays: AtomicBool::new(false),
        });
        let mut connections = self.connections();
        let from_peer = connections.entry(peer).or_default();
        let before = for_circuits(from_peer).cloned();
        from_peer.push_back(Arc::clone(&started));
        if from_peer.len() > MAX_CONNECTIONS_PER_PEER {
            if let Some(oldest) = from_peer.pop_front() {
                oldest.ended.notify_one();
            }
        }
        self.circuits_moved(peer, before.as_ref(), for_circuits(from_peer))?;
        Ok(started)
    }

    /// Notes that `peer` sent a `RELAY` frame on `connection`.
    fn relays_on(&self, peer: HostId, connection: &Arc<Served>) -> FabricResult<()> {
        let connections = self.connections();
        let Some(from_peer) = connections.get(&peer) else {
            return Ok(());
        };
        let before = for_circuits(from_peer);
        connection.relays.store(true, Ordering::Relaxed);
        self.circuits_moved(peer, before, for_circuits(from_peer))
    }

    fn connection_ended(&self, peer: HostId, connection: &Arc<Served>) -> FabricResult<()> {
        let mut connections = self.connections();
        let Some(from_peer) = connections.get_mut(&peer) else {
            return Ok(());
        };
        let before = for_circuits(from_peer).cloned();
        from_peer.retain(|open| !Arc::ptr_eq(open, connection));
        self.circuits_moved(peer, before.as_ref(), for_circuits(from_peer))?;
        if from_peer.is_empty() {
            connections.remove(&peer);
        }
        Ok(())
    }

    /// Tells the relay when the connection that `peer`'s circuits run on is another one. Data already on the old one may be lost, so its circuits end with it. The caller holds the lock on the connections, so the relay hears of changes in the order they happen.
    fn circuits_moved(
        &self,
        peer: HostId,
        before: Option<&Arc<Served>>,
        now: Option<&Arc<Served>>,
    ) -> FabricResult<()> {
        if before.map(Arc::as_ptr) == now.map(Arc::as_ptr) {
            return Ok(());
        }
        let mut kernel = self.kernel()?;
        if before.is_some() {
            kernel.handle_event(KernelEvent::PeerDisconnected { peer: peer.0 });
        }
        if now.is_some() {
            kernel.handle_event(KernelEvent::PeerConnected { peer: peer.0 });
        }
        Ok(())
    }

    /// Leaves `frame` for the connection that `peer`'s circuits run on. A peer that has gone gets none: its circuits went with it.
    async fn pass_on(&self, peer: HostId, frame: FramePayload) {
        let connection = self
            .connections()
            .get(&peer)
            .and_then(|from_peer| for_circuits(from_peer).cloned());
        if let Some(connection) = connection {
            let _ = connection.outbox.send(frame).await;
        }
    }

    pub fn local_host_id(&self) -> HostId {
        self.local_host_id
    }

    /// Bind and spawn an async 3-lane TCP accept loop backed by `MeshKernel`.
    pub async fn bind_and_serve(&self, bind_addr: SocketAddr) -> FabricResult<SocketAddr> {
        let acceptor = self.tls.authenticated_acceptor().map_err(core_error)?;
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("tcp bind: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("local_addr: {e}")))?;
        let me = self.clone();
        self.listening.spawn(async move {
            accept_until_fatal(
                "kernel tcp",
                || listener.accept(),
                move |(socket, _)| {
                    let handler = me.clone();
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = handler.serve_inbound_connection(acceptor, socket).await;
                    });
                },
            )
            .await
        });
        Ok(local_addr)
    }

    /// Resolves with the reason once any listener [`Self::bind_and_serve`] started has stopped, and never while all are accepting.
    pub fn stopped(&self) -> Stopped {
        self.listening.stopped()
    }

    /// Serves one connection until it ends or its peer sends a frame it may not. Everything on it is attributed to the peer the handshake authenticated.
    async fn serve_inbound_connection(
        &self,
        acceptor: AuthenticatedAcceptor,
        socket: TcpStream,
    ) -> FabricResult<()> {
        let _ = socket.set_nodelay(true);
        let stream = acceptor.accept(socket).await.map_err(core_error)?;
        let peer_id = HostId(stream.peer_device_id().0);
        let mut stream = Shared::new(stream);
        let (outbox, mut writer) = Outbox::open(stream.clone());
        let connection = self.connection_started(peer_id, outbox.clone())?;
        let mut peer = Seen::default();
        let served = tokio::select! {
            served = self.serve_peer(&mut stream, &outbox, peer_id, &mut peer, Way::Direct(&connection)) => Some(served),
            // The peer stopped taking frames, or has gone.
            _ = &mut writer => Some(Ok(())),
            () = connection.ended.notified() => None,
        };
        self.connection_ended(peer_id, &connection)?;
        let Some(served) = served else {
            writer.abort();
            return Err(FabricError::Denied("too many connections".into()));
        };
        let reason = match &served {
            Ok(()) => {
                writer.abort();
                "tcp peer eof/nat reset".to_owned()
            }
            Err(refusal) => {
                let close = FramePayload::Close {
                    code: CLOSE_REFUSED,
                    reason: refusal.to_string(),
                };
                // The peer may have gone already, and the connection ends either way.
                let _ = outbox.send(close).await;
                drop((outbox, connection));
                let _ = writer.await;
                let _ = stream.shutdown().await;
                refusal.to_string()
            }
        };
        // A probe of an address looks like a connection that waits for circuits, but it ends while the peer still has others.
        let only_probed = !peer.busy && self.connections().contains_key(&peer_id);
        if peer.known && !only_probed {
            self.events.disconnected(peer_id, reason);
        }
        self.notify.notify_waiters();
        served
    }

    /// Handles frames from `from_id` until the connection ends, or until one is refused, which is the error. A peer this host does not [know](Self::knows) is refused large frames, and refused altogether once its time is up. Notes in `peer` what the end of the connection will mean.
    async fn serve_peer(
        &self,
        socket: &mut Shared,
        outbox: &Outbox,
        from_id: HostId,
        peer: &mut Seen,
        way: Way<'_>,
    ) -> FabricResult<()> {
        // The peer needs this before it opens a stream, so it does not wait for the peer's own.
        outbox.send(self.hello()).await?;
        let mut greeted = false;
        let mut probation = Probation::new(self.limits.probation);
        loop {
            // Even a peer this host knows has to greet it in time.
            let is_known = || greeted && self.knows(from_id);
            peer.known |= is_known();
            let reading = read_kernel_frame_if(socket, |header| {
                if !greeted && header.opcode != Opcode::Hello {
                    return Err(FabricError::Denied("HELLO must come first".into()));
                }
                if header.body_len as usize > STRANGER_FRAME_LEN && !is_known() {
                    return Err(FabricError::Denied(
                        "a frame this long needs an open stream".into(),
                    ));
                }
                Ok(())
            });
            let frame = match probation.wait(reading, is_known).await {
                Ok(frame) => frame,
                // The connection failed or ended.
                Err(FabricError::Transport(_)) => return Ok(()),
                Err(refusal) => return Err(refusal),
            };
            greeted = true;
            peer.busy |= !matches!(
                frame,
                FramePayload::Hello { .. } | FramePayload::Ping { .. }
            );
            let mut announced = None;
            if let FramePayload::Hello {
                version,
                cipher_suites,
                capabilities_bits,
                ..
            } = &frame
            {
                let greeting =
                    Greeting::from_peer(*version, cipher_suites.clone(), *capabilities_bits)
                        .map_err(|error| FabricError::Denied(error.to_string()))?;
                socket.check_cipher(&greeting)?;
                announced = Some(greeting);
            }
            if let (Way::Direct(connection), FramePayload::Relay(_)) = (&way, &frame) {
                self.relays_on(from_id, connection)?;
            }
            if let Way::Circuit(callers) = &way {
                match &frame {
                    FramePayload::Pong { nonce, .. } => callers.answered(*nonce),
                    FramePayload::Close { reason, .. } => {
                        callers.end(reason.clone());
                        return Ok(());
                    }
                    _ => {}
                }
            }

            if let FramePayload::Gossip(GossipSubFrame::Advert { signed_advert_cbor }) = &frame {
                if let Some(body) = signed_advert_cbor.strip_prefix(psk_oob::PSK_OOB_WIRE_MAGIC) {
                    self.queue_psk_message(from_id, body)?;
                    self.notify.notify_waiters();
                    continue;
                }
            }

            let open_trace = if let FramePayload::StreamOpen {
                traceparent: Some(tp),
                ..
            } = &frame
            {
                W3cTraceContext::from_traceparent(tp).ok()
            } else {
                None
            };

            let opening = if let FramePayload::StreamOpen {
                stream_id,
                qos_class,
                domain_id,
                cap_cose1_cbor,
                ..
            } = &frame
            {
                self.admit_stream(from_id, stream_id, domain_id, cap_cose1_cbor)?;
                let session_key = socket.export_key(RESUME_KEY_LABEL, stream_id)?;
                Some((*stream_id, *qos_class, domain_id.clone(), session_key))
            } else {
                None
            };

            if let FramePayload::StreamClose { stream_id, .. } = &frame {
                // A peer also closes a stream that was refused here, or that this host had before it restarted. There is nothing left to close.
                if !self.kernel()?.streams.contains_key(stream_id) {
                    continue;
                }
            }

            let mut actions = VecDeque::from({
                let mut k = self.kernel()?;
                let mut actions = Vec::new();
                if let Some((stream_id, qos_class, domain_id, session_key)) = opening {
                    actions = k.handle_event(KernelEvent::RegisterStreamSession {
                        peer: from_id.0,
                        stream_id,
                        opened_by_peer: true,
                        qos_class,
                        domain_id,
                        session_key,
                    });
                    if let Some(KernelAction::StreamRejected { reason, .. }) = actions.first() {
                        return Err(FabricError::Denied(reason.clone()));
                    }
                }
                actions.extend(k.handle_event(KernelEvent::FrameReceived {
                    from_peer: from_id.0,
                    frame,
                }));
                actions
            });

            while let Some(action) = actions.pop_front() {
                match action {
                    KernelAction::SendFrame { to_peer, frame } if to_peer == from_id.0 => {
                        outbox.send(frame).await?;
                    }
                    KernelAction::SendFrame { to_peer, frame } => {
                        self.pass_on(HostId(to_peer), frame).await;
                    }
                    KernelAction::CircuitRequested {
                        target_peer,
                        cap_cose1_cbor,
                        ..
                    } => {
                        // A peer whose token is refused is told nothing, as for any other circuit it may not have.
                        if self
                            .verify_token(from_id, RELAY_AUDIENCE, &cap_cose1_cbor)
                            .is_ok()
                        {
                            actions.extend(self.kernel()?.handle_event(
                                KernelEvent::AdmitCircuit {
                                    from_peer: from_id.0,
                                    target_peer,
                                    fresh_id: rand::random(),
                                },
                            ));
                        }
                    }
                    KernelAction::StreamOpened {
                        stream_id,
                        domain_id,
                        qos_class,
                    } => {
                        let qos = match qos_class {
                            0 => QosClass::P0UrgentControl,
                            1 => QosClass::P1InteractiveRpc,
                            2 => QosClass::P2ForegroundStream,
                            3 => QosClass::P3Replication,
                            4 => QosClass::P4TelemetryBatch,
                            _ => QosClass::P5BackgroundScrub,
                        };
                        self.streams()?.entry(stream_id).or_insert(StreamMeta {
                            peer_id: from_id,
                            domain_id: domain_id.clone(),
                            qos_class: qos,
                            next_seq: 1,
                        });
                        let trace = open_trace.clone().unwrap_or(W3cTraceContext {
                            trace_id: [1u8; 16],
                            span_id: [1u8; 8],
                            trace_flags: 1,
                            tracestate: None,
                            baggage: Vec::new(),
                        });
                        let opened = TransportEvent::StreamOpened {
                            stream: StreamHandle {
                                stream_id,
                                peer_id: from_id,
                                domain_id,
                                qos_class: qos,
                            },
                            trace,
                        };
                        self.events.opened(from_id, opened).await;
                    }
                    KernelAction::StreamClosed { stream_id, .. } => {
                        self.streams()?.remove(&stream_id);
                    }
                    KernelAction::DeliverStreamData {
                        stream_id,
                        seq,
                        payload,
                    } => {
                        let domain_id = self
                            .streams
                            .lock()
                            .ok()
                            .and_then(|s| s.get(&stream_id).map(|m| m.domain_id.clone()));
                        if let (Some(domain_id), Ok(mut d)) = (domain_id, self.domains.lock()) {
                            // The payload goes to the events, so the domain only counts it. One it does not know has no count to keep.
                            let _ = d.record(&domain_id, payload.len());
                        }
                        self.events.data(stream_id, seq, payload).await;
                    }
                    KernelAction::StreamRejected { stream_id, reason } => {
                        return Err(FabricError::Denied(format!(
                            "stream {stream_id:?} rejected: {reason}"
                        )));
                    }
                    KernelAction::SenderRejected { reason, .. } => {
                        return Err(FabricError::Denied(reason));
                    }
                    _ => {}
                }
            }
            // Only now is it known to be the peer's own.
            if let (Way::Circuit(callers), Some(greeting)) = (&way, announced) {
                callers.greeted(greeting);
            }
            self.notify.notify_waiters();
        }
    }

    fn streams(&self) -> FabricResult<std::sync::MutexGuard<'_, BTreeMap<[u8; 16], StreamMeta>>> {
        lock_streams(&self.streams)
    }

    /// Keeps a `PSK_*` message for the driver when it is from a peer this host has registered, and ignores any other.
    fn queue_psk_message(&self, from: HostId, body: &[u8]) -> FabricResult<()> {
        if body.len() > MAX_PSK_MESSAGE_LEN || !self.peers().contains_key(&from) {
            return Ok(());
        }
        let mut queue = self
            .inbound_psk_oob
            .lock()
            .map_err(|_| FabricError::InvalidState("psk queue mutex poisoned".into()))?;
        if queue.iter().filter(|(peer, _)| *peer == from).count() >= MAX_PSK_MESSAGES_PER_PEER {
            if let Some(oldest) = queue.iter().position(|(peer, _)| *peer == from) {
                queue.remove(oldest);
            }
        }
        queue.push_back((from, body.to_vec()));
        Ok(())
    }

    /// Refuses `peer` the stream `stream_id` in `domain_id` unless the id is one it may choose and `cap_token` [is its own](Self::verify_token) for that domain.
    fn admit_stream(
        &self,
        peer: HostId,
        stream_id: &[u8; 16],
        domain_id: &str,
        cap_token: &[u8],
    ) -> FabricResult<()> {
        if stream_id[..STREAM_ID_OPENER_LEN] != peer.0[..STREAM_ID_OPENER_LEN] {
            return Err(FabricError::Denied(
                "a stream id must start with its opener's host id".into(),
            ));
        }
        self.verify_token(peer, domain_id, cap_token)
    }

    /// Refuses `cap_token` unless a trusted issuer signed it for `peer` with `audience` as its audience, and it is valid now, not revoked, allowed in this host's region and not used before.
    fn verify_token(&self, peer: HostId, audience: &str, cap_token: &[u8]) -> FabricResult<()> {
        let envelope: CoseSign1 = minicbor::decode(cap_token)
            .map_err(|e| FabricError::Denied(format!("capability token: {e}")))?;
        let mut admission = self.admission()?;
        let StreamAdmission {
            issuers,
            revoked,
            verifier,
        } = &mut *admission;
        verifier
            .verify_chain(
                &[&envelope],
                &VerificationParams {
                    now_ms: SystemClock.now_unix_ms(),
                    max_clock_skew_ms: MAX_CLOCK_SKEW_MS,
                    expected_audience: audience,
                    presenter_id: peer.0,
                    target_region: Some(&self.local_region),
                    trusted_keys: issuers,
                    revoked_ids: revoked,
                    external_aad: b"",
                },
            )
            .map_err(|refused| FabricError::Denied(refused.to_string()))?;
        Ok(())
    }

    /// Connect or register a peer socket address for lazy 3-lane establishment. A lane opens only to a host that proves it is `peer_id`.
    pub async fn register_peer_addr(&self, peer_id: HostId, addr: SocketAddr) {
        self.peers().insert(peer_id, PeerLanes::new(addr));
    }

    /// The connection to `peer_id` for `lane`. While a relay carries one, that is the connection for every lane, since a peer asks for a circuit when there is no direct path.
    async fn get_or_connect_lane(
        &self,
        peer_id: HostId,
        lane: TrafficLane,
    ) -> FabricResult<Arc<Lane>> {
        match self.circuits.lane_to(peer_id) {
            Some(relayed) => Ok(relayed),
            None => self.direct_lane(peer_id, lane).await,
        }
    }

    /// The connection to `peer_id`'s own address for `lane`, dialled now if there is none or the last one has ended. Only callers wanting the same lane wait for the dial.
    async fn direct_lane(&self, peer_id: HostId, lane: TrafficLane) -> FabricResult<Arc<Lane>> {
        let (addr, slot) = self
            .peers()
            .get(&peer_id)
            .map(|peer| (peer.addr, peer.slot(lane)))
            .ok_or_else(|| {
                FabricError::NotFound(format!("unknown peer address for {peer_id:?}"))
            })?;
        tokio::time::timeout(self.limits.dial, self.fill(&slot, peer_id, addr))
            .await
            .map_err(|_| FabricError::Transport(format!("no answer from {addr} in time")))?
    }

    /// The first frame this host sends on every connection.
    fn hello(&self) -> FramePayload {
        let accepted = self.aeads.iter().copied().map(suite_of).collect();
        FramePayload::hello(self.local_host_id.0, self.local_region.clone(), accepted)
    }

    /// The connection in `slot`, dialling `addr` if it holds none that is open.
    async fn fill(
        &self,
        slot: &AsyncMutex<Option<Arc<Lane>>>,
        peer_id: HostId,
        addr: SocketAddr,
    ) -> FabricResult<Arc<Lane>> {
        let mut slot = slot.lock().await;
        if let Some(existing) = slot.as_ref().filter(|open| !open.has_ended()) {
            return Ok(Arc::clone(existing));
        }

        let lane = Arc::new(self.dial(peer_id, addr).await?);
        *slot = Some(Arc::clone(&lane));
        Ok(lane)
    }

    /// Opens a connection of its own to `addr`, where `peer_id` must prove itself, and greets it.
    async fn dial(&self, peer_id: HostId, addr: SocketAddr) -> FabricResult<Lane> {
        let mut connection = self
            .tls
            .connect_authenticated(addr, DeviceId(peer_id.0))
            .await
            .map_err(core_error)?;
        write_kernel_frame(&mut connection, &self.hello()).await?;
        let inbox = Inbox {
            kernel: Arc::clone(&self.kernel),
            streams: Arc::clone(&self.streams),
            events: Arc::clone(&self.events),
            circuits: Arc::clone(&self.circuits),
        };
        Ok(Lane::new(connection, peer_id, inbox, self.limits.silence))
    }

    /// Drop the cached TCP lane socket to simulate an abrupt NAT timeout / connection reset
    /// so subsequent `resume_stream` opens a new TCP socket and executes 1-RTT `STREAM_RESUME`.
    pub async fn simulate_nat_drop_lane(&self, peer_id: HostId, lane: TrafficLane) {
        let slot = self.peers().get(&peer_id).map(|peer| peer.slot(lane));
        if let Some(slot) = slot {
            *slot.lock().await = None;
        }
    }

    /// Forgets a stream here without telling its peer.
    fn forget_stream(&self, stream_id: [u8; 16]) -> FabricResult<()> {
        self.kernel()?
            .handle_event(KernelEvent::CloseStream { stream_id });
        self.streams()?.remove(&stream_id);
        Ok(())
    }

    /// Closes a stream at both ends, which frees its place among those open with its peer. It is closed here even when this fails because the peer could not be told.
    pub async fn close_stream(&self, stream_id: [u8; 16]) -> FabricResult<()> {
        let meta = self
            .streams()?
            .get(&stream_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound("stream_id not open".into()))?;
        self.forget_stream(stream_id)?;
        self.get_or_connect_lane(meta.peer_id, TrafficLane::from_qos(meta.qos_class))
            .await?
            .write(&FramePayload::StreamClose { stream_id, code: 0 })
            .await
    }

    /// Queue & transmit a `StreamData` frame while retaining it in `MeshKernel` unacked buffer
    /// for 1-RTT `STREAM_RESUME` replay on NAT drop. A frame that is not transmitted is kept until the peer
    /// has it, so this fails once a stream's buffer is full of those; transmitted ones make way for newer ones.
    pub async fn send_stream_data(
        &self,
        stream_id: [u8; 16],
        payload: Vec<u8>,
        transmit_over_wire: bool,
    ) -> FabricResult<u64> {
        let (peer_id, qos, seq) = {
            let mut streams = self.streams()?;
            let meta = streams
                .get_mut(&stream_id)
                .ok_or_else(|| FabricError::NotFound("stream_id not open".into()))?;
            let seq = meta.next_seq;
            self.keep_outbound(stream_id, seq, payload.clone(), transmit_over_wire)?;
            meta.next_seq = seq.saturating_add(1);
            (meta.peer_id, meta.qos_class, seq)
        };

        if transmit_over_wire {
            let lane = TrafficLane::from_qos(qos);
            let sock = self.get_or_connect_lane(peer_id, lane).await?;
            let frame = FramePayload::StreamData {
                stream_id,
                seq,
                digest: Some(*blake3::hash(&payload).as_bytes()),
                payload,
            };
            sock.write(&frame).await?;
        }

        Ok(seq)
    }

    /// Queue unacked data directly in server-side `MeshKernel` so a client reconnect with
    /// `STREAM_RESUME` recovers queued server-originated frames in 1 RTT! Fails when the stream is not open
    /// or its buffer is full.
    pub fn queue_kernel_outbound(
        &self,
        stream_id: [u8; 16],
        seq: u64,
        payload: Vec<u8>,
    ) -> FabricResult<()> {
        self.keep_outbound(stream_id, seq, payload, false)
    }

    fn keep_outbound(
        &self,
        stream_id: [u8; 16],
        seq: u64,
        payload: Vec<u8>,
        sent: bool,
    ) -> FabricResult<()> {
        let refused = self.kernel()?.handle_event(KernelEvent::QueueOutboundData {
            stream_id,
            seq,
            payload,
            sent,
        });
        match refused.into_iter().next() {
            Some(KernelAction::OutboundRefused { reason, .. }) => {
                Err(FabricError::InvalidState(reason))
            }
            _ => Ok(()),
        }
    }

    /// The code [`MeshTransport::resume_stream`] takes for a stream this host has open, acknowledging up to `ack_seq`.
    pub fn resume_mac_for(&self, stream_id: [u8; 16], ack_seq: u64) -> FabricResult<[u8; 32]> {
        let kernel = self.kernel()?;
        let stream = kernel
            .streams
            .get(&stream_id)
            .ok_or_else(|| FabricError::NotFound("stream_id not open".into()))?;
        Ok(compute_resume_mac(&stream.session_key, &stream_id, ack_seq))
    }

    /// Enforce underlay-only `PSK_*` invariant: NEVER send `PSK_*` frames over a `wg-*` tunnel
    /// interface (prevents key rotation deadlocks).
    pub async fn send_oob_psk_on_underlay(
        &self,
        underlay_iface: &str,
        peer: HostId,
        psk_payload: Vec<u8>,
    ) -> FabricResult<()> {
        if underlay_iface.starts_with("wg-") {
            return Err(FabricError::InvalidState(format!(
                "refusing OOB PSK message over WireGuard interface '{underlay_iface}'"
            )));
        }
        self.send_control(peer, Opcode::Gossip as u8, psk_payload)
            .await
    }

    /// Drain inbound OOB `PSK_*` control payloads received on physical underlays.
    pub fn drain_inbound_oob_psk(&self) -> Vec<(HostId, Vec<u8>)> {
        self.inbound_psk_oob
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    /// Register a blind relay node inside `MeshKernel::relay_hub` enforcing `residency_allow`.
    pub fn register_relay_offer(&self, relay_id: HostId, region: String) -> FabricResult<()> {
        let mut k = self.kernel()?;
        if !k.relay_hub.register_offer(relay_id.0, region.clone()) {
            return Err(FabricError::Denied(format!(
                "relay region '{region}' rejected by residency_allow"
            )));
        }
        Ok(())
    }

    /// How many circuits this host is relaying.
    pub fn circuits(&self) -> FabricResult<usize> {
        Ok(self.kernel()?.relay_hub.circuits())
    }

    /// Bind a local UDP hole-punch socket and perform bidirectional loopback probe validation.
    pub async fn bind_udp_punch_socket(&self, bind_addr: SocketAddr) -> FabricResult<SocketAddr> {
        let sock = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("udp bind: {e}")))?;
        let local = sock
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("udp local_addr: {e}")))?;
        let mut guard = self.udp_socket.lock().await;
        *guard = Some(Arc::new(sock));
        Ok(local)
    }

    /// Exchange UDP hole-punch candidate probe packets across local underlay sockets.
    pub async fn probe_udp_candidate(
        &self,
        target_addr: SocketAddr,
        nonce: u64,
    ) -> FabricResult<u64> {
        let sock = {
            let guard = self.udp_socket.lock().await;
            guard
                .as_ref()
                .cloned()
                .ok_or_else(|| FabricError::InvalidState("udp punch socket not bound".into()))?
        };
        let frame = FramePayload::Gossip(GossipSubFrame::PunchCandidate {
            addr_text: target_addr.to_string(),
            observed_addr: None,
            epoch: nonce,
        });
        let raw = frame
            .encode_frame()
            .map_err(|e| FabricError::InvalidState(format!("punch encode: {e}")))?;
        sock.send_to(&raw, target_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("udp punch send: {e}")))?;
        Ok(nonce)
    }

    /// Receive a single UDP hole-punch candidate probe frame.
    pub async fn recv_udp_candidate(&self) -> FabricResult<(SocketAddr, FramePayload)> {
        let sock = {
            let guard = self.udp_socket.lock().await;
            guard
                .as_ref()
                .cloned()
                .ok_or_else(|| FabricError::InvalidState("udp punch socket not bound".into()))?
        };
        let mut buf = [0u8; 2048];
        let (n, src) = sock
            .recv_from(&mut buf)
            .await
            .map_err(|e| FabricError::Transport(format!("udp punch recv: {e}")))?;
        let (frame, _) = FramePayload::decode_frame(&buf[..n])
            .map_err(|e| FabricError::InvalidState(format!("punch decode: {e}")))?;
        Ok((src, frame))
    }

    /// Expose domain stats for verifying opaque `fabric/*` isolation.
    pub fn domain_stats(&self, domain_id: &str) -> Option<wire_mesh_domains::DomainStats> {
        self.domains.lock().ok().and_then(|d| d.stats(domain_id))
    }
}

#[async_trait]
impl MeshTransport for TokioMeshTransport {
    async fn open_stream(
        &self,
        peer: HostId,
        domain_id: &str,
        qos_class: QosClass,
        cap_token: &CoseSign1Envelope,
        trace: W3cTraceContext,
    ) -> FabricResult<StreamHandle> {
        {
            let d = self
                .domains
                .lock()
                .map_err(|_| FabricError::InvalidState("domains mutex poisoned".into()))?;
            if !d.is_registered(domain_id) {
                return Err(FabricError::NotFound(format!(
                    "unregistered domain '{domain_id}'"
                )));
            }
        }

        // Random after the opener's prefix, so a host that restarts does not reuse an id its peers still hold.
        let mut stream_id: [u8; 16] = rand::random();
        stream_id[..STREAM_ID_OPENER_LEN]
            .copy_from_slice(&self.local_host_id.0[..STREAM_ID_OPENER_LEN]);

        let cap_cose1_cbor = minicbor::to_vec(cap_token)
            .map_err(|e| FabricError::InvalidState(format!("encode cap_token: {e}")))?;
        let algorithm = minicbor::decode::<CoseSign1>(&cap_cose1_cbor)
            .map_err(|e| FabricError::InvalidState(format!("cap_token: {e}")))?
            .named_algorithm()
            .map_err(|e| FabricError::InvalidState(format!("cap_token: {e}")))?;
        let traceparent = trace.to_traceparent();

        let qos_u8 = qos_to_u8(qos_class);
        let lane = TrafficLane::from_qos(qos_class);
        let sock = self.get_or_connect_lane(peer, lane).await?;
        let greeting = sock.greeting(self.limits.dial).await?;
        if !greeting.verifies(algorithm) {
            return Err(FabricError::Denied(format!(
                "the peer does not verify {algorithm:?}, which signs this token"
            )));
        }
        let session_key = sock.export_key(RESUME_KEY_LABEL, &stream_id)?;
        let refused = self
            .kernel()?
            .handle_event(KernelEvent::RegisterStreamSession {
                peer: peer.0,
                stream_id,
                opened_by_peer: false,
                qos_class: qos_u8,
                domain_id: domain_id.to_string(),
                session_key,
            });
        if let Some(KernelAction::StreamRejected { reason, .. }) = refused.into_iter().next() {
            return Err(FabricError::InvalidState(reason));
        }
        self.streams()?.insert(
            stream_id,
            StreamMeta {
                peer_id: peer,
                domain_id: domain_id.to_string(),
                qos_class,
                next_seq: 1,
            },
        );

        let frame = FramePayload::StreamOpen {
            stream_id,
            qos_class: qos_u8,
            domain_id: domain_id.to_string(),
            cap_cose1_cbor,
            traceparent: Some(traceparent),
        };
        if let Err(error) = sock.write(&frame).await {
            self.forget_stream(stream_id)?;
            return Err(error);
        }

        Ok(StreamHandle {
            stream_id,
            peer_id: peer,
            domain_id: domain_id.to_string(),
            qos_class,
        })
    }

    async fn resume_stream(
        &self,
        stream_id: [u8; 16],
        resume_mac: &[u8; 32],
        ack_seq: u64,
    ) -> FabricResult<StreamHandle> {
        let meta = self
            .streams()?
            .get(&stream_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound("stream_id unknown for resume".into()))?;
        let lane = TrafficLane::from_qos(meta.qos_class);
        let sock = self.get_or_connect_lane(meta.peer_id, lane).await?;
        let _room_for_the_replay = self.events.resuming(stream_id);
        sock.write(&FramePayload::StreamResume {
            stream_id,
            resume_mac: *resume_mac,
            ack_seq,
        })
        .await?;
        // The replay, however many frames it is, comes before the answer to this.
        sock.settle()
            .await
            .map_err(|refusal| FabricError::Denied(format!("stream resume rejected: {refusal}")))?;

        Ok(StreamHandle {
            stream_id,
            peer_id: meta.peer_id,
            domain_id: meta.domain_id,
            qos_class: meta.qos_class,
        })
    }

    async fn send_control(&self, peer: HostId, opcode: u8, payload: Vec<u8>) -> FabricResult<()> {
        let sock = self
            .get_or_connect_lane(peer, TrafficLane::Lane0Control)
            .await?;
        let frame = match Opcode::from_u8(opcode) {
            Ok(Opcode::Ping) => FramePayload::Ping {
                nonce: payload.len() as u64,
                sent_ms: 0,
            },
            _ => FramePayload::Gossip(GossipSubFrame::Advert {
                signed_advert_cbor: payload,
            }),
        };
        sock.write(&frame).await
    }

    async fn poll_events(&self) -> FabricResult<Vec<TransportEvent>> {
        Ok(self.events.take())
    }

    /// Moves everything for `peer` to a circuit through `relay`, and returns once the connection over it is open. Takes one [token](Self::add_relay_token) for the relay, and the peer has to [attend](Self::attend_relay) it.
    async fn promote_emergency_relay(&self, peer: HostId, relay: HostId) -> FabricResult<()> {
        let region = self
            .kernel()?
            .relay_hub
            .registered_relays
            .get(&relay.0)
            .cloned()
            .ok_or_else(|| {
                FabricError::Denied("emergency relay absent or excluded by residency_allow".into())
            })?;
        self.connect_through(relay, peer, region).await?;
        self.events.relay_promoted(peer, relay);
        Ok(())
    }
}
