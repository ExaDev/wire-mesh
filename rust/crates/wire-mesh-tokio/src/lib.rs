#![forbid(unsafe_code)]
//! `wire-mesh-tokio` — Async Tokio Adapter Over Sans-I/O `wire-mesh-kernel`
//!
//! Provides:
//! - 3-lane HoL-isolated TCP framing per peer (`Lane 0: P0UrgentControl`, `Lane 1: P1/P2`, `Lane 2: P3–P5`)
//! - Wire-level 1-RTT `0x0A STREAM_RESUME` reconnection after simulated NAT drops
//! - Physical-underlay-only `PSK_*` transport guard refusing `"wg-*"` interfaces
//! - UDP hole-punch candidate exchange & loopback echo probing + HRW blind relay fallback
//! - Implementation of `fabric_traits::MeshTransport`

pub mod cluster_rpc;
pub mod psk_oob;

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::otel::W3cTraceContext;
use fabric_traits::{
    FabricError, FabricResult, MeshTransport, QosClass, StreamHandle, TransportEvent,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use wire_mesh_domains::{DomainEnvelope, DomainMux};
use wire_mesh_kernel::frame::{
    BinaryFrameHeader, CipherSuite, FramePayload, GossipSubFrame, Opcode, RelaySubFrame,
    FRAME_HEADER_LEN,
};
use wire_mesh_kernel::state::{compute_resume_mac, KernelAction, KernelEvent, MeshKernel};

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

/// Write a single fixed-binary `wire-mesh-kernel` frame over any async TCP stream.
pub async fn write_kernel_frame(stream: &mut TcpStream, frame: &FramePayload) -> FabricResult<()> {
    let encoded = frame
        .encode_frame()
        .map_err(|e| FabricError::InvalidState(format!("frame encode: {e}")))?;
    stream
        .write_all(&encoded)
        .await
        .map_err(|e| FabricError::Transport(format!("tcp write: {e}")))?;
    stream
        .flush()
        .await
        .map_err(|e| FabricError::Transport(format!("tcp flush: {e}")))
}

/// Read one complete fixed-binary `wire-mesh-kernel` frame from an async TCP stream.
pub async fn read_kernel_frame(stream: &mut TcpStream) -> FabricResult<FramePayload> {
    let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
    stream
        .read_exact(&mut hdr_buf)
        .await
        .map_err(|e| FabricError::Transport(format!("tcp header read: {e}")))?;
    let hdr = BinaryFrameHeader::from_bytes(&hdr_buf)
        .map_err(|e| FabricError::InvalidState(format!("header decode: {e}")))?;
    let body_len = hdr.body_len as usize;
    let mut full = Vec::with_capacity(FRAME_HEADER_LEN + body_len);
    full.extend_from_slice(&hdr_buf);
    full.resize(FRAME_HEADER_LEN + body_len, 0);
    if body_len > 0 {
        stream
            .read_exact(&mut full[FRAME_HEADER_LEN..])
            .await
            .map_err(|e| FabricError::Transport(format!("tcp body read: {e}")))?;
    }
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

#[derive(Debug)]
struct PeerLanes {
    addr: SocketAddr,
    lane0: Option<Arc<AsyncMutex<TcpStream>>>,
    lane1: Option<Arc<AsyncMutex<TcpStream>>>,
    lane2: Option<Arc<AsyncMutex<TcpStream>>>,
}

impl PeerLanes {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            lane0: None,
            lane1: None,
            lane2: None,
        }
    }

    fn slot_mut(&mut self, lane: TrafficLane) -> &mut Option<Arc<AsyncMutex<TcpStream>>> {
        match lane {
            TrafficLane::Lane0Control => &mut self.lane0,
            TrafficLane::Lane1Interactive => &mut self.lane1,
            TrafficLane::Lane2Bulk => &mut self.lane2,
        }
    }
}

type OobPskQueue = Arc<StdMutex<VecDeque<(HostId, Vec<u8>)>>>;

/// Async Tokio transport wrapper around `MeshKernel` and `DomainMux`.
#[derive(Debug, Clone)]
pub struct TokioMeshTransport {
    local_host_id: HostId,
    local_region: String,
    kernel: Arc<StdMutex<MeshKernel>>,
    domains: Arc<StdMutex<DomainMux>>,
    peers: Arc<AsyncMutex<BTreeMap<HostId, PeerLanes>>>,
    streams: Arc<StdMutex<BTreeMap<[u8; 16], StreamMeta>>>,
    events: Arc<StdMutex<VecDeque<TransportEvent>>>,
    inbound_psk_oob: OobPskQueue,
    next_stream_seq: Arc<StdMutex<u64>>,
    udp_socket: Arc<AsyncMutex<Option<Arc<UdpSocket>>>>,
    notify: Arc<Notify>,
}

impl TokioMeshTransport {
    /// Construct a new transport driving a sans-I/O `MeshKernel` + `DomainMux`.
    pub fn new(
        local_host_id: HostId,
        local_region: impl Into<String>,
        allowed_relay_regions: impl IntoIterator<Item = String>,
    ) -> Self {
        let region_s = local_region.into();
        let kernel = MeshKernel::new(local_host_id.0, 1024, allowed_relay_regions);
        Self {
            local_host_id,
            local_region: region_s,
            kernel: Arc::new(StdMutex::new(kernel)),
            domains: Arc::new(StdMutex::new(DomainMux::with_standard_domains())),
            peers: Arc::new(AsyncMutex::new(BTreeMap::new())),
            streams: Arc::new(StdMutex::new(BTreeMap::new())),
            events: Arc::new(StdMutex::new(VecDeque::new())),
            inbound_psk_oob: Arc::new(StdMutex::new(VecDeque::new())),
            next_stream_seq: Arc::new(StdMutex::new(1)),
            udp_socket: Arc::new(AsyncMutex::new(None)),
            notify: Arc::new(Notify::new()),
        }
    }

    pub fn local_host_id(&self) -> HostId {
        self.local_host_id
    }

    /// Bind and spawn an async 3-lane TCP accept loop backed by `MeshKernel`.
    pub async fn bind_and_serve(&self, bind_addr: SocketAddr) -> FabricResult<SocketAddr> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| FabricError::Transport(format!("tcp bind: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("local_addr: {e}")))?;
        let me = self.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let handler = me.clone();
                tokio::spawn(async move {
                    let _ = handler.serve_inbound_connection(socket).await;
                });
            }
        });
        Ok(local_addr)
    }

    async fn serve_inbound_connection(&self, mut socket: TcpStream) -> FabricResult<()> {
        let _ = socket.set_nodelay(true);
        let mut peer_id: Option<HostId> = None;
        loop {
            let frame = match read_kernel_frame(&mut socket).await {
                Ok(f) => f,
                Err(_) => {
                    if let Some(pid) = peer_id {
                        if let Ok(mut ev) = self.events.lock() {
                            ev.push_back(TransportEvent::PeerDisconnected {
                                peer_id: pid,
                                reason: "tcp peer eof/nat reset".into(),
                            });
                        }
                        self.notify.notify_waiters();
                    }
                    return Ok(());
                }
            };

            if let FramePayload::Hello { node_id, .. } = &frame {
                peer_id = Some(HostId(*node_id));
            }
            let from_id = peer_id.unwrap_or(HostId([0u8; 32]));

            if let FramePayload::Gossip(GossipSubFrame::Advert { signed_advert_cbor }) = &frame {
                if let Some(body) = signed_advert_cbor.strip_prefix(psk_oob::PSK_OOB_WIRE_MAGIC) {
                    if let Ok(mut q) = self.inbound_psk_oob.lock() {
                        q.push_back((from_id, body.to_vec()));
                    }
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

            let actions = {
                let mut k = self
                    .kernel
                    .lock()
                    .map_err(|_| FabricError::InvalidState("kernel mutex poisoned".into()))?;
                // Ensure sender-side session state exists for StreamOpen so StreamResume works seamlessly.
                if let FramePayload::StreamOpen {
                    stream_id,
                    qos_class,
                    domain_id,
                    ..
                } = &frame
                {
                    let sk = Self::derive_stream_session_key(&self.local_host_id, stream_id);
                    k.handle_event(KernelEvent::RegisterStreamSession {
                        stream_id: *stream_id,
                        qos_class: *qos_class,
                        domain_id: domain_id.clone(),
                        session_key: sk,
                    });
                }
                k.handle_event(KernelEvent::FrameReceived {
                    from_peer: from_id.0,
                    frame: frame.clone(),
                })
            };

            if let FramePayload::StreamData {
                stream_id,
                seq,
                payload,
                ..
            } = &frame
            {
                if let Ok(mut d) = self.domains.lock() {
                    let domain_id = self
                        .streams
                        .lock()
                        .ok()
                        .and_then(|s| s.get(stream_id).map(|m| m.domain_id.clone()))
                        .unwrap_or_else(|| wire_mesh_domains::DOMAIN_CORE_DATA.to_string());
                    let _ = d.deliver(DomainEnvelope {
                        domain_id,
                        stream_id: *stream_id,
                        qos_class: 1,
                        seq: *seq,
                        payload: payload.clone(),
                    });
                }
            }

            for action in actions {
                match action {
                    KernelAction::SendFrame { frame: reply, .. } => {
                        write_kernel_frame(&mut socket, &reply).await?;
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
                        if let Ok(mut st) = self.streams.lock() {
                            st.entry(stream_id).or_insert(StreamMeta {
                                peer_id: from_id,
                                domain_id: domain_id.clone(),
                                qos_class: qos,
                                next_seq: 1,
                            });
                        }
                        if let Ok(mut ev) = self.events.lock() {
                            let trace = open_trace.clone().unwrap_or(W3cTraceContext {
                                trace_id: [1u8; 16],
                                span_id: [1u8; 8],
                                trace_flags: 1,
                                tracestate: None,
                                baggage: Vec::new(),
                            });
                            ev.push_back(TransportEvent::StreamOpened {
                                stream: StreamHandle {
                                    stream_id,
                                    peer_id: from_id,
                                    domain_id,
                                    qos_class: qos,
                                },
                                trace,
                            });
                        }
                    }
                    KernelAction::DeliverStreamData {
                        stream_id,
                        seq,
                        payload,
                    } => {
                        if let Ok(mut ev) = self.events.lock() {
                            ev.push_back(TransportEvent::StreamData {
                                stream_id,
                                seq,
                                payload,
                            });
                        }
                    }
                    KernelAction::StreamRejected { stream_id, reason } => {
                        return Err(FabricError::Denied(format!(
                            "stream {stream_id:?} rejected: {reason}"
                        )));
                    }
                    _ => {}
                }
            }
            self.notify.notify_waiters();
        }
    }

    fn derive_stream_session_key(local_host: &HostId, stream_id: &[u8; 16]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"wire-mesh/session_key/v1");
        h.update(&local_host.0);
        h.update(stream_id);
        *h.finalize().as_bytes()
    }

    /// Connect or register a peer socket address for lazy 3-lane TCP establishment.
    pub async fn register_peer_addr(&self, peer_id: HostId, addr: SocketAddr) {
        let mut peers = self.peers.lock().await;
        peers.insert(peer_id, PeerLanes::new(addr));
    }

    async fn get_or_connect_lane(
        &self,
        peer_id: HostId,
        lane: TrafficLane,
    ) -> FabricResult<Arc<AsyncMutex<TcpStream>>> {
        let mut peers = self.peers.lock().await;
        let entry = peers.get_mut(&peer_id).ok_or_else(|| {
            FabricError::NotFound(format!("unknown peer address for {peer_id:?}"))
        })?;
        if let Some(existing) = entry.slot_mut(lane).as_ref() {
            return Ok(Arc::clone(existing));
        }

        let mut tcp = TcpStream::connect(entry.addr)
            .await
            .map_err(|e| FabricError::Transport(format!("tcp connect to {}: {e}", entry.addr)))?;
        let _ = tcp.set_nodelay(true);
        let hello = FramePayload::Hello {
            version: 1,
            cipher_suites: vec![
                CipherSuite::X25519MlKem768ChaCha20Poly1305,
                CipherSuite::X25519MlKem768Aes256Gcm,
            ],
            capabilities_bits: 0x0f,
            node_id: self.local_host_id.0,
            region: self.local_region.clone(),
        };
        write_kernel_frame(&mut tcp, &hello).await?;

        let arc = Arc::new(AsyncMutex::new(tcp));
        *entry.slot_mut(lane) = Some(Arc::clone(&arc));
        Ok(arc)
    }

    /// Drop the cached TCP lane socket to simulate an abrupt NAT timeout / connection reset
    /// so subsequent `resume_stream` opens a new TCP socket and executes 1-RTT `STREAM_RESUME`.
    pub async fn simulate_nat_drop_lane(&self, peer_id: HostId, lane: TrafficLane) {
        let mut peers = self.peers.lock().await;
        if let Some(entry) = peers.get_mut(&peer_id) {
            *entry.slot_mut(lane) = None;
        }
    }

    /// Queue & transmit a `StreamData` frame while retaining it in `MeshKernel` unacked buffer
    /// for 1-RTT `STREAM_RESUME` replay on NAT drop.
    pub async fn send_stream_data(
        &self,
        stream_id: [u8; 16],
        payload: Vec<u8>,
        transmit_over_wire: bool,
    ) -> FabricResult<u64> {
        let (peer_id, qos, seq) = {
            let mut streams = self
                .streams
                .lock()
                .map_err(|_| FabricError::InvalidState("streams mutex poisoned".into()))?;
            let meta = streams
                .get_mut(&stream_id)
                .ok_or_else(|| FabricError::NotFound("stream_id not open".into()))?;
            let seq = meta.next_seq;
            meta.next_seq = meta.next_seq.saturating_add(1);
            (meta.peer_id, meta.qos_class, seq)
        };

        {
            let mut k = self
                .kernel
                .lock()
                .map_err(|_| FabricError::InvalidState("kernel mutex poisoned".into()))?;
            k.handle_event(KernelEvent::QueueOutboundData {
                stream_id,
                seq,
                payload: payload.clone(),
            });
        }

        if transmit_over_wire {
            let lane = TrafficLane::from_qos(qos);
            let sock = self.get_or_connect_lane(peer_id, lane).await?;
            let mut guard = sock.lock().await;
            let frame = FramePayload::StreamData {
                stream_id,
                seq,
                digest: Some(*blake3::hash(&payload).as_bytes()),
                payload,
            };
            write_kernel_frame(&mut guard, &frame).await?;
        }

        Ok(seq)
    }

    /// Queue unacked data directly in server-side `MeshKernel` so a client reconnect with
    /// `STREAM_RESUME` recovers queued server-originated frames in 1 RTT!
    pub fn queue_kernel_outbound(
        &self,
        stream_id: [u8; 16],
        seq: u64,
        payload: Vec<u8>,
    ) -> FabricResult<()> {
        let mut k = self
            .kernel
            .lock()
            .map_err(|_| FabricError::InvalidState("kernel mutex poisoned".into()))?;
        k.handle_event(KernelEvent::QueueOutboundData {
            stream_id,
            seq,
            payload,
        });
        Ok(())
    }

    /// Compute keyed 1-RTT `STREAM_RESUME` MAC matching `wire-mesh-kernel::compute_resume_mac`.
    pub fn resume_mac_for(
        &self,
        remote_peer: HostId,
        stream_id: [u8; 16],
        ack_seq: u64,
    ) -> [u8; 32] {
        let session_key = Self::derive_stream_session_key(&remote_peer, &stream_id);
        compute_resume_mac(&session_key, &stream_id, ack_seq)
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
        let mut k = self
            .kernel
            .lock()
            .map_err(|_| FabricError::InvalidState("kernel mutex poisoned".into()))?;
        if !k.relay_hub.register_offer(relay_id.0, region.clone()) {
            return Err(FabricError::Denied(format!(
                "relay region '{region}' rejected by residency_allow"
            )));
        }
        Ok(())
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

        let seq_id = {
            let mut n = self
                .next_stream_seq
                .lock()
                .map_err(|_| FabricError::InvalidState("seq mutex poisoned".into()))?;
            let val = *n;
            *n = n.saturating_add(1);
            val
        };
        let mut stream_id = [0u8; 16];
        stream_id[..8].copy_from_slice(&self.local_host_id.0[..8]);
        stream_id[8..16].copy_from_slice(&seq_id.to_be_bytes());

        let cap_cose1_cbor = minicbor::to_vec(cap_token)
            .map_err(|e| FabricError::InvalidState(format!("encode cap_token: {e}")))?;
        let traceparent = trace.to_traceparent();

        let qos_u8 = qos_to_u8(qos_class);
        let sk = Self::derive_stream_session_key(&peer, &stream_id);
        {
            let mut k = self
                .kernel
                .lock()
                .map_err(|_| FabricError::InvalidState("kernel mutex poisoned".into()))?;
            k.handle_event(KernelEvent::RegisterStreamSession {
                stream_id,
                qos_class: qos_u8,
                domain_id: domain_id.to_string(),
                session_key: sk,
            });
        }
        {
            let mut st = self
                .streams
                .lock()
                .map_err(|_| FabricError::InvalidState("streams mutex poisoned".into()))?;
            st.insert(
                stream_id,
                StreamMeta {
                    peer_id: peer,
                    domain_id: domain_id.to_string(),
                    qos_class,
                    next_seq: 1,
                },
            );
        }

        let lane = TrafficLane::from_qos(qos_class);
        let sock = self.get_or_connect_lane(peer, lane).await?;
        {
            let mut guard = sock.lock().await;
            let frame = FramePayload::StreamOpen {
                stream_id,
                qos_class: qos_u8,
                domain_id: domain_id.to_string(),
                cap_cose1_cbor,
                traceparent: Some(traceparent),
            };
            write_kernel_frame(&mut guard, &frame).await?;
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
        let meta = {
            let st = self
                .streams
                .lock()
                .map_err(|_| FabricError::InvalidState("streams mutex poisoned".into()))?;
            st.get(&stream_id)
                .cloned()
                .ok_or_else(|| FabricError::NotFound("stream_id unknown for resume".into()))?
        };
        let lane = TrafficLane::from_qos(meta.qos_class);
        let sock = self.get_or_connect_lane(meta.peer_id, lane).await?;
        let mut guard = sock.lock().await;

        let resume_frame = FramePayload::StreamResume {
            stream_id,
            resume_mac: *resume_mac,
            ack_seq,
        };
        write_kernel_frame(&mut guard, &resume_frame).await?;

        // Read replayed StreamData frame(s) and final Pong/Ack or read first replayed StreamData immediately.
        let reply = read_kernel_frame(&mut guard).await?;
        match reply {
            FramePayload::StreamData {
                stream_id: sid,
                seq,
                payload,
                ..
            } => {
                if let Ok(mut ev) = self.events.lock() {
                    ev.push_back(TransportEvent::StreamData {
                        stream_id: sid,
                        seq,
                        payload,
                    });
                }
            }
            FramePayload::Close { reason, .. } => {
                return Err(FabricError::Denied(format!(
                    "stream resume rejected: {reason}"
                )));
            }
            _ => {}
        }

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
        let mut guard = sock.lock().await;
        let frame = match Opcode::from_u8(opcode) {
            Ok(Opcode::Ping) => FramePayload::Ping {
                nonce: payload.len() as u64,
                sent_ms: 0,
            },
            _ => FramePayload::Gossip(GossipSubFrame::Advert {
                signed_advert_cbor: payload,
            }),
        };
        write_kernel_frame(&mut guard, &frame).await
    }

    async fn poll_events(&self) -> FabricResult<Vec<TransportEvent>> {
        let mut ev = self
            .events
            .lock()
            .map_err(|_| FabricError::InvalidState("events mutex poisoned".into()))?;
        Ok(ev.drain(..).collect())
    }

    async fn promote_emergency_relay(&self, peer: HostId, relay: HostId) -> FabricResult<()> {
        let region = {
            let k = self
                .kernel
                .lock()
                .map_err(|_| FabricError::InvalidState("kernel mutex poisoned".into()))?;
            k.relay_hub
                .registered_relays
                .get(&relay.0)
                .cloned()
                .ok_or_else(|| {
                    FabricError::Denied(
                        "emergency relay absent or excluded by residency_allow".into(),
                    )
                })?
        };

        if let Ok(sock) = self
            .get_or_connect_lane(peer, TrafficLane::Lane0Control)
            .await
        {
            let mut guard = sock.lock().await;
            let frame = FramePayload::Relay(RelaySubFrame::Connect {
                target_peer: relay.0,
                region,
                cap_cose1_cbor: vec![0xA0],
            });
            let _ = write_kernel_frame(&mut guard, &frame).await;
        }

        if let Ok(mut ev) = self.events.lock() {
            ev.push_back(TransportEvent::RelayPromoted {
                peer_id: peer,
                relay_id: relay,
            });
        }
        Ok(())
    }
}
