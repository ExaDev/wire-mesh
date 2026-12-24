//! Sans-I/O `MeshKernel` state machine:
//! - Peer adverts, relay offers and election messages count only from peers this host trusts
//! - Bounded LRU + TTL + monotonic freshness `GossipDirectory`
//! - Deterministic `CoordinatorElection`
//! - Blind `RelayHub` enforcing `residency_allow` region constraints
//! - 3-lane HoL-isolated stream state + 1-RTT keyed `STREAM_RESUME` MAC verification

use crate::cose::PeerAdvert;
use crate::frame::{
    negotiate_cipher, CipherSuite, FramePayload, GossipSubFrame, Greeting, RelaySubFrame,
    MAX_FRAME_BODY_LEN,
};
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// The furthest one election message may move the term. A term is 64 bits, so no peer can reach the last one in fewer than 2^32 messages, and a node that starts at term 0 still catches up in one.
pub const MAX_TERM_ADVANCE: u64 = u32::MAX as u64;

/// The most streams this host may have open with one peer at once.
pub const MAX_STREAMS_PER_PEER: usize = 128;

/// The most streams one peer may have open here at once, past which its least recently used one is closed. It is not refused, since a peer that restarted no longer knows the streams it had. It is more than [`MAX_STREAMS_PER_PEER`] because a stream opened on one lane can arrive before the close, sent earlier on another, that made way for it.
pub const MAX_STREAMS_FROM_PEER: usize = 2 * MAX_STREAMS_PER_PEER;

/// The most a stream keeps for its peer to resume from, counted by [`buffered_cost`]. A single frame may exceed it when nothing else is kept.
pub const STREAM_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// The longest payload one `STREAM_DATA` frame carries: what is left of a body after the stream id, sequence number, digest and length.
pub const MAX_STREAM_PAYLOAD: usize = MAX_FRAME_BODY_LEN - (16 + 8 + 1 + 32 + 4);

/// How many closed streams are remembered, so that a frame already on its way when its stream closed is not taken for a stranger's.
const MAX_CLOSED_STREAMS: usize = 1024;

/// What keeping a payload of `len` bytes counts for: the payload and an allowance for what is kept around it, so that empty payloads are not free.
pub const fn buffered_cost(len: usize) -> usize {
    len + 256
}

/// Keyed BLAKE3 1-RTT resume authenticator over `(stream_id, ack_seq)`.
pub fn compute_resume_mac(session_key: &[u8; 32], stream_id: &[u8; 16], ack_seq: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(session_key);
    hasher.update(b"wire-mesh/stream-resume/v1");
    hasher.update(stream_id);
    hasher.update(&ack_seq.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Constant-time 32-byte MAC equality comparison.
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Debug, Clone)]
pub struct DirectoryEntry {
    pub advert: PeerAdvert,
    pub last_touch_tick: u64,
}

/// Bounded-capacity peer directory enforcing TTL expiry, LRU eviction, and monotonic epoch/timestamp freshness.
#[derive(Debug, Clone)]
pub struct GossipDirectory {
    max_entries: usize,
    tick_counter: u64,
    entries: BTreeMap<[u8; 32], DirectoryEntry>,
    /// Each entry's peer under the tick it was last touched at, least recent first.
    by_touch: BTreeMap<u64, [u8; 32]>,
}

impl GossipDirectory {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            tick_counter: 0,
            entries: BTreeMap::new(),
            by_touch: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, peer_id: &[u8; 32], now_ms: u64) -> Option<&PeerAdvert> {
        let e = self.entries.get(peer_id)?;
        let expiry = e.advert.published_at_ms.saturating_add(e.advert.ttl_ms);
        if now_ms >= expiry {
            None
        } else {
            Some(&e.advert)
        }
    }

    /// Insert or update an advertisement, rejecting stale epochs/timestamps and evicting LRU/expired peers.
    pub fn upsert(&mut self, advert: PeerAdvert, now_ms: u64) -> bool {
        let expiry = advert.published_at_ms.saturating_add(advert.ttl_ms);
        if now_ms >= expiry {
            return false;
        }
        if let Some(existing) = self.entries.get(&advert.host_id) {
            if advert.epoch < existing.advert.epoch {
                return false;
            }
            if advert.epoch == existing.advert.epoch
                && advert.published_at_ms <= existing.advert.published_at_ms
            {
                return false;
            }
        }

        self.purge_expired(now_ms);

        while self.entries.len() >= self.max_entries && !self.entries.contains_key(&advert.host_id)
        {
            let Some((_, oldest)) = self.by_touch.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }

        self.tick_counter = self.tick_counter.saturating_add(1);
        let tick = self.tick_counter;
        let peer_id = advert.host_id;
        let entry = DirectoryEntry {
            advert,
            last_touch_tick: tick,
        };
        if let Some(replaced) = self.entries.insert(peer_id, entry) {
            self.by_touch.remove(&replaced.last_touch_tick);
        }
        self.by_touch.insert(tick, peer_id);
        true
    }

    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, v| {
            let live = now_ms < v.advert.published_at_ms.saturating_add(v.advert.ttl_ms);
            if !live {
                self.by_touch.remove(&v.last_touch_tick);
            }
            live
        });
        before.saturating_sub(self.entries.len())
    }
}

/// Deterministic coordinator election ordered by `(term, candidate_epoch, candidate_id)`.
#[derive(Debug, Clone, Default)]
pub struct CoordinatorElection {
    pub current_term: u64,
    pub leader_epoch: u64,
    pub current_leader: Option<[u8; 32]>,
}

impl CoordinatorElection {
    /// Takes `candidate_id` as leader when it ranks above the current one, and returns whether it did. A term more than [`MAX_TERM_ADVANCE`] ahead is ignored.
    pub fn observe(&mut self, term: u64, epoch: u64, candidate_id: [u8; 32]) -> bool {
        let replace = if term > self.current_term {
            term - self.current_term <= MAX_TERM_ADVANCE
        } else if term == self.current_term {
            match self.current_leader {
                None => true,
                Some(cur) => {
                    epoch > self.leader_epoch || (epoch == self.leader_epoch && candidate_id > cur)
                }
            }
        } else {
            false
        };
        if replace {
            self.current_term = term;
            self.leader_epoch = epoch;
            self.current_leader = Some(candidate_id);
            true
        } else {
            false
        }
    }
}

/// What a capability token presented to a relay names as its audience.
pub const RELAY_AUDIENCE: &str = "core/relay";

/// Two peers in ascending order, so that a pair is the same whichever of them asks.
type Pair = ([u8; 32], [u8; 32]);

fn pair(one: [u8; 32], other: [u8; 32]) -> Pair {
    (one.min(other), one.max(other))
}

/// A blind relay: it joins two peers connected to it by a circuit, whose data it passes on without reading, and refuses regions that `residency_allow` does not name.
///
/// Only the relay chooses a circuit's id. A peer learns it, and that its request was admitted, from an `inbound` frame that carries no data; a peer whose request is refused is told nothing.
#[derive(Debug, Clone, Default)]
pub struct RelayHub {
    pub allowed_regions: BTreeSet<String>,
    pub registered_relays: BTreeMap<[u8; 32], String>,
    connected: BTreeSet<[u8; 32]>,
    circuits: BTreeMap<[u8; 16], Pair>,
}

impl RelayHub {
    pub fn new(allowed_regions: impl IntoIterator<Item = String>) -> Self {
        Self {
            allowed_regions: allowed_regions.into_iter().collect(),
            ..Self::default()
        }
    }

    pub fn check_region(&self, region: &str) -> bool {
        self.allowed_regions.is_empty() || self.allowed_regions.contains(region)
    }

    pub fn register_offer(&mut self, relay_id: [u8; 32], region: String) -> bool {
        if !self.check_region(&region) {
            return false;
        }
        self.registered_relays.insert(relay_id, region);
        true
    }

    /// Records that `peer` has a connection to this relay on which frames can be sent to it.
    pub fn connected(&mut self, peer: [u8; 32]) {
        self.connected.insert(peer);
    }

    /// Ends every circuit of `peer`, whose connection has closed.
    pub fn disconnected(&mut self, peer: &[u8; 32]) {
        self.connected.remove(peer);
        self.circuits
            .retain(|_, (one, other)| one != peer && other != peer);
    }

    /// Whether `peer` is one end of an open circuit.
    pub fn has_circuit(&self, peer: &[u8; 32]) -> bool {
        self.circuits
            .values()
            .any(|(one, other)| one == peer || other == peer)
    }

    /// How many circuits are open.
    pub fn circuits(&self) -> usize {
        self.circuits.len()
    }

    /// Why no circuit may join `from_peer` and `target_peer` through `region`.
    fn refusal(
        &self,
        from_peer: &[u8; 32],
        target_peer: &[u8; 32],
        region: &str,
    ) -> Option<&'static str> {
        if !self.check_region(region) {
            Some("connect region denied by residency_allow")
        } else if from_peer == target_peer {
            Some("a circuit joins two peers")
        } else if !self.connected.contains(from_peer) || !self.connected.contains(target_peer) {
            Some("the target peer is not connected")
        } else {
            None
        }
    }

    /// Joins two connected peers, and returns the frames that announce the circuit to each: the one the pair already has, or a new one with the id `fresh_id`, which the caller drew at random. Joins nothing when either peer is not connected or another pair has that id.
    fn join(&mut self, one: [u8; 32], other: [u8; 32], fresh_id: [u8; 16]) -> Vec<KernelAction> {
        let joined = pair(one, other);
        let live = self
            .circuits
            .iter()
            .find_map(|(id, held)| (*held == joined).then_some(*id));
        let circuit_id = live.unwrap_or(fresh_id);
        let taken = live.is_none() && self.circuits.contains_key(&fresh_id);
        let absent = [one, other]
            .iter()
            .any(|peer| !self.connected.contains(peer));
        if taken || absent || one == other {
            return Vec::new();
        }
        self.circuits.insert(circuit_id, joined);
        [(one, other), (other, one)]
            .map(|(to_peer, from_peer)| inbound(to_peer, from_peer, circuit_id, Vec::new()))
            .into()
    }

    /// The frame that passes `ciphertext` to the other peer of a circuit: `None` when there is no such circuit or `from_peer` is not one of its two. An empty one goes nowhere either, since that would read as an announcement.
    fn forward(
        &self,
        from_peer: [u8; 32],
        circuit_id: [u8; 16],
        ciphertext: Vec<u8>,
    ) -> Option<KernelAction> {
        let (one, other) = *self.circuits.get(&circuit_id)?;
        let to_peer = if from_peer == one {
            other
        } else if from_peer == other {
            one
        } else {
            return None;
        };
        (!ciphertext.is_empty()).then(|| inbound(to_peer, from_peer, circuit_id, ciphertext))
    }
}

fn inbound(
    to_peer: [u8; 32],
    from_peer: [u8; 32],
    circuit_id: [u8; 16],
    ciphertext: Vec<u8>,
) -> KernelAction {
    KernelAction::SendFrame {
        to_peer,
        frame: FramePayload::Relay(RelaySubFrame::Inbound {
            from_peer,
            circuit_id,
            ciphertext,
        }),
    }
}

#[derive(Debug, Clone)]
pub struct BufferedFrame {
    pub seq: u64,
    /// Whether it has been written to a connection already. One that has not is never dropped to make room.
    pub sent: bool,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct StreamState {
    /// The other end of the stream, the only peer whose frames may act on it.
    pub peer: [u8; 32],
    pub stream_id: [u8; 16],
    /// Whether the other end opened it.
    pub opened_by_peer: bool,
    pub qos_class: u8,
    pub domain_id: String,
    pub session_key: [u8; 32],
    pub highest_acked_seq: u64,
    pub nat_dropped: bool,
    pub unacked_outbound: VecDeque<BufferedFrame>,
    /// The last frame dropped to make room before the peer acknowledged it, or 0. A resume from before it cannot be served.
    pub dropped_through: u64,
    /// What `unacked_outbound` counts for.
    held: usize,
    /// What those of its frames that are not sent count for.
    unsent: usize,
    /// The kernel's `uses` when a frame of this stream was last handled.
    last_used: u64,
}

impl StreamState {
    /// Keeps a frame until the peer acknowledges it. To make room it drops frames already sent, oldest first, and returns false without keeping the frame when that is not enough or the payload fits no frame.
    fn keep(&mut self, frame: BufferedFrame) -> bool {
        if frame.payload.len() > MAX_STREAM_PAYLOAD {
            return false;
        }
        let cost = buffered_cost(frame.payload.len());
        if self.unsent > 0 && self.unsent + cost > STREAM_BUFFER_BYTES {
            return false;
        }
        while self.held + cost > STREAM_BUFFER_BYTES {
            let oldest = self.unacked_outbound.iter().position(|kept| kept.sent);
            let Some(dropped) = oldest.and_then(|index| self.unacked_outbound.remove(index)) else {
                break;
            };
            self.held -= buffered_cost(dropped.payload.len());
            self.dropped_through = self.dropped_through.max(dropped.seq);
        }
        self.held += cost;
        if !frame.sent {
            self.unsent += cost;
        }
        self.unacked_outbound.push_back(frame);
        true
    }

    /// Lets go of what the peer says it has.
    fn acknowledge(&mut self, ack_seq: u64) {
        self.highest_acked_seq = self.highest_acked_seq.max(ack_seq);
        let through = self.highest_acked_seq;
        self.unacked_outbound.retain(|frame| {
            let kept = frame.seq > through;
            if !kept {
                let cost = buffered_cost(frame.payload.len());
                self.held -= cost;
                if !frame.sent {
                    self.unsent -= cost;
                }
            }
            kept
        });
    }

    /// Every frame kept, now to be written to a connection.
    fn replay(&mut self) -> Vec<BufferedFrame> {
        self.unsent = 0;
        self.unacked_outbound
            .iter_mut()
            .map(|frame| {
                frame.sent = true;
                frame.clone()
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KernelEvent {
    AdvanceClockMs {
        now_ms: u64,
    },
    /// Records a stream with `peer`, before any of its frames are handled. An id already used is refused, and so is one this host opens past [`MAX_STREAMS_PER_PEER`]. One the peer opens past [`MAX_STREAMS_FROM_PEER`] closes another.
    RegisterStreamSession {
        peer: [u8; 32],
        stream_id: [u8; 16],
        opened_by_peer: bool,
        qos_class: u8,
        domain_id: String,
        session_key: [u8; 32],
    },
    /// Keeps a frame for the peer to resume from. `sent` says that it is also being written to a connection, so that it may be dropped once newer frames need the room.
    QueueOutboundData {
        stream_id: [u8; 16],
        seq: u64,
        payload: Vec<u8>,
        sent: bool,
    },
    /// Forgets a stream this host has finished with.
    CloseStream {
        stream_id: [u8; 16],
    },
    SimulateNatDrop {
        stream_id: [u8; 16],
    },
    /// This host can send frames to `peer`, which connected to it.
    PeerConnected {
        peer: [u8; 32],
    },
    /// The connection [`Self::PeerConnected`] told of has closed.
    PeerDisconnected {
        peer: [u8; 32],
    },
    /// Answers a [`KernelAction::CircuitRequested`] whose token this host verified, with an id it drew at random.
    AdmitCircuit {
        from_peer: [u8; 32],
        target_peer: [u8; 32],
        fresh_id: [u8; 16],
    },
    /// A frame from `from_peer`, which must be the identity the connection authenticated and never one the frame states.
    FrameReceived {
        from_peer: [u8; 32],
        frame: FramePayload,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KernelAction {
    SendFrame {
        to_peer: [u8; 32],
        frame: FramePayload,
    },
    CipherNegotiated {
        peer: [u8; 32],
        suite: CipherSuite,
    },
    RelayAccepted {
        relay_id: [u8; 32],
        region: String,
    },
    RelayRejected {
        region: String,
        reason: String,
    },
    /// `from_peer` asks for a circuit to `target_peer`, and only its token is left to check: a token for [`RELAY_AUDIENCE`] that names `from_peer` as its subject.
    CircuitRequested {
        from_peer: [u8; 32],
        target_peer: [u8; 32],
        cap_cose1_cbor: Vec<u8>,
    },
    AdvertAccepted {
        peer_id: [u8; 32],
        epoch: u64,
    },
    LeaderChanged {
        term: u64,
        leader: [u8; 32],
    },
    StreamOpened {
        stream_id: [u8; 16],
        domain_id: String,
        qos_class: u8,
    },
    DeliverStreamData {
        stream_id: [u8; 16],
        seq: u64,
        payload: Vec<u8>,
    },
    StreamResumed {
        stream_id: [u8; 16],
        ack_seq: u64,
        replayed_frames: usize,
    },
    StreamRejected {
        stream_id: [u8; 16],
        reason: String,
    },
    /// The peer closed the stream, or it made way for a newer one, and it is forgotten.
    StreamClosed {
        stream_id: [u8; 16],
        code: u16,
    },
    /// A frame was not kept for replay: its stream is not open, or has no room for it.
    OutboundRefused {
        stream_id: [u8; 16],
        seq: u64,
        reason: String,
    },
    /// The frame would change state only a trusted peer may change, and changed nothing.
    UntrustedPeer {
        peer: [u8; 32],
    },
    /// The frame named a sender other than the peer it came from, or a protocol version no release speaks, and changed nothing.
    SenderRejected {
        peer: [u8; 32],
        reason: String,
    },
}

/// Sans-I/O state machine driving all `wire-mesh` protocol transitions cleanly in `#![no_std]`.
#[derive(Debug)]
pub struct MeshKernel {
    pub now_ms: u64,
    pub local_node_id: [u8; 32],
    pub supported_ciphers: Vec<CipherSuite>,
    pub directory: GossipDirectory,
    pub election: CoordinatorElection,
    pub relay_hub: RelayHub,
    pub streams: BTreeMap<[u8; 16], StreamState>,
    /// Whose adverts, relay offers and election messages count here. It starts empty.
    trusted_peers: BTreeSet<[u8; 32]>,
    /// How many of `streams` each peer has, and whether it opened them.
    stream_counts: BTreeMap<([u8; 32], bool), usize>,
    /// Counts the frames handled for any stream.
    uses: u64,
    /// Recently closed streams and whose they were, oldest first.
    closed: VecDeque<([u8; 16], [u8; 32])>,
}

impl MeshKernel {
    pub fn new(
        local_node_id: [u8; 32],
        directory_capacity: usize,
        allowed_regions: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            now_ms: 0,
            local_node_id,
            supported_ciphers: alloc::vec![
                CipherSuite::X25519MlKem768ChaCha20Poly1305,
                CipherSuite::X25519MlKem768Aes256Gcm,
            ],
            directory: GossipDirectory::new(directory_capacity),
            election: CoordinatorElection::default(),
            relay_hub: RelayHub::new(allowed_regions),
            streams: BTreeMap::new(),
            trusted_peers: BTreeSet::new(),
            stream_counts: BTreeMap::new(),
            uses: 0,
            closed: VecDeque::new(),
        }
    }

    /// Lets `peer` advertise itself, offer to relay and stand for election here.
    pub fn trust_peer(&mut self, peer: [u8; 32]) {
        self.trusted_peers.insert(peer);
    }

    pub fn is_trusted(&self, peer: &[u8; 32]) -> bool {
        self.trusted_peers.contains(peer)
    }

    pub fn has_stream_with(&self, peer: &[u8; 32]) -> bool {
        [true, false]
            .iter()
            .any(|by_peer| self.stream_counts.contains_key(&(*peer, *by_peer)))
    }

    fn was_closed(&self, stream_id: &[u8; 16]) -> bool {
        self.closed.iter().any(|(closed, _)| closed == stream_id)
    }

    fn close(&mut self, stream_id: [u8; 16]) {
        let Some(stream) = self.streams.remove(&stream_id) else {
            return;
        };
        let counted = (stream.peer, stream.opened_by_peer);
        if let Some(count) = self.stream_counts.get_mut(&counted) {
            *count -= 1;
            if *count == 0 {
                self.stream_counts.remove(&counted);
            }
        }
        if self.closed.len() == MAX_CLOSED_STREAMS {
            self.closed.pop_front();
        }
        self.closed.push_back((stream_id, stream.peer));
    }

    fn used(&mut self, stream_id: &[u8; 16]) {
        if let Some(stream) = self.streams.get_mut(stream_id) {
            self.uses += 1;
            stream.last_used = self.uses;
        }
    }

    /// The stream `peer` opened that was used least recently.
    fn least_used_from(&self, peer: &[u8; 32]) -> Option<[u8; 16]> {
        self.streams
            .values()
            .filter(|stream| stream.opened_by_peer && stream.peer == *peer)
            .min_by_key(|stream| stream.last_used)
            .map(|stream| stream.stream_id)
    }

    pub fn handle_event(&mut self, event: KernelEvent) -> Vec<KernelAction> {
        let mut actions = Vec::new();
        match event {
            KernelEvent::AdvanceClockMs { now_ms } => {
                self.now_ms = self.now_ms.max(now_ms);
                self.directory.purge_expired(self.now_ms);
            }
            KernelEvent::RegisterStreamSession {
                peer,
                stream_id,
                opened_by_peer,
                qos_class,
                domain_id,
                session_key,
            } => {
                let counted = (peer, opened_by_peer);
                let count = self.stream_counts.get(&counted).copied().unwrap_or(0);
                let refused =
                    if self.streams.contains_key(&stream_id) || self.was_closed(&stream_id) {
                        Some("stream id already used")
                    } else if !opened_by_peer && count >= MAX_STREAMS_PER_PEER {
                        Some("too many streams open with this peer")
                    } else {
                        None
                    };
                if let Some(reason) = refused {
                    actions.push(KernelAction::StreamRejected {
                        stream_id,
                        reason: String::from(reason),
                    });
                    return actions;
                }
                if opened_by_peer && count >= MAX_STREAMS_FROM_PEER {
                    if let Some(least_used) = self.least_used_from(&peer) {
                        self.close(least_used);
                        actions.push(KernelAction::StreamClosed {
                            stream_id: least_used,
                            code: 0,
                        });
                    }
                }
                *self.stream_counts.entry(counted).or_default() += 1;
                self.uses += 1;
                self.streams.insert(
                    stream_id,
                    StreamState {
                        peer,
                        stream_id,
                        opened_by_peer,
                        qos_class,
                        domain_id,
                        session_key,
                        highest_acked_seq: 0,
                        nat_dropped: false,
                        unacked_outbound: VecDeque::new(),
                        dropped_through: 0,
                        held: 0,
                        unsent: 0,
                        last_used: self.uses,
                    },
                );
            }
            KernelEvent::QueueOutboundData {
                stream_id,
                seq,
                payload,
                sent,
            } => {
                let refused = match self.streams.get_mut(&stream_id) {
                    None => Some("no such stream"),
                    Some(stream) => {
                        let kept = stream.keep(BufferedFrame { seq, sent, payload });
                        (!kept).then_some("no room to keep the frame for replay")
                    }
                };
                if let Some(reason) = refused {
                    actions.push(KernelAction::OutboundRefused {
                        stream_id,
                        seq,
                        reason: String::from(reason),
                    });
                }
            }
            KernelEvent::CloseStream { stream_id } => self.close(stream_id),
            KernelEvent::SimulateNatDrop { stream_id } => {
                if let Some(st) = self.streams.get_mut(&stream_id) {
                    st.nat_dropped = true;
                }
            }
            KernelEvent::PeerConnected { peer } => self.relay_hub.connected(peer),
            KernelEvent::PeerDisconnected { peer } => self.relay_hub.disconnected(&peer),
            KernelEvent::AdmitCircuit {
                from_peer,
                target_peer,
                fresh_id,
            } => actions.extend(self.relay_hub.join(from_peer, target_peer, fresh_id)),
            KernelEvent::FrameReceived { from_peer, frame } => {
                if self.is_late(&from_peer, &frame) {
                    // A peer still sending has not heard that the stream closed. Its other late frames need no answer.
                    if let FramePayload::StreamData { stream_id, .. } = frame {
                        actions.push(KernelAction::SendFrame {
                            to_peer: from_peer,
                            frame: FramePayload::StreamClose { stream_id, code: 0 },
                        });
                    }
                    return actions;
                }
                match self.refusal(&from_peer, &frame) {
                    Some(refused) => actions.push(refused),
                    None => {
                        if let Some(stream_id) = frame.stream_id() {
                            self.used(stream_id);
                        }
                        self.handle_frame(from_peer, frame, &mut actions);
                    }
                }
            }
        }
        actions
    }

    /// Whether `frame` is one `from_peer` may have sent before it knew that its stream was closed.
    fn is_late(&self, from_peer: &[u8; 32], frame: &FramePayload) -> bool {
        match frame {
            FramePayload::StreamData { stream_id, .. }
            | FramePayload::StreamCredit { stream_id, .. }
            | FramePayload::StreamClose { stream_id, .. } => {
                !self.streams.contains_key(stream_id)
                    && self.closed.contains(&(*stream_id, *from_peer))
            }
            _ => false,
        }
    }

    /// Why `frame` may not act, when it names a sender other than `from_peer`, a protocol version no release speaks or a stream that is not `from_peer`'s.
    fn refusal(&self, from_peer: &[u8; 32], frame: &FramePayload) -> Option<KernelAction> {
        if frame.named_sender().is_some_and(|named| named != from_peer) {
            return Some(sender_rejected(*from_peer));
        }
        if let FramePayload::Hello {
            version,
            capabilities_bits,
            ..
        } = frame
        {
            return Greeting::from_peer(*version, *capabilities_bits)
                .err()
                .map(|error| KernelAction::SenderRejected {
                    peer: *from_peer,
                    reason: error.to_string(),
                });
        }
        let stream_id = frame.stream_id()?;
        let own = self
            .streams
            .get(stream_id)
            .is_some_and(|stream| stream.peer == *from_peer);
        // One answer whether the stream is unknown or another peer's, so it does not say which.
        (!own).then(|| KernelAction::StreamRejected {
            stream_id: *stream_id,
            reason: String::from("no such stream with this peer"),
        })
    }

    /// Acts on a frame [`Self::refusal`] let through.
    fn handle_frame(
        &mut self,
        from_peer: [u8; 32],
        frame: FramePayload,
        actions: &mut Vec<KernelAction>,
    ) {
        match frame {
            FramePayload::Hello { cipher_suites, .. } => {
                if let Some(suite) = negotiate_cipher(&self.supported_ciphers, &cipher_suites) {
                    actions.push(KernelAction::CipherNegotiated {
                        peer: from_peer,
                        suite,
                    });
                }
            }
            FramePayload::Ping { nonce, sent_ms } => {
                actions.push(KernelAction::SendFrame {
                    to_peer: from_peer,
                    frame: FramePayload::Pong {
                        nonce,
                        echoed_ms: sent_ms,
                    },
                });
            }
            FramePayload::Relay(sub) => match sub {
                RelaySubFrame::Offer { .. } if !self.is_trusted(&from_peer) => {
                    actions.push(KernelAction::UntrustedPeer { peer: from_peer });
                }
                RelaySubFrame::Offer {
                    relay_id, region, ..
                } => {
                    if self.relay_hub.register_offer(relay_id, region.clone()) {
                        actions.push(KernelAction::RelayAccepted { relay_id, region });
                    } else {
                        actions.push(KernelAction::RelayRejected {
                            region,
                            reason: String::from("relay region denied by residency_allow"),
                        });
                    }
                }
                RelaySubFrame::Connect {
                    target_peer,
                    region,
                    cap_cose1_cbor,
                } => {
                    let refused = self.relay_hub.refusal(&from_peer, &target_peer, &region);
                    actions.push(match refused {
                        Some(reason) => KernelAction::RelayRejected {
                            region,
                            reason: String::from(reason),
                        },
                        None => KernelAction::CircuitRequested {
                            from_peer,
                            target_peer,
                            cap_cose1_cbor,
                        },
                    });
                }
                RelaySubFrame::Data {
                    circuit_id,
                    ciphertext,
                } => actions.extend(self.relay_hub.forward(from_peer, circuit_id, ciphertext)),
                // For the end of a circuit, which is not this state machine.
                RelaySubFrame::Inbound { .. } => {}
            },
            FramePayload::Gossip(sub) => match sub {
                GossipSubFrame::Advert { signed_advert_cbor } => {
                    if let Ok(advert) = minicbor::decode::<PeerAdvert>(&signed_advert_cbor) {
                        let peer_id = advert.host_id;
                        let epoch = advert.epoch;
                        if peer_id != from_peer {
                            actions.push(sender_rejected(from_peer));
                        } else if !self.is_trusted(&from_peer) {
                            actions.push(KernelAction::UntrustedPeer { peer: from_peer });
                        } else if self.directory.upsert(advert, self.now_ms) {
                            actions.push(KernelAction::AdvertAccepted { peer_id, epoch });
                        }
                    }
                }
                GossipSubFrame::Election { .. } if !self.is_trusted(&from_peer) => {
                    actions.push(KernelAction::UntrustedPeer { peer: from_peer });
                }
                GossipSubFrame::Election {
                    term,
                    candidate_epoch,
                    candidate_id,
                } => {
                    if self.election.observe(term, candidate_epoch, candidate_id) {
                        actions.push(KernelAction::LeaderChanged {
                            term,
                            leader: candidate_id,
                        });
                    }
                }
                GossipSubFrame::Revoke { .. } | GossipSubFrame::PunchCandidate { .. } => {}
            },
            FramePayload::StreamOpen {
                stream_id,
                qos_class,
                domain_id,
                ..
            } => {
                actions.push(KernelAction::StreamOpened {
                    stream_id,
                    domain_id,
                    qos_class,
                });
            }
            FramePayload::StreamData {
                stream_id,
                seq,
                payload,
                ..
            } => {
                actions.push(KernelAction::DeliverStreamData {
                    stream_id,
                    seq,
                    payload,
                });
            }
            FramePayload::StreamCredit {
                stream_id, ack_seq, ..
            } => {
                if let Some(st) = self.streams.get_mut(&stream_id) {
                    st.acknowledge(ack_seq);
                }
            }
            FramePayload::StreamResume {
                stream_id,
                resume_mac,
                ack_seq,
            } => {
                if let Some(st) = self.streams.get_mut(&stream_id) {
                    let expected = compute_resume_mac(&st.session_key, &stream_id, ack_seq);
                    if !ct_eq_32(&resume_mac, &expected) {
                        actions.push(KernelAction::StreamRejected {
                            stream_id,
                            reason: String::from("invalid 1-RTT StreamResume MAC"),
                        });
                    } else if ack_seq.max(st.highest_acked_seq) < st.dropped_through {
                        actions.push(KernelAction::StreamRejected {
                            stream_id,
                            reason: String::from("the frames to replay are no longer kept"),
                        });
                    } else {
                        st.nat_dropped = false;
                        st.acknowledge(ack_seq);
                        let to_replay = st.replay();
                        let count = to_replay.len();
                        for f in to_replay {
                            actions.push(KernelAction::SendFrame {
                                to_peer: from_peer,
                                frame: FramePayload::StreamData {
                                    stream_id,
                                    seq: f.seq,
                                    digest: None,
                                    payload: f.payload,
                                },
                            });
                        }
                        actions.push(KernelAction::StreamResumed {
                            stream_id,
                            ack_seq: st.highest_acked_seq,
                            replayed_frames: count,
                        });
                    }
                }
            }
            FramePayload::StreamClose { stream_id, code } => {
                self.close(stream_id);
                actions.push(KernelAction::StreamClosed { stream_id, code });
            }
            FramePayload::Pong { .. } | FramePayload::Close { .. } => {}
        }
    }
}

fn sender_rejected(peer: [u8; 32]) -> KernelAction {
    KernelAction::SenderRejected {
        peer,
        reason: String::from("a peer may only name itself as a frame's sender"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Opcode;
    use alloc::vec;

    const LOCAL: [u8; 32] = [1; 32];
    const OWNER: [u8; 32] = [2; 32];
    const STRANGER: [u8; 32] = [3; 32];
    const STREAM: [u8; 16] = [0xaa; 16];
    const KEY: [u8; 32] = [0x55; 32];

    fn new_kernel() -> MeshKernel {
        MeshKernel::new(LOCAL, 16, Vec::new())
    }

    fn receive(
        kernel: &mut MeshKernel,
        from_peer: [u8; 32],
        frame: FramePayload,
    ) -> Vec<KernelAction> {
        kernel.handle_event(KernelEvent::FrameReceived { from_peer, frame })
    }

    fn open_frame() -> FramePayload {
        FramePayload::StreamOpen {
            stream_id: STREAM,
            qos_class: 1,
            domain_id: String::from("core/data"),
            cap_cose1_cbor: Vec::new(),
            traceparent: None,
        }
    }

    fn resume_frame() -> FramePayload {
        FramePayload::StreamResume {
            stream_id: STREAM,
            resume_mac: compute_resume_mac(&KEY, &STREAM, 0),
            ack_seq: 0,
        }
    }

    /// A kernel with a stream open to `OWNER` and one frame it has not acknowledged.
    fn with_open_stream() -> MeshKernel {
        let mut kernel = new_kernel();
        kernel.handle_event(KernelEvent::RegisterStreamSession {
            peer: OWNER,
            stream_id: STREAM,
            opened_by_peer: true,
            qos_class: 1,
            domain_id: String::from("core/data"),
            session_key: KEY,
        });
        let opened = receive(&mut kernel, OWNER, open_frame());
        assert!(matches!(opened[..], [KernelAction::StreamOpened { .. }]));
        kernel.handle_event(KernelEvent::QueueOutboundData {
            stream_id: STREAM,
            seq: 1,
            payload: b"queued".to_vec(),
            sent: false,
        });
        kernel
    }

    /// Every frame that names a stream.
    fn stream_frames() -> Vec<FramePayload> {
        vec![
            open_frame(),
            FramePayload::StreamData {
                stream_id: STREAM,
                seq: 1,
                digest: None,
                payload: b"data".to_vec(),
            },
            FramePayload::StreamCredit {
                stream_id: STREAM,
                ack_seq: 1,
                credit_bytes: 0,
            },
            resume_frame(),
            FramePayload::StreamClose {
                stream_id: STREAM,
                code: 0,
            },
        ]
    }

    /// Every frame in which a peer states its own id.
    fn frames_naming(peer: [u8; 32]) -> Vec<FramePayload> {
        let advert = PeerAdvert {
            host_id: peer,
            epoch: 1,
            underlays: Vec::new(),
            wg_vip: [0; 16],
            capabilities_digest: [0; 32],
            published_at_ms: 0,
            ttl_ms: 1_000,
        };
        vec![
            FramePayload::Hello {
                version: 1,
                cipher_suites: vec![CipherSuite::X25519MlKem768ChaCha20Poly1305],
                capabilities_bits: 0,
                node_id: peer,
                region: String::from("uk-lon"),
            },
            FramePayload::Relay(RelaySubFrame::Offer {
                relay_id: peer,
                region: String::from("uk-lon"),
                ttl_ms: 1_000,
            }),
            FramePayload::Gossip(GossipSubFrame::Advert {
                signed_advert_cbor: minicbor::to_vec(&advert).unwrap(),
            }),
            FramePayload::Gossip(GossipSubFrame::Election {
                term: 1,
                candidate_epoch: 1,
                candidate_id: peer,
            }),
        ]
    }

    /// The code is the one other implementations compute, so its input is written out here byte by byte.
    #[test]
    fn a_resume_code_is_keyed_blake3_of_the_domain_the_stream_and_the_sequence_number() {
        let mut input = b"wire-mesh/stream-resume/v1".to_vec();
        input.extend([2; 16]);
        input.extend([4, 3, 2, 1, 0, 0, 0, 0]);
        assert_eq!(
            compute_resume_mac(&[1; 32], &[2; 16], 0x0102_0304),
            *blake3::keyed_hash(&[1; 32], &input).as_bytes()
        );
    }

    #[test]
    fn a_stream_frame_is_refused_from_any_peer_but_the_streams_own() {
        let mut failures = Vec::new();
        for frame in stream_frames() {
            let opcode = frame.opcode();
            let mut kernel = with_open_stream();
            let actions = receive(&mut kernel, STRANGER, frame);
            let refused = matches!(actions[..], [KernelAction::StreamRejected { .. }]);
            // The owner still finds the stream as it left it.
            let intact = receive(&mut kernel, OWNER, resume_frame()).contains(
                &KernelAction::StreamResumed {
                    stream_id: STREAM,
                    ack_seq: 0,
                    replayed_frames: 1,
                },
            );
            if !refused || !intact {
                failures.push((opcode, refused, intact));
            }
        }
        assert!(
            failures.is_empty(),
            "(frame, refused, intact): {failures:?}"
        );
    }

    #[test]
    fn a_stream_frame_is_accepted_from_the_streams_own_peer() {
        for frame in stream_frames() {
            let opcode = frame.opcode();
            let actions = receive(&mut with_open_stream(), OWNER, frame);
            assert!(
                !actions
                    .iter()
                    .any(|action| matches!(action, KernelAction::StreamRejected { .. })),
                "{opcode:?}: {actions:?}"
            );
        }
    }

    #[test]
    fn a_frame_for_a_stream_that_is_not_registered_is_refused() {
        let mut accepted = Vec::new();
        for frame in stream_frames() {
            let opcode = frame.opcode();
            let actions = receive(&mut new_kernel(), OWNER, frame);
            if !matches!(actions[..], [KernelAction::StreamRejected { .. }]) {
                accepted.push(opcode);
            }
        }
        assert!(accepted.is_empty(), "{accepted:?}");
    }

    #[test]
    fn registering_a_stream_id_in_use_is_refused_and_keeps_the_stream() {
        for peer in [OWNER, STRANGER] {
            let mut kernel = with_open_stream();
            let actions = kernel.handle_event(KernelEvent::RegisterStreamSession {
                peer,
                stream_id: STREAM,
                opened_by_peer: true,
                qos_class: 1,
                domain_id: String::from("core/data"),
                session_key: [0; 32],
            });
            assert!(matches!(actions[..], [KernelAction::StreamRejected { .. }]));
            let stream = &kernel.streams[&STREAM];
            assert_eq!((stream.peer, stream.session_key), (OWNER, KEY));
            assert_eq!(stream.unacked_outbound.len(), 1);
        }
    }

    #[test]
    fn a_frame_naming_its_sender_is_refused_from_any_other_peer() {
        let mut failures = Vec::new();
        for frame in frames_naming(OWNER) {
            let name = alloc::format!("{frame:?}");
            let mut kernel = new_kernel();
            kernel.trust_peer(OWNER);
            let accepted = receive(&mut kernel, OWNER, frame.clone());
            assert_eq!(accepted.len(), 1, "{name} from its own peer: {accepted:?}");

            let mut kernel = new_kernel();
            kernel.trust_peer(STRANGER);
            let actions = receive(&mut kernel, STRANGER, frame);
            let refused = matches!(actions[..], [KernelAction::SenderRejected { .. }]);
            let unchanged = kernel.directory.is_empty()
                && kernel.relay_hub.registered_relays.is_empty()
                && kernel.election.current_leader.is_none();
            if !unchanged || !refused {
                failures.push(name);
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    fn control_frames_from_a_peer_this_host_does_not_trust_change_nothing() {
        let mut changed = Vec::new();
        for frame in frames_naming(STRANGER) {
            let name = alloc::format!("{frame:?}");
            let mut kernel = new_kernel();
            receive(&mut kernel, STRANGER, frame);
            let unchanged = kernel.directory.is_empty()
                && kernel.relay_hub.registered_relays.is_empty()
                && kernel.election.current_leader.is_none();
            if !unchanged {
                changed.push(name);
            }
        }
        assert!(changed.is_empty(), "{changed:#?}");
    }

    #[test]
    fn an_election_term_advances_by_a_bounded_step() {
        let mut election = CoordinatorElection::default();
        assert!(!election.observe(u64::MAX, 1, OWNER));
        assert_eq!(election.current_leader, None);
        assert!(election.observe(1, 1, OWNER));
    }

    #[test]
    fn a_closed_stream_is_forgotten_and_frames_already_on_their_way_are_tolerated() {
        for closed_by_peer in [true, false] {
            let mut kernel = with_open_stream();
            if closed_by_peer {
                let close = FramePayload::StreamClose {
                    stream_id: STREAM,
                    code: 7,
                };
                let closed = KernelAction::StreamClosed {
                    stream_id: STREAM,
                    code: 7,
                };
                assert_eq!(receive(&mut kernel, OWNER, close), [closed]);
            } else {
                kernel.handle_event(KernelEvent::CloseStream { stream_id: STREAM });
            }
            assert!(kernel.streams.is_empty());
            assert!(!kernel.has_stream_with(&OWNER));

            for frame in stream_frames() {
                let opcode = frame.opcode();
                let from_owner = receive(&mut kernel, OWNER, frame.clone());
                let expected = match opcode {
                    Opcode::StreamData => matches!(
                        from_owner[..],
                        [KernelAction::SendFrame {
                            frame: FramePayload::StreamClose { .. },
                            ..
                        }]
                    ),
                    Opcode::StreamCredit | Opcode::StreamClose => from_owner.is_empty(),
                    _ => matches!(from_owner[..], [KernelAction::StreamRejected { .. }]),
                };
                assert!(expected, "{opcode:?}: {from_owner:?}");
                let from_stranger = receive(&mut kernel, STRANGER, frame);
                assert!(
                    matches!(from_stranger[..], [KernelAction::StreamRejected { .. }]),
                    "{opcode:?}: {from_stranger:?}"
                );
            }
            assert!(!register(&mut kernel, STREAM), "the id was used again");
        }
    }

    #[test]
    fn repeated_adverts_from_one_peer_keep_one_entry() {
        let mut directory = GossipDirectory::new(16);
        for epoch in 1..=1_000 {
            let advert = PeerAdvert {
                host_id: OWNER,
                epoch,
                underlays: Vec::new(),
                wg_vip: [0; 16],
                capabilities_digest: [0; 32],
                published_at_ms: 0,
                ttl_ms: 1_000,
            };
            assert!(directory.upsert(advert, 0));
        }
        assert_eq!((directory.by_touch.len(), directory.len()), (1, 1));
        assert_eq!(directory.purge_expired(1_000), 1);
        assert_eq!((directory.by_touch.len(), directory.len()), (0, 0));
    }

    fn queue(kernel: &mut MeshKernel, seq: u64, len: usize, sent: bool) -> bool {
        let actions = kernel.handle_event(KernelEvent::QueueOutboundData {
            stream_id: STREAM,
            seq,
            payload: vec![0; len],
            sent,
        });
        actions.is_empty()
    }

    fn held(kernel: &MeshKernel) -> usize {
        let stream = &kernel.streams[&STREAM];
        let held = cost_of_kept(stream);
        assert_eq!(stream.held, held);
        held
    }

    fn cost_of_kept(stream: &StreamState) -> usize {
        stream
            .unacked_outbound
            .iter()
            .map(|frame| buffered_cost(frame.payload.len()))
            .sum::<usize>()
    }

    fn resume_from(kernel: &mut MeshKernel, ack_seq: u64) -> Vec<KernelAction> {
        let frame = FramePayload::StreamResume {
            stream_id: STREAM,
            resume_mac: compute_resume_mac(&KEY, &STREAM, ack_seq),
            ack_seq,
        };
        receive(kernel, OWNER, frame)
    }

    #[test]
    fn sent_frames_make_way_for_newer_ones_and_a_resume_says_when_it_needs_them() {
        let mut kernel = with_open_stream();
        receive(
            &mut kernel,
            OWNER,
            FramePayload::StreamCredit {
                stream_id: STREAM,
                ack_seq: 1,
                credit_bytes: 0,
            },
        );
        for seq in 2..=64 {
            assert!(queue(&mut kernel, seq, 1024 * 1024, true));
            assert!(held(&kernel) <= STREAM_BUFFER_BYTES);
        }
        assert!(matches!(
            resume_from(&mut kernel, 1)[..],
            [KernelAction::StreamRejected { .. }]
        ));
        let dropped = kernel.streams[&STREAM].dropped_through;
        assert!(matches!(
            resume_from(&mut kernel, dropped).last(),
            Some(KernelAction::StreamResumed { replayed_frames, .. })
                if *replayed_frames as u64 == 64 - dropped
        ));
    }

    #[test]
    fn a_frame_not_yet_sent_is_never_dropped_for_another() {
        let mut kernel = with_open_stream();
        let mut queued = 1;
        while queue(&mut kernel, queued + 1, 1024 * 1024, false) {
            queued += 1;
        }
        assert!(held(&kernel) <= STREAM_BUFFER_BYTES);
        assert!(!queue(&mut kernel, queued + 1, 1024 * 1024, true));
        assert_eq!(kernel.streams[&STREAM].dropped_through, 0);
        assert_eq!(
            kernel.streams[&STREAM].unacked_outbound.len() as u64,
            queued
        );

        // A resume sends them, so they may be dropped from then on.
        resume_from(&mut kernel, 0);
        assert!(queue(&mut kernel, queued + 1, 1024 * 1024, false));
        assert!(held(&kernel) <= STREAM_BUFFER_BYTES);
    }

    #[test]
    fn empty_frames_count_towards_what_is_kept() {
        let mut kernel = with_open_stream();
        let most = STREAM_BUFFER_BYTES / buffered_cost(0);
        let kept = (2..)
            .take(most + 1)
            .take_while(|seq| queue(&mut kernel, *seq, 0, false))
            .count();
        assert!(kept < most);
    }

    #[test]
    fn one_frame_of_the_largest_size_is_kept_and_a_larger_one_is_refused() {
        let mut kernel = with_open_stream();
        kernel.streams.get_mut(&STREAM).unwrap().acknowledge(1);
        assert!(!queue(&mut kernel, 2, MAX_STREAM_PAYLOAD + 1, true));
        assert!(queue(&mut kernel, 2, MAX_STREAM_PAYLOAD, true));
        let replayed = resume_from(&mut kernel, 1);
        let [KernelAction::SendFrame { frame, .. }, _] = &replayed[..] else {
            panic!("{} actions", replayed.len());
        };
        assert!(frame.encode_frame().is_ok());
    }

    fn register_from(
        kernel: &mut MeshKernel,
        stream_id: [u8; 16],
        opened_by_peer: bool,
    ) -> Vec<KernelAction> {
        kernel.handle_event(KernelEvent::RegisterStreamSession {
            peer: OWNER,
            stream_id,
            opened_by_peer,
            qos_class: 1,
            domain_id: String::from("core/data"),
            session_key: KEY,
        })
    }

    fn register(kernel: &mut MeshKernel, stream_id: [u8; 16]) -> bool {
        register_from(kernel, stream_id, false).is_empty()
    }

    fn numbered(number: usize) -> [u8; 16] {
        let mut stream_id = STREAM;
        stream_id[..8].copy_from_slice(&number.to_be_bytes());
        stream_id
    }

    #[test]
    fn this_host_may_open_another_stream_only_once_it_has_closed_one() {
        let mut kernel = new_kernel();
        for number in 0..MAX_STREAMS_PER_PEER {
            assert!(register(&mut kernel, numbered(number)));
        }
        let next = numbered(MAX_STREAMS_PER_PEER);
        assert!(!register(&mut kernel, next));
        assert_eq!(kernel.streams.len(), MAX_STREAMS_PER_PEER);
        kernel.handle_event(KernelEvent::CloseStream {
            stream_id: numbered(0),
        });
        assert!(register(&mut kernel, next));
    }

    #[test]
    fn a_stream_a_peer_opens_past_its_limit_closes_its_least_used_one() {
        let mut kernel = new_kernel();
        let own = numbered(usize::MAX);
        assert!(register(&mut kernel, own));
        for number in 0..MAX_STREAMS_FROM_PEER {
            assert!(register_from(&mut kernel, numbered(number), true).is_empty());
        }
        let credit = FramePayload::StreamCredit {
            stream_id: numbered(0),
            ack_seq: 0,
            credit_bytes: 0,
        };
        receive(&mut kernel, OWNER, credit);
        let closed = KernelAction::StreamClosed {
            stream_id: numbered(1),
            code: 0,
        };
        let next = numbered(MAX_STREAMS_FROM_PEER);
        assert_eq!(register_from(&mut kernel, next, true), [closed]);
        assert_eq!(kernel.streams.len(), MAX_STREAMS_FROM_PEER + 1);
        assert!(kernel.streams.contains_key(&next) && kernel.streams.contains_key(&own));
    }

    const RELAYED: [u8; 16] = [0xC1; 16];
    const A: [u8; 32] = [0xA1; 32];
    const B: [u8; 32] = [0xB1; 32];
    const C: [u8; 32] = [0xC1; 32];

    fn relay_with(connected: &[[u8; 32]]) -> MeshKernel {
        let mut kernel = MeshKernel::new([1; 32], 8, [String::from("uk-lon")]);
        for peer in connected {
            assert!(kernel
                .handle_event(KernelEvent::PeerConnected { peer: *peer })
                .is_empty());
        }
        kernel
    }

    fn connect_in(
        kernel: &mut MeshKernel,
        from: [u8; 32],
        target_peer: [u8; 32],
        region: &str,
    ) -> Vec<KernelAction> {
        let connect = RelaySubFrame::Connect {
            target_peer,
            region: String::from(region),
            cap_cose1_cbor: vec![7],
        };
        receive(kernel, from, FramePayload::Relay(connect))
    }

    fn admit(
        kernel: &mut MeshKernel,
        from_peer: [u8; 32],
        target_peer: [u8; 32],
        fresh_id: [u8; 16],
    ) -> Vec<KernelAction> {
        kernel.handle_event(KernelEvent::AdmitCircuit {
            from_peer,
            target_peer,
            fresh_id,
        })
    }

    fn data(circuit_id: [u8; 16], ciphertext: &[u8]) -> FramePayload {
        FramePayload::Relay(RelaySubFrame::Data {
            circuit_id,
            ciphertext: ciphertext.to_vec(),
        })
    }

    #[test]
    fn simultaneous_connects_share_one_circuit() {
        let mut kernel = relay_with(&[A, B]);
        for (from, to) in [(A, B), (B, A)] {
            let requested = KernelAction::CircuitRequested {
                from_peer: from,
                target_peer: to,
                cap_cose1_cbor: vec![7],
            };
            assert_eq!(connect_in(&mut kernel, from, to, "uk-lon"), [requested]);
        }
        let first = admit(&mut kernel, A, B, RELAYED);
        let second = admit(&mut kernel, B, A, [0xC2; 16]);
        let told = |to, from| inbound(to, from, RELAYED, Vec::new());
        assert_eq!(first, [told(A, B), told(B, A)]);
        assert_eq!(second, [told(B, A), told(A, B)]);
        assert_eq!(kernel.relay_hub.circuits(), 1);
        // Each end's data reaches the other, naming who sent it.
        for (from, to) in [(A, B), (B, A)] {
            assert_eq!(
                receive(&mut kernel, from, data(RELAYED, b"sealed")),
                [inbound(to, from, RELAYED, b"sealed".to_vec())]
            );
        }
    }

    #[test]
    fn a_connect_that_is_not_admitted_allocates_and_announces_nothing() {
        let mut kernel = relay_with(&[A, B]);
        for (what, from, target, region) in [
            ("a target that is not connected", A, C, "uk-lon"),
            ("a sender with no connection to answer on", C, A, "uk-lon"),
            ("the sender itself", A, A, "uk-lon"),
            ("a region this relay may not serve", A, B, "us-east"),
        ] {
            let answer = connect_in(&mut kernel, from, target, region);
            assert!(
                matches!(answer[..], [KernelAction::RelayRejected { .. }]),
                "{what}: {answer:?}"
            );
        }
        // The target may go while the token is being checked.
        assert_eq!(connect_in(&mut kernel, A, B, "uk-lon").len(), 1);
        kernel.handle_event(KernelEvent::PeerDisconnected { peer: B });
        assert_eq!(admit(&mut kernel, A, B, RELAYED), []);
        assert_eq!(kernel.relay_hub.circuits(), 0);
    }

    #[test]
    fn data_goes_only_between_the_two_peers_of_a_live_circuit() {
        let mut kernel = relay_with(&[A, B, C]);
        admit(&mut kernel, A, B, RELAYED);
        for (what, from, frame) in [
            ("an unknown circuit", A, data([9; 16], b"sealed")),
            ("a sender outside the pair", C, data(RELAYED, b"sealed")),
            ("what would read as an announcement", A, data(RELAYED, b"")),
        ] {
            assert_eq!(receive(&mut kernel, from, frame), [], "{what}");
        }
        // Nor can another pair be given an id that is in use.
        assert_eq!(admit(&mut kernel, A, C, RELAYED), []);
        assert_eq!(kernel.relay_hub.circuits(), 1);
    }

    #[test]
    fn a_circuit_ends_when_either_peer_disconnects() {
        for gone in [A, B] {
            let mut kernel = relay_with(&[A, B, C]);
            admit(&mut kernel, A, B, RELAYED);
            admit(&mut kernel, A, C, [0xC2; 16]);
            kernel.handle_event(KernelEvent::PeerDisconnected { peer: gone });
            assert_eq!(kernel.relay_hub.circuits(), usize::from(gone == B));
            kernel.handle_event(KernelEvent::PeerConnected { peer: gone });
            for from in [A, B] {
                assert_eq!(receive(&mut kernel, from, data(RELAYED, b"sealed")), []);
            }
            // The next connect makes a circuit of its own.
            assert_eq!(
                admit(&mut kernel, B, A, [0xC3; 16])[0],
                inbound(B, A, [0xC3; 16], Vec::new())
            );
        }
    }
}
