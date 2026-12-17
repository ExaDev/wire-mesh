//! Sans-I/O `MeshKernel` state machine:
//! - Bounded LRU + TTL + monotonic freshness `GossipDirectory`
//! - Deterministic `CoordinatorElection`
//! - Blind `RelayHub` enforcing `residency_allow` region constraints
//! - 3-lane HoL-isolated stream state + 1-RTT keyed `STREAM_RESUME` MAC verification

use crate::cose::PeerAdvert;
use crate::frame::{CipherSuite, FramePayload, GossipSubFrame, RelaySubFrame, negotiate_cipher};
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Keyed BLAKE3 1-RTT resume authenticator over `(stream_id, ack_seq)`.
pub fn compute_resume_mac(
    session_key: &[u8; 32],
    stream_id: &[u8; 16],
    ack_seq: u64,
) -> [u8; 32] {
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
    lru_queue: VecDeque<([u8; 32], u64)>,
}

impl GossipDirectory {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            tick_counter: 0,
            entries: BTreeMap::new(),
            lru_queue: VecDeque::new(),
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
        if let Some(existing) = self.entries.get(&advert.peer_id) {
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

        while self.entries.len() >= self.max_entries && !self.entries.contains_key(&advert.peer_id)
        {
            if let Some((old_id, old_tick)) = self.lru_queue.pop_front() {
                if let Some(cur) = self.entries.get(&old_id) {
                    if cur.last_touch_tick == old_tick {
                        self.entries.remove(&old_id);
                    }
                }
            } else {
                break;
            }
        }

        self.tick_counter = self.tick_counter.saturating_add(1);
        let tick = self.tick_counter;
        let peer_id = advert.peer_id;
        self.entries.insert(
            peer_id,
            DirectoryEntry {
                advert,
                last_touch_tick: tick,
            },
        );
        self.lru_queue.push_back((peer_id, tick));
        true
    }

    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, v| now_ms < v.advert.published_at_ms.saturating_add(v.advert.ttl_ms));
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
    pub fn observe(&mut self, term: u64, epoch: u64, candidate_id: [u8; 32]) -> bool {
        let replace = if term > self.current_term {
            true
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

/// Blind relay hub enforcing `residency_allow` region constraints before forwarding.
#[derive(Debug, Clone, Default)]
pub struct RelayHub {
    pub allowed_regions: BTreeSet<String>,
    pub registered_relays: BTreeMap<[u8; 32], String>,
}

impl RelayHub {
    pub fn new(allowed_regions: impl IntoIterator<Item = String>) -> Self {
        Self {
            allowed_regions: allowed_regions.into_iter().collect(),
            registered_relays: BTreeMap::new(),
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
}

#[derive(Debug, Clone)]
pub struct BufferedFrame {
    pub seq: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct StreamState {
    pub stream_id: [u8; 16],
    pub qos_class: u8,
    pub domain_id: String,
    pub session_key: [u8; 32],
    pub highest_acked_seq: u64,
    pub nat_dropped: bool,
    pub unacked_outbound: Vec<BufferedFrame>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KernelEvent {
    AdvanceClockMs { now_ms: u64 },
    RegisterStreamSession {
        stream_id: [u8; 16],
        qos_class: u8,
        domain_id: String,
        session_key: [u8; 32],
    },
    QueueOutboundData {
        stream_id: [u8; 16],
        seq: u64,
        payload: Vec<u8>,
    },
    SimulateNatDrop { stream_id: [u8; 16] },
    FrameReceived { from_peer: [u8; 32], frame: FramePayload },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KernelAction {
    SendFrame { to_peer: [u8; 32], frame: FramePayload },
    CipherNegotiated { peer: [u8; 32], suite: CipherSuite },
    RelayAccepted { relay_id: [u8; 32], region: String },
    RelayRejected { region: String, reason: String },
    AdvertAccepted { peer_id: [u8; 32], epoch: u64 },
    LeaderChanged { term: u64, leader: [u8; 32] },
    StreamOpened { stream_id: [u8; 16], domain_id: String, qos_class: u8 },
    DeliverStreamData { stream_id: [u8; 16], seq: u64, payload: Vec<u8> },
    StreamResumed { stream_id: [u8; 16], ack_seq: u64, replayed_frames: usize },
    StreamRejected { stream_id: [u8; 16], reason: String },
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
        }
    }

    pub fn handle_event(&mut self, event: KernelEvent) -> Vec<KernelAction> {
        let mut actions = Vec::new();
        match event {
            KernelEvent::AdvanceClockMs { now_ms } => {
                self.now_ms = self.now_ms.max(now_ms);
                self.directory.purge_expired(self.now_ms);
            }
            KernelEvent::RegisterStreamSession {
                stream_id,
                qos_class,
                domain_id,
                session_key,
            } => {
                self.streams.insert(
                    stream_id,
                    StreamState {
                        stream_id,
                        qos_class,
                        domain_id,
                        session_key,
                        highest_acked_seq: 0,
                        nat_dropped: false,
                        unacked_outbound: Vec::new(),
                    },
                );
            }
            KernelEvent::QueueOutboundData {
                stream_id,
                seq,
                payload,
            } => {
                if let Some(st) = self.streams.get_mut(&stream_id) {
                    st.unacked_outbound.push(BufferedFrame { seq, payload });
                }
            }
            KernelEvent::SimulateNatDrop { stream_id } => {
                if let Some(st) = self.streams.get_mut(&stream_id) {
                    st.nat_dropped = true;
                }
            }
            KernelEvent::FrameReceived { from_peer, frame } => {
                match frame {
                    FramePayload::Hello {
                        cipher_suites,
                        ..
                    } => {
                        if let Some(suite) = negotiate_cipher(&self.supported_ciphers, &cipher_suites)
                        {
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
                        RelaySubFrame::Offer {
                            relay_id,
                            region,
                            ..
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
                        RelaySubFrame::Connect { region, .. } => {
                            if !self.relay_hub.check_region(&region) {
                                actions.push(KernelAction::RelayRejected {
                                    region,
                                    reason: String::from("connect region denied by residency_allow"),
                                });
                            }
                        }
                        RelaySubFrame::Data { .. } | RelaySubFrame::Inbound { .. } => {}
                    },
                    FramePayload::Gossip(sub) => match sub {
                        GossipSubFrame::Advert { signed_advert_cbor } => {
                            if let Ok(advert) = minicbor::decode::<PeerAdvert>(&signed_advert_cbor)
                            {
                                let peer_id = advert.peer_id;
                                let epoch = advert.epoch;
                                if self.directory.upsert(advert, self.now_ms) {
                                    actions.push(KernelAction::AdvertAccepted { peer_id, epoch });
                                }
                            }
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
                            st.highest_acked_seq = st.highest_acked_seq.max(ack_seq);
                            st.unacked_outbound.retain(|f| f.seq > st.highest_acked_seq);
                        }
                    }
                    FramePayload::StreamResume {
                        stream_id,
                        resume_mac,
                        ack_seq,
                    } => {
                        if let Some(st) = self.streams.get_mut(&stream_id) {
                            let expected = compute_resume_mac(&st.session_key, &stream_id, ack_seq);
                            if ct_eq_32(&resume_mac, &expected) {
                                st.nat_dropped = false;
                                st.highest_acked_seq = st.highest_acked_seq.max(ack_seq);
                                st.unacked_outbound.retain(|f| f.seq > st.highest_acked_seq);
                                let to_replay: Vec<BufferedFrame> = st.unacked_outbound.clone();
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
                            } else {
                                actions.push(KernelAction::StreamRejected {
                                    stream_id,
                                    reason: String::from("invalid 1-RTT StreamResume MAC"),
                                });
                            }
                        } else {
                            actions.push(KernelAction::StreamRejected {
                                stream_id,
                                reason: String::from("unknown stream_id on StreamResume"),
                            });
                        }
                    }
                    FramePayload::Pong { .. }
                    | FramePayload::Close { .. }
                    | FramePayload::StreamClose { .. } => {}
                }
            }
        }
        actions
    }
}
