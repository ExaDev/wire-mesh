//! Eviction is reproduced as the runtime performs it: a second hub is built over the same sockets, with nothing but what each one keeps.

use super::*;

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::Semaphore;
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::domain::gossip_directory::MAX_ADVERT_BYTES;
use wire_mesh_kernel::domain::{prove_device, sign_peer_advert, AdvertLimits, ProvenDevices};
use wire_mesh_kernel::ports::{Identity, KeyValueStorage};
use wire_mesh_kernel::wire::data::{DataHaveFrame, DataRequestFrame};
use wire_mesh_kernel::wire::decode_frame;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::transport::{
    DeviceChallengeFrame, GossipFrame, PeerAdvert, PingFrame, PongFrame, RelayConnectFrame,
    RelayInboundFrame,
};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};

use crate::mailbox_limits::{MAILBOX_LIMITS, PROVEN_LIMITS};
use crate::row_budget::ROWS_PER_WRITE;
use crate::unsent::{MAX_ADVERTS_BEHIND_BYTES, MAX_BEHIND_BYTES};

const HUB: &str = "hub.example.com";
/// What the hub reports when it refuses a frame for what its source has spent.
const BEYOND_BUDGET: &str = "ignored a pairing beyond what a source may have saved";

const HUB_ADDRESS: &str = "wss://hub.example.com/";

/// The most the runtime keeps on a socket (<https://developers.cloudflare.com/durable-objects/api/websockets/>).
const MAX_ATTACHMENT_BYTES: usize = 16 * 1024;

#[derive(Default)]
struct Wire {
    sent: Vec<Vec<u8>>,
    challenges: Vec<DeviceChallengeFrame>,
    closed: Option<u16>,
    kept: Option<Kept>,
    refuses_state: bool,
    /// Whether its client takes nothing, and how much waits for it then.
    takes_nothing: bool,
    unsent: usize,
    broken: bool,
    /// Whether its client has closed it. Once the hub has too, the runtime calls it closed whatever still waits.
    left: bool,
    /// Whether it takes no state, as if every one were too large, but only what stands for one.
    takes_numbers_only: bool,
    source: Option<SourceTag>,
}

#[derive(Clone, Default)]
struct FakeSocket(Arc<Mutex<Wire>>);

impl FakeSocket {
    fn wire(&self) -> MutexGuard<'_, Wire> {
        self.0.lock().expect("wire")
    }

    /// The frames sent since this was last asked, without the hub's challenge.
    fn frames(&self) -> Vec<Frame> {
        let mut wire = self.wire();
        let mut frames = Vec::new();
        for message in std::mem::take(&mut wire.sent) {
            match decode_frame(&message).expect("a frame") {
                Frame::DeviceChallenge(challenge) => wire.challenges.push(challenge),
                frame => frames.push(frame),
            }
        }
        frames
    }

    /// Every challenge sent to it. The other frames sent since they were last asked for are gone.
    fn challenges(&self) -> Vec<DeviceChallengeFrame> {
        self.frames();
        self.wire().challenges.clone()
    }
}

impl HubSocket for FakeSocket {
    fn send(&self, message: &[u8]) -> Result<(), CoreError> {
        let mut wire = self.wire();
        wire.sent.push(message.to_vec());
        if wire.takes_nothing {
            wire.unsent += message.len();
        }
        Ok(())
    }

    fn unsent(&self) -> Option<usize> {
        Some(self.wire().unsent)
    }

    fn broken(&self) -> bool {
        self.wire().broken
    }

    fn released(&self) -> bool {
        false
    }

    fn close(&self, code: u16, _reason: &str) -> Result<(), CoreError> {
        let mut wire = self.wire();
        wire.closed = Some(code);
        wire.broken |= wire.left;
        Ok(())
    }

    fn keep(&self, state: Option<&CborValue>) -> Result<(), CoreError> {
        let mut wire = self.wire();
        let size = state.map_or(0, |state| wire_mesh_kernel::wire::to_vec(state).len());
        let too_large = size > MAX_ATTACHMENT_BYTES
            || wire.takes_numbers_only
                && state != Some(&unsaved_to_value())
                && state.and_then(stored_from_value).is_none();
        if wire.refuses_state || too_large {
            return Err(CoreError::Transport("too large".to_owned()));
        }
        wire.kept = state.cloned().map(Kept::Value);
        Ok(())
    }

    fn kept(&self) -> Kept {
        self.wire().kept.clone().unwrap_or(Kept::Nothing)
    }

    fn source(&self) -> Option<SourceTag> {
        self.wire().source
    }
}

struct Peer {
    identity: NodeIdentity,
    id: SocketId,
    socket: FakeSocket,
}

impl Peer {
    fn new(id: SocketId) -> Self {
        Self {
            identity: NodeIdentity::generate_es256(),
            id,
            socket: FakeSocket::default(),
        }
    }

    fn device(&self) -> DeviceId {
        *self.identity.device_id()
    }

    /// Its answer to the challenge sent to `at`, over a connection that dialled `address`.
    async fn proof(&self, at: &FakeSocket, address: &str) -> Frame {
        let challenges = at.challenges();
        let challenge = challenges.last().expect("a challenge");
        let proof = prove_device(&self.identity, challenge, address).await;
        Frame::DeviceProof(proof.expect("prove"))
    }

    async fn advert(&self, extra: CanonicalMap<String, CborValue>) -> Frame {
        self.advert_at(1_861_833_600, extra).await
    }

    async fn advert_at(
        &self,
        snapshot_seconds: i64,
        extra: CanonicalMap<String, CborValue>,
    ) -> Frame {
        let mut advert = PeerAdvert {
            device: self.device(),
            addresses: vec!["203.0.113.5:4433".to_owned()],
            snapshot_seconds,
            identity_key: self.identity.identity_key().clone(),
            signature: Vec::new(),
            extra,
        };
        sign_peer_advert(&self.identity, &mut advert)
            .await
            .expect("sign");
        Frame::Gossip(GossipFrame {
            peers: vec![advert],
        })
    }
}

type Lines = Arc<Mutex<Vec<String>>>;

/// States stored in memory.
#[derive(Default)]
struct States {
    stored: Mutex<HashMap<StateId, StoredState>>,
    even_at: Mutex<HashMap<SourceTag, u64>>,
    saves: AtomicU64,
    restarts: Mutex<Restarts>,
    /// How often those were written.
    restarts_noted: AtomicU64,
    /// Whether it writes nothing, as when the account has no rows left.
    full: std::sync::atomic::AtomicBool,
    /// How many of the next times the restarts are written fail.
    restarts_failing: AtomicU64,
    /// Whether the restarts cannot be read.
    unreadable: std::sync::atomic::AtomicBool,
}

impl States {
    fn stored(&self) -> MutexGuard<'_, HashMap<StateId, StoredState>> {
        self.stored.lock().expect("states")
    }
}

impl StateStore for States {
    fn put(&self, id: StateId, state: &StoredState) -> Result<(), CoreError> {
        if self.full.load(Ordering::Relaxed) {
            return Err(CoreError::Storage("full".to_owned()));
        }
        self.saves.fetch_add(1, Ordering::Relaxed);
        self.stored().insert(id, state.clone());
        Ok(())
    }

    fn get(&self, id: StateId) -> Result<Option<StoredState>, CoreError> {
        Ok(self.stored().get(&id).cloned())
    }

    fn remove(&self, id: StateId) -> Result<(), CoreError> {
        self.stored().remove(&id);
        Ok(())
    }

    fn ids(&self) -> Result<Vec<StateId>, CoreError> {
        Ok(self.stored().keys().copied().collect())
    }

    fn even_at(&self, source: SourceTag) -> Result<u64, CoreError> {
        let even_at = self.even_at.lock().expect("spent");
        Ok(even_at.get(&source).copied().unwrap_or(0))
    }

    fn set_even_at(&self, source: SourceTag, at_ms: u64) -> Result<(), CoreError> {
        self.even_at.lock().expect("spent").insert(source, at_ms);
        Ok(())
    }

    fn forget_even(&self, now_ms: u64) -> Result<(), CoreError> {
        let mut even_at = self.even_at.lock().expect("spent");
        even_at.retain(|_, at_ms| *at_ms > now_ms);
        Ok(())
    }

    fn restarts(&self) -> Result<Restarts, CoreError> {
        if self.unreadable.load(Ordering::Relaxed) {
            return Err(CoreError::Storage("unreadable".to_owned()));
        }
        Ok(*self.restarts.lock().expect("restarts"))
    }

    fn set_restarts(&self, restarts: Restarts) -> Result<(), CoreError> {
        self.restarts_noted.fetch_add(1, Ordering::Relaxed);
        let failing = self.restarts_failing.load(Ordering::Relaxed);
        if failing > 0 {
            self.restarts_failing.store(failing - 1, Ordering::Relaxed);
            return Err(CoreError::Storage("failed".to_owned()));
        }
        *self.restarts.lock().expect("restarts") = restarts;
        Ok(())
    }
}

/// A clock that stands still until it is moved.
struct StoppedClock(AtomicU64);

impl StoppedClock {
    fn pass(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::Relaxed);
    }
}

impl Clock for StoppedClock {
    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct Host {
    storage: Arc<dyn KeyValueStorage>,
    states: Arc<States>,
    clock: Arc<StoppedClock>,
    lines: Lines,
    required_for_writes: bool,
    banned: HashSet<DeviceId>,
}

impl Host {
    fn new() -> Self {
        Self {
            required_for_writes: false,
            banned: HashSet::new(),
            storage: Arc::new(MemoryStorage::new()),
            states: Arc::default(),
            clock: Arc::new(StoppedClock(AtomicU64::new(1_861_833_600_000))),
            lines: Lines::default(),
        }
    }

    /// The hub a new object builds from the sockets of `peers`.
    fn wake(&self, peers: &[&Peer]) -> HibernatingHub<FakeSocket> {
        let lines = Arc::clone(&self.lines);
        HibernatingHub::new(
            peers
                .iter()
                .map(|peer| (peer.id, peer.socket.clone()))
                .collect(),
            Surroundings {
                mailbox: HubMailbox::new(Arc::clone(&self.storage), MAILBOX_LIMITS),
                device_proof: DeviceProofOptions {
                    hub_names: vec![HUB.to_owned()],
                    proven: ProvenDevices::new(Arc::clone(&self.storage), PROVEN_LIMITS),
                    required_for_writes: self.required_for_writes,
                },
                banned: self.banned.clone(),
                states: self.states.clone(),
                clock: self.clock.clone(),
                report: Arc::new(move |line: &str| {
                    lines.lock().expect("lines").push(line.to_owned());
                }),
            },
        )
    }

    fn lines(&self) -> Vec<String> {
        std::mem::take(&mut self.lines.lock().expect("lines"))
    }
}

async fn deliver(hub: &HibernatingHub<FakeSocket>, from: &Peer, frame: &Frame) {
    hub.message(from.id, Message::Binary(encode_frame(frame)))
        .await
        .expect("message");
}

async fn gossip(hub: &HibernatingHub<FakeSocket>, peers: &[&Peer]) {
    for peer in peers {
        deliver(hub, peer, &peer.advert(CanonicalMap::new()).await).await;
    }
}

fn connect(to: &Peer) -> Frame {
    Frame::RelayConnect(RelayConnectFrame {
        target_device: to.device(),
        source_device: None,
    })
}

fn data(to: Option<&Peer>, from: Option<&Peer>) -> Frame {
    Frame::RelayData(RelayDataFrame {
        payload: vec![0xde, 0xad, 0xbe, 0xef],
        to_device: to.map(Peer::device),
        from_device: from.map(Peer::device),
    })
}

fn quiet(peers: &[&Peer]) {
    for peer in peers {
        peer.socket.wire().sent.clear();
    }
}

/// `a` and `b`, connected and paired by a relay-connect from `a`, with nothing of that left to read.
async fn paired(host: &Host) -> (HibernatingHub<FakeSocket>, Peer, Peer) {
    let (a, b) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[&a, &b]);
    gossip(&hub, &[&a, &b]).await;
    deliver(&hub, &a, &connect(&b)).await;
    quiet(&[&a, &b]);
    (hub, a, b)
}

#[tokio::test]
async fn clients_find_each_other_pair_and_relay() {
    let host = Host::new();
    let (a, b) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[]);
    hub.accept(a.id, a.socket.clone());
    hub.accept(b.id, b.socket.clone());
    let (from_a, from_b) = (
        a.advert(CanonicalMap::new()).await,
        b.advert(CanonicalMap::new()).await,
    );
    deliver(&hub, &a, &from_a).await;
    assert_eq!(b.socket.frames(), std::slice::from_ref(&from_a));
    assert!(a.socket.frames().is_empty());
    // The second is also caught up on the devices that gossiped before it.
    deliver(&hub, &b, &from_b).await;
    assert_eq!(a.socket.frames(), [from_b]);
    assert_eq!(b.socket.frames(), [from_a]);

    deliver(&hub, &a, &connect(&b)).await;
    assert_eq!(
        b.socket.frames(),
        [Frame::RelayInbound(RelayInboundFrame {
            source_device: a.device(),
            target_device: Some(b.device()),
        })]
    );
    deliver(&hub, &a, &data(None, None)).await;
    assert_eq!(b.socket.frames(), [data(None, Some(&a))]);
    deliver(&hub, &b, &data(Some(&a), None)).await;
    assert_eq!(a.socket.frames(), [data(Some(&a), Some(&b))]);
    deliver(&hub, &a, &Frame::Ping(PingFrame)).await;
    assert_eq!(a.socket.frames(), [Frame::Pong(PongFrame)]);
}

#[tokio::test]
async fn a_pairing_outlives_each_object_that_serves_it() {
    let host = Host::new();
    let (_, a, b) = paired(&host).await;
    let woken = host.wake(&[&a, &b]);
    deliver(&woken, &b, &data(Some(&a), None)).await;
    assert_eq!(a.socket.frames(), [data(Some(&a), Some(&b))]);
    let again = host.wake(&[&b, &a]);
    deliver(&again, &a, &data(None, None)).await;
    assert_eq!(b.socket.frames(), [data(None, Some(&a))]);
}

#[tokio::test]
async fn a_device_registered_before_an_eviction_can_be_paired_after_it() {
    let host = Host::new();
    let (a, b) = (Peer::new(0), Peer::new(1));
    gossip(&host.wake(&[&a, &b]), &[&a, &b]).await;
    quiet(&[&a, &b]);
    deliver(&host.wake(&[&a, &b]), &a, &connect(&b)).await;
    assert_eq!(b.socket.frames().len(), 1);
}

#[tokio::test]
async fn a_pairing_whose_peer_left_while_no_object_ran_is_gone() {
    let host = Host::new();
    let (_, a, b) = paired(&host).await;
    deliver(&host.wake(&[&a]), &a, &data(None, None)).await;
    assert!(b.socket.frames().is_empty());
}

#[tokio::test]
async fn several_pairings_of_one_connection_are_all_restored() {
    let host = Host::new();
    let (hub, a, b) = paired(&host).await;
    let c = Peer::new(2);
    hub.accept(c.id, c.socket.clone());
    gossip(&hub, &[&c]).await;
    deliver(&hub, &c, &connect(&b)).await;
    quiet(&[&a, &b, &c]);
    let woken = host.wake(&[&a, &b, &c]);
    deliver(&woken, &b, &data(Some(&a), None)).await;
    assert_eq!(a.socket.frames(), [data(Some(&a), Some(&b))]);
    assert!(c.socket.frames().is_empty());
    // Unaddressed data goes to the pairing made last.
    deliver(&woken, &b, &data(None, None)).await;
    assert_eq!(c.socket.frames(), [data(None, Some(&b))]);
}

#[tokio::test]
async fn a_socket_keeps_its_state_up_to_date() {
    let host = Host::new();
    let (hub, a, b) = paired(&host).await;
    let state = || match a.socket.kept() {
        Kept::Value(value) => state_from_value(&value).expect("known layout"),
        other => panic!("{other:?}"),
    };
    assert_eq!(state().device, Some(a.device()));
    assert_eq!(state().adverts.len(), 1);
    assert_eq!(state().paired_devices, [b.device()]);
    assert_eq!(state().most_recent_device, Some(b.device()));
    hub.forget(b.id);
    assert!(state().paired_devices.is_empty());
    assert_eq!(state().most_recent_device, None);
}

#[tokio::test]
async fn a_client_whose_state_cannot_be_read_is_told_to_connect_again() {
    for kept in [Kept::Unreadable, Kept::Value(CborValue::UInt(1))] {
        let host = Host::new();
        let (_, a, b) = paired(&host).await;
        a.socket.wire().kept = Some(kept);
        let woken = host.wake(&[&a, &b]);
        assert_eq!(a.socket.wire().closed, Some(CLOSE_SERVICE_RESTART));
        assert_eq!(b.socket.wire().closed, None);
        assert_eq!(
            host.lines(),
            ["closed a connection whose state could not be read"]
        );
        deliver(&woken, &a, &data(None, None)).await;
        assert!(b.socket.frames().is_empty());
        // The other client is served, and its half of the pairing is gone.
        deliver(&woken, &b, &data(None, None)).await;
        assert!(a.socket.frames().is_empty());
        deliver(&woken, &b, &Frame::Ping(PingFrame)).await;
        assert_eq!(b.socket.frames(), [Frame::Pong(PongFrame)]);
    }
}

#[tokio::test]
async fn a_connection_whose_state_cannot_be_kept_is_still_served() {
    let host = Host::new();
    let (a, b) = (Peer::new(0), Peer::new(1));
    a.socket.wire().refuses_state = true;
    let hub = host.wake(&[&a, &b]);
    gossip(&hub, &[&a]).await;
    assert_eq!(b.socket.frames().len(), 1);
    // Once for its challenge and once for its advert.
    assert_eq!(
        host.lines(),
        ["a connection's state was not kept: transport: too large"; 2]
    );
}

#[tokio::test]
async fn broken_bytes_and_text_close_only_their_own_socket() {
    let host = Host::new();
    let (hub, a, b) = paired(&host).await;
    let (c, d) = (Peer::new(2), Peer::new(3));
    for peer in [&c, &d] {
        hub.accept(peer.id, peer.socket.clone());
    }
    hub.message(c.id, Message::Binary(vec![0xff, 0x00]))
        .await
        .expect("message");
    hub.message(d.id, Message::Text).await.expect("message");
    for peer in [&c, &d] {
        assert_eq!(peer.socket.wire().closed, Some(CLOSE_PROTOCOL_ERROR));
        deliver(&hub, peer, &Frame::Ping(PingFrame)).await;
        assert!(peer.socket.frames().is_empty());
    }
    deliver(&hub, &a, &data(None, None)).await;
    assert_eq!(b.socket.frames().len(), 1);
}

#[tokio::test]
async fn a_frame_outside_the_schema_is_dropped_and_the_socket_stays_open() {
    let host = Host::new();
    let (hub, a, _) = paired(&host).await;
    // {"type": "from-the-future"}
    let mut unknown = vec![0xa1, 0x64];
    unknown.extend_from_slice(b"type\x6ffrom-the-future");
    hub.message(a.id, Message::Binary(unknown))
        .await
        .expect("message");
    assert_eq!(a.socket.wire().closed, None);
    deliver(&hub, &a, &Frame::Ping(PingFrame)).await;
    assert_eq!(a.socket.frames(), [Frame::Pong(PongFrame)]);
}

#[tokio::test]
async fn an_advert_that_says_more_than_the_policy_allows_reaches_nobody() {
    let host = Host::new();
    let (a, b) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[&a, &b]);
    let about = |entries: &[(&str, &str)]| {
        let mut fields = CanonicalMap::new();
        for (key, value) in entries {
            fields
                .insert(
                    CborValue::Text((*key).to_owned()),
                    CborValue::Text((*value).to_owned()),
                )
                .expect("unique keys");
        }
        [("agent/self".to_owned(), CborValue::Map(fields))]
            .into_iter()
            .collect::<CanonicalMap<_, _>>()
    };
    let named = [("name", "a"), ("harness", "h")];
    let told = [named[0], named[1], ("cwd", "/home/x/p")];
    deliver(&hub, &a, &a.advert(about(&told)).await).await;
    assert!(b.socket.frames().is_empty());
    assert_eq!(
        host.lines(),
        ["refused an advert carrying the extension \"agent/self\""]
    );
    deliver(&hub, &a, &a.advert(about(&named)).await).await;
    assert_eq!(b.socket.frames().len(), 1);
}

#[tokio::test]
async fn a_log_taken_by_one_object_is_served_by_the_next() {
    let host = Host::new();
    let (a, b) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[&a]);
    gossip(&hub, &[&a]).await;
    let entries = DataEntriesFrame {
        peer: a.device(),
        from_seq: 0,
        entries: vec![b"one".to_vec(), b"two".to_vec()],
    };
    deliver(
        &hub,
        &a,
        &Frame::DataHave(DataHaveFrame {
            peer: a.device(),
            head_seq: 2,
        }),
    )
    .await;
    let request = Frame::DataRequest(DataRequestFrame {
        peer: a.device(),
        from_seq: 0,
    });
    assert_eq!(a.socket.frames(), std::slice::from_ref(&request));
    deliver(&hub, &a, &Frame::DataEntries(entries.clone())).await;

    let woken = host.wake(&[]);
    woken.accept(b.id, b.socket.clone());
    deliver(&woken, &b, &request).await;
    assert!(b.socket.frames().is_empty());
    assert_eq!(host.lines(), ["refused a data frame: unregistered-sender"]);
    gossip(&woken, &[&b]).await;
    deliver(&woken, &b, &request).await;
    assert_eq!(b.socket.frames(), [Frame::DataEntries(entries)]);
}

/// Storage whose reads wait until they are let through, as a Durable Object's do.
struct Gated {
    inner: MemoryStorage,
    gate: Arc<Semaphore>,
}

#[async_trait::async_trait]
impl KeyValueStorage for Gated {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        let _open = self.gate.acquire().await.expect("gate");
        self.inner.get(key).await
    }

    async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
        self.inner.set(key, value).await
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        self.inner.delete(key).await
    }

    async fn keys(&self, prefix: &str) -> Result<Vec<String>, CoreError> {
        self.inner.keys(prefix).await
    }
}

/// Runs `a`'s frame that waits on storage and its ping behind it, doing `meanwhile` once both are waiting, and gives the frames `a` was sent.
async fn overlapping(meanwhile: impl FnOnce(&HibernatingHub<FakeSocket>, &Peer)) -> Vec<Frame> {
    let gate = Arc::new(Semaphore::new(1));
    let host = Host {
        storage: Arc::new(Gated {
            inner: MemoryStorage::new(),
            gate: Arc::clone(&gate),
        }),
        ..Host::new()
    };
    let a = Peer::new(0);
    let hub = host.wake(&[&a]);
    gossip(&hub, &[&a]).await;
    a.socket.frames();
    gate.forget_permits(1);
    let have = Frame::DataHave(DataHaveFrame {
        peer: a.device(),
        head_seq: 1,
    });
    let (waits, follows) = (encode_frame(&have), encode_frame(&Frame::Ping(PingFrame)));
    let release = async {
        tokio::task::yield_now().await;
        assert!(a.socket.frames().is_empty());
        meanwhile(&hub, &a);
        gate.add_permits(1);
    };
    let (first, second, ()) = tokio::join!(
        hub.message(a.id, Message::Binary(waits)),
        hub.message(a.id, Message::Binary(follows)),
        release,
    );
    first.expect("first");
    second.expect("second");
    a.socket.frames()
}

#[tokio::test]
async fn frames_of_one_socket_are_handled_in_order() {
    let frames = overlapping(|_, _| ()).await;
    assert!(matches!(
        frames[..],
        [Frame::DataRequest(_), Frame::Pong(_)]
    ));
}

#[tokio::test]
async fn frames_still_waiting_when_their_socket_closes_are_dropped() {
    let frames = overlapping(|hub, a| hub.forget(a.id)).await;
    assert!(!frames.iter().any(|frame| matches!(frame, Frame::Pong(_))));
}

/// A gateway in front of so many devices that what the hub knows of it does not fit on its socket.
async fn gateway(id: SocketId) -> (Peer, Vec<Peer>, Frame) {
    let fronted: Vec<Peer> = (0..100).map(|_| Peer::new(id)).collect();
    let mut peers = Vec::new();
    for device in &fronted {
        let Frame::Gossip(gossip) = device.advert(CanonicalMap::new()).await else {
            unreachable!("an advert is gossip");
        };
        peers.extend(gossip.peers);
    }
    let frame = Frame::Gossip(GossipFrame { peers });
    assert!(encode_frame(&frame).len() > MAX_ATTACHMENT_BYTES);
    (Peer::new(id), fronted, frame)
}

#[tokio::test]
async fn the_pairings_of_a_connection_with_many_devices_outlive_the_object() {
    let host = Host::new();
    let a = Peer::new(0);
    let (gateway, fronted, adverts) = gateway(1).await;
    let hub = host.wake(&[&a, &gateway]);
    gossip(&hub, &[&a]).await;
    deliver(&hub, &gateway, &adverts).await;
    let last = &fronted[fronted.len() - 1];
    deliver(&hub, &a, &connect(last)).await;
    quiet(&[&a, &gateway]);
    let woken = host.wake(&[&a, &gateway]);
    deliver(&woken, &a, &data(Some(last), None)).await;
    assert_eq!(gateway.socket.frames(), [data(Some(last), Some(&a))]);
    deliver(&woken, &gateway, &data(Some(&a), Some(last))).await;
    assert_eq!(a.socket.frames(), [data(Some(&a), Some(last))]);

    // Its state goes with it, whether or not a hub is there to see it leave.
    assert_eq!(host.states.ids().expect("ids").len(), 1);
    host.wake(&[&a]);
    assert!(host.states.ids().expect("ids").is_empty());
    let gone = host.wake(&[&a, &gateway]);
    assert_eq!(gateway.socket.wire().closed, Some(CLOSE_SERVICE_RESTART));
    deliver(&gone, &a, &Frame::Ping(PingFrame)).await;
    assert_eq!(a.socket.frames(), [Frame::Pong(PongFrame)]);
}

#[tokio::test]
async fn each_connection_with_much_state_has_its_own() {
    let host = Host::new();
    let (first, _, adverts) = gateway(0).await;
    let hub = host.wake(&[&first]);
    deliver(&hub, &first, &adverts).await;
    let (second, _, adverts) = gateway(1).await;
    // A number is not given out again while a socket may refer to it, by this hub or the next.
    let hub = host.wake(&[&first]);
    hub.accept(second.id, second.socket.clone());
    deliver(&hub, &second, &adverts).await;
    let mut ids = host.states.ids().expect("ids");
    ids.sort_unstable();
    assert_eq!(ids, [0, 1]);
    assert_eq!(second.socket.kept(), Kept::Value(stored_to_value(1)));
    hub.forget(first.id);
    assert_eq!(host.states.ids().expect("ids"), [1]);
}

/// What `fronted` say of themselves at `snapshot_seconds`, in one frame.
async fn adverts_at(fronted: &[Peer], snapshot_seconds: i64) -> Frame {
    let mut peers = Vec::new();
    for device in fronted {
        let advert = device.advert_at(snapshot_seconds, CanonicalMap::new());
        let Frame::Gossip(gossip) = advert.await else {
            unreachable!("an advert is gossip");
        };
        peers.extend(gossip.peers);
    }
    Frame::Gossip(GossipFrame { peers })
}

#[tokio::test]
async fn what_is_announced_is_stored_once_a_minute_and_a_pairing_at_once() {
    let host = Host::new();
    let (gateway, fronted, _) = gateway(0).await;
    let others: Vec<Peer> = (1..=8).map(Peer::new).collect();
    let everyone: Vec<&Peer> = std::iter::once(&gateway).chain(&others).collect();
    let mut hub = host.wake(&everyone);
    gossip(&hub, &everyone[1..]).await;
    let saves = || host.states.saves.swap(0, Ordering::Relaxed);
    let start = 1_861_833_600;
    deliver(&hub, &gateway, &adverts_at(&fronted, start).await).await;
    assert_eq!(saves(), 1);
    for (other, paired) in others.iter().zip(1..) {
        deliver(&hub, other, &connect(&fronted[0])).await;
        assert_eq!(saves(), 1, "pairing {paired}");
    }

    // For a minute no advert is stored, though the object is evicted meanwhile.
    for second in 1..60 {
        host.clock.pass(1000);
        if second % 5 == 0 {
            hub = host.wake(&everyone);
        }
        let refresh = adverts_at(&fronted[..1], start + second).await;
        deliver(&hub, &gateway, &refresh).await;
    }
    assert_eq!(saves(), 0);
    host.clock.pass(1000);
    let refresh = adverts_at(&fronted[..1], start + 60).await;
    deliver(&hub, &gateway, &refresh).await;
    assert_eq!(saves(), 1);

    // A new device is stored at once. A pairing with it by a client the gateway is already paired with changes nothing the gateway's state says, and still outlives the object.
    let joined = Peer::new(0);
    let advert = joined.advert(CanonicalMap::new()).await;
    deliver(&hub, &gateway, &advert).await;
    assert_eq!(saves(), 1);
    let earlier = &others[others.len() - 1];
    deliver(&hub, earlier, &connect(&joined)).await;
    assert_eq!(saves(), 0);
    hub = host.wake(&everyone);
    quiet(&everyone);
    deliver(&hub, earlier, &data(Some(&joined), None)).await;
    let inbound = data(Some(&joined), Some(earlier));
    assert_eq!(gateway.socket.frames(), [inbound]);

    // An advert that says something else waits like any other.
    let busy = CborValue::Text("busy".to_owned());
    let extra = [("presence/status".to_owned(), busy)].into_iter().collect();
    let changed = fronted[0].advert_at(start + 61, extra).await;
    deliver(&hub, &gateway, &changed).await;
    assert_eq!(saves(), 0);

    // A pairing that changes the gateway's state is stored at once.
    let late = Peer::new(9);
    hub.accept(late.id, late.socket.clone());
    gossip(&hub, &[&late]).await;
    deliver(&hub, &late, &connect(&joined)).await;
    assert_eq!(saves(), 1);
    let woken = host.wake(&[&gateway, &late]);
    quiet(&[&gateway, &late]);
    deliver(&woken, &late, &data(Some(&joined), None)).await;
    assert_eq!(gateway.socket.frames(), [data(Some(&joined), Some(&late))]);
}

#[tokio::test]
async fn a_source_that_keeps_pairing_stops_at_its_budget_and_nobody_else_does() {
    let host = Host::new();
    let from = |id, address: &str| {
        let peer = Peer::new(id);
        peer.socket.wire().source = Some(SourceTag::of(address.parse().expect("an address")));
        peer
    };
    let (gateway, fronted, adverts) = gateway(0).await;
    gateway.socket.wire().source = Some(SourceTag::of([192, 0, 2, 1].into()));
    // The gateway's state, which is stored, says which of the two paired with it last.
    let busy = [from(1, "192.0.2.2"), from(2, "192.0.2.2")];
    let calm = from(3, "192.0.2.3");
    let hub = host.wake(&[&gateway, &busy[0], &busy[1], &calm]);
    deliver(&hub, &gateway, &adverts).await;
    gossip(&hub, &[&busy[0], &busy[1], &calm]).await;
    let saves = || host.states.saves.swap(0, Ordering::Relaxed);
    saves();
    quiet(&[&gateway]);
    let most = 100_000;
    let mut made = 0;
    for client in busy.iter().cycle().take(most) {
        deliver(&hub, client, &connect(&fronted[0])).await;
        if gateway.socket.frames().is_empty() {
            break;
        }
        made += 1;
    }
    assert!(made > 100, "{made}");
    assert!(made < most);
    assert_eq!(saves(), made as u64);
    let refusal = BEYOND_BUDGET;
    assert_eq!(host.lines(), [refusal]);

    // Neither a new object, a new connection nor a new device changes that.
    let hub = host.wake(&[&gateway, &calm]);
    let again = from(4, "192.0.2.2");
    hub.accept(again.id, again.socket.clone());
    gossip(&hub, &[&again]).await;
    quiet(&[&gateway, &calm]);
    deliver(&hub, &again, &connect(&fronted[0])).await;
    assert!(gateway.socket.frames().is_empty());
    // Others can still pair with the same gateway, and it with them.
    deliver(&hub, &calm, &connect(&fronted[0])).await;
    assert_eq!(gateway.socket.frames().len(), 1);
    let back = Frame::RelayConnect(RelayConnectFrame {
        target_device: calm.device(),
        source_device: Some(fronted[1].device()),
    });
    deliver(&hub, &gateway, &back).await;
    assert_eq!(calm.socket.frames().len(), 1);

    // A minute later it may pair again.
    host.clock.pass(60_000);
    deliver(&hub, &again, &connect(&fronted[0])).await;
    assert_eq!(gateway.socket.frames().len(), 1);
}

#[tokio::test]
async fn a_state_that_keeps_crossing_the_limit_of_its_socket_is_stored_once_a_minute() {
    let host = Host::new();
    let peer = Peer::new(0);
    let hub = host.wake(&[&peer]);
    gossip(&hub, &[&peer]).await;
    for second in 1..60 {
        peer.socket.wire().takes_numbers_only = second % 2 == 1;
        let advert = peer.advert_at(1_861_833_600 + second, CanonicalMap::new());
        deliver(&hub, &peer, &advert.await).await;
        host.clock.pass(1000);
    }
    assert_eq!(host.states.saves.load(Ordering::Relaxed), 1);
    hub.forget(peer.id);
    assert!(host.states.ids().expect("ids").is_empty());
}

#[tokio::test]
async fn what_a_source_announces_and_proves_counts_against_its_budget() {
    let host = Host::new();
    let source = SourceTag::of([192, 0, 2, 1].into());
    let peer = Peer::new(0);
    peer.socket.wire().source = Some(source);
    let hub = host.wake(&[]);
    open(&hub, &peer).await;
    peer.socket.wire().takes_numbers_only = true;
    let now_ms = || host.clock.now_unix_ms();
    let spend_while = |may: fn(u64, u64) -> bool| {
        let mut even_at_ms = 0;
        while may(even_at_ms, now_ms()) {
            even_at_ms = even_after(even_at_ms, now_ms(), 1);
        }
        host.states.set_even_at(source, even_at_ms).expect("spend");
    };
    let even_at = || host.states.even_at(source).expect("spent");
    let saves = || host.states.saves.swap(0, Ordering::Relaxed);

    gossip(&hub, &[&peer]).await;
    let announced = even_at();
    assert!(announced > now_ms());
    prove(&hub, &peer).await;
    assert!(even_at() > announced);
    assert_eq!(saves(), 2);

    // What is announced is still served when it is no longer stored, a new device too, and leaves room for a proof.
    host.clock.pass(REFRESH_SAVE_INTERVAL_MS);
    spend_while(may_refresh);
    let reader = Peer::new(1);
    hub.accept(reader.id, reader.socket.clone());
    let refresh = peer.advert_at(1_861_833_660, CanonicalMap::new()).await;
    deliver(&hub, &peer, &refresh).await;
    assert_eq!(reader.socket.frames(), [refresh]);
    assert_eq!(saves(), 0);
    let [early, joined] = [Peer::new(0), Peer::new(0)];
    for device in [&early, &joined] {
        let advert = device.advert(CanonicalMap::new()).await;
        deliver(&hub, &peer, &advert).await;
        assert_eq!(reader.socket.frames(), [advert]);
    }
    assert_eq!(saves(), 0);
    let proof = early.proof(&peer.socket, HUB_ADDRESS).await;
    deliver(&hub, &peer, &proof).await;
    assert_eq!(saves(), 1);

    // Beyond the whole budget a proof is not stored either. It holds, and the next hub has the client connect again rather than forget it.
    spend_while(may_save);
    let proof = joined.proof(&peer.socket, HUB_ADDRESS).await;
    deliver(&hub, &peer, &proof).await;
    assert_eq!(saves(), 0);
    assert!(host.lines().is_empty());
    let state = hub.hub.export_connection(&hub_connection(&hub, &peer));
    assert!(state
        .expect("a state")
        .proven_devices
        .contains(&joined.device()));
    host.wake(&[&peer]);
    assert_eq!(peer.socket.wire().closed, Some(CLOSE_SERVICE_RESTART));
}

/// The gateway has announced a device that its source could not have saved, and the client is paired with the gateway through another.
#[tokio::test]
async fn a_pairing_with_a_device_not_yet_saved_outlives_the_object_and_its_maker_pays() {
    let host = Host::new();
    let from = |id, last| {
        let peer = Peer::new(id);
        let source = SourceTag::of([192, 0, 2, last].into());
        peer.socket.wire().source = Some(source);
        (peer, source)
    };
    let ((gateway, gateways), (client, clients)) = (from(0, 1), from(1, 2));
    gateway.socket.wire().takes_numbers_only = true;
    let hub = host.wake(&[&gateway, &client]);
    gossip(&hub, &[&gateway, &client]).await;
    deliver(&hub, &client, &connect(&gateway)).await;
    let spent = host.clock.now_unix_ms() * 2;
    host.states.set_even_at(gateways, spent).expect("spend");
    let joined = Peer::new(0);
    let advert = joined.advert(CanonicalMap::new()).await;
    deliver(&hub, &gateway, &advert).await;
    let saves = || host.states.saves.swap(0, Ordering::Relaxed);
    let paid = || host.states.even_at(clients).expect("spent");
    let before = (saves(), paid());
    deliver(&hub, &client, &connect(&joined)).await;
    assert_eq!(saves(), 1);
    assert!(paid() > before.1);
    assert_eq!(host.states.even_at(gateways).expect("spent"), spent);

    let woken = host.wake(&[&gateway, &client]);
    quiet(&[&gateway, &client]);
    deliver(&woken, &client, &data(Some(&joined), None)).await;
    let inbound = data(Some(&joined), Some(&client));
    assert_eq!(gateway.socket.frames(), [inbound]);
}

/// The most recent pairing ends, and another that was made before it is made again.
#[tokio::test]
async fn the_default_pairing_is_the_last_one_made_also_after_another_ended() {
    let host = Host::new();
    let peers = [0, 1, 2].map(Peer::new);
    let [large, stays, leaves] = &peers;
    large.socket.wire().takes_numbers_only = true;
    let hub = host.wake(&[large, stays, leaves]);
    gossip(&hub, &[large, stays, leaves]).await;
    for other in [stays, leaves] {
        deliver(&hub, large, &connect(other)).await;
    }
    hub.forget(leaves.id);
    deliver(&hub, large, &connect(stays)).await;
    let woken = host.wake(&[large, stays]);
    quiet(&[large, stays]);
    deliver(&woken, large, &data(None, None)).await;
    assert_eq!(stays.socket.frames().len(), 1);
}

#[tokio::test]
async fn a_client_whose_state_could_not_be_written_is_told_to_connect_again() {
    let host = Host::new();
    let (large, other) = (Peer::new(0), Peer::new(1));
    large.socket.wire().takes_numbers_only = true;
    let hub = host.wake(&[&large, &other]);
    gossip(&hub, &[&large, &other]).await;
    host.states.full.store(true, Ordering::Relaxed);
    deliver(&hub, &other, &connect(&large)).await;
    assert_eq!(large.socket.frames().len(), 2, "it is served meanwhile");
    assert_eq!(host.lines().len(), 1);
    host.wake(&[&large, &other]);
    assert_eq!(large.socket.wire().closed, Some(CLOSE_SERVICE_RESTART));
    assert_eq!(other.socket.wire().closed, None);
}

/// A relay-connect for a device that has proven itself before waits until this connection has proven it too.
#[tokio::test]
async fn a_pairing_that_waited_for_a_proof_counts_like_any_other() {
    let host = Host::new();
    let source = SourceTag::of([192, 0, 2, 1].into());
    let (client, other) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[&other]);
    gossip(&hub, &[&other]).await;
    open(&hub, &client).await;
    gossip(&hub, &[&client]).await;
    prove(&hub, &client).await;
    hub.forget(client.id);

    let again = Peer {
        socket: FakeSocket::default(),
        ..client
    };
    again.socket.wire().source = Some(source);
    let spent = host.clock.now_unix_ms() * 2;
    host.states.set_even_at(source, spent).expect("spend");
    open(&hub, &again).await;
    let connect = Frame::RelayConnect(RelayConnectFrame {
        target_device: other.device(),
        source_device: Some(again.device()),
    });
    let advert = again.advert_at(1_861_833_601, CanonicalMap::new()).await;
    deliver(&hub, &again, &advert).await;
    deliver(&hub, &again, &connect).await;
    assert!(host.lines().is_empty(), "it waits");
    quiet(&[&other]);
    prove(&hub, &again).await;
    assert_eq!(host.lines(), [BEYOND_BUDGET]);
    assert_eq!(other.socket.frames(), [advert]);
}

fn hub_connection(hub: &HibernatingHub<FakeSocket>, peer: &Peer) -> HubConnection {
    lock(&hub.sockets).held[&peer.id].connection.clone()
}

/// A client whose state fits its socket pays for nothing, so what it does beyond its source's budget is all served.
#[tokio::test]
async fn a_small_client_proves_itself_whatever_its_source_has_spent() {
    let host = Host::new();
    let source = SourceTag::of([192, 0, 2, 1].into());
    let peer = Peer::new(0);
    peer.socket.wire().source = Some(source);
    let spent = host.clock.now_unix_ms() * 2;
    host.states.set_even_at(source, spent).expect("spend");
    let hub = host.wake(&[]);
    open(&hub, &peer).await;
    gossip(&hub, &[&peer]).await;
    prove(&hub, &peer).await;
    let woken = host.wake(&[&peer]);
    let state = woken.hub.export_connection(&hub_connection(&woken, &peer));
    assert_eq!(state.expect("a state").proven_devices, [peer.device()]);
    assert_eq!(peer.socket.wire().closed, None);
}

/// Pairs while both states fit their sockets, which is free, has the others grow and leaves. That a pairing ended is not worth a row.
#[tokio::test]
async fn a_client_that_leaves_has_nothing_saved_for_those_it_was_paired_with() {
    let host = Host::new();
    let source = |last| Some(SourceTag::of([192, 0, 2, last].into()));
    let leaver = Peer::new(0);
    leaver.socket.wire().source = source(1);
    let others: Vec<Peer> = (1..=20).map(Peer::new).collect();
    for other in &others {
        other.socket.wire().source = source(2);
    }
    let everyone: Vec<&Peer> = std::iter::once(&leaver).chain(&others).collect();
    let hub = host.wake(&everyone);
    gossip(&hub, &everyone).await;
    let saves = || host.states.saves.swap(0, Ordering::Relaxed);
    for other in &others {
        deliver(&hub, &leaver, &connect(other)).await;
    }
    assert_eq!(saves(), 0);
    let later = 1_861_833_601;
    for other in &others {
        other.socket.wire().takes_numbers_only = true;
        let advert = other.advert_at(later, CanonicalMap::new()).await;
        deliver(&hub, other, &advert).await;
    }
    assert_eq!(saves(), others.len() as u64);
    hub.forget(leaver.id);
    assert_eq!(saves(), 0);

    // It comes back without the pairings, and the next hub does not give it those the others were stored with.
    let back = Peer {
        socket: FakeSocket::default(),
        ..leaver
    };
    hub.accept(back.id, back.socket.clone());
    let advert = back.advert_at(later, CanonicalMap::new()).await;
    deliver(&hub, &back, &advert).await;
    let everyone: Vec<&Peer> = std::iter::once(&back).chain(&others).collect();
    let woken = host.wake(&everyone);
    quiet(&everyone);
    deliver(&woken, &others[0], &data(Some(&back), None)).await;
    assert!(back.socket.frames().is_empty());

    // It can pair with them again.
    deliver(&woken, &back, &connect(&others[0])).await;
    deliver(&woken, &others[0], &data(Some(&back), None)).await;
    assert_eq!(back.socket.frames(), [data(Some(&back), Some(&others[0]))]);
}

/// A device goes from one large connection to another and back within a minute.
#[tokio::test]
async fn a_device_that_moved_and_came_back_is_restored_where_it_is() {
    let host = Host::new();
    let gateways = [Peer::new(0), Peer::new(1)];
    let (moves, client) = (Peer::new(0), Peer::new(2));
    let everyone = [&gateways[0], &gateways[1], &client];
    let hub = host.wake(&everyone);
    for gateway in &gateways {
        gateway.socket.wire().takes_numbers_only = true;
    }
    gossip(&hub, &everyone).await;
    for (at, second) in [(0, 1), (1, 2), (0, 3)] {
        let advert = moves.advert_at(1_861_833_600 + second, CanonicalMap::new());
        deliver(&hub, &gateways[at], &advert.await).await;
    }
    let woken = host.wake(&everyone);
    quiet(&everyone);
    deliver(&woken, &client, &connect(&moves)).await;
    assert_eq!(gateways[0].socket.frames().len(), 1);
    assert!(gateways[1].socket.frames().is_empty());
}

/// A device leaves a large connection for one that closes.
#[tokio::test]
async fn a_device_that_moved_and_left_is_not_restored_where_it_was() {
    let host = Host::new();
    let (gateway, roams, client) = (Peer::new(0), Peer::new(1), Peer::new(2));
    let moves = Peer::new(1);
    gateway.socket.wire().takes_numbers_only = true;
    let hub = host.wake(&[&gateway, &roams, &client]);
    gossip(&hub, &[&gateway, &roams, &client]).await;
    for (at, second) in [(&gateway, 1), (&roams, 2)] {
        let advert = moves.advert_at(1_861_833_600 + second, CanonicalMap::new());
        deliver(&hub, at, &advert.await).await;
    }
    hub.forget(roams.id);
    let woken = host.wake(&[&gateway, &client]);
    quiet(&[&gateway, &client]);
    deliver(&woken, &client, &connect(&moves)).await;
    assert!(gateway.socket.frames().is_empty());
}

#[tokio::test]
async fn a_ban_reaches_the_sockets_a_new_object_inherits() {
    let mut host = Host::new();
    let (_, a, b) = paired(&host).await;
    host.banned = HashSet::from([a.device()]);
    let woken = host.wake(&[&a, &b]);
    quiet(&[&a, &b]);
    deliver(&woken, &a, &data(Some(&b), None)).await;
    deliver(&woken, &b, &data(Some(&a), None)).await;
    gossip(&woken, &[&a]).await;
    deliver(&woken, &a, &connect(&b)).await;
    deliver(&woken, &b, &connect(&a)).await;
    assert!(b.socket.frames().is_empty());
    assert!(a.socket.frames().is_empty());
    assert_eq!(host.lines(), ["refused an advert of a banned device"]);
}

#[tokio::test]
async fn a_banned_device_proves_nothing_and_its_log_is_not_served() {
    let mut host = Host::new();
    let (owner, reader) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[&owner, &reader]);
    gossip(&hub, &[&owner, &reader]).await;
    deliver(&hub, &owner, &have(&owner)).await;
    deliver(&hub, &owner, &entry(&owner, b"one")).await;
    quiet(&[&reader]);
    deliver(&hub, &reader, &request(&owner)).await;
    assert_eq!(reader.socket.frames(), [entry(&owner, b"one")]);

    host.banned = HashSet::from([owner.device()]);
    let woken = host.wake(&[&owner, &reader]);
    prove(&woken, &owner).await;
    assert_eq!(host.lines(), ["refused the proof of a banned device"]);
    deliver(&woken, &reader, &request(&owner)).await;
    assert!(reader.socket.frames().is_empty());
    assert_eq!(host.lines(), ["refused a data frame: banned"]);
}

/// Connects `peer` as the runtime does, so that it is challenged.
async fn open(hub: &HibernatingHub<FakeSocket>, peer: &Peer) {
    hub.open(peer.id, peer.socket.clone()).await.expect("open");
}

async fn prove(hub: &HibernatingHub<FakeSocket>, peer: &Peer) {
    let proof = peer.proof(&peer.socket, HUB_ADDRESS).await;
    deliver(hub, peer, &proof).await;
}

fn have(of: &Peer) -> Frame {
    Frame::DataHave(DataHaveFrame {
        peer: of.device(),
        head_seq: 1,
    })
}

fn request(of: &Peer) -> Frame {
    Frame::DataRequest(DataRequestFrame {
        peer: of.device(),
        from_seq: 0,
    })
}

fn entry(of: &Peer, entry: &[u8]) -> Frame {
    Frame::DataEntries(DataEntriesFrame {
        peer: of.device(),
        from_seq: 0,
        entries: vec![entry.to_vec()],
    })
}

#[tokio::test]
async fn a_proven_device_is_taken_from_no_connection_that_has_not_proven_it() {
    for (left, evicted) in [(false, false), (true, false), (true, true), (false, true)] {
        let host = Host::new();
        let (owner, other, reader) = (Peer::new(0), Peer::new(1), Peer::new(2));
        let hub = host.wake(&[]);
        for peer in [&owner, &other, &reader] {
            open(&hub, peer).await;
        }
        let advert = owner.advert(CanonicalMap::new()).await;
        deliver(&hub, &owner, &advert).await;
        prove(&hub, &owner).await;
        gossip(&hub, &[&reader]).await;
        if left {
            hub.forget(owner.id);
        }
        let hub = match (evicted, left) {
            (false, _) => hub,
            (true, false) => host.wake(&[&owner, &other, &reader]),
            (true, true) => host.wake(&[&other, &reader]),
        };
        // An answer to the challenge of another connection proves nothing on this one.
        let elsewhere = owner.proof(&owner.socket, HUB_ADDRESS).await;
        other.socket.frames();
        reader.socket.frames();
        for frame in [
            &elsewhere,
            &advert,
            &have(&owner),
            &entry(&owner, b"not the owner's"),
            &connect(&reader),
            &data(Some(&reader), None),
        ] {
            deliver(&hub, &other, frame).await;
        }
        assert!(other.socket.frames().is_empty(), "{left} {evicted}");
        assert!(reader.socket.frames().is_empty(), "{left} {evicted}");
        deliver(&hub, &reader, &request(&owner)).await;
        assert!(reader.socket.frames().is_empty(), "{left} {evicted}");
        assert_eq!(
            host.lines(),
            ["refused a proof whose signature does not verify"]
        );
        // It is reported once it is clear that no answer is coming.
        deliver(&hub, &other, &advert).await;
        assert_eq!(
            host.lines(),
            ["refused an advert of a device its connection has not proven"]
        );
    }
}

#[tokio::test]
async fn what_a_proven_device_sends_before_its_answer_takes_effect_with_it() {
    let host = Host::new();
    let (owner, peer) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[]);
    for each in [&owner, &peer] {
        open(&hub, each).await;
    }
    gossip(&hub, &[&owner, &peer]).await;
    prove(&hub, &owner).await;
    hub.forget(owner.id);
    let back = Peer {
        identity: owner.identity,
        ..Peer::new(2)
    };
    open(&hub, &back).await;
    quiet(&[&peer]);
    // A client does not wait for the challenge before it says all this.
    gossip(&hub, &[&back]).await;
    for frame in [connect(&peer), data(None, None), have(&back)] {
        deliver(&hub, &back, &frame).await;
    }
    assert!(back.socket.frames().is_empty());
    assert!(peer.socket.frames().is_empty());
    prove(&hub, &back).await;
    assert!(matches!(
        peer.socket.frames()[..],
        [
            Frame::Gossip(_),
            Frame::RelayInbound(_),
            Frame::RelayData(_)
        ]
    ));
    assert!(matches!(
        &back.socket.frames()[..],
        [Frame::Gossip(_), asked] if *asked == request(&back)
    ));
    assert!(host.lines().is_empty());
}

#[tokio::test]
async fn a_device_that_proves_itself_is_taken_from_a_connection_that_had_it() {
    let host = Host::new();
    let (owner, other, peer) = (Peer::new(0), Peer::new(1), Peer::new(2));
    let hub = host.wake(&[]);
    for each in [&owner, &other, &peer] {
        open(&hub, each).await;
    }
    let advert = owner.advert(CanonicalMap::new()).await;
    // Nobody has proven anything, so the first to announce the device has it.
    deliver(&hub, &other, &advert).await;
    gossip(&hub, &[&peer]).await;
    deliver(&hub, &other, &connect(&peer)).await;
    other.socket.frames();
    deliver(&hub, &peer, &data(Some(&owner), None)).await;
    assert_eq!(other.socket.frames(), [data(Some(&owner), Some(&peer))]);
    deliver(&hub, &owner, &advert).await;
    peer.socket.frames();

    prove(&hub, &owner).await;
    // Its advert, sent before, counts after all.
    assert_eq!(peer.socket.frames(), std::slice::from_ref(&advert));
    assert_eq!(other.socket.frames(), [advert]);
    for hub in [hub, host.wake(&[&owner, &other, &peer])] {
        for frame in [&data(None, None), &have(&owner), &entry(&owner, b"late")] {
            deliver(&hub, &other, frame).await;
        }
        assert!(peer.socket.frames().is_empty());
        assert!(other.socket.frames().is_empty());
        owner.socket.frames();
        deliver(&hub, &owner, &have(&owner)).await;
        assert_eq!(owner.socket.frames(), [request(&owner)]);
        // Pairings with the device go to its own connection now.
        deliver(&hub, &peer, &connect(&owner)).await;
        deliver(&hub, &peer, &data(Some(&owner), None)).await;
        assert!(matches!(
            owner.socket.frames()[..],
            [Frame::RelayInbound(_), Frame::RelayData(_)]
        ));
        assert!(other.socket.frames().is_empty());
    }
}

#[tokio::test]
async fn a_pairing_with_a_proven_device_ends_at_a_connection_that_had_lost_it() {
    let host = Host::new();
    let (owner, other, peer) = (Peer::new(0), Peer::new(1), Peer::new(2));
    let hub = host.wake(&[]);
    for each in [&owner, &other, &peer] {
        open(&hub, each).await;
    }
    // The other connection goes by a device of its own, and announces this one besides.
    gossip(&hub, &[&other, &peer]).await;
    deliver(&hub, &other, &owner.advert(CanonicalMap::new()).await).await;
    deliver(&hub, &peer, &connect(&owner)).await;
    // The later advert moves the device before anything is proven.
    let later = owner.advert_at(1_861_833_601, CanonicalMap::new()).await;
    deliver(&hub, &owner, &later).await;
    prove(&hub, &owner).await;
    other.socket.frames();
    for hub in [hub, host.wake(&[&owner, &other, &peer])] {
        deliver(&hub, &peer, &data(Some(&owner), None)).await;
        assert!(other.socket.frames().is_empty());
    }
}

#[tokio::test]
async fn a_connection_that_proves_nothing_is_served_for_its_other_devices() {
    let host = Host::new();
    let (owner, peer) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[]);
    for each in [&owner, &peer] {
        open(&hub, each).await;
    }
    gossip(&hub, &[&owner, &peer]).await;
    prove(&hub, &owner).await;
    hub.forget(owner.id);
    let (fronting, fronted) = (Peer::new(2), Peer::new(3));
    open(&hub, &fronting).await;
    let mut peers = Vec::new();
    for device in [&owner, &fronted] {
        if let Frame::Gossip(gossip) = device.advert(CanonicalMap::new()).await {
            peers.extend(gossip.peers);
        }
    }
    let passed_on = Frame::Gossip(GossipFrame {
        peers: vec![peers[1].clone()],
    });
    quiet(&[&peer]);
    deliver(&hub, &fronting, &Frame::Gossip(GossipFrame { peers })).await;
    assert_eq!(peer.socket.frames(), [passed_on]);
    fronting.socket.frames();
    deliver(&hub, &fronting, &connect(&peer)).await;
    assert!(matches!(
        peer.socket.frames()[..],
        [Frame::RelayInbound(ref inbound)] if inbound.source_device == fronted.device()
    ));
    deliver(&hub, &fronting, &have(&fronted)).await;
    assert_eq!(fronting.socket.frames(), [request(&fronted)]);
}

#[tokio::test]
async fn a_proof_made_for_another_hub_is_refused() {
    let host = Host::new();
    let owner = Peer::new(0);
    let hub = host.wake(&[]);
    open(&hub, &owner).await;
    let proof = owner.proof(&owner.socket, "wss://other.example.com/").await;
    deliver(&hub, &owner, &proof).await;
    assert_eq!(host.lines(), ["refused a proof made for another hub"]);
    // It is served as a client that has not answered.
    gossip(&hub, &[&owner]).await;
    deliver(&hub, &owner, &have(&owner)).await;
    assert_eq!(owner.socket.frames(), [request(&owner)]);
}

#[tokio::test]
async fn every_log_needs_a_proof_when_the_setting_says_so() {
    let host = Host {
        required_for_writes: true,
        ..Host::new()
    };
    let (updated, released, reader) = (Peer::new(0), Peer::new(1), Peer::new(2));
    let hub = host.wake(&[]);
    for peer in [&updated, &released, &reader] {
        open(&hub, peer).await;
    }
    gossip(&hub, &[&updated, &released, &reader]).await;
    reader.socket.frames();
    for peer in [&updated, &released] {
        peer.socket.frames();
        deliver(&hub, peer, &have(peer)).await;
        assert!(peer.socket.frames().is_empty());
    }
    prove(&hub, &updated).await;
    assert_eq!(updated.socket.frames(), [request(&updated)]);
    deliver(&hub, &updated, &entry(&updated, b"mine")).await;
    deliver(&hub, &reader, &request(&updated)).await;
    assert_eq!(reader.socket.frames(), [entry(&updated, b"mine")]);
    assert!(host.lines().is_empty());
    deliver(&hub, &released, &have(&released)).await;
    assert!(released.socket.frames().is_empty());
    assert_eq!(host.lines(), ["refused a data frame: unproven"]);
    // All else is as it was.
    deliver(&hub, &released, &connect(&updated)).await;
    assert!(matches!(
        updated.socket.frames()[..],
        [Frame::RelayInbound(_)]
    ));
}

#[tokio::test]
async fn a_connection_is_challenged_once_whichever_version_accepted_it() {
    let host = Host::new();
    let (new, silent, old) = (Peer::new(0), Peer::new(1), Peer::new(2));
    let hub = host.wake(&[]);
    open(&hub, &new).await;
    open(&hub, &silent).await;
    gossip(&hub, &[&new]).await;
    // A version that sent no challenges kept nothing for a client it had not heard from.
    assert_eq!(old.socket.kept(), Kept::Nothing);
    let all = [&new, &silent, &old];
    for _ in 0..2 {
        let hub = host.wake(&all);
        for peer in all {
            deliver(&hub, peer, &Frame::Ping(PingFrame)).await;
            assert_eq!(peer.socket.challenges().len(), 1);
        }
    }
    assert_ne!(new.socket.challenges(), silent.socket.challenges());
    let hub = host.wake(&all);
    for peer in all {
        prove(&hub, peer).await;
    }
    assert!(host.lines().is_empty());
}

#[tokio::test]
async fn the_logs_of_one_source_are_counted_across_the_objects_that_serve_it() {
    let host = Host::new();
    let most = MAILBOX_LIMITS.max_logs_per_source;
    let here = Some(SourceTag::of("192.0.2.1".parse().expect("an address")));
    let peers: Vec<Peer> = (0..=most + 1)
        .map(|at| Peer::new(SocketId::try_from(at).expect("few")))
        .collect();
    let (elsewhere, from_here) = peers.split_last().expect("peers");
    for peer in from_here {
        peer.socket.wire().source = here;
    }
    let all: Vec<&Peer> = peers.iter().collect();
    for (at, peer) in peers.iter().enumerate() {
        // The sockets outlive each object, and with them where they come from.
        let hub = host.wake(&all);
        gossip(&hub, &[peer]).await;
        quiet(&[peer]);
        deliver(&hub, peer, &have(peer)).await;
        deliver(&hub, peer, &entry(peer, b"entry")).await;
        deliver(&hub, peer, &request(peer)).await;
        let taken = [request(peer), entry(peer, b"entry")];
        let (answers, lines) = (peer.socket.frames(), host.lines());
        if at == most {
            assert!(answers.is_empty());
            assert_eq!(lines, ["refused a data frame: source-limit"; 2]);
        } else {
            assert_eq!(answers, taken, "{at}");
            assert!(lines.is_empty());
        }
    }
    assert!(elsewhere.socket.source().is_none());
}

#[tokio::test]
async fn a_source_stores_entries_within_its_budget_and_can_still_pair() {
    let host = Host::new();
    let source = SourceTag::of([192, 0, 2, 1].into());
    let (owner, sibling, reader) = (Peer::new(0), Peer::new(1), Peer::new(2));
    for peer in [&owner, &sibling] {
        peer.socket.wire().source = Some(source);
    }
    let all = [&owner, &sibling, &reader];
    gossip(&host.wake(&all), &all).await;
    let appended = |from_seq: u64, count: usize| {
        Frame::DataEntries(DataEntriesFrame {
            peer: owner.device(),
            from_seq,
            entries: vec![Vec::new(); count],
        })
    };
    // Fewer than a log may hold, and more than a source may ever have written at once.
    let hub = host.wake(&all);
    deliver(&hub, &owner, &appended(0, 10_000)).await;
    assert_eq!(host.lines(), ["refused a data frame: write-budget"]);

    let batch = 64;
    let mut stored = 0;
    // Each batch meets another object, which knows what was spent.
    while host.lines().is_empty() {
        deliver(&host.wake(&all), &owner, &appended(stored, batch)).await;
        stored += batch as u64;
        assert!(stored < 100_000);
    }
    assert!(stored > batch as u64);
    let hub = host.wake(&all);
    let as_much = Frame::DataEntries(DataEntriesFrame {
        peer: sibling.device(),
        from_seq: 0,
        entries: vec![Vec::new(); batch],
    });
    deliver(&hub, &sibling, &as_much).await;
    assert_eq!(host.lines(), ["refused a data frame: write-budget"]);
    quiet(&all);
    deliver(&hub, &reader, &entry(&reader, b"elsewhere")).await;
    assert!(host.lines().is_empty());
    deliver(&hub, &owner, &connect(&reader)).await;
    assert!(matches!(
        reader.socket.frames()[..],
        [Frame::RelayInbound(_)]
    ));

    // The batch that was refused is taken once enough has been earned back.
    host.clock.pass(60 * 60 * 1_000);
    deliver(&hub, &owner, &appended(stored - batch as u64, batch)).await;
    assert!(host.lines().is_empty());
}

#[tokio::test]
async fn a_client_that_closes_is_answered_and_forgotten() {
    // Without a close frame there is nothing to answer.
    for (was_clean, answer) in [(true, Some(CLOSE_NORMAL)), (false, None)] {
        let host = Host::new();
        let (hub, a, b) = paired(&host).await;
        hub.closed(a.id, was_clean);
        assert_eq!(a.socket.wire().closed, answer);
        deliver(&hub, &b, &data(Some(&a), None)).await;
        assert!(a.socket.frames().is_empty());
        // One the hub has already forgotten is left alone.
        a.socket.wire().closed = None;
        hub.closed(a.id, true);
        assert_eq!(a.socket.wire().closed, None);
        assert!(host.lines().is_empty());
    }
}

#[tokio::test]
async fn a_client_the_hub_has_closed_is_none_to_the_next_hub() {
    let host = Host::new();
    let (hub, a, b) = paired(&host).await;
    hub.message(a.id, Message::Text).await.expect("message");
    assert_eq!(a.socket.wire().closed, Some(CLOSE_PROTOCOL_ERROR));
    // The object is evicted before the client has answered.
    let hub = host.wake(&[&a, &b]);
    deliver(&hub, &b, &data(Some(&a), None)).await;
    deliver(&hub, &b, &connect(&a)).await;
    assert!(a.socket.frames().is_empty());
}

/// Relays `length` bytes from `from` to `to`, which are paired.
async fn relay(hub: &HibernatingHub<FakeSocket>, from: &Peer, to: &Peer, length: usize) {
    let frame = Frame::RelayData(RelayDataFrame {
        payload: vec![0; length],
        to_device: Some(to.device()),
        from_device: None,
    });
    deliver(hub, from, &frame).await;
}

#[tokio::test]
async fn a_client_that_takes_nothing_is_closed_before_it_fills_the_memory() {
    let host = Host::new();
    let (hub, a, b) = paired(&host).await;
    b.socket.wire().takes_nothing = true;
    // One message is on its way to it, and as much as may wait behind that does.
    for _ in 0..2 {
        relay(&hub, &a, &b, MAX_BEHIND_BYTES * 3 / 4).await;
        assert_eq!(b.socket.frames().len(), 1);
        assert_eq!(b.socket.wire().closed, None);
    }
    relay(&hub, &a, &b, MAX_BEHIND_BYTES / 2).await;
    assert!(b.socket.frames().is_empty());
    assert_eq!(b.socket.wire().closed, Some(CLOSE_TRY_AGAIN_LATER));
    let held = hub.unsent();
    assert!(held >= b.socket.wire().unsent);
    assert_eq!(
        host.lines(),
        [format!(
            "closed a connection that could be sent no more: {held} bytes wait for all clients"
        )]
    );
    // The close frees nothing until the client reads or its connection breaks.
    b.socket.wire().broken = true;
    assert_eq!(hub.unsent(), 0);
    // Neither this hub nor the next one has it any more, and the other client is served on.
    for hub in [hub, host.wake(&[&a, &b])] {
        deliver(&hub, &a, &connect(&b)).await;
        deliver(&hub, &a, &data(Some(&b), None)).await;
        deliver(&hub, &b, &Frame::Ping(PingFrame)).await;
        assert!(b.socket.frames().is_empty());
        deliver(&hub, &a, &Frame::Ping(PingFrame)).await;
        assert_eq!(a.socket.frames(), [Frame::Pong(PongFrame)]);
    }
    assert!(host.lines().is_empty());
}

#[tokio::test]
async fn a_client_too_slow_for_more_adverts_stays_connected() {
    let host = Host::new();
    let (hub, a, b) = paired(&host).await;
    b.socket.wire().takes_nothing = true;
    // The first is on its way, and the second leaves room for more, though not for adverts.
    for length in [1, MAX_ADVERTS_BEHIND_BYTES] {
        relay(&hub, &a, &b, length).await;
    }
    b.socket.frames();
    let c = Peer::new(2);
    hub.accept(c.id, c.socket.clone());
    let advert = c.advert(CanonicalMap::new()).await;
    deliver(&hub, &c, &advert).await;
    assert!(b.socket.frames().is_empty());
    assert_eq!(b.socket.wire().closed, None);
    // What it cannot do without still has room.
    deliver(&hub, &b, &Frame::Ping(PingFrame)).await;
    assert_eq!(b.socket.frames(), [Frame::Pong(PongFrame)]);
    assert_eq!(b.socket.wire().closed, None);
    // Once it has taken what waited, the next advert reaches it.
    b.socket.wire().unsent = 0;
    deliver(
        &hub,
        &c,
        &c.advert_at(1_861_833_601, CanonicalMap::new()).await,
    )
    .await;
    assert_eq!(b.socket.frames().len(), 1);
    assert!(host.lines().is_empty());
}

#[tokio::test]
async fn what_waits_for_a_client_that_left_still_counts() {
    let host = Host::new();
    let (hub, a, b) = paired(&host).await;
    b.socket.wire().takes_nothing = true;
    relay(&hub, &a, &b, 1).await;
    b.socket.wire().left = true;
    hub.closed(b.id, true);
    assert_eq!(b.socket.wire().closed, Some(CLOSE_NORMAL));
    assert!(hub.unsent() >= b.socket.wire().unsent);
    assert!(b.socket.wire().unsent > 0);
}

#[tokio::test]
async fn a_message_longer_than_any_client_sends_closes_its_socket() {
    // The first is read, though it is none of the protocol's.
    for (length, code) in [
        (MAX_MESSAGE_BYTES, CLOSE_PROTOCOL_ERROR),
        (MAX_MESSAGE_BYTES + 1, CLOSE_TOO_BIG),
    ] {
        let host = Host::new();
        let (hub, a, _) = paired(&host).await;
        hub.message(a.id, Message::Binary(vec![0; length]))
            .await
            .expect("message");
        assert_eq!(a.socket.wire().closed, Some(code));
    }
}

#[test]
fn every_advert_a_connection_may_announce_fits_a_message_that_is_always_decoded() {
    let adverts = AdvertLimits::default().max_devices * MAX_ADVERT_BYTES;
    assert!(adverts < LONG_MESSAGE_BYTES);
    // Each entry costs more than one row.
    assert!(ROWS_PER_WRITE < MAX_LONG_MESSAGE_ITEMS as u64);
}

#[tokio::test]
async fn a_long_message_is_decoded_only_when_it_carries_what_applications_send() {
    let entries = |entries: Vec<Vec<u8>>, peer: &Peer| {
        Frame::DataEntries(DataEntriesFrame {
            peer: peer.device(),
            from_seq: 0,
            entries,
        })
    };
    let long = vec![7; LONG_MESSAGE_BYTES];
    let many = vec![vec![7; 1024]; MAX_LONG_MESSAGE_ITEMS];
    let peer = Peer::new(0);
    let beyond_a_log = vec![vec![7; MAX_ENTRIES_MESSAGE_BYTES]];
    let [few, many, beyond_a_log] =
        [vec![long.clone()], many, beyond_a_log].map(|these| encode_frame(&entries(these, &peer)));
    assert!(is_worth_decoding(&few));
    assert!(!is_worth_decoding(&many));
    assert!(!is_worth_decoding(&beyond_a_log));

    let host = Host::new();
    let (hub, a, b) = paired(&host).await;
    // Undecoded, it is not found to have bytes where its adverts belong.
    let mut gossip = b"\xa2\x64type\x66gossip\x65peers\x5a".to_vec();
    gossip.extend_from_slice(&u32::try_from(long.len()).expect("length").to_be_bytes());
    gossip.extend_from_slice(&long);
    assert!(!is_worth_decoding(&gossip));
    hub.message(a.id, Message::Binary(gossip))
        .await
        .expect("message");
    assert_eq!(a.socket.wire().closed, None);

    let relayed = Frame::RelayData(RelayDataFrame {
        payload: long,
        to_device: None,
        from_device: None,
    });
    b.socket.frames();
    deliver(&hub, &a, &relayed).await;
    assert_eq!(b.socket.frames().len(), 1);
}

fn restarts(hub: &HibernatingHub<FakeSocket>) -> u64 {
    hub.restarts().expect("readable").count
}

#[tokio::test]
async fn an_object_that_finds_no_socket_of_its_clients_counts_a_restart() {
    let host = Host::new();
    let (alice, bob) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[]);
    open(&hub, &alice).await;
    open(&hub, &bob).await;
    assert_eq!(restarts(&hub), 0);

    host.clock.pass(1_000);
    let noticed_at_ms = host.clock.now_unix_ms();
    let noticed = Some(Restarts {
        has_clients: false,
        changed_at_ms: noticed_at_ms,
        count: 1,
        noticed_at_ms,
    });
    assert_eq!(host.wake(&[]).restarts(), noticed);

    host.clock.pass(1_000);
    assert_eq!(host.wake(&[]).restarts(), noticed);
}

#[tokio::test]
async fn an_object_that_only_hibernated_counts_no_restart() {
    let host = Host::new();
    let (alice, bob) = (Peer::new(0), Peer::new(1));
    let hub = host.wake(&[]);
    open(&hub, &alice).await;
    open(&hub, &bob).await;

    let hub = host.wake(&[&alice, &bob]);
    hub.closed(alice.id, true);
    // The runtime still hands over the socket whose end it has the object woken for.
    let hub = host.wake(&[&bob]);
    hub.closed(bob.id, true);
    assert_eq!(restarts(&host.wake(&[])), 0);
}

#[tokio::test]
async fn a_client_that_comes_and_goes_has_little_written() {
    let host = Host::new();
    let alice = Peer::new(0);
    for _ in 0..100 {
        let hub = host.wake(&[]);
        open(&hub, &alice).await;
        hub.closed(alice.id, true);
    }
    assert_eq!(host.states.restarts_noted.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn clients_that_came_too_soon_are_noted_at_a_later_event() {
    let host = Host::new();
    let alice = Peer::new(0);
    let hub = host.wake(&[]);
    open(&hub, &alice).await;
    let hub = host.wake(&[]);
    open(&hub, &alice).await;
    assert_eq!(hub.restarts().map(|noted| noted.has_clients), Some(false));

    host.clock.pass(CLIENTS_NOTE_INTERVAL_MS);
    gossip(&hub, &[&alice]).await;
    assert_eq!(restarts(&host.wake(&[])), 2);
}

#[tokio::test]
async fn a_restart_count_outlives_storage_that_fails() {
    let host = Host::new();
    let alice = Peer::new(0);
    open(&host.wake(&[]), &alice).await;
    assert_eq!(restarts(&host.wake(&[])), 1);
    host.clock.pass(CLIENTS_NOTE_INTERVAL_MS);

    host.states.unreadable.store(true, Ordering::Relaxed);
    let hub = host.wake(&[]);
    open(&hub, &alice).await;
    assert_eq!(hub.restarts(), None);
    host.states.unreadable.store(false, Ordering::Relaxed);

    host.states.restarts_failing.store(1, Ordering::Relaxed);
    let noted = host.states.restarts_noted.load(Ordering::Relaxed);
    let hub = host.wake(&[&alice]);
    gossip(&hub, &[&alice, &alice]).await;
    assert_eq!(hub.restarts().map(|noted| noted.has_clients), Some(false));
    let tried = host.states.restarts_noted.load(Ordering::Relaxed);
    assert_eq!(tried, noted + 1, "it is not tried at every message");
    host.clock.pass(CLIENTS_NOTE_INTERVAL_MS);
    gossip(&hub, &[&alice]).await;
    assert_eq!(restarts(&host.wake(&[])), 2);
}

#[tokio::test]
async fn a_restart_whose_first_write_fails_is_still_counted() {
    let host = Host::new();
    let alice = Peer::new(0);
    open(&host.wake(&[]), &alice).await;
    host.states.restarts_failing.store(1, Ordering::Relaxed);
    let hub = host.wake(&[]);
    assert_eq!(restarts(&hub), 1);
    open(&hub, &alice).await;
    hub.closed(alice.id, true);
    assert_eq!(restarts(&host.wake(&[])), 1);
}
