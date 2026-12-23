//! Eviction is reproduced as the runtime performs it: a second hub is built over the same sockets, with nothing but what each one keeps.

use super::*;

use tokio::sync::Semaphore;
use wire_mesh_core::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_core::domain::sign_peer_advert;
use wire_mesh_core::ports::{Identity, KeyValueStorage};
use wire_mesh_wire::data::{DataEntriesFrame, DataHaveFrame, DataRequestFrame};
use wire_mesh_wire::decode_frame;
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::transport::{
    GossipFrame, PeerAdvert, PingFrame, PongFrame, RelayConnectFrame, RelayDataFrame,
    RelayInboundFrame,
};
use wire_mesh_wire::value::{CanonicalMap, CborValue};

use crate::mailbox_limits::MAILBOX_LIMITS;

/// The most the runtime keeps on a socket (<https://developers.cloudflare.com/durable-objects/api/websockets/>).
const MAX_ATTACHMENT_BYTES: usize = 16 * 1024;

#[derive(Default)]
struct Wire {
    sent: Vec<Vec<u8>>,
    closed: Option<u16>,
    kept: Option<Kept>,
    refuses_state: bool,
}

#[derive(Clone, Default)]
struct FakeSocket(Arc<Mutex<Wire>>);

impl FakeSocket {
    fn wire(&self) -> MutexGuard<'_, Wire> {
        self.0.lock().expect("wire")
    }

    /// The frames sent since this was last asked.
    fn frames(&self) -> Vec<Frame> {
        std::mem::take(&mut self.wire().sent)
            .iter()
            .map(|message| decode_frame(message).expect("a frame"))
            .collect()
    }
}

impl HubSocket for FakeSocket {
    fn send(&self, message: &[u8]) -> Result<(), CoreError> {
        self.wire().sent.push(message.to_vec());
        Ok(())
    }

    fn close(&self, code: u16, _reason: &str) -> Result<(), CoreError> {
        self.wire().closed = Some(code);
        Ok(())
    }

    fn keep(&self, state: Option<&CborValue>) -> Result<(), CoreError> {
        let mut wire = self.wire();
        let size = state.map_or(0, |state| wire_mesh_wire::to_vec(state).len());
        if wire.refuses_state || size > MAX_ATTACHMENT_BYTES {
            return Err(CoreError::Transport("too large".to_owned()));
        }
        wire.kept = state.cloned().map(Kept::Value);
        Ok(())
    }

    fn kept(&self) -> Kept {
        self.wire().kept.clone().unwrap_or(Kept::Nothing)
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

    async fn advert(&self, extra: CanonicalMap<String, CborValue>) -> Frame {
        let mut advert = PeerAdvert {
            device: self.device(),
            addresses: vec!["203.0.113.5:4433".to_owned()],
            snapshot_seconds: 1_861_833_600,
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
struct States(Mutex<HashMap<StateId, Vec<u8>>>);

impl StateStore for States {
    fn put(&self, id: StateId, state: &[u8]) -> Result<(), CoreError> {
        self.0.lock().expect("states").insert(id, state.to_vec());
        Ok(())
    }

    fn get(&self, id: StateId) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.0.lock().expect("states").get(&id).cloned())
    }

    fn remove(&self, id: StateId) -> Result<(), CoreError> {
        self.0.lock().expect("states").remove(&id);
        Ok(())
    }

    fn ids(&self) -> Result<Vec<StateId>, CoreError> {
        Ok(self.0.lock().expect("states").keys().copied().collect())
    }
}

struct Host {
    storage: Arc<dyn KeyValueStorage>,
    states: Arc<States>,
    lines: Lines,
}

impl Host {
    fn new() -> Self {
        Self {
            storage: Arc::new(MemoryStorage::new()),
            states: Arc::default(),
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
                states: self.states.clone(),
                clock: Arc::new(SystemClock),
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
    hub.message(from.id, Message::Binary(&encode_frame(frame)))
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
    assert_eq!(state().device, a.device());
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
    assert_eq!(
        host.lines(),
        ["a connection's state was not kept: transport: too large"]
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
    hub.message(c.id, Message::Binary(&[0xff, 0x00]))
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
    hub.message(a.id, Message::Binary(&unknown))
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
    let gate = Arc::new(Semaphore::new(0));
    let host = Host {
        storage: Arc::new(Gated {
            inner: MemoryStorage::new(),
            gate: Arc::clone(&gate),
        }),
        states: Arc::default(),
        lines: Lines::default(),
    };
    let a = Peer::new(0);
    let hub = host.wake(&[&a]);
    gossip(&hub, &[&a]).await;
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
        hub.message(a.id, Message::Binary(&waits)),
        hub.message(a.id, Message::Binary(&follows)),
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
