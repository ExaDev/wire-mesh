//! Uses a running hub as its clients do, over the WebSocket transport they use: two devices meet, pair, relay in both directions, go quiet for long enough that the hub's object is evicted, and relay again.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_core::Stream;
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::domain::{prove_device, sign_peer_advert};
use wire_mesh_kernel::ports::{Connection, Identity, Transport};
use wire_mesh_kernel::wire::data::{
    DataEntriesFrame, DataHaveFrame, DataRequestFrame, DataResetFrame,
};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::transport::{
    DeviceChallengeFrame, GossipFrame, PeerAdvert, PingFrame, RelayConnectFrame, RelayDataFrame,
    RelayInboundFrame,
};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::Frame;
use wire_mesh_tokio::adapters::WsTransport;

/// How long the hub has to answer before a step has failed.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// An extension every hub carries, and one the public hub refuses.
const CARRIED: &str = "presence/status";
const REFUSED: &str = "hub-check/refused";

/// A running hub and how it is dialled.
pub struct Hub {
    pub url: String,
    pub transport: WsTransport,
}

/// What the check may leave behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mailbox {
    /// Reads storage and writes nothing. A hub holds a bounded number of logs, fewer still from one address, and keeps those of proven devices for good, so a check that stored one each time would in the end be refused.
    ReadOnly,
    /// Also stores a log and reads it back, announces a gateway's many devices and has devices prove themselves, which a hub never forgets, for a hub of its own whose storage is thrown away.
    Store {
        /// Whether the hub takes a log only from a connection that has proven its device.
        proof_required: bool,
    },
}

struct Client {
    name: &'static str,
    identity: NodeIdentity,
    connection: Box<dyn Connection>,
    challenge: DeviceChallengeFrame,
    inbound: Pin<Box<dyn Stream<Item = Frame> + Send>>,
    /// Frames received and not yet asked for.
    waiting: VecDeque<Frame>,
}

impl Client {
    async fn connect(
        name: &'static str,
        identity: NodeIdentity,
        hub: &Hub,
    ) -> Result<Self, String> {
        let mut connection = hub
            .transport
            .connect(&hub.url)
            .await
            .map_err(|e| format!("{name} cannot connect: {e}"))?;
        let mut inbound = connection.receive().map_err(|e| e.to_string())?;
        // Before anything else, and whether or not it is answered.
        let first =
            tokio::time::timeout(ANSWER_TIMEOUT, poll_fn(|cx| inbound.as_mut().poll_next(cx)))
                .await;
        let Ok(Some(Frame::DeviceChallenge(challenge))) = first else {
            return Err(format!("{name} was not challenged but told {first:?}"));
        };
        Ok(Self {
            name,
            identity,
            connection,
            challenge,
            inbound,
            waiting: VecDeque::new(),
        })
    }

    /// Answers the hub's challenge for its own device.
    async fn prove(&self) -> Result<(), String> {
        let address = self
            .connection
            .dialled_address()
            .ok_or("the connection does not say what it dialled")?;
        let proof = prove_device(&self.identity, &self.challenge, address)
            .await
            .map_err(|e| e.to_string())?;
        self.send(Frame::DeviceProof(proof)).await
    }

    async fn offer(&self, device: DeviceId, entries: usize) -> Result<(), String> {
        self.send(Frame::DataHave(DataHaveFrame {
            peer: device,
            head_seq: entries as u64,
        }))
        .await
    }

    async fn append(&self, device: DeviceId, from_seq: usize, entry: &[u8]) -> Result<(), String> {
        self.send(Frame::DataEntries(DataEntriesFrame {
            peer: device,
            from_seq: from_seq as u64,
            entries: vec![entry.to_vec()],
        }))
        .await
    }

    fn device(&self) -> DeviceId {
        *self.identity.device_id()
    }

    async fn send(&self, frame: Frame) -> Result<(), String> {
        self.connection
            .send(frame)
            .await
            .map_err(|e| format!("{} cannot send: {e}", self.name))
    }

    /// The first frame `wanted` accepts, leaving the others for later. A hub in use also sends its other clients' adverts.
    async fn expect(
        &mut self,
        what: &str,
        wanted: impl Fn(&Frame) -> bool,
    ) -> Result<Frame, String> {
        if let Some(frame) = self
            .waiting
            .iter()
            .position(&wanted)
            .and_then(|at| self.waiting.remove(at))
        {
            return Ok(frame);
        }
        let inbound = &mut self.inbound;
        let waiting = &mut self.waiting;
        let arrives = async {
            loop {
                match poll_fn(|cx| inbound.as_mut().poll_next(cx)).await {
                    Some(frame) if wanted(&frame) => return Ok(frame),
                    Some(frame) => waiting.push_back(frame),
                    None => return Err(format!("the hub closed it before {what}")),
                }
            }
        };
        tokio::time::timeout(ANSWER_TIMEOUT, arrives)
            .await
            .unwrap_or_else(|_| Err(format!("{what} did not arrive")))
            .map_err(|error| format!("{}: {error}", self.name))
    }

    async fn gossip(&self, extension: &str, snapshot_seconds: i64) -> Result<(), String> {
        let advert = advert_of(&self.identity, extension, snapshot_seconds).await?;
        self.send(Frame::Gossip(GossipFrame {
            peers: vec![advert],
        }))
        .await
    }

    async fn expect_advert(&mut self, device: DeviceId) -> Result<(), String> {
        self.expect("the other device's advert", |frame| {
            names(frame, |advert| advert.device == device)
        })
        .await
        .map(|_| ())
    }

    /// Returns once the hub has handled everything this client sent before.
    async fn settle(&mut self) -> Result<(), String> {
        self.send(Frame::Ping(PingFrame)).await?;
        self.expect("a pong", |frame| matches!(frame, Frame::Pong(_)))
            .await
            .map(|_| ())
    }
}

async fn advert_of(
    identity: &NodeIdentity,
    extension: &str,
    snapshot_seconds: i64,
) -> Result<PeerAdvert, String> {
    let mut extra = CanonicalMap::new();
    extra
        .insert(extension.to_owned(), CborValue::Text("idle".to_owned()))
        .map_err(|e| e.to_string())?;
    let mut advert = PeerAdvert {
        device: *identity.device_id(),
        addresses: Vec::new(),
        snapshot_seconds,
        identity_key: identity.identity_key().clone(),
        signature: Vec::new(),
        extra,
    };
    sign_peer_advert(identity, &mut advert)
        .await
        .map_err(|e| e.to_string())?;
    Ok(advert)
}

/// How many devices the gateway of the check stands in front of: enough that what a hub knows of its connection is more than a socket keeps.
const FRONTED_DEVICES: usize = 100;

/// A connection in front of many devices, one of which is paired with another client.
struct Gateway {
    client: Client,
    paired: DeviceId,
}

impl Gateway {
    async fn pair_with(peer: &Client, hub: &Hub, now: i64) -> Result<Self, String> {
        let mut client = Client::connect("gateway", NodeIdentity::generate_es256(), hub).await?;
        let mut peers = Vec::new();
        for _ in 0..FRONTED_DEVICES {
            peers.push(advert_of(&NodeIdentity::generate_es256(), CARRIED, now).await?);
        }
        let paired = peers[FRONTED_DEVICES - 1].device;
        client.send(Frame::Gossip(GossipFrame { peers })).await?;
        client.settle().await?;
        peer.send(Frame::RelayConnect(RelayConnectFrame {
            target_device: paired,
            source_device: None,
        }))
        .await?;
        let mut gateway = Self { client, paired };
        gateway.relay_with(peer, b"to a fronted device").await?;
        Ok(gateway)
    }

    /// Relays `payload` from `peer` to the device paired with it.
    async fn relay_with(&mut self, peer: &Client, payload: &[u8]) -> Result<(), String> {
        let data = |from_device| {
            Frame::RelayData(RelayDataFrame {
                payload: payload.to_vec(),
                to_device: Some(self.paired),
                from_device,
            })
        };
        let expected = data(Some(peer.device()));
        peer.send(data(None)).await?;
        self.client
            .expect("data for a fronted device", |frame| *frame == expected)
            .await
            .map(|_| ())
    }
}

/// A device that has proven itself and left, and a connection that only repeats what the device said in public.
struct Proven {
    device: DeviceId,
    advert: PeerAdvert,
    other: Client,
}

impl Proven {
    async fn leave_behind(hub: &Hub, now: i64) -> Result<Self, String> {
        let identity = NodeIdentity::generate_ed25519();
        let secret = identity.export_secret();
        let mut owner = Client::connect("proven device", identity, hub).await?;
        let device = owner.device();
        let advert = advert_of(&owner.identity, CARRIED, now).await?;
        owner
            .send(Frame::Gossip(GossipFrame {
                peers: vec![advert.clone()],
            }))
            .await?;
        owner.prove().await?;
        owner.append(device, 0, LOG[0]).await?;
        owner.settle().await?;
        owner.connection.close().await.map_err(|e| e.to_string())?;

        let identity = NodeIdentity::from_ed25519_secret(secret.as_slice());
        let mut back =
            Client::connect("returned device", identity.map_err(|e| e.to_string())?, hub).await?;
        // All of it before the answer to the challenge, as a client that does not wait for one sends it.
        back.gossip(CARRIED, now + 1).await?;
        back.offer(device, LOG.len()).await?;
        back.settle().await?;
        if back
            .waiting
            .iter()
            .any(|frame| matches!(frame, Frame::DataRequest(_)))
        {
            return Err("a proven device's log was asked of an unproven connection".to_owned());
        }
        back.prove().await?;
        back.expect(
            "a request for the rest of the log",
            |frame| matches!(frame, Frame::DataRequest(r) if r.peer == device && r.from_seq == 1),
        )
        .await?;
        back.append(device, 1, LOG[1]).await?;
        back.settle().await?;
        back.connection.close().await.map_err(|e| e.to_string())?;

        let other = Client::connect("another", NodeIdentity::generate_es256(), hub).await?;
        Ok(Self {
            device,
            advert,
            other,
        })
    }

    /// Fails unless the hub leaves the device alone, whatever the other connection says of it.
    async fn is_left_alone(&mut self, reader: &mut Client) -> Result<(), String> {
        let gossip = Frame::Gossip(GossipFrame {
            peers: vec![self.advert.clone()],
        });
        // What the device itself had announced is of no interest.
        let advert = &self.advert;
        reader.settle().await?;
        reader
            .waiting
            .retain(|frame| !names(frame, |told| told == advert));
        self.other.send(gossip).await?;
        self.other.append(self.device, LOG.len(), b"added").await?;
        self.other.settle().await?;
        reader.settle().await?;
        if reader
            .waiting
            .iter()
            .any(|frame| names(frame, |told| told == advert))
        {
            return Err("a proven device was announced from an unproven connection".to_owned());
        }
        read_log(self.device, reader).await
    }
}

/// Has a device write a log, start it over and write another.
async fn start_over(hub: &Hub, now: i64, reader: &mut Client) -> Result<(), String> {
    let mut owner = Client::connect("starting over", NodeIdentity::generate_es256(), hub).await?;
    let device = owner.device();
    let reset = Frame::DataReset(DataResetFrame { peer: device });
    owner.gossip(CARRIED, now).await?;
    owner.prove().await?;
    owner.append(device, 0, b"to be removed").await?;
    // Nobody else can, and the owner is told when it is done.
    reader.send(reset.clone()).await?;
    reader.settle().await?;
    owner.offer(device, 2).await?;
    owner
        .expect(
            "a request for the rest of the log",
            |frame| matches!(frame, Frame::DataRequest(r) if r.peer == device && r.from_seq == 1),
        )
        .await?;
    owner.send(reset).await?;
    owner
        .expect(
            "word that the log is empty",
            |frame| matches!(frame, Frame::DataHave(have) if have.peer == device && have.head_seq == 0),
        )
        .await?;
    for (from_seq, entry) in LOG.iter().enumerate() {
        owner.append(device, from_seq, entry).await?;
    }
    owner.settle().await?;
    read_log(device, reader).await?;
    owner.connection.close().await.map_err(|e| e.to_string())
}

fn names(frame: &Frame, wanted: impl Fn(&PeerAdvert) -> bool) -> bool {
    matches!(frame, Frame::Gossip(gossip) if gossip.peers.iter().any(wanted))
}

/// Relays one payload from `from` to `to` over their pairing.
async fn relay(
    from: &Client,
    to: &mut Client,
    payload: &[u8],
    addressed: bool,
) -> Result<(), String> {
    let to_device = addressed.then(|| to.device());
    from.send(Frame::RelayData(RelayDataFrame {
        payload: payload.to_vec(),
        to_device,
        from_device: None,
    }))
    .await?;
    let expected = Frame::RelayData(RelayDataFrame {
        payload: payload.to_vec(),
        to_device,
        from_device: Some(from.device()),
    });
    to.expect("relayed data", |frame| *frame == expected)
        .await
        .map(|_| ())
}

/// What is sent to a client that reads nothing: more than its own buffers and the hub together hold for it.
const UNREAD_FRAMES: usize = 512;
const UNREAD_FRAME_BYTES: usize = 256 * 1024;

/// How long it may take to read what still comes before the hub's close.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

/// What a client does in the end that took nothing of what it was sent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AtLast {
    Reads,
    Leaves,
    /// Goes without saying that it does.
    Vanishes,
}

/// How much the hub says waits for its clients.
fn unsent_bytes(hub: &Hub) -> Result<u64, String> {
    // The scheme of a WebSocket address differs from that of the page beside it in this alone.
    let page = hub.url.replacen("ws", "http", 1);
    let answer = crate::output_of(
        std::process::Command::new("curl")
            .args(["--fail", "--silent", "--show-error", "--max-time", "10"])
            .arg(format!("{}/health/hub", page.trim_end_matches('/'))),
    )?;
    serde_json::from_str::<serde_json::Value>(&answer)
        .map_err(|e| e.to_string())?
        .get("unsentBytes")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("the hub does not say how much waits: {answer}"))
}

/// Has a client take nothing of what another relays to it. If it reads at last, fails unless the hub counted what waited for it and has ended its connection rather than hold it all.
async fn close_on_a_client_that_reads_nothing(
    hub: &Hub,
    now: i64,
    at_last: AtLast,
) -> Result<(), String> {
    let mut sender = Client::connect("fast sender", NodeIdentity::generate_es256(), hub).await?;
    let mut reader = Client::connect("slow reader", NodeIdentity::generate_es256(), hub).await?;
    reader.gossip(CARRIED, now).await?;
    reader.settle().await?;
    sender.gossip(CARRIED, now).await?;
    sender.expect_advert(reader.device()).await?;
    sender
        .send(Frame::RelayConnect(RelayConnectFrame {
            target_device: reader.device(),
            source_device: None,
        }))
        .await?;
    reader
        .expect("the pairing", |frame| {
            matches!(frame, Frame::RelayInbound(_))
        })
        .await?;
    for _ in 0..UNREAD_FRAMES {
        sender
            .send(Frame::RelayData(RelayDataFrame {
                payload: vec![0; UNREAD_FRAME_BYTES],
                to_device: Some(reader.device()),
                from_device: None,
            }))
            .await?;
    }
    if at_last != AtLast::Reads {
        if at_last == AtLast::Leaves {
            // Its close may fail like any other, since nobody reads what comes before the hub's.
            let _ = reader.connection.close().await;
        }
        drop(reader);
        sender.settle().await?;
        return sender.connection.close().await.map_err(|e| e.to_string());
    }
    // The hub has handled every frame before this one, and what it gave the reader waits until that reads.
    sender.settle().await?;
    if unsent_bytes(hub)? == 0 {
        return Err("the hub counted nothing for a client that read nothing".to_owned());
    }
    let inbound = &mut reader.inbound;
    let ends = async { while poll_fn(|cx| inbound.as_mut().poll_next(cx)).await.is_some() {} };
    tokio::time::timeout(DRAIN_TIMEOUT, ends)
        .await
        .map_err(|_| "the hub held everything for a client that read nothing".to_owned())?;
    sender.settle().await?;
    sender.connection.close().await.map_err(|e| e.to_string())
}

/// Runs the check against `hub`, leaving the pairing unused for `idle` before relaying over it again.
///
/// # Errors
///
/// What the hub did not do.
pub async fn run(hub: &Hub, idle: Duration, mailbox: Mailbox) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let now = i64::try_from(now).map_err(|e| e.to_string())?;
    // One device of each signature algorithm the protocol has.
    let mut a = Client::connect("first device", NodeIdentity::generate_ed25519(), hub).await?;
    let mut b = Client::connect("second device", NodeIdentity::generate_es256(), hub).await?;

    a.gossip(CARRIED, now).await?;
    a.settle().await?;
    b.gossip(CARRIED, now).await?;
    // One is told as the advert arrives, the other catches up on what came before it.
    a.expect_advert(b.device()).await?;
    b.expect_advert(a.device()).await?;
    println!("ok: two devices were challenged and found each other");
    if let Mailbox::Store {
        proof_required: true,
    } = mailbox
    {
        a.offer(a.device(), LOG.len()).await?;
        a.settle().await?;
        if a.waiting
            .iter()
            .any(|frame| matches!(frame, Frame::DataRequest(_)))
        {
            return Err("the hub asked for a log without a proof".to_owned());
        }
        a.prove().await?;
        println!("ok: a log needs a proof");
    }

    a.gossip(REFUSED, now + 1).await?;
    a.settle().await?;
    b.settle().await?;
    if b.waiting.iter().any(|frame| {
        names(frame, |advert| {
            advert.extra.get(&REFUSED.to_owned()).is_some()
        })
    }) {
        return Err("an advert the policy refuses was forwarded".to_owned());
    }
    println!("ok: an advert outside the policy was not forwarded");

    a.send(Frame::RelayConnect(RelayConnectFrame {
        target_device: b.device(),
        source_device: None,
    }))
    .await?;
    let paired = Frame::RelayInbound(RelayInboundFrame {
        source_device: a.device(),
        target_device: Some(b.device()),
    });
    b.expect("the pairing", |frame| *frame == paired).await?;
    relay(&a, &mut b, b"request", true).await?;
    relay(&b, &mut a, b"response", true).await?;
    relay(&a, &mut b, b"unaddressed request", false).await?;
    relay(&b, &mut a, b"unaddressed response", false).await?;
    println!("ok: they paired and relayed in both directions");

    check_mailbox(&mut a, &mut b, mailbox).await?;
    // Only where nobody else is told of its many devices.
    let mut gateway = match mailbox {
        Mailbox::ReadOnly => None,
        Mailbox::Store { .. } => {
            let gateway = Gateway::pair_with(&a, hub, now).await?;
            println!("ok: a device behind a gateway was paired with");
            Some(gateway)
        }
    };
    let mut proven = match mailbox {
        Mailbox::ReadOnly => None,
        Mailbox::Store { .. } => {
            let mut proven = Proven::leave_behind(hub, now).await?;
            proven.is_left_alone(&mut b).await?;
            println!("ok: a proven device is taken from no unproven connection");
            start_over(hub, now, &mut b).await?;
            println!("ok: a device started its log over");
            Some(proven)
        }
    };

    if !idle.is_zero() {
        tokio::time::sleep(idle).await;
        relay(&b, &mut a, b"late response", true).await?;
        relay(&a, &mut b, b"late request", true).await?;
        println!(
            "ok: the pairing still relays after {}s of quiet",
            idle.as_secs()
        );
        if let Some(gateway) = &mut gateway {
            gateway.relay_with(&a, b"late, to a fronted device").await?;
            println!("ok: so does the pairing with a device behind the gateway");
        }
        if let Some(proven) = &mut proven {
            proven.is_left_alone(&mut b).await?;
            println!("ok: the proven device is remembered");
        }
    }
    if mailbox != Mailbox::ReadOnly {
        read_log(a.device(), &mut b).await?;
        println!("ok: the log is still served");
    }
    // Last, so that the hub has its quiet spell with the others that are checked beside this.
    if let Mailbox::Store { .. } = mailbox {
        close_on_a_client_that_reads_nothing(hub, now, AtLast::Leaves).await?;
        close_on_a_client_that_reads_nothing(hub, now, AtLast::Vanishes).await?;
        close_on_a_client_that_reads_nothing(hub, now, AtLast::Reads).await?;
        println!("ok: a client that read nothing was closed");
    }
    let gateway = gateway.as_mut().map(|gateway| &mut gateway.client);
    let other = proven.as_mut().map(|proven| &mut proven.other);
    for client in [&mut a, &mut b].into_iter().chain(gateway).chain(other) {
        client.connection.close().await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

const LOG: [&[u8]; 2] = [b"first entry", b"second entry"];

async fn check_mailbox(a: &mut Client, b: &mut Client, mailbox: Mailbox) -> Result<(), String> {
    let device = a.device();
    let announced = Frame::DataHave(DataHaveFrame {
        peer: device,
        head_seq: LOG.len() as u64,
    });
    // Another device's log is not taken from anyone but its owner.
    b.send(announced.clone()).await?;
    b.settle().await?;
    if b.waiting
        .iter()
        .any(|frame| matches!(frame, Frame::DataRequest(_)))
    {
        return Err("the hub asked a device for a log it does not own".to_owned());
    }
    a.send(announced).await?;
    // The hub reads its storage to answer, so the pong behind it says storage works even when the answer is that the mailbox is full.
    a.settle().await?;
    let asked = a
        .waiting
        .iter()
        .any(|frame| matches!(frame, Frame::DataRequest(r) if r.peer == device && r.from_seq == 0));
    match (asked, mailbox) {
        (true, _) => println!("ok: the mailbox asks a device for its log"),
        (false, Mailbox::ReadOnly) => {
            println!("note: the mailbox did not ask for a new log, as when it is full");
        }
        (false, Mailbox::Store { .. }) => {
            return Err("the mailbox did not ask for a log".to_owned())
        }
    }
    if mailbox != Mailbox::ReadOnly {
        a.send(Frame::DataEntries(DataEntriesFrame {
            peer: device,
            from_seq: 0,
            entries: LOG.iter().map(|entry| entry.to_vec()).collect(),
        }))
        .await?;
        a.settle().await?;
        read_log(device, b).await?;
        println!("ok: another device read the log");
    }
    Ok(())
}

async fn read_log(owner: DeviceId, reader: &mut Client) -> Result<(), String> {
    reader
        .send(Frame::DataRequest(DataRequestFrame {
            peer: owner,
            from_seq: 0,
        }))
        .await?;
    let expected = Frame::DataEntries(DataEntriesFrame {
        peer: owner,
        from_seq: 0,
        entries: LOG.iter().map(|entry| entry.to_vec()).collect(),
    });
    reader
        .expect("the stored log", |frame| *frame == expected)
        .await
        .map(|_| ())
}
