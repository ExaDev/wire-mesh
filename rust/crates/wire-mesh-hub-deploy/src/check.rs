//! Uses a running hub as its clients do, over the WebSocket transport they use: two devices meet, pair, relay in both directions, go quiet for long enough that the hub's object is evicted, and relay again.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_core::Stream;
use wire_mesh_core::adapters::{NodeIdentity, WsTransport};
use wire_mesh_core::domain::sign_peer_advert;
use wire_mesh_core::ports::{Connection, Identity, Transport};
use wire_mesh_wire::data::{DataEntriesFrame, DataHaveFrame, DataRequestFrame};
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::transport::{
    GossipFrame, PeerAdvert, PingFrame, RelayConnectFrame, RelayDataFrame, RelayInboundFrame,
};
use wire_mesh_wire::value::{CanonicalMap, CborValue};
use wire_mesh_wire::Frame;

/// How long the hub has to answer before a step has failed.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// An extension every hub carries, and one the public hub refuses.
const CARRIED: &str = "presence/status";
const REFUSED: &str = "hub-check/refused";

/// What the check may leave behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mailbox {
    /// Reads storage and writes nothing. A hub never evicts a log and holds a bounded number of them, so a check that stored one each time would in the end fill it.
    ReadOnly,
    /// Also stores a log and reads it back, for a hub whose storage is thrown away.
    Store,
}

struct Client {
    name: &'static str,
    identity: NodeIdentity,
    connection: Box<dyn Connection>,
    inbound: Pin<Box<dyn Stream<Item = Frame> + Send>>,
    /// Frames received and not yet asked for.
    waiting: VecDeque<Frame>,
}

impl Client {
    async fn connect(
        name: &'static str,
        identity: NodeIdentity,
        url: &str,
    ) -> Result<Self, String> {
        let mut connection = WsTransport::new()
            .connect(url)
            .await
            .map_err(|e| format!("{name} cannot connect: {e}"))?;
        let inbound = connection.receive().map_err(|e| e.to_string())?;
        Ok(Self {
            name,
            identity,
            connection,
            inbound,
            waiting: VecDeque::new(),
        })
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
        let mut extra = CanonicalMap::new();
        extra
            .insert(extension.to_owned(), CborValue::Text("idle".to_owned()))
            .map_err(|e| e.to_string())?;
        let mut advert = PeerAdvert {
            device: self.device(),
            addresses: Vec::new(),
            snapshot_seconds,
            identity_key: self.identity.identity_key().clone(),
            signature: Vec::new(),
            extra,
        };
        sign_peer_advert(&self.identity, &mut advert)
            .await
            .map_err(|e| e.to_string())?;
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

/// Runs the check against the hub at `url`, leaving the pairing unused for `idle` before relaying over it again.
///
/// # Errors
///
/// What the hub did not do.
pub async fn run(url: &str, idle: Duration, mailbox: Mailbox) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let now = i64::try_from(now).map_err(|e| e.to_string())?;
    // One device of each signature algorithm the protocol has.
    let mut a = Client::connect("first device", NodeIdentity::generate_ed25519(), url).await?;
    let mut b = Client::connect("second device", NodeIdentity::generate_es256(), url).await?;

    a.gossip(CARRIED, now).await?;
    a.settle().await?;
    b.gossip(CARRIED, now).await?;
    // One is told as the advert arrives, the other catches up on what came before it.
    a.expect_advert(b.device()).await?;
    b.expect_advert(a.device()).await?;
    println!("ok: two devices found each other");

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

    if !idle.is_zero() {
        tokio::time::sleep(idle).await;
        relay(&b, &mut a, b"late response", true).await?;
        relay(&a, &mut b, b"late request", true).await?;
        println!(
            "ok: the pairing still relays after {}s of quiet",
            idle.as_secs()
        );
    }
    if mailbox == Mailbox::Store {
        read_log(&a, &mut b).await?;
        println!("ok: the log is still served");
    }
    for client in [&mut a, &mut b] {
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
        (false, Mailbox::Store) => return Err("the mailbox did not ask for a log".to_owned()),
    }
    if mailbox == Mailbox::Store {
        a.send(Frame::DataEntries(DataEntriesFrame {
            peer: device,
            from_seq: 0,
            entries: LOG.iter().map(|entry| entry.to_vec()).collect(),
        }))
        .await?;
        a.settle().await?;
        read_log(a, b).await?;
        println!("ok: another device read the log");
    }
    Ok(())
}

async fn read_log(owner: &Client, reader: &mut Client) -> Result<(), String> {
    reader
        .send(Frame::DataRequest(DataRequestFrame {
            peer: owner.device(),
            from_seq: 0,
        }))
        .await?;
    let expected = Frame::DataEntries(DataEntriesFrame {
        peer: owner.device(),
        from_seq: 0,
        entries: LOG.iter().map(|entry| entry.to_vec()).collect(),
    });
    reader
        .expect("the stored log", |frame| *frame == expected)
        .await
        .map(|_| ())
}
