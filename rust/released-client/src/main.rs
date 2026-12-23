//! `released-client <ws-address> <idle-seconds> <taken|refused>`: two sessions of the released crates meet at a hub, and one offers the hub its log. They stay for `idle-seconds`, long enough for the hub's object to be evicted, and then use the hub again.
//!
//! `taken` expects the hub to take the log and serve it. `refused` expects it to take none, as a hub that requires a proof does, and to serve the sessions otherwise.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedReceiver;
use wire_mesh_core::adapters::{NodeIdentity, SystemClock, WsTransport};
use wire_mesh_core::domain::session::{GossipConfig, HANDSHAKE_TIMEOUT};
use wire_mesh_core::domain::{DataFrame, HandlerRegistry, Session, SessionEvent, SessionOptions};
use wire_mesh_core::ports::{Identity, Transport};
use wire_mesh_wire::data::{DataEntriesFrame, DataHaveFrame, DataRequestFrame};
use wire_mesh_wire::identity::DeviceId;

/// How long the hub has to answer before a step has failed.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for an answer that is not to come.
const SILENCE: Duration = Duration::from_secs(2);

struct Client {
    device: DeviceId,
    session: Session,
    events: UnboundedReceiver<SessionEvent>,
}

impl Client {
    async fn connect(address: &str) -> Result<Self, String> {
        let identity = Arc::new(NodeIdentity::generate_ed25519());
        let connection = WsTransport::new()
            .connect(address)
            .await
            .map_err(|e| e.to_string())?;
        let gossip = GossipConfig {
            identity: Arc::clone(&identity) as Arc<dyn Identity>,
            clock: Arc::new(SystemClock),
            addresses: Vec::new(),
            accepted: false,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        };
        let (session, events) = Session::accept_with(
            connection,
            ["core/data".to_owned()],
            HandlerRegistry::new(),
            SessionOptions::new().gossiping(gossip),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(Self {
            device: *identity.device_id(),
            session,
            events,
        })
    }

    async fn send(&self, frame: DataFrame) -> Result<(), String> {
        self.session
            .send_data_frame(frame)
            .await
            .map_err(|e| e.to_string())
    }

    /// The next `core/data` frame, or `None` when none comes within `timeout`.
    async fn answer(&mut self, timeout: Duration) -> Result<Option<DataFrame>, String> {
        let arrives = async {
            loop {
                match self.events.recv().await {
                    Some(SessionEvent::Data { frame }) => return Ok(frame),
                    Some(SessionEvent::Disconnected { reason }) => return Err(reason),
                    Some(_) => {}
                    None => return Err("the session ended".to_owned()),
                }
            }
        };
        match tokio::time::timeout(timeout, arrives).await {
            Ok(frame) => frame.map(Some),
            Err(_) => Ok(None),
        }
    }

    async fn knows(&mut self, device: DeviceId) -> Result<(), String> {
        tokio::time::timeout(ANSWER_TIMEOUT, async {
            while !self
                .session
                .directory()
                .await
                .iter()
                .any(|entry| entry.device == device)
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| "the other session's device was not announced".to_owned())
    }

    async fn offer(&self, head_seq: u64) -> Result<(), String> {
        self.send(DataFrame::Have(DataHaveFrame {
            peer: self.device,
            head_seq,
        }))
        .await
    }
}

fn entries(peer: DeviceId, from_seq: u64, entry: &[u8]) -> DataFrame {
    DataFrame::Entries(DataEntriesFrame {
        peer,
        from_seq,
        entries: vec![entry.to_vec()],
    })
}

fn request(peer: DeviceId, from_seq: u64) -> DataFrame {
    DataFrame::Request(DataRequestFrame { peer, from_seq })
}

/// Adds `entry`, which follows `from_seq` others, to `owner`'s log at the hub, and has `reader` read it back.
async fn store(
    owner: &mut Client,
    reader: &mut Client,
    from_seq: u64,
    entry: &[u8],
) -> Result<(), String> {
    owner.offer(from_seq + 1).await?;
    let asked = owner.answer(ANSWER_TIMEOUT).await?;
    if asked != Some(request(owner.device, from_seq)) {
        return Err(format!(
            "the hub answered the offer of a log with {asked:?}"
        ));
    }
    let added = entries(owner.device, from_seq, entry);
    owner.send(added.clone()).await?;
    // The hub has the entry once it asks for no more of a log this long.
    owner.offer(from_seq + 2).await?;
    let asked = owner.answer(ANSWER_TIMEOUT).await?;
    if asked != Some(request(owner.device, from_seq + 1)) {
        return Err(format!("the hub did not take the entry: {asked:?}"));
    }
    reader.send(request(owner.device, from_seq)).await?;
    match reader.answer(ANSWER_TIMEOUT).await? {
        Some(read) if read == added => Ok(()),
        read => Err(format!("the log was read as {read:?}")),
    }
}

async fn run(address: &str, idle: Duration, taken: bool) -> Result<(), String> {
    let mut owner = Client::connect(address).await?;
    let mut reader = Client::connect(address).await?;
    for (from_seq, entry) in [(0, b"first".as_slice()), (1, b"second".as_slice())] {
        if from_seq > 0 {
            tokio::time::sleep(idle).await;
        }
        for client in [&owner, &reader] {
            client
                .session
                .send_gossip_update(Vec::new())
                .await
                .map_err(|e| e.to_string())?;
        }
        let (owns, reads) = (owner.device, reader.device);
        owner.knows(reads).await?;
        reader.knows(owns).await?;
        if taken {
            store(&mut owner, &mut reader, from_seq, entry).await?;
        } else {
            owner.offer(1).await?;
            if let Some(answer) = owner.answer(SILENCE).await? {
                return Err(format!("the hub answered the offer with {answer:?}"));
            }
        }
    }
    println!("ok: two sessions of the released crates used the hub");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [address, idle, log] = arguments.as_slice() else {
        return Err(
            "usage: released-client <ws-address> <idle-seconds> <taken|refused>".to_owned(),
        );
    };
    let idle = idle.parse().map_err(|e| format!("{idle}: {e}"))?;
    let taken = match log.as_str() {
        "taken" => true,
        "refused" => false,
        other => return Err(format!("{other} is neither taken nor refused")),
    };
    run(address, Duration::from_secs(idle), taken).await
}
