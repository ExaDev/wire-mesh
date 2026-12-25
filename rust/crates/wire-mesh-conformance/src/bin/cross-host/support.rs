//! What the three roles share: the commands a check sends to drive the far side, and how a session is opened.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wire_mesh_kernel::adapters::{MonotonicClock, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::relay_channels::{RelayChannels, RelayOptions};
use wire_mesh_kernel::domain::relay_client::{HubLink, RelayClient};
use wire_mesh_kernel::ports::{Connection, Identity, Transport};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{
    ManageCommand, ManageError, ManageOk, ManageOutcome, ManageParams,
};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_tokio::adapters::TcpTransport;
use wire_mesh_tokio::domain::session::{
    GossipConfig, HandlerRegistry, Session, SessionEvent, SessionOptions, HANDSHAKE_TIMEOUT,
};

pub type Failure = Box<dyn std::error::Error + Send + Sync>;
pub type Outcome<T> = Result<T, Failure>;
pub type Events = tokio::sync::mpsc::UnboundedReceiver<SessionEvent>;

/// How long one step may take. A step moves at most one bulk transfer over one connection.
pub const STEP: Duration = Duration::from_secs(60);

/// How long to wait before concluding that something that must not happen has not.
pub const QUIET: Duration = Duration::from_secs(3);

/// The capability verb every command that drives the far side is sent under.
pub const DRIVE_VERB: &str = "x-crosshost:drive";

/// Text the checks put in payloads a relay must not be able to read.
pub const MARKER: &[u8] = b"cross-host-plaintext-marker";

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn sha256(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().to_vec()
}

pub fn device_from(bytes: &[u8]) -> Outcome<DeviceId> {
    Ok(DeviceId(bytes.try_into()?))
}

pub fn node_scope() -> CapabilityScope {
    CapabilityScope {
        kind: "node".to_owned(),
        path: None,
    }
}

pub fn ok(fields: Vec<(&str, CborValue)>) -> Outcome<ManageOutcome> {
    Ok(ManageOutcome::Ok(ManageOk {
        extra: fields_map(fields)?,
    }))
}

pub fn refused(code: &str, message: String) -> ManageOutcome {
    ManageOutcome::Error(ManageError {
        code: code.to_owned(),
        message: Some(message),
    })
}

fn fields_map(fields: Vec<(&str, CborValue)>) -> Outcome<CanonicalMap<String, CborValue>> {
    let mut map = CanonicalMap::new();
    for (key, value) in fields {
        map.insert(key.to_owned(), value)
            .map_err(|e| format!("{key}: {e}"))?;
    }
    Ok(map)
}

/// The fields of a command or an answer.
pub struct Fields(pub CanonicalMap<String, CborValue>);

impl Fields {
    fn get(&self, key: &str) -> Option<&CborValue> {
        self.0
            .iter()
            .find(|(name, _)| name.as_str() == key)
            .map(|(_, value)| value)
    }

    pub fn bytes(&self, key: &str) -> Outcome<Vec<u8>> {
        match self.get(key) {
            Some(CborValue::Bytes(bytes)) => Ok(bytes.clone()),
            other => Err(format!("{key} is not bytes: {other:?}").into()),
        }
    }

    pub fn uint(&self, key: &str) -> Outcome<u64> {
        match self.get(key) {
            Some(CborValue::UInt(value)) => Ok(*value),
            other => Err(format!("{key} is not an unsigned integer: {other:?}").into()),
        }
    }

    pub fn text(&self, key: &str) -> Outcome<String> {
        match self.get(key) {
            Some(CborValue::Text(text)) => Ok(text.clone()),
            other => Err(format!("{key} is not text: {other:?}").into()),
        }
    }

    pub fn device(&self, key: &str) -> Outcome<DeviceId> {
        device_from(&self.bytes(key)?)
    }
}

pub fn drive_command(action: &str, fields: Vec<(&str, CborValue)>) -> Outcome<ManageCommand> {
    let mut all = vec![("verb", CborValue::Text(action.to_owned()))];
    all.extend(fields);
    Ok(ManageCommand {
        verb: CapabilityVerb(DRIVE_VERB.to_owned()),
        params: ManageParams::Json(fields_map(all)?),
    })
}

/// Sends one command, directly or through a relay pairing with `via`, and returns the answer's fields. A refusal is an error whose text starts with its code.
pub async fn drive(
    session: &Session,
    via: Option<DeviceId>,
    action: &str,
    fields: Vec<(&str, CborValue)>,
    token: Option<CoseSign1>,
) -> Outcome<Fields> {
    let command = drive_command(action, fields)?;
    let answer = match via {
        Some(target) => {
            session
                .send_manage_request_via(target, command, node_scope(), token, Some(STEP))
                .await
        }
        None => {
            session
                .send_manage_request(command, node_scope(), token, Some(STEP))
                .await
        }
    };
    match answer? {
        ManageOutcome::Ok(fields) => Ok(Fields(fields.extra)),
        ManageOutcome::Error(error) => {
            Err(format!("{}: {}", error.code, error.message.unwrap_or_default()).into())
        }
    }
}

/// A session with a relay hub.
pub struct HubSession {
    pub session: Arc<Session>,
    pub events: Events,
}

/// Connects to a hub as `identity` and announces it, so the hub can route to it.
pub async fn join_hub(
    hub: &str,
    identity: &Arc<NodeIdentity>,
    registry: HandlerRegistry,
) -> Outcome<HubSession> {
    let connection = TcpTransport::new().connect(hub).await?;
    join_over(connection, relayed(identity, hub), registry).await
}

/// The options of a session with the relay hub at `hub`.
pub fn relayed(identity: &Arc<NodeIdentity>, hub: &str) -> SessionOptions {
    let signer = Arc::clone(identity) as Arc<dyn Identity>;
    gossiping(identity, false)
        .hub_address(hub)
        .relayed(move |link: Arc<dyn HubLink>| {
            let channels = Arc::new(RelayChannels::new(
                signer,
                RelayClient::hello_sender(Arc::clone(&link)),
                Arc::new(MonotonicClock::new()),
                RelayOptions::default(),
            ));
            Arc::new(RelayClient::new(link, channels))
        })
}

/// [`join_hub`] over an open connection, with the options from [`relayed`].
pub async fn join_over(
    connection: Box<dyn Connection>,
    options: SessionOptions,
    registry: HandlerRegistry,
) -> Outcome<HubSession> {
    let (session, events) = Session::accept_with(
        connection,
        ["core/management".to_owned()],
        registry,
        options,
    )
    .await?;
    Ok(HubSession {
        session: Arc::new(session),
        events,
    })
}

pub fn gossiping(identity: &Arc<NodeIdentity>, accepted: bool) -> SessionOptions {
    SessionOptions::new().gossiping(GossipConfig {
        identity: Arc::clone(identity) as Arc<dyn Identity>,
        clock: Arc::new(SystemClock),
        addresses: Vec::new(),
        accepted,
        handshake_timeout: HANDSHAKE_TIMEOUT,
    })
}

/// A plain session over an open connection.
pub async fn direct_session(
    connection: Box<dyn Connection>,
    registry: HandlerRegistry,
) -> Outcome<(Arc<Session>, Events)> {
    let (session, events) =
        Session::accept(connection, ["core/management".to_owned()], registry).await?;
    Ok((Arc::new(session), events))
}

/// Polls `probe` until it answers `Some`, for at most [`STEP`].
pub async fn eventually<T, F>(what: &str, mut probe: impl FnMut() -> F) -> Outcome<T>
where
    F: Future<Output = Outcome<Option<T>>>,
{
    let deadline = tokio::time::Instant::now() + STEP;
    loop {
        if let Some(value) = probe().await? {
            return Ok(value);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("{what} did not happen").into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `host:port` with `offset` added to the port.
pub fn shifted(address: &str, offset: u16) -> Outcome<String> {
    let (host, port) = address.rsplit_once(':').ok_or("an address is host:port")?;
    let port: u16 = port.parse()?;
    Ok(format!(
        "{host}:{}",
        port.checked_add(offset).ok_or("port out of range")?
    ))
}

/// Forwards connections to `target`, and records every byte that crosses in either direction.
pub async fn tap(target: SocketAddr) -> Outcome<(SocketAddr, Arc<Mutex<Vec<u8>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&recorded);
    tokio::spawn(async move {
        while let Ok((near, _)) = listener.accept().await {
            // Dropping the near side tells the caller that the target did not answer.
            let Ok(far) = TcpStream::connect(target).await else {
                continue;
            };
            let (near_read, near_write) = near.into_split();
            let (far_read, far_write) = far.into_split();
            for (mut from, mut to) in [(near_read, far_write), (far_read, near_write)] {
                let record = Arc::clone(&record);
                tokio::spawn(async move {
                    let mut buffer = [0; 4096];
                    while let Ok(count @ 1..) = from.read(&mut buffer).await {
                        record
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .extend_from_slice(&buffer[..count]);
                        if to.write_all(&buffer[..count]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });
    Ok((address, recorded))
}
