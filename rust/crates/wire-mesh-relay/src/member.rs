//! The member's side: joining a relay.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedReceiver;
use wire_mesh_kernel::adapters::{MonotonicClock, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::relay_channels::{RelayChannels, RelayOptions as ChannelOptions};
use wire_mesh_kernel::domain::relay_client::{HubLink, RelayClient};
use wire_mesh_kernel::ports::{Connection, CoreError, Identity, Transport};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageError, ManageOk, ManageOutcome};
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_tokio::adapters::TlsTransport;
use wire_mesh_tokio::domain::direct_paths::DirectOptions;
use wire_mesh_tokio::domain::session::{
    GossipConfig, HandlerRegistry, IncomingManageRequest, ManageRequestHandler, Session,
    SessionEvent, SessionOptions, HANDSHAKE_TIMEOUT,
};

use crate::admission::{
    refused_token, relay_scope, relay_use_command, RefusedToken, RELAY_USE_CAPABILITY,
};
use crate::tls_identity;

/// How long a relay has to answer the token presented to it. The answer follows the announcement of this device to the other members, so it is several times what a relay by default gives a member that has stopped reading.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// Takes each [`RefusedToken`] a relay reports.
pub type RefusedTokenHook = Arc<dyn Fn(RefusedToken) + Send + Sync>;

struct RefusedTokens(RefusedTokenHook);

#[async_trait::async_trait]
impl ManageRequestHandler for RefusedTokens {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        // Only the relay itself says what it refused: a request with a device came from another member.
        match refused_token(&request.command).filter(|_| request.from_device.is_none()) {
            Some(refused) => {
                (self.0)(refused);
                ManageOutcome::Ok(ManageOk::default())
            }
            None => ManageOutcome::Error(ManageError {
                code: "malformed".to_owned(),
                message: None,
            }),
        }
    }
}

/// What joining a relay takes.
pub struct JoinRelay {
    /// The relay's `host:port`.
    pub address: String,
    /// The relay's device, which it must prove to be. [`crate::relay_of`] reads it from the token.
    pub relay: DeviceId,
    /// The device joining, which must be the token's bearer.
    pub identity: Arc<NodeIdentity>,
    /// The grant or ticket to present. `None` presents nothing, which a relay refuses.
    pub token: Option<CoseSign1>,
    /// The capability domains the session offers.
    pub domains: Vec<String>,
    /// Answers the requests other members send. The relay itself sends none but the notices `on_token_refused` takes.
    pub registry: HandlerRegistry,
    /// Told when the relay refuses a token whose chain this device signed part of, as when a ticket it gave has expired. `None` leaves such notices unread.
    pub on_token_refused: Option<RefusedTokenHook>,
    /// Moves what is exchanged with other members onto direct paths where they open, which the relay carries nothing of. A relay answers STUN at its own `host:port`, which helps members outside its network. `None` leaves everything to the relay. Paths end with the membership.
    pub direct: Option<DirectOptions>,
}

/// A place on a relay.
pub struct Membership {
    /// The session to the relay. Members are reached through its `_via` methods, and it ends when the relay stops serving this device.
    pub session: Session,
    /// The session's events.
    pub events: UnboundedReceiver<SessionEvent>,
}

/// Why a device is not on a relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinError {
    /// The relay could not be reached, is not the device expected, or went away before it answered.
    Connection(CoreError),
    /// The relay refused, with the code of its answer.
    Refused(String),
}

impl std::fmt::Display for JoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JoinError::Connection(error) => write!(f, "{error}"),
            JoinError::Refused(code) => write!(f, "the relay refused: {code}"),
        }
    }
}

impl std::error::Error for JoinError {}

impl From<CoreError> for JoinError {
    fn from(error: CoreError) -> Self {
        JoinError::Connection(error)
    }
}

/// How long a connection may take to be made, name lookup and TLS included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects as `identity` to `address`, a `host:port` whose host may be a name, over TLS that only `peer` can complete.
///
/// # Errors
///
/// A [`CoreError`] when nothing answers there in time or another device does.
pub async fn dial(
    identity: &NodeIdentity,
    peer: DeviceId,
    address: &str,
) -> Result<Box<dyn Connection>, CoreError> {
    let transport =
        TlsTransport::new(tls_identity(identity)?).with_expected_server_peer(Some(peer));
    let connecting = async {
        let resolved = tokio::net::lookup_host(address)
            .await
            .map_err(|error| CoreError::Transport(format!("{address}: {error}")))?
            .next()
            .ok_or_else(|| CoreError::Transport(format!("{address} has no address")))?;
        transport.connect(&resolved.to_string()).await
    };
    tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| CoreError::Transport(format!("{address} did not answer in time")))?
}

/// Connects to a relay, announces the device and presents its token. Once this returns, the relay's other members can reach the device and be reached by it.
///
/// # Errors
///
/// [`JoinError`].
pub async fn join_relay(join: JoinRelay) -> Result<Membership, JoinError> {
    let JoinRelay {
        address,
        relay,
        identity,
        token,
        domains,
        mut registry,
        on_token_refused,
        direct,
    } = join;
    if let Some(hook) = on_token_refused {
        registry = registry.register(RELAY_USE_CAPABILITY, Arc::new(RefusedTokens(hook)));
    }
    let connection = dial(&identity, relay, &address).await?;
    let signer = Arc::clone(&identity) as Arc<dyn Identity>;
    let mut options = SessionOptions::new()
        .hub_address(address)
        .gossiping(GossipConfig {
            identity,
            clock: Arc::new(SystemClock),
            addresses: Vec::new(),
            accepted: false,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        })
        .relayed(move |link: Arc<dyn HubLink>| {
            let channels = Arc::new(RelayChannels::new(
                signer,
                RelayClient::hello_sender(Arc::clone(&link)),
                Arc::new(MonotonicClock::new()),
                ChannelOptions::default(),
            ));
            Arc::new(RelayClient::new(link, channels))
        });
    if let Some(direct) = direct {
        options = options.direct_paths(direct);
    }
    let (session, events) = Session::accept_with(connection, domains, registry, options).await?;
    let command = relay_use_command().map_err(|error| CoreError::Crypto(error.to_string()))?;
    let outcome = session
        .send_manage_request(command, relay_scope(), token, Some(ANSWER_TIMEOUT))
        .await?;
    match outcome {
        ManageOutcome::Ok(_) => Ok(Membership { session, events }),
        ManageOutcome::Error(error) => {
            session.close().await?;
            Err(JoinError::Refused(error.code))
        }
    }
}
