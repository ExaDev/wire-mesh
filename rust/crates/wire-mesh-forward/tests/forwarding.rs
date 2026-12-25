//! Forwards over real connections on this machine: mutual TLS between two peers, and a relay that both are on.
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wire_mesh_forward::{
    mint_forward_grant, open_forward, ForwardHost, ForwardLimits, ForwardOpener, ForwardRefusal,
    ForwardRequest, ForwardTarget, ForwardVia, GrantedTcp, LocalForward, Service,
    ServiceConnection, FORWARD_CONNECT_CAPABILITY, SERVICE_SCOPE_KIND,
};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::mint::{mint_capability_token, MintCapabilityToken};
use wire_mesh_kernel::domain::RevocationView;
use wire_mesh_kernel::ports::{Clock, Identity, ListenGuard, Transport};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_relay::{
    dial, join_relay, mint_relay_grant, tls_identity, JoinRelay, Membership, Relay, RelayOptions,
    RelaySettings,
};
use wire_mesh_tokio::adapters::TlsTransport;
use wire_mesh_tokio::domain::session::OpenStreamError;
use wire_mesh_tokio::domain::stream::ByteStream;
use wire_mesh_tokio::domain::{HandlerRegistry, Session};

/// Longer than any step here takes, so a step that never happens fails instead of hanging.
const STEP: Duration = Duration::from_secs(20);
const HOUR_MS: u64 = 60 * 60 * 1000;

fn key() -> Arc<NodeIdentity> {
    Arc::new(NodeIdentity::generate_ed25519())
}

fn in_an_hour() -> u64 {
    SystemClock.now_unix_ms() + HOUR_MS
}

async fn within<T>(step: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(STEP, step).await.expect("in time")
}

fn port_of(address: SocketAddr) -> Service {
    Service::Tcp {
        host: "127.0.0.1".to_owned(),
        port: address.port(),
    }
}

/// A service that sends everything back, with how many connections it has had and holds.
struct Echo {
    address: SocketAddr,
    had: Arc<AtomicUsize>,
    holds: Arc<AtomicUsize>,
}

async fn echo() -> Echo {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let echo = Echo {
        address: listener.local_addr().expect("address"),
        had: Arc::default(),
        holds: Arc::default(),
    };
    let (had, holds) = (Arc::clone(&echo.had), Arc::clone(&echo.holds));
    tokio::spawn(async move {
        while let Ok((mut connection, _)) = listener.accept().await {
            had.fetch_add(1, Ordering::SeqCst);
            holds.fetch_add(1, Ordering::SeqCst);
            let holds = Arc::clone(&holds);
            tokio::spawn(async move {
                let (mut read, mut write) = connection.split();
                if tokio::io::copy(&mut read, &mut write).await.is_ok() {
                    let _ = write.shutdown().await;
                }
                holds.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    echo
}

/// A peer that offers its TCP services by grant, over mutual TLS.
struct Owner {
    identity: Arc<NodeIdentity>,
    host: Arc<ForwardHost>,
    listening: Box<dyn ListenGuard>,
}

fn granted(identity: &Arc<NodeIdentity>) -> Arc<dyn ForwardTarget> {
    Arc::new(GrantedTcp {
        owner: Arc::clone(identity) as Arc<dyn Identity>,
        clock: Arc::new(SystemClock),
        revocations: Arc::new(RevocationView::new()),
    })
}

fn handlers(host: &Arc<ForwardHost>, peer: Option<DeviceId>) -> HandlerRegistry {
    HandlerRegistry::new()
        .registered_only()
        .register(FORWARD_CONNECT_CAPABILITY, host.handler(peer))
}

impl Owner {
    async fn start(limits: ForwardLimits) -> Self {
        let identity = key();
        let target = granted(&identity);
        Self::with(identity, target, limits).await
    }

    async fn with(
        identity: Arc<NodeIdentity>,
        target: Arc<dyn ForwardTarget>,
        limits: ForwardLimits,
    ) -> Self {
        let host = ForwardHost::new(target, limits);
        let serving = Arc::clone(&host);
        let listening = TlsTransport::new(tls_identity(&identity).expect("tls"))
            .require_client_cert(true)
            .listen(
                "127.0.0.1:0",
                Arc::new(move |connection| {
                    let registry = handlers(&serving, connection.peer_device_id());
                    tokio::spawn(async move {
                        let (_session, mut events) =
                            Session::accept(connection, ["core/management".to_owned()], registry)
                                .await
                                .expect("session");
                        while events.recv().await.is_some() {}
                    });
                }),
            )
            .await
            .expect("listen");
        Owner {
            identity,
            host,
            listening,
        }
    }

    async fn session(&self, caller: &NodeIdentity) -> Session {
        let connection = dial(
            caller,
            *self.identity.device_id(),
            &self.listening.address(),
        )
        .await
        .expect("dial");
        Session::accept(
            connection,
            ["core/management".to_owned()],
            HandlerRegistry::new().registered_only(),
        )
        .await
        .expect("session")
        .0
    }

    async fn grant(&self, bearer: &NodeIdentity, scope: CapabilityScope) -> CoseSign1 {
        mint_forward_grant(
            &*self.identity,
            &SystemClock,
            *bearer.device_id(),
            scope,
            in_an_hour(),
            1,
        )
        .await
        .expect("grant")
    }
}

async fn ask(
    session: &Session,
    service: &Service,
    token: Option<CoseSign1>,
) -> Result<ByteStream, String> {
    let via = ForwardVia {
        session,
        through_relay_to: None,
    };
    match within(open_forward(via, service, token)).await {
        Ok(stream) => Ok(stream),
        Err(OpenStreamError::Refused(error)) => Err(error.code),
        Err(other) => panic!("not refused: {other}"),
    }
}

/// Opens forwards over one session with one token.
struct Way {
    session: Arc<Session>,
    through_relay_to: Option<DeviceId>,
    service: Service,
    token: CoseSign1,
}

#[async_trait::async_trait]
impl ForwardOpener for Way {
    async fn open(&self) -> Option<ByteStream> {
        let via = ForwardVia {
            session: &self.session,
            through_relay_to: self.through_relay_to,
        };
        open_forward(via, &self.service, Some(self.token.clone()))
            .await
            .ok()
    }
}

async fn local(way: Way) -> LocalForward {
    LocalForward::bind("127.0.0.1:0".parse().expect("address"), Arc::new(way), 8)
        .await
        .expect("bind")
}

/// Sends `bytes` to `address`, ends that direction and returns all that comes back.
async fn round_trip(address: SocketAddr, bytes: Vec<u8>) -> Vec<u8> {
    let connection = TcpStream::connect(address).await.expect("connect");
    let (mut read, mut write) = connection.into_split();
    let sending = tokio::spawn(async move {
        write.write_all(&bytes).await.expect("send");
        write.shutdown().await.expect("end");
    });
    let mut back = Vec::new();
    within(read.read_to_end(&mut back)).await.expect("read");
    sending.await.expect("sent");
    back
}

/// More than a stream's window, so that it arrives only if credit is given back, and not a repeating pattern of the chunk size.
fn long_message(seed: u8) -> Vec<u8> {
    (0..1_000_003_u32)
        .map(|index| seed.wrapping_add((index % 251) as u8))
        .collect()
}

async fn until_zero(count: &AtomicUsize) {
    within(async {
        while count.load(Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_local_address_leads_to_a_service_on_another_peer() {
    let (echo, caller) = (echo().await, key());
    let owner = Owner::start(ForwardLimits::default()).await;
    let service = port_of(echo.address);
    let forward = local(Way {
        session: Arc::new(owner.session(&caller).await),
        through_relay_to: None,
        token: owner.grant(&caller, service.scope().expect("scope")).await,
        service,
    })
    .await;
    let (one, two) = (long_message(1), long_message(2));
    let (first, second) = tokio::join!(
        round_trip(forward.address(), one.clone()),
        round_trip(forward.address(), two.clone())
    );
    assert!(first == one && second == two, "the bytes changed");
    until_zero(&echo.holds).await;

    let address = forward.address();
    drop(forward);
    within(async {
        while TcpStream::connect(address).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_service_is_reached_through_a_relay_that_both_peers_are_on() {
    let echo = echo().await;
    let (relay_key, owner_key, caller) = (key(), key(), key());
    let relay = Relay::start(
        &RelaySettings {
            enabled: true,
            listen: "127.0.0.1:0".to_owned(),
        },
        Arc::clone(&relay_key),
        Arc::new(MemoryStorage::new()),
        Arc::new(SystemClock),
        RelayOptions::default(),
        Arc::new(|_| {}),
    )
    .await
    .expect("start")
    .expect("switched on");
    let join = |identity: Arc<NodeIdentity>, registry: HandlerRegistry| {
        let (relay_key, address) = (Arc::clone(&relay_key), relay.address().to_owned());
        async move {
            let token = mint_relay_grant(
                &*relay_key,
                &SystemClock,
                *identity.device_id(),
                in_an_hour(),
                0,
            )
            .await
            .expect("relay grant");
            join_relay(JoinRelay {
                address,
                relay: *relay_key.device_id(),
                identity,
                token: Some(token),
                domains: vec!["core/management".to_owned()],
                registry,
                on_token_refused: None,
                direct: None,
            })
            .await
            .expect("joined")
        }
    };
    let host = ForwardHost::new(granted(&owner_key), ForwardLimits::default());
    let _owner: Membership = join(Arc::clone(&owner_key), handlers(&host, None)).await;
    let place = join(
        Arc::clone(&caller),
        HandlerRegistry::new().registered_only(),
    )
    .await;

    let service = port_of(echo.address);
    let token = mint_forward_grant(
        &*owner_key,
        &SystemClock,
        *caller.device_id(),
        service.scope().expect("scope"),
        in_an_hour(),
        0,
    )
    .await
    .expect("grant");
    let forward = local(Way {
        session: Arc::new(place.session),
        through_relay_to: Some(*owner_key.device_id()),
        service,
        token,
    })
    .await;
    let message = long_message(3);
    assert!(
        round_trip(forward.address(), message.clone()).await == message,
        "the bytes changed"
    );
}

#[tokio::test]
async fn only_a_grant_from_the_owner_to_the_caller_for_that_service_opens_it() {
    let (echo, caller, other) = (echo().await, key(), key());
    let owner = Owner::start(ForwardLimits::default()).await;
    let session = owner.session(&caller).await;
    let service = port_of(echo.address);
    let scope = service.scope().expect("scope");
    let another_port = CapabilityScope {
        kind: SERVICE_SCOPE_KIND.to_owned(),
        path: Some("tcp/127.0.0.1/1".to_owned()),
    };
    let signed_by_the_caller = mint_forward_grant(
        &*caller,
        &SystemClock,
        *caller.device_id(),
        scope.clone(),
        in_an_hour(),
        0,
    )
    .await
    .expect("token");
    let for_something_else = mint_capability_token(MintCapabilityToken {
        identity: &*owner.identity,
        clock: &SystemClock,
        token_id: vec![7; 16],
        bearer: *caller.device_id(),
        capability: CapabilityVerb("relay:use".to_owned()),
        scope: scope.clone(),
        expires: in_an_hour(),
        not_before: None,
        delegations_remaining: None,
        parent: None,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
    .expect("token");
    for (what, token) in [
        ("nothing", None),
        ("its own word", Some(signed_by_the_caller)),
        (
            "a grant to another device",
            Some(owner.grant(&other, scope.clone()).await),
        ),
        (
            "a grant for another port",
            Some(owner.grant(&caller, another_port).await),
        ),
        ("another capability", Some(for_something_else)),
    ] {
        assert_eq!(
            ask(&session, &service, token).await.err().as_deref(),
            Some("not_authorised"),
            "{what}"
        );
    }
    assert_eq!(
        echo.had.load(Ordering::SeqCst),
        0,
        "a refused caller reached the service"
    );

    let every_port = CapabilityScope {
        kind: SERVICE_SCOPE_KIND.to_owned(),
        path: Some("tcp/127.0.0.1".to_owned()),
    };
    let grant = owner.grant(&caller, every_port).await;
    assert!(ask(&session, &service, Some(grant)).await.is_ok());
}

#[tokio::test]
async fn a_granted_service_that_is_not_there_is_unreachable() {
    let caller = key();
    let owner = Owner::start(ForwardLimits::default()).await;
    let session = owner.session(&caller).await;
    // Held and never listening, so nothing else can take the port.
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket
        .bind("127.0.0.1:0".parse().expect("address"))
        .expect("bind");
    let service = port_of(socket.local_addr().expect("address"));
    let grant = owner.grant(&caller, service.scope().expect("scope")).await;
    assert_eq!(
        ask(&session, &service, Some(grant)).await.err().as_deref(),
        Some("unreachable")
    );
}

#[tokio::test]
async fn a_caller_holds_no_more_than_its_share_over_all_its_sessions() {
    let (echo, caller, other) = (echo().await, key(), key());
    let owner = Owner::start(ForwardLimits {
        per_caller: 2,
        total: 3,
    })
    .await;
    let service = port_of(echo.address);
    let scope = service.scope().expect("scope");
    let grant = owner.grant(&caller, scope.clone()).await;
    let (first, second) = (owner.session(&caller).await, owner.session(&caller).await);
    let one = ask(&first, &service, Some(grant.clone())).await;
    let two = ask(&second, &service, Some(grant.clone())).await;
    assert!(one.is_ok() && two.is_ok());
    assert_eq!(owner.host.held_by(caller.device_id()), 2);
    assert_eq!(owner.host.held_by(other.device_id()), 0);
    assert_eq!(
        ask(&second, &service, Some(grant.clone()))
            .await
            .err()
            .as_deref(),
        Some("too_many")
    );

    let others = owner.session(&other).await;
    let its_grant = owner.grant(&other, scope).await;
    let three = ask(&others, &service, Some(its_grant.clone())).await;
    assert!(three.is_ok(), "one caller's share is not another's");
    assert_eq!(
        ask(&others, &service, Some(its_grant))
            .await
            .err()
            .as_deref(),
        Some("too_many"),
        "all of them together have a limit"
    );

    drop(one);
    within(async {
        while ask(&first, &service, Some(grant.clone())).await.is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_client_that_goes_away_is_gone_for_the_service_too() {
    let (echo, caller) = (echo().await, key());
    let owner = Owner::start(ForwardLimits::default()).await;
    let service = port_of(echo.address);
    let grant = owner.grant(&caller, service.scope().expect("scope")).await;
    let session = owner.session(&caller).await;
    let stream = ask(&session, &service, Some(grant)).await.expect("opened");
    let (near, mut far) = tokio::io::duplex(1024);
    let carrying = tokio::spawn(wire_mesh_forward::carry(stream, near));
    far.write_all(b"hello").await.expect("send");
    let mut back = [0; 5];
    within(far.read_exact(&mut back)).await.expect("read");
    assert_eq!(echo.holds.load(Ordering::SeqCst), 1);
    carrying.abort();
    until_zero(&echo.holds).await;
}

/// Offers one named service, which greets the caller by its device.
struct Greeter;

#[async_trait::async_trait]
impl ForwardTarget for Greeter {
    async fn open(
        &self,
        request: ForwardRequest,
    ) -> Result<Box<dyn ServiceConnection>, ForwardRefusal> {
        if request.service != Service::Named("greeter".to_owned()) {
            return Err(ForwardRefusal::NotAuthorised);
        }
        let (near, mut far) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let _ = far.write_all(&request.caller.0).await;
        });
        Ok(Box::new(near))
    }
}

#[tokio::test]
async fn an_application_decides_by_a_rule_of_its_own() {
    let caller = key();
    let owner = Owner::with(key(), Arc::new(Greeter), ForwardLimits::default()).await;
    let session = owner.session(&caller).await;
    let stream = ask(&session, &Service::Named("greeter".to_owned()), None)
        .await
        .expect("opened");
    let (near, mut far) = tokio::io::duplex(1024);
    let carrying = tokio::spawn(wire_mesh_forward::carry(stream, near));
    let mut said = Vec::new();
    within(far.read_to_end(&mut said)).await.expect("read");
    assert_eq!(said, caller.device_id().0);
    far.shutdown().await.expect("end");
    within(carrying)
        .await
        .expect("task")
        .expect("both sides ended");
    assert_eq!(
        ask(&session, &Service::Named("other".to_owned()), None)
            .await
            .err()
            .as_deref(),
        Some("not_authorised")
    );
}
