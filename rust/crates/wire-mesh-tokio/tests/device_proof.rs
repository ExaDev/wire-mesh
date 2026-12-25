//! A hub that has every connection prove its device, used by sessions over real transports.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::UnboundedReceiver;
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::{
    DeviceProofOptions, HubMailbox, MailboxLimits, ProvenDevices, ProvenLimits, RelayHub,
    RelayHubOptions,
};
use wire_mesh_kernel::ports::{
    Connection, Identity, KeyValueStorage, ListenGuard, OnConnection, Transport,
};
use wire_mesh_kernel::wire::data::{DataEntriesFrame, DataHaveFrame};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_tokio::adapters::tls_transport::TlsIdentity;
use wire_mesh_tokio::adapters::{TcpTransport, TlsTransport, WsTransport};
use wire_mesh_tokio::domain::session::{GossipConfig, HANDSHAKE_TIMEOUT};
use wire_mesh_tokio::domain::{DataFrame, HandlerRegistry, Session, SessionEvent, SessionOptions};

const TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait for an answer that is not to come.
const SILENCE: Duration = Duration::from_millis(300);

/// A hub that takes a log only from a connection that has proven its device.
fn hub(names: &[&str], identity: Arc<NodeIdentity>) -> Arc<RelayHub> {
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
    let mut options = RelayHubOptions::new(identity, Arc::new(SystemClock));
    options.mailbox = Some(HubMailbox::new(
        Arc::clone(&storage),
        MailboxLimits::default(),
    ));
    options.device_proof = Some(DeviceProofOptions {
        hub_names: names.iter().map(|name| (*name).to_owned()).collect(),
        proven: ProvenDevices::new(storage, ProvenLimits::default()),
        required_for_writes: true,
    });
    Arc::new(RelayHub::new(options))
}

fn serve(hub: &Arc<RelayHub>) -> OnConnection {
    let hub = Arc::clone(hub);
    Arc::new(move |connection| {
        let hub = Arc::clone(&hub);
        tokio::spawn(async move { hub.handle_connection(connection).await });
    })
}

/// A hub at a WebSocket address of its own, which it goes by.
async fn ws_hub(identity: NodeIdentity) -> (Box<dyn ListenGuard>, String) {
    // The port is known once something listens, and the hub is built with it.
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        probe.local_addr().expect("address").port()
    };
    let name = format!("localhost:{port}");
    let hub = hub(&[&name], Arc::new(identity));
    let guard = WsTransport::new()
        .listen(&format!("127.0.0.1:{port}"), serve(&hub))
        .await
        .expect("listen");
    (guard, format!("ws://{name}/"))
}

async fn session(
    connection: Box<dyn Connection>,
    identity: &Arc<NodeIdentity>,
    options: SessionOptions,
) -> (Session, UnboundedReceiver<SessionEvent>) {
    let gossip = GossipConfig {
        identity: Arc::clone(identity) as Arc<dyn Identity>,
        clock: Arc::new(SystemClock),
        addresses: Vec::new(),
        accepted: false,
        handshake_timeout: HANDSHAKE_TIMEOUT,
    };
    Session::accept_with(
        connection,
        ["core/data".to_owned()],
        HandlerRegistry::new(),
        options.gossiping(gossip),
    )
    .await
    .expect("session")
}

/// Offers the hub a log, and says whether it asks for it.
async fn offers_its_log(
    session: &Session,
    events: &mut UnboundedReceiver<SessionEvent>,
    device: DeviceId,
    timeout: Duration,
) -> bool {
    session
        .send_data_frame(DataFrame::Have(DataHaveFrame {
            peer: device,
            head_seq: 1,
        }))
        .await
        .expect("send");
    tokio::time::timeout(timeout, async {
        while let Some(event) = events.recv().await {
            if let SessionEvent::Data {
                frame: DataFrame::Request(request),
            } = event
            {
                assert_eq!(request.peer, device);
                return;
            }
        }
        panic!("the hub ended the connection");
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn a_session_proves_its_device_to_the_hub_it_dialled() {
    let (_guard, address) = ws_hub(NodeIdentity::generate_ed25519()).await;
    for identity in [
        NodeIdentity::generate_ed25519(),
        NodeIdentity::generate_es256(),
    ] {
        let identity = Arc::new(identity);
        let device = *identity.device_id();
        // The second time the device is known, so its first frames wait for the proof.
        for _ in 0..2 {
            let connection = WsTransport::new().connect(&address).await.expect("dial");
            let (session, mut events) = session(connection, &identity, SessionOptions::new()).await;
            assert!(offers_its_log(&session, &mut events, device, TIMEOUT).await);
        }
    }
}

/// A connection that does not say what it dialled, as an application's own wrapper may not.
struct Silent(Box<dyn Connection>);

#[async_trait::async_trait]
impl Connection for Silent {
    async fn send(
        &self,
        frame: wire_mesh_kernel::wire::Frame,
    ) -> Result<(), wire_mesh_kernel::ports::CoreError> {
        self.0.send(frame).await
    }

    fn receive(
        &mut self,
    ) -> Result<
        std::pin::Pin<Box<dyn futures_core::Stream<Item = wire_mesh_kernel::wire::Frame> + Send>>,
        wire_mesh_kernel::ports::CoreError,
    > {
        self.0.receive()
    }

    async fn close(&mut self) -> Result<(), wire_mesh_kernel::ports::CoreError> {
        self.0.close().await
    }
}

#[tokio::test]
async fn a_session_proves_nothing_over_a_connection_that_does_not_say_what_it_dialled() {
    let (_guard, address) = ws_hub(NodeIdentity::generate_ed25519()).await;
    let identity = Arc::new(NodeIdentity::generate_ed25519());
    let connection = WsTransport::new().connect(&address).await.expect("dial");
    let options = SessionOptions::new()
        .hub_address(address)
        .proving(Arc::clone(&identity) as Arc<dyn Identity>);
    let (session, mut events) = session(Box::new(Silent(connection)), &identity, options).await;
    let device = *identity.device_id();
    assert!(!offers_its_log(&session, &mut events, device, SILENCE).await);
}

#[tokio::test]
async fn a_session_over_an_accepted_connection_answers_no_challenge() {
    // One that says it was accepted answers nothing even over a connection that says what it dialled.
    let (_guard, address) = ws_hub(NodeIdentity::generate_ed25519()).await;
    let identity = Arc::new(NodeIdentity::generate_ed25519());
    let connection = WsTransport::new().connect(&address).await.expect("dial");
    let gossip = GossipConfig {
        identity: Arc::clone(&identity) as Arc<dyn Identity>,
        clock: Arc::new(SystemClock),
        addresses: Vec::new(),
        accepted: true,
        handshake_timeout: HANDSHAKE_TIMEOUT,
    };
    let (session, mut events) = Session::accept_with(
        connection,
        ["core/data".to_owned()],
        HandlerRegistry::new(),
        SessionOptions::new()
            .gossiping(gossip)
            .proving(Arc::clone(&identity) as Arc<dyn Identity>),
    )
    .await
    .expect("session");
    let device = *identity.device_id();
    assert!(!offers_its_log(&session, &mut events, device, SILENCE).await);
}

#[tokio::test]
async fn a_session_has_the_hub_empty_its_own_log() {
    let (_guard, address) = ws_hub(NodeIdentity::generate_ed25519()).await;
    let identity = Arc::new(NodeIdentity::generate_ed25519());
    let device = *identity.device_id();
    let connection = WsTransport::new().connect(&address).await.expect("dial");
    let (session, mut events) = session(connection, &identity, SessionOptions::new()).await;
    assert!(offers_its_log(&session, &mut events, device, TIMEOUT).await);
    session
        .send_data_frame(DataFrame::Entries(DataEntriesFrame {
            peer: device,
            from_seq: 0,
            entries: vec![b"entry".to_vec()],
        }))
        .await
        .expect("send");
    assert!(!offers_its_log(&session, &mut events, device, SILENCE).await);
    session.reset_log(device).await.expect("reset");
    let emptied = tokio::time::timeout(TIMEOUT, async {
        loop {
            if let Some(SessionEvent::Data { frame }) = events.recv().await {
                return frame;
            }
        }
    })
    .await
    .expect("an answer");
    let expected = DataHaveFrame {
        peer: device,
        head_seq: 0,
    };
    assert!(matches!(emptied, DataFrame::Have(have) if have == expected));
    assert!(offers_its_log(&session, &mut events, device, TIMEOUT).await);
}

#[tokio::test]
async fn a_device_that_mutual_tls_authenticates_has_proven_itself() {
    let tls = |identity: &NodeIdentity| {
        TlsTransport::new(
            TlsIdentity::from_ed25519_secret(identity.export_secret().as_slice())
                .expect("tls identity"),
        )
    };
    let own = NodeIdentity::generate_ed25519();
    let listener = tls(&own).require_client_cert(true);
    // It goes by no name, so no proof would hold.
    let hub = hub(&[], Arc::new(own));
    let guard = listener
        .listen("127.0.0.1:0", serve(&hub))
        .await
        .expect("listen");
    let identity = Arc::new(NodeIdentity::generate_ed25519());
    let connection = tls(&identity)
        .connect(&guard.address())
        .await
        .expect("dial");
    let (session, mut events) = session(connection, &identity, SessionOptions::new()).await;
    assert!(offers_its_log(&session, &mut events, *identity.device_id(), TIMEOUT).await);
}

#[tokio::test]
async fn a_hub_proves_its_own_device_over_its_uplink() {
    let own = Arc::new(NodeIdentity::generate_ed25519());
    let device = *own.device_id();
    let (_guard, address) = ws_hub(NodeIdentity::generate_ed25519()).await;
    let dial = || async { WsTransport::new().connect(&address).await.expect("dial") };
    // The device proves itself upstream before it becomes a hub.
    let (direct, mut events) = session(dial().await, &own, SessionOptions::new()).await;
    assert!(offers_its_log(&direct, &mut events, device, TIMEOUT).await);
    direct.close().await.expect("close");

    let local = Arc::new(RelayHub::new(RelayHubOptions::new(
        Arc::clone(&own) as Arc<dyn Identity>,
        Arc::new(SystemClock),
    )));
    let uplink = dial().await;
    let up = Arc::clone(&local);
    tokio::spawn(async move { up.handle_uplink(uplink).await });
    let local_guard = TcpTransport::new()
        .listen("127.0.0.1:0", serve(&local))
        .await
        .expect("listen");
    let connection = TcpTransport::new()
        .connect(&local_guard.address())
        .await
        .expect("dial");
    let (_own_session, _own_events) = session(connection, &own, SessionOptions::new()).await;

    let reader = Arc::new(NodeIdentity::generate_ed25519());
    let (reader, mut told) = session(dial().await, &reader, SessionOptions::new()).await;
    tokio::time::timeout(TIMEOUT, async {
        while !reader
            .directory()
            .await
            .iter()
            .any(|entry| entry.device == device)
        {
            told.recv().await.expect("still connected");
        }
    })
    .await
    .expect("the hub's own device is announced upstream");
}
