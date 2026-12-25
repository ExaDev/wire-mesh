//! The relay hub, driven over TCP.
#![forbid(unsafe_code)]

use core::future::poll_fn;
use core::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use futures_core::Stream;
use tokio::sync::mpsc;
use wire_mesh_kernel::adapters::memory_storage::MemoryStorage;
use wire_mesh_kernel::adapters::node_identity::NodeIdentity;
use wire_mesh_kernel::adapters::system_clock::SystemClock;
use wire_mesh_kernel::domain::advert_extension_policy::AdvertExtensionPolicy;
use wire_mesh_kernel::domain::hub_mailbox::{HubMailbox, MailboxLimits};
use wire_mesh_kernel::domain::peer_advert::sign_peer_advert;
use wire_mesh_kernel::domain::relay_hub::*;
use wire_mesh_kernel::domain::self_advert::{build_self_advert, EARLIEST_PLAUSIBLE_SECONDS};
use wire_mesh_kernel::ports::{Connection, CoreError, Identity};
use wire_mesh_kernel::ports::{ListenGuard, Transport};
use wire_mesh_kernel::wire::data::{DataHaveFrame, DataRequestFrame};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::introspection::TopologyPeers;
use wire_mesh_kernel::wire::transport::PingFrame;
use wire_mesh_kernel::wire::transport::{
    GossipFrame, PeerAdvert, PongFrame, RelayConnectFrame, RelayDataFrame, RelayInboundFrame,
};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::Frame;
use wire_mesh_tokio::adapters::tcp_transport::TcpTransport;
use wire_mesh_tokio::domain::session::{HandlerRegistry, Session, SessionEvent};

async fn make_advert(
    id: &NodeIdentity,
    snapshot_seconds: i64,
    extra_key: Option<(&str, &str)>,
) -> PeerAdvert {
    let mut extra = CanonicalMap::new();
    if let Some((k, v)) = extra_key {
        extra
            .insert(k.to_owned(), CborValue::Text(v.to_owned()))
            .expect("insert extra");
    }
    let mut advert = PeerAdvert {
        device: *id.device_id(),
        addresses: vec!["127.0.0.1:4000".to_owned()],
        snapshot_seconds,
        identity_key: id.identity_key().clone(),
        signature: vec![0; 64],
        extra,
    };
    sign_peer_advert(id, &mut advert)
        .await
        .expect("sign advert");
    advert
}

fn plain_hub() -> RelayHub {
    let identity = Arc::new(NodeIdentity::generate_ed25519());
    RelayHub::new(RelayHubOptions::new(identity, Arc::new(SystemClock)))
}

async fn next_frame(stream: &mut Pin<Box<dyn Stream<Item = Frame> + Send>>) -> Option<Frame> {
    poll_fn(|cx| stream.as_mut().poll_next(cx)).await
}

#[tokio::test]
async fn gossip_catch_up_freshness_extension_policy_and_ping() {
    let hub_id = Arc::new(NodeIdentity::generate_ed25519());
    let refused = Arc::new(Mutex::new(Vec::new()));
    let refused_hook = Arc::clone(&refused);
    let policy = AdvertExtensionPolicy::new().allow(
        "presence/status",
        Arc::new(|v| matches!(v, CborValue::Text(_))),
    );
    let mut opts = RelayHubOptions::new(hub_id, Arc::new(SystemClock));
    opts.extension_policy = Some(policy);
    opts.on_advert_refused = Some(Arc::new(move |r| {
        refused_hook.lock().expect("lock").push(r);
    }));
    let hub = Arc::new(RelayHub::new(opts));

    let tcp = TcpTransport::new();
    let hub_clone = Arc::clone(&hub);
    let guard: Box<dyn ListenGuard> = tcp
        .listen(
            "127.0.0.1:0",
            Arc::new(move |conn| {
                let h = Arc::clone(&hub_clone);
                tokio::spawn(async move {
                    let _ = h.handle_connection(conn).await;
                });
            }),
        )
        .await
        .expect("listen");

    let alice_id = NodeIdentity::generate_ed25519();
    let bob_id = NodeIdentity::generate_ed25519();

    let mut alice_conn = tcp.connect(&guard.address()).await.expect("alice connect");
    let mut alice_rx = alice_conn.receive().expect("alice rx");

    // Send a disallowed extension first -> refused and nothing registered.
    let bad_advert = make_advert(&alice_id, 10, Some(("custom/bad", "nope"))).await;
    alice_conn
        .send(Frame::Gossip(GossipFrame {
            peers: vec![bad_advert],
        }))
        .await
        .expect("send bad advert");
    // Verify bare Ping replies with Pong while connection stays open.
    alice_conn.send(Frame::Ping(PingFrame)).await.expect("ping");
    assert_eq!(
        next_frame(&mut alice_rx).await,
        Some(Frame::Pong(PongFrame))
    );
    assert_eq!(refused.lock().expect("lock").len(), 1);

    // Send valid advert for Alice.
    let alice_advert = make_advert(&alice_id, 11, Some(("presence/status", "ok"))).await;
    alice_conn
        .send(Frame::Gossip(GossipFrame {
            peers: vec![alice_advert.clone()],
        }))
        .await
        .expect("send alice advert");

    // Bob connects later and should receive catch-up containing Alice, while Alice receives Bob.
    let mut bob_conn = tcp.connect(&guard.address()).await.expect("bob connect");
    let mut bob_rx = bob_conn.receive().expect("bob rx");
    let bob_advert = make_advert(&bob_id, 20, None).await;
    bob_conn
        .send(Frame::Gossip(GossipFrame {
            peers: vec![bob_advert.clone()],
        }))
        .await
        .expect("send bob advert");

    assert_eq!(
        next_frame(&mut alice_rx).await,
        Some(Frame::Gossip(GossipFrame {
            peers: vec![bob_advert],
        }))
    );
    assert_eq!(
        next_frame(&mut bob_rx).await,
        Some(Frame::Gossip(GossipFrame {
            peers: vec![alice_advert],
        }))
    );

    alice_conn.close().await.expect("close alice");
    bob_conn.close().await.expect("close bob");
}

/// A connection whose peer has gone once `gone` is set, though the hub has not noticed yet: every send then fails.
struct Leaving {
    gone: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl Connection for Leaving {
    async fn send(&self, _frame: Frame) -> Result<(), CoreError> {
        if self.gone.load(Ordering::SeqCst) {
            return Err(CoreError::Transport("the peer has gone".to_owned()));
        }
        Ok(())
    }

    fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
        Err(CoreError::Transport("not received from here".to_owned()))
    }

    async fn close(&mut self) -> Result<(), CoreError> {
        Ok(())
    }
}

/// A device that is still sending to one that has just left keeps its own connection, and with it its place in the directory and its other pairings.
#[tokio::test]
async fn a_sender_keeps_its_connection_when_the_device_it_reaches_has_gone() {
    let hub = Arc::new(plain_hub());
    let leaving_id = NodeIdentity::generate_ed25519();
    let gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let leaving = hub.register_connection(Arc::new(Leaving {
        gone: Arc::clone(&gone),
    }));
    let gossip = |advert| {
        Frame::Gossip(GossipFrame {
            peers: vec![advert],
        })
    };
    hub.on_frame(&leaving, &gossip(make_advert(&leaving_id, 10, None).await))
        .await
        .expect("register");

    let tcp = TcpTransport::new();
    let serving = Arc::clone(&hub);
    let guard = tcp
        .listen(
            "127.0.0.1:0",
            Arc::new(move |conn| {
                let hub = Arc::clone(&serving);
                tokio::spawn(async move {
                    let _ = hub.handle_connection(conn).await;
                });
            }),
        )
        .await
        .expect("listen");
    let sender_id = NodeIdentity::generate_ed25519();
    let mut sender = tcp.connect(&guard.address()).await.expect("connect");
    let mut received = sender.receive().expect("receive");
    let connect = Frame::RelayConnect(RelayConnectFrame {
        target_device: *leaving_id.device_id(),
        source_device: None,
    });
    let data = Frame::RelayData(RelayDataFrame {
        payload: vec![1],
        to_device: Some(*leaving_id.device_id()),
        from_device: None,
    });
    for frame in [
        gossip(make_advert(&sender_id, 10, None).await),
        connect.clone(),
        Frame::Ping(PingFrame),
    ] {
        sender.send(frame).await.expect("send");
    }
    // The answer to the ping shows the pairing was made while the device was still there.
    while next_frame(&mut received).await.expect("open") != Frame::Pong(PongFrame) {}

    gone.store(true, Ordering::SeqCst);
    for frame in [data, connect] {
        sender.send(frame).await.expect("send");
        sender.send(Frame::Ping(PingFrame)).await.expect("ping");
        assert_eq!(
            next_frame(&mut received).await,
            Some(Frame::Pong(PongFrame)),
            "the hub closed the sender's connection"
        );
    }
}

#[tokio::test]
async fn live_two_peer_session_relayed_and_mailbox_catchup() {
    let hub_id = Arc::new(NodeIdentity::generate_ed25519());
    let hub_storage = Arc::new(MemoryStorage::new());
    let mut opts = RelayHubOptions::new(hub_id, Arc::new(SystemClock));
    opts.mailbox = Some(HubMailbox::new(
        Arc::clone(&hub_storage) as Arc<dyn wire_mesh_kernel::ports::KeyValueStorage>,
        MailboxLimits::default(),
    ));
    let hub = Arc::new(RelayHub::new(opts));

    let tcp = TcpTransport::new();
    let hub_clone = Arc::clone(&hub);
    let guard = tcp
        .listen(
            "127.0.0.1:0",
            Arc::new(move |conn| {
                let h = Arc::clone(&hub_clone);
                tokio::spawn(async move {
                    let _ = h.handle_connection(conn).await;
                });
            }),
        )
        .await
        .expect("listen");

    // Alice stores an entry into the hub mailbox and relays data to Bob.
    let alice_id = Arc::new(NodeIdentity::generate_ed25519());
    let bob_id = Arc::new(NodeIdentity::generate_ed25519());
    let alice_dev = *alice_id.device_id();
    let bob_dev = *bob_id.device_id();

    let mut alice_c = tcp.connect(&guard.address()).await.expect("alice connect");
    let mut a_rx = alice_c.receive().expect("a rx");

    // Gossip Alice first and wait for Ping/Pong so her registration completes before Bob connects, avoiding an interleaved forward-plus-catchup duplicate.
    let topo = TopologyPeers::default();
    let a_adv = build_self_advert(
        alice_id.as_ref(),
        &[],
        EARLIEST_PLAUSIBLE_SECONDS + 100,
        &[],
        &topo,
    )
    .await
    .expect("a adv");
    let b_adv = build_self_advert(
        bob_id.as_ref(),
        &[],
        EARLIEST_PLAUSIBLE_SECONDS + 100,
        &[],
        &topo,
    )
    .await
    .expect("b adv");

    alice_c
        .send(Frame::Gossip(GossipFrame { peers: vec![a_adv] }))
        .await
        .expect("a gossip");
    alice_c.send(Frame::Ping(PingFrame)).await.expect("a ping");
    assert_eq!(next_frame(&mut a_rx).await, Some(Frame::Pong(PongFrame)));

    let mut bob_c = tcp.connect(&guard.address()).await.expect("bob connect");
    let mut b_rx = bob_c.receive().expect("b rx");
    bob_c
        .send(Frame::Gossip(GossipFrame { peers: vec![b_adv] }))
        .await
        .expect("b gossip");
    // Drain initial cross-gossip/catch-up frames.
    assert!(matches!(
        next_frame(&mut a_rx).await,
        Some(Frame::Gossip(_))
    ));
    assert!(matches!(
        next_frame(&mut b_rx).await,
        Some(Frame::Gossip(_))
    ));

    // Alice pairs to Bob and sends relay-data, then Alice deposits a DataHave to the hub mailbox.
    alice_c
        .send(Frame::RelayConnect(RelayConnectFrame {
            target_device: bob_dev,
            source_device: None,
        }))
        .await
        .expect("relay-connect");
    assert_eq!(
        next_frame(&mut b_rx).await,
        Some(Frame::RelayInbound(RelayInboundFrame {
            source_device: alice_dev,
            target_device: Some(bob_dev),
        }))
    );
    alice_c
        .send(Frame::RelayData(RelayDataFrame {
            payload: b"cipher-bytes".to_vec(),
            to_device: Some(bob_dev),
            from_device: None,
        }))
        .await
        .expect("relay-data");
    assert_eq!(
        next_frame(&mut b_rx).await,
        Some(Frame::RelayData(RelayDataFrame {
            payload: b"cipher-bytes".to_vec(),
            to_device: Some(bob_dev),
            from_device: Some(alice_dev),
        }))
    );

    // Alice announces her entry to the hub mailbox and receives DataRequest back.
    alice_c
        .send(Frame::DataHave(DataHaveFrame {
            peer: alice_dev,
            head_seq: 1,
        }))
        .await
        .expect("data-have");
    assert_eq!(
        next_frame(&mut a_rx).await,
        Some(Frame::DataRequest(DataRequestFrame {
            peer: alice_dev,
            from_seq: 0,
        }))
    );
    alice_c
        .send(Frame::DataEntries(
            wire_mesh_kernel::wire::data::DataEntriesFrame {
                peer: alice_dev,
                from_seq: 0,
                entries: vec![b"offline-msg".to_vec()],
            },
        ))
        .await
        .expect("data-entries");
    alice_c.close().await.expect("close alice");

    // Bob fetches Alice's log from the hub mailbox even after Alice disconnected.
    bob_c
        .send(Frame::DataRequest(DataRequestFrame {
            peer: alice_dev,
            from_seq: 0,
        }))
        .await
        .expect("bob data-request");
    assert_eq!(
        next_frame(&mut b_rx).await,
        Some(Frame::DataEntries(
            wire_mesh_kernel::wire::data::DataEntriesFrame {
                peer: alice_dev,
                from_seq: 0,
                entries: vec![b"offline-msg".to_vec()],
            }
        ))
    );
    bob_c.close().await.expect("close bob");

    // Also test full Session -> TcpTransport round-trip handshake over direct connection works cleanly alongside RelayHub.
    let (tx, mut rx) = mpsc::unbounded_channel();
    let direct_guard = tcp
        .listen(
            "127.0.0.1:0",
            Arc::new(move |conn| {
                let _ = tx.send(conn);
            }),
        )
        .await
        .expect("listen");
    let c_conn = tcp.connect(&direct_guard.address()).await.expect("c conn");
    let s_conn = rx.recv().await.expect("s conn");
    let domains = vec!["core/management".to_owned()];
    let (s_sess, mut s_events) = Session::accept(s_conn, domains.clone(), HandlerRegistry::new())
        .await
        .expect("s sess");
    let (c_sess, mut c_events) = Session::accept(c_conn, domains, HandlerRegistry::new())
        .await
        .expect("c sess");
    assert!(matches!(
        s_events.recv().await,
        Some(SessionEvent::HandshakeNegotiated { .. })
    ));
    assert!(matches!(
        c_events.recv().await,
        Some(SessionEvent::HandshakeNegotiated { .. })
    ));
    drop((s_sess, c_sess));
}

#[tokio::test]
async fn export_and_restore_connections_and_fronting_uplink() {
    let hub_id = Arc::new(NodeIdentity::generate_ed25519());
    let upstream = Arc::new(RelayHub::new(RelayHubOptions::new(
        Arc::clone(&hub_id) as Arc<dyn Identity>,
        Arc::new(SystemClock),
    )));
    let gateway = Arc::new(RelayHub::new(RelayHubOptions::new(
        hub_id,
        Arc::new(SystemClock),
    )));

    let tcp = TcpTransport::new();
    let up_clone = Arc::clone(&upstream);
    let up_guard = tcp
        .listen(
            "127.0.0.1:0",
            Arc::new(move |conn| {
                let h = Arc::clone(&up_clone);
                tokio::spawn(async move {
                    let _ = h.handle_connection(conn).await;
                });
            }),
        )
        .await
        .expect("up listen");

    let gw_clone = Arc::clone(&gateway);
    let gw_guard = tcp
        .listen(
            "127.0.0.1:0",
            Arc::new(move |conn| {
                let h = Arc::clone(&gw_clone);
                tokio::spawn(async move {
                    let _ = h.handle_connection(conn).await;
                });
            }),
        )
        .await
        .expect("gw listen");

    let remote_id = NodeIdentity::generate_ed25519();
    let local_id = NodeIdentity::generate_ed25519();

    let mut remote_c = tcp
        .connect(&up_guard.address())
        .await
        .expect("remote connect");
    let mut remote_rx = remote_c.receive().expect("remote rx");
    remote_c
        .send(Frame::Gossip(GossipFrame {
            peers: vec![make_advert(&remote_id, 1, None).await],
        }))
        .await
        .expect("remote gossip");

    let gw_uplink = tcp
        .connect(&up_guard.address())
        .await
        .expect("uplink connect");
    let gw_for_task = Arc::clone(&gateway);
    let uplink_task = tokio::spawn(async move { gw_for_task.handle_uplink(gw_uplink).await });

    let mut local_c = tcp
        .connect(&gw_guard.address())
        .await
        .expect("local connect");
    let mut local_rx = local_c.receive().expect("local rx");
    local_c
        .send(Frame::Gossip(GossipFrame {
            peers: vec![make_advert(&local_id, 2, None).await],
        }))
        .await
        .expect("local gossip");

    // Wait until remote hears local via uplink forwarding, and local hears remote.
    assert_eq!(
        next_frame(&mut remote_rx).await.map(|f| match f {
            Frame::Gossip(g) => g.peers[0].device,
            _ => DeviceId([0; 32]),
        }),
        Some(*local_id.device_id())
    );
    assert_eq!(
        next_frame(&mut local_rx).await.map(|f| match f {
            Frame::Gossip(g) => g.peers[0].device,
            _ => DeviceId([0; 32]),
        }),
        Some(*remote_id.device_id())
    );

    // Local connects to Remote across the gateway uplink.
    local_c
        .send(Frame::RelayConnect(RelayConnectFrame {
            target_device: *remote_id.device_id(),
            source_device: None,
        }))
        .await
        .expect("connect remote");
    assert_eq!(
        next_frame(&mut remote_rx).await,
        Some(Frame::RelayInbound(RelayInboundFrame {
            source_device: *local_id.device_id(),
            target_device: Some(*remote_id.device_id()),
        }))
    );
    local_c
        .send(Frame::RelayData(RelayDataFrame {
            payload: b"across-uplink".to_vec(),
            to_device: Some(*remote_id.device_id()),
            from_device: None,
        }))
        .await
        .expect("send across uplink");
    assert_eq!(
        next_frame(&mut remote_rx).await,
        Some(Frame::RelayData(RelayDataFrame {
            payload: b"across-uplink".to_vec(),
            to_device: Some(*remote_id.device_id()),
            from_device: Some(*local_id.device_id()),
        }))
    );

    // Verify export/restore preserves state in a successor hub.
    let dummy1: Arc<dyn Connection> =
        Arc::from(tcp.connect(&up_guard.address()).await.expect("d1"));
    let dummy2: Arc<dyn Connection> =
        Arc::from(tcp.connect(&up_guard.address()).await.expect("d2"));
    let hub1 = plain_hub();
    let h1 = hub1.register_connection(Arc::clone(&dummy1));
    let h2 = hub1.register_connection(Arc::clone(&dummy2));
    let adv1 = make_advert(&local_id, 5, None).await;
    let adv2 = make_advert(&remote_id, 5, None).await;
    hub1.on_frame(&h1, &Frame::Gossip(GossipFrame { peers: vec![adv1] }))
        .await
        .expect("g1");
    hub1.on_frame(&h2, &Frame::Gossip(GossipFrame { peers: vec![adv2] }))
        .await
        .expect("g2");
    hub1.on_frame(
        &h1,
        &Frame::RelayConnect(RelayConnectFrame {
            target_device: *remote_id.device_id(),
            source_device: None,
        }),
    )
    .await
    .expect("rc");

    let s1 = hub1.export_connection(&h1).expect("s1");
    let s2 = hub1.export_connection(&h2).expect("s2");
    let hub2 = plain_hub();
    hub2.restore_connections(&[
        RelayConnectionRestore {
            connection: h1.clone(),
            state: s1,
        },
        RelayConnectionRestore {
            connection: h2.clone(),
            state: s2,
        },
    ]);
    let exported2 = hub2.export_connection(&h1).expect("re-exported");
    assert_eq!(exported2.paired_devices, vec![*remote_id.device_id()]);

    local_c.close().await.expect("close local");
    remote_c.close().await.expect("close remote");
    uplink_task.abort();
}
