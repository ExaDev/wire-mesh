//! Sessions whose traffic moves from the relay to a direct path and back, over the in-memory hub of the relay tests and a path finder that joins two attempts in memory. What a real path needs of sockets and NATs is tested with its adapter.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_core::Stream;
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::CapabilityVerb;
use wire_mesh_kernel::wire::transport::{CandidateKind, WireCandidate};
use wire_mesh_kernel::wire::Frame;

use super::relay_tests::{
    echo, gossip_as_anyone, node_answering, node_with, open_echo, scope, within, Hub, Node, Zero,
};
use super::*;
use crate::domain::bulk::{
    BulkConnection, BulkOpenOptions, BulkSendStatus, BulkSender, BulkSenderOptions,
    RelayedManageSender, SessionBulkLink, SliceBulkSource,
};
use crate::domain::stream::StreamEvent;
use wire_mesh_kernel::domain::path_trace::{build_path_trace_command, path_trace_scope};
use wire_mesh_kernel::ports::{PathAttempt, PathFinder, PunchTerms};

type FrameSender = Arc<Mutex<Option<mpsc::UnboundedSender<Frame>>>>;

/// One end of a path in memory.
struct End {
    peer: DeviceId,
    to_peer: FrameSender,
    inbound: Option<mpsc::UnboundedReceiver<Frame>>,
    silent: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl Connection for End {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.to_peer
            .lock()
            .expect("lock")
            .as_ref()
            .and_then(|peer| peer.send(frame).ok())
            .ok_or_else(|| CoreError::Transport("the path is gone".to_owned()))
    }

    fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
        let inbound = self.inbound.take().expect("taken once");
        Ok(Box::pin(UnboundedReceiverStream::new(inbound)))
    }

    async fn close(&mut self) -> Result<(), CoreError> {
        self.to_peer.lock().expect("lock").take();
        Ok(())
    }

    fn peer_device_id(&self) -> Option<DeviceId> {
        Some(self.peer)
    }
}

impl Drop for End {
    fn drop(&mut self) {
        // As a real path does, it closes for the far end too.
        if !self.silent.load(Ordering::SeqCst) {
            self.to_peer.lock().expect("lock").take();
        }
    }
}

/// The network direct paths open over: it joins the two attempts that hold the same two nonces.
#[derive(Default)]
struct Network {
    waiting: Mutex<HashMap<[u64; 2], End>>,
    senders: Mutex<Vec<FrameSender>>,
    begun: Mutex<usize>,
    /// While set, an end that closes tells the far one nothing, as when the network between them is gone.
    silent: Arc<AtomicBool>,
    /// While set, who is at the far end of every path.
    impostor: Mutex<Option<DeviceId>>,
}

impl Network {
    /// Puts `impostor` at the far end of every path from here on.
    fn stand_in(&self, impostor: DeviceId) {
        *self.impostor.lock().expect("lock") = Some(impostor);
    }

    /// Ends every open path.
    fn cut(&self) {
        for sender in self.senders.lock().expect("lock").drain(..) {
            sender.lock().expect("lock").take();
        }
    }

    fn begun(&self) -> usize {
        *self.begun.lock().expect("lock")
    }
}

struct Finder(Arc<Network>);

struct Joining(Arc<Network>);

#[async_trait::async_trait]
impl PathFinder for Finder {
    async fn begin(&self) -> Result<Box<dyn PathAttempt>, CoreError> {
        *self.0.begun.lock().expect("lock") += 1;
        Ok(Box::new(Joining(Arc::clone(&self.0))))
    }
}

#[async_trait::async_trait]
impl PathAttempt for Joining {
    fn candidates(&self) -> Vec<WireCandidate> {
        vec![WireCandidate {
            address: "192.0.2.1:1".to_owned(),
            kind: CandidateKind::Host,
            priority: 1,
        }]
    }

    async fn open(&mut self, terms: PunchTerms) -> Result<Box<dyn Connection>, CoreError> {
        assert_eq!(terms.peer_candidates, self.candidates());
        let mut nonces = [terms.local_nonce, terms.peer_nonce];
        nonces.sort_unstable();
        let impostor = *self.0.impostor.lock().expect("lock");
        let mut waiting = self.0.waiting.lock().expect("lock");
        if let Some(end) = waiting.remove(&nonces) {
            return Ok(Box::new(end));
        }
        let [(ours, from_peer), (theirs, from_us)] = [(); 2].map(|()| {
            let (sender, receiver) = mpsc::unbounded_channel();
            (Arc::new(Mutex::new(Some(sender))), receiver)
        });
        self.0
            .senders
            .lock()
            .expect("lock")
            .extend([Arc::clone(&ours), Arc::clone(&theirs)]);
        // What one end sends is what the other receives.
        waiting.insert(
            nonces,
            End {
                peer: impostor.unwrap_or(terms.local),
                to_peer: ours,
                inbound: Some(from_us),
                silent: Arc::clone(&self.0.silent),
            },
        );
        Ok(Box::new(End {
            peer: impostor.unwrap_or(terms.peer),
            to_peer: theirs,
            inbound: Some(from_peer),
            silent: Arc::clone(&self.0.silent),
        }))
    }
}

fn direct(network: &Arc<Network>, allowed: bool) -> DirectOptions {
    DirectOptions {
        finder: Arc::new(Finder(Arc::clone(network))),
        may_connect: Arc::new(move |_| allowed),
        clock: Arc::new(Zero),
    }
}

async fn connected(hub: &Arc<Hub>, network: &Arc<Network>, allowed: bool) -> Node {
    node_with(hub, &Arc::default(), |options| {
        options.direct_paths(direct(network, allowed))
    })
    .await
}

async fn ask(from: &Node, to: DeviceId) {
    let answer = within(from.session.send_manage_request_via(
        to,
        echo(),
        scope(),
        None,
        Some(Duration::from_secs(5)),
    ))
    .await;
    assert!(matches!(answer, Ok(ManageOutcome::Ok(_))), "{answer:?}");
}

/// Waits until `node`'s traffic with `peer` goes the way `open` says.
async fn until(node: &mut Node, peer: DeviceId, open: bool) {
    let wanted = if open {
        SessionEvent::DirectPathOpened { peer }
    } else {
        SessionEvent::DirectPathClosed { peer }
    };
    within(async { while node.events.recv().await.expect("events") != wanted {} }).await;
    assert_eq!(node.session.is_direct(&peer), open);
}

/// Two nodes with a direct path between them, which a first request through the relay set off.
async fn pair(hub: &Arc<Hub>, network: &Arc<Network>) -> (Node, Node) {
    let mut a = connected(hub, network, true).await;
    let mut b = connected(hub, network, true).await;
    ask(&a, b.id).await;
    until(&mut a, b.id, true).await;
    until(&mut b, a.id, true).await;
    (a, b)
}

/// How many frames the hub was sent.
fn seen(hub: &Hub) -> usize {
    hub.seen.lock().expect("lock").len()
}

async fn traced_as_relayed(from: &Node, to: DeviceId) -> bool {
    let answer = within(from.session.send_manage_request_via(
        to,
        build_path_trace_command(),
        path_trace_scope(),
        None,
        Some(Duration::from_secs(5)),
    ))
    .await;
    match answer {
        Ok(ManageOutcome::Ok(ok)) => {
            ok.extra.get(&"relayed".to_owned()) == Some(&CborValue::Bool(true))
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn once_a_path_opens_the_hub_is_sent_nothing_and_everything_still_arrives() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let (a, b) = pair(&hub, &network).await;
    let before = seen(&hub);
    for _ in 0..3 {
        ask(&a, b.id).await;
        ask(&b, a.id).await;
    }
    let stream = open_echo(&a, b.id).await;
    let sent = vec![7; 10_000];
    within(async {
        let (_, received) = tokio::join!(stream.send("in", &sent), async {
            let mut received = Vec::new();
            while received.len() < sent.len() {
                match stream.recv().await.expect("stream") {
                    StreamEvent::Data { bytes, .. } => received.extend_from_slice(&bytes),
                    other => panic!("{other:?}"),
                }
            }
            received
        });
        assert_eq!(received, sent);
    })
    .await;
    assert!(!traced_as_relayed(&a, b.id).await);
    assert_eq!(seen(&hub), before);
    // One attempt at each end, though both had reason to start one.
    assert_eq!(network.begun(), 2);
}

#[tokio::test]
async fn frames_sent_through_a_slow_hub_before_the_path_opened_are_not_overtaken() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let mut a = connected(&hub, &network, true).await;
    let mut b = connected(&hub, &network, true).await;
    let have = |head_seq| {
        DataFrame::Have(wire_mesh_kernel::wire::data::DataHaveFrame {
            peer: DeviceId([7; 32]),
            head_seq,
        })
    };
    ask(&a, b.id).await;
    until(&mut a, b.id, true).await;
    until(&mut b, a.id, true).await;
    // Back on the relay, with a hub that delivers nothing for now.
    network.cut();
    until(&mut a, b.id, false).await;
    until(&mut b, a.id, false).await;
    hub.hold();
    for seq in 0..3 {
        within(a.session.send_data_frame_via(b.id, have(seq)))
            .await
            .expect("sent");
    }
    // A path that opens while those three are held: made by hand, since the hub also carries what arranges one.
    let relay = a.session.relay.as_ref().expect("relay");
    let far = b.session.direct_paths.as_ref().expect("paths");
    let (to_b, from_a) = mpsc::unbounded_channel();
    far.adopt(
        a.id,
        Box::new(End {
            peer: a.id,
            to_peer: Arc::default(),
            inbound: Some(from_a),
            silent: Arc::default(),
        }),
    );
    relay.set_path(b.id, Arc::new(ToEnd(to_b)));
    for seq in 3..6 {
        within(a.session.send_data_frame_via(b.id, have(seq)))
            .await
            .expect("sent");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    hub.release();
    let mut arrived = Vec::new();
    within(async {
        while arrived.len() < 6 {
            if let SessionEvent::RelayedData {
                frame: DataFrame::Have(have),
                ..
            } = b.events.recv().await.expect("events")
            {
                arrived.push(have.head_seq);
            }
        }
    })
    .await;
    assert_eq!(arrived, [0, 1, 2, 3, 4, 5]);
}

/// Sends to the far end of a path made by hand.
struct ToEnd(mpsc::UnboundedSender<Frame>);

#[async_trait::async_trait]
impl HubLink for ToEnd {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.0
            .send(frame)
            .map_err(|_| CoreError::Transport("the path is gone".to_owned()))
    }
}

#[tokio::test]
async fn when_the_path_ends_its_streams_and_waiting_requests_fail_and_the_relay_carries_on() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let (mut a, mut b) = pair(&hub, &network).await;
    let stream = open_echo(&a, b.id).await;
    let mut hanging = echo();
    hanging.verb = CapabilityVerb("relay:hang".to_owned());
    let (waiting, ()) = tokio::join!(
        within(
            a.session
                .send_manage_request_via(b.id, hanging, scope(), None, None)
        ),
        async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            network.cut();
        }
    );
    assert!(waiting.is_err(), "{waiting:?}");
    until(&mut a, b.id, false).await;
    until(&mut b, a.id, false).await;
    assert!(within(stream.recv()).await.is_err());
    let before = seen(&hub);
    ask(&a, b.id).await;
    assert!(seen(&hub) > before);
}

#[tokio::test]
async fn a_side_that_has_not_noticed_the_loss_answers_through_the_relay_once_asked_through_it() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let (a, mut b) = pair(&hub, &network).await;
    ask(&a, b.id).await;
    network.silent.store(true, Ordering::SeqCst);
    let paths = a.session.direct_paths.as_ref().expect("paths");
    paths.forget(b.id);
    assert!(b.session.is_direct(&a.id));
    ask(&a, b.id).await;
    until(&mut b, a.id, false).await;
}

/// The next bulk frame `node` receives.
async fn next_bulk(node: &mut Node) -> BulkFrame {
    within(async {
        loop {
            if let SessionEvent::Bulk { frame, .. } = node.events.recv().await.expect("events") {
                return frame;
            }
        }
    })
    .await
}

#[tokio::test]
async fn a_bulk_transfer_whose_path_ends_stops_at_once_and_resumes_through_the_relay() {
    const TRANSFER: [u8; 16] = [5; 16];
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let (a, mut b) = pair(&hub, &network).await;
    let Node {
        id: a_id,
        session,
        mut events,
    } = a;
    let session = Arc::new(session);
    let connection = || {
        BulkConnection::from_link(Arc::new(SessionBulkLink::with_session(
            Arc::clone(&session),
            Some(b.id),
        )))
    };
    let (first, second) = (connection(), connection());
    let sender = BulkSender::new(BulkSenderOptions::new(Arc::new(
        SliceBulkSource::new(vec![1; 24], 8).expect("source"),
    )));
    let pump = sender.clone();
    let mut current = first.clone();
    let after = second.clone();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                SessionEvent::Bulk { frame, .. } => pump.on_frame(&current, &frame.into_frame()),
                SessionEvent::DirectPathClosed { .. } => {
                    pump.on_connection_end(&current);
                    current = after.clone();
                }
                _ => {}
            }
        }
    });
    let ack = |ack_seq| {
        BulkFrame::Ack(BulkAckFrame {
            transfer_id: TRANSFER.to_vec(),
            ack_seq,
            // One chunk, so the sender waits for each to be acknowledged.
            window: 8,
        })
    };

    let manage = RelayedManageSender::new(Arc::clone(&session), b.id);
    let options = BulkOpenOptions {
        transfer_id: Some(TRANSFER),
        ..BulkOpenOptions::default()
    };
    let (outcome, ()) = tokio::join!(
        within(sender.open(&first, &manage, scope(), options)),
        async {
            within(b.session.send_bulk_frame_via(a_id, ack(0)))
                .await
                .expect("sent");
            assert!(matches!(next_bulk(&mut b).await, BulkFrame::Data(data) if data.seq == 0));
            network.cut();
        }
    );
    assert_eq!(outcome.expect("opened").status, BulkSendStatus::Incomplete);
    until(&mut b, a_id, false).await;

    let before = seen(&hub);
    let (outcome, ()) = tokio::join!(within(sender.continue_from(&second, TRANSFER)), async {
        // The sender takes acks for the transfer once it waits for one.
        tokio::time::sleep(Duration::from_millis(50)).await;
        // The first chunk arrived before the path ended.
        let mut have = 1;
        loop {
            within(b.session.send_bulk_frame_via(a_id, ack(have)))
                .await
                .expect("sent");
            match next_bulk(&mut b).await {
                BulkFrame::Data(data) => {
                    assert_eq!(data.seq, have);
                    have += 1;
                }
                BulkFrame::End(_) => break,
                BulkFrame::Ack(_) => panic!("the sender acknowledges nothing"),
            }
        }
        assert_eq!(have, 3);
    });
    assert_eq!(outcome.status, BulkSendStatus::Complete);
    assert!(seen(&hub) > before);
}

#[tokio::test]
async fn a_lost_path_is_replaced_by_another() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let (mut a, mut b) = pair(&hub, &network).await;
    network.cut();
    until(&mut a, b.id, false).await;
    until(&mut b, a.id, false).await;
    // The next attempt waits a little after a loss, and the request that sets it off comes after that.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    ask(&a, b.id).await;
    until(&mut a, b.id, true).await;
    until(&mut b, a.id, true).await;
    let before = seen(&hub);
    ask(&a, b.id).await;
    assert_eq!(seen(&hub), before);
}

#[tokio::test]
async fn a_request_that_times_out_drops_the_path_with_the_channel() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let (mut a, mut b) = pair(&hub, &network).await;
    let mut hanging = echo();
    hanging.verb = CapabilityVerb("relay:hang".to_owned());
    let timeout = Some(Duration::from_millis(50));
    let answer = within(
        a.session
            .send_manage_request_via(b.id, hanging, scope(), None, timeout),
    )
    .await;
    assert!(matches!(answer, Ok(ManageOutcome::Error(error)) if error.code == "timeout"));
    until(&mut a, b.id, false).await;
    until(&mut b, a.id, false).await;
    ask(&a, b.id).await;
}

#[tokio::test]
async fn a_peer_the_application_does_not_allow_is_told_no_address_and_stays_on_the_relay() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let a = connected(&hub, &network, true).await;
    let b = connected(&hub, &network, false).await;
    ask(&a, b.id).await;
    ask(&b, a.id).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Only the side that allows the other tried.
    assert_eq!(network.begun(), 1);
    assert!(!a.session.is_direct(&b.id) && !b.session.is_direct(&a.id));
    ask(&a, b.id).await;
}

#[tokio::test]
async fn a_peer_that_knows_nothing_of_direct_paths_is_reached_through_the_relay_as_before() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let a = connected(&hub, &network, true).await;
    let b = node_with(&hub, &Arc::default(), |options| options).await;
    for _ in 0..3 {
        ask(&a, b.id).await;
    }
    assert!(traced_as_relayed(&a, b.id).await);
    assert_eq!(network.begun(), 1);
}

#[tokio::test]
async fn closing_the_session_ends_its_paths() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    let (a, mut b) = pair(&hub, &network).await;
    a.session.close().await.expect("closed");
    assert!(!a.session.is_direct(&b.id));
    until(&mut b, a.id, false).await;
}

#[tokio::test]
async fn direct_paths_without_a_relay_are_refused() {
    let network = Arc::new(Network::default());
    let connection = Box::new(End {
        peer: DeviceId([1; 32]),
        to_peer: Arc::default(),
        inbound: None,
        silent: Arc::default(),
    });
    let refused = Session::accept_with(
        connection,
        ["core/management".to_owned()],
        HandlerRegistry::new(),
        SessionOptions::new().direct_paths(direct(&network, true)),
    )
    .await;
    assert!(matches!(refused, Err(CoreError::Transport(_))));
}

#[tokio::test]
async fn a_registered_only_session_does_not_advertise_its_direct_paths() {
    for registered_only in [false, true] {
        let (hub, network) = (Hub::new(), Arc::new(Network::default()));
        let mut a = node_answering(
            &hub,
            &Arc::default(),
            |registry| {
                if registered_only {
                    registry.registered_only()
                } else {
                    registry
                }
            },
            |options| {
                options
                    .direct_paths(direct(&network, true))
                    .gossiping(gossip_as_anyone())
            },
        )
        .await;
        let b = connected(&hub, &network, true).await;
        ask(&a, b.id).await;
        until(&mut a, b.id, true).await;
        a.session
            .send_gossip_update(Vec::new())
            .await
            .expect("advertised");
        let topology = hub.last_topology_of(&a.id);
        assert_eq!(
            topology.direct,
            if registered_only { vec![] } else { vec![b.id] }
        );
        assert!(topology.relayed.is_empty());
    }
}

#[tokio::test]
async fn a_path_whose_far_end_is_another_device_is_not_taken() {
    let (hub, network) = (Hub::new(), Arc::new(Network::default()));
    network.stand_in(DeviceId([9; 32]));
    let a = connected(&hub, &network, true).await;
    let b = connected(&hub, &network, true).await;
    ask(&a, b.id).await;
    within(async {
        while !network.waiting.lock().expect("lock").is_empty() || network.begun() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!a.session.is_direct(&b.id) && !b.session.is_direct(&a.id));
    ask(&a, b.id).await;
}
