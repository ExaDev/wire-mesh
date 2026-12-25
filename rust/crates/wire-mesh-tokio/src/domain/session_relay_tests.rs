//! Sessions that reach each other through a relay hub, over an in-memory hub that forwards `relay-data` between paired devices, stamps the sender as a real hub does, and records every frame it sees. One test per rule the TypeScript session applies to relay traffic.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_core::Stream;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio_stream::wrappers::UnboundedReceiverStream;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{
    ManageCommand, ManageOk, ManageOutcome, ManageResponseFrame,
};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb};
use wire_mesh_kernel::wire::transport::{RelayConnectFrame, RelayDataFrame, RelayInboundFrame};
use wire_mesh_kernel::wire::value::CanonicalMap;
use wire_mesh_kernel::wire::{decode_frame, encode_frame, Frame};

use super::*;
use crate::adapters::ChannelTls;
use crate::domain::relay_channels::ChannelSecurity;
use crate::domain::relay_client::{HubLink, RelayClient, RelayOptions};
use crate::domain::stream::{StreamEvent, StreamExit};
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::ports::Clock;
use wire_mesh_kernel::wire::secure_channel::{ChannelRefusalFrame, CHANNEL_VERSION};

/// What the hub does with the frames its nodes send.
pub(super) struct Hub {
    /// Every frame any node sent to the hub, with the sender.
    pub(super) seen: Mutex<Vec<(DeviceId, Frame)>>,
    /// The channel into each node.
    nodes: Mutex<HashMap<DeviceId, mpsc::UnboundedSender<Frame>>>,
    /// Pairings, symmetric.
    pairs: Mutex<HashMap<DeviceId, Vec<DeviceId>>>,
    /// When set, every forwarded `relay-data` is stamped with this device instead of its sender.
    stamp_as: Mutex<Option<DeviceId>>,
    /// While set, what would be delivered is kept here instead.
    held: Mutex<Option<Vec<(DeviceId, Frame)>>>,
}

impl Hub {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Hub {
            seen: Mutex::new(Vec::new()),
            nodes: Mutex::new(HashMap::new()),
            pairs: Mutex::new(HashMap::new()),
            stamp_as: Mutex::new(None),
            held: Mutex::new(None),
        })
    }

    fn handle(&self, from: DeviceId, frame: Frame) {
        self.seen.lock().expect("lock").push((from, frame.clone()));
        match frame {
            Frame::RelayConnect(connect) => {
                let mut pairs = self.pairs.lock().expect("lock");
                for (a, b) in [(from, connect.target_device), (connect.target_device, from)] {
                    let held = pairs.entry(a).or_default();
                    if !held.contains(&b) {
                        held.push(b);
                    }
                }
                drop(pairs);
                self.deliver(
                    connect.target_device,
                    Frame::RelayInbound(RelayInboundFrame {
                        source_device: from,
                        target_device: None,
                    }),
                );
            }
            Frame::RelayData(data) => {
                let Some(to) = data.to_device else { return };
                let paired = self
                    .pairs
                    .lock()
                    .expect("lock")
                    .get(&from)
                    .is_some_and(|held| held.contains(&to));
                if !paired {
                    return;
                }
                let stamp = (*self.stamp_as.lock().expect("lock")).unwrap_or(from);
                self.deliver(
                    to,
                    Frame::RelayData(RelayDataFrame {
                        payload: data.payload,
                        to_device: Some(to),
                        from_device: Some(stamp),
                    }),
                );
            }
            _ => {}
        }
    }

    /// Keeps back everything from here on, as a slow hub would.
    pub(super) fn hold(&self) {
        *self.held.lock().expect("lock") = Some(Vec::new());
    }

    /// Delivers what was kept back, in order, and holds nothing more.
    pub(super) fn release(&self) {
        let held = self.held.lock().expect("lock").take();
        for (to, frame) in held.into_iter().flatten() {
            self.deliver(to, frame);
        }
    }

    fn deliver(&self, to: DeviceId, frame: Frame) {
        if let Some(held) = self.held.lock().expect("lock").as_mut() {
            held.push((to, frame));
            return;
        }
        if let Some(node) = self.nodes.lock().expect("lock").get(&to) {
            let _ = node.send(frame);
        }
    }

    /// Loses what was kept back, and holds nothing more.
    fn lose(&self) {
        self.held.lock().expect("lock").take();
    }

    /// The `relay-connect` frames a device sent.
    fn connects_from(&self, device: &DeviceId) -> usize {
        self.seen
            .lock()
            .expect("lock")
            .iter()
            .filter(|(from, frame)| from == device && matches!(frame, Frame::RelayConnect(_)))
            .count()
    }
}

struct HubConnection {
    from: DeviceId,
    hub: Arc<Hub>,
    inbound: Option<mpsc::UnboundedReceiver<Frame>>,
}

#[async_trait::async_trait]
impl Connection for HubConnection {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.hub.handle(self.from, frame);
        Ok(())
    }

    fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
        let inbound = self
            .inbound
            .take()
            .ok_or_else(|| CoreError::Transport("already taken".to_owned()))?;
        Ok(Box::pin(UnboundedReceiverStream::new(inbound)))
    }

    async fn close(&mut self) -> Result<(), CoreError> {
        self.hub.nodes.lock().expect("lock").remove(&self.from);
        Ok(())
    }
}

pub(super) struct Zero;

impl Clock for Zero {
    fn now_unix_ms(&self) -> u64 {
        0
    }
}

pub(super) struct Node {
    pub(super) id: DeviceId,
    pub(super) session: Session,
    pub(super) events: mpsc::UnboundedReceiver<SessionEvent>,
}

/// Answers `relay:echo` and counts how many requests reached it.
struct Counting(Arc<Mutex<usize>>);

#[async_trait::async_trait]
impl ManageRequestHandler for Counting {
    async fn handle(&self, _request: IncomingManageRequest) -> ManageOutcome {
        *self.0.lock().expect("lock") += 1;
        ManageOutcome::Ok(ManageOk {
            extra: CanonicalMap::new(),
        })
    }
}

/// Never answers, so a request to it stays waiting.
struct Hanging;

#[async_trait::async_trait]
impl ManageRequestHandler for Hanging {
    async fn handle(&self, _request: IncomingManageRequest) -> ManageOutcome {
        std::future::pending().await
    }
}

async fn node(hub: &Arc<Hub>, answered: &Arc<Mutex<usize>>) -> Node {
    node_with(hub, answered, |options| options).await
}

pub(super) async fn node_with(
    hub: &Arc<Hub>,
    answered: &Arc<Mutex<usize>>,
    adjust: impl FnOnce(SessionOptions) -> SessionOptions,
) -> Node {
    node_answering(hub, answered, |registry| registry, adjust).await
}

pub(super) async fn node_answering(
    hub: &Arc<Hub>,
    answered: &Arc<Mutex<usize>>,
    answering: impl FnOnce(HandlerRegistry) -> HandlerRegistry,
    adjust: impl FnOnce(SessionOptions) -> SessionOptions,
) -> Node {
    node_as(hub, security(), answered, answering, adjust).await
}

/// A new device.
fn security() -> ChannelTls {
    ChannelTls::of(&NodeIdentity::generate_ed25519()).expect("tls")
}

async fn node_as(
    hub: &Arc<Hub>,
    security: ChannelTls,
    answered: &Arc<Mutex<usize>>,
    answering: impl FnOnce(HandlerRegistry) -> HandlerRegistry,
    adjust: impl FnOnce(SessionOptions) -> SessionOptions,
) -> Node {
    let id = security.local_device();
    let (to_node, inbound) = mpsc::unbounded_channel();
    hub.nodes.lock().expect("lock").insert(id, to_node);
    let connection = Box::new(HubConnection {
        from: id,
        hub: Arc::clone(hub),
        inbound: Some(inbound),
    });
    let registry = HandlerRegistry::new()
        .register("relay:echo", Arc::new(Counting(Arc::clone(answered))))
        .register(
            crate::domain::BULK_WRITE_CAPABILITY,
            Arc::new(Counting(Arc::default())),
        )
        .register("relay:stream", Arc::new(EchoStream))
        .register("relay:hang", Arc::new(Hanging));
    let options = SessionOptions::new().relayed(move |link: Arc<dyn HubLink>| {
        RelayClient::new(
            link,
            Arc::new(security),
            Arc::new(Zero),
            RelayOptions::default(),
        )
    });
    let (session, events) = Session::accept_with(
        connection,
        ["core/management".to_owned()],
        answering(registry),
        adjust(options),
    )
    .await
    .expect("accept");
    Node {
        id,
        session,
        events,
    }
}

pub(super) fn echo() -> ManageCommand {
    let mut params = CanonicalMap::new();
    params
        .insert(
            "verb".to_owned(),
            wire_mesh_kernel::wire::value::CborValue::Text("relay:echo".to_owned()),
        )
        .expect("unique key");
    ManageCommand {
        verb: CapabilityVerb("relay:echo".to_owned()),
        params: wire_mesh_kernel::wire::management::ManageParams::Json(params),
    }
}

pub(super) fn scope() -> CapabilityScope {
    CapabilityScope {
        kind: "folder".to_owned(),
        path: None,
    }
}

/// Runs `future` for at most a few seconds, so a rule that stops holding fails a test by name instead of hanging it.
pub(super) async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("the call did not finish in time")
}

async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn is_ok(outcome: &ManageOutcome) -> bool {
    assert!(
        matches!(outcome, ManageOutcome::Ok(_)),
        "the outcome was {outcome:?}"
    );
    true
}

#[tokio::test]
async fn a_request_through_the_hub_is_answered_by_the_target_and_the_hub_sees_only_messages_of_the_channel(
) {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = node(&hub, &answered_a).await;
    let b = node(&hub, &answered_b).await;
    let outcome = a
        .session
        .send_manage_request_via(b.id, echo(), scope(), None, Some(Duration::from_secs(5)))
        .await
        .expect("answered");
    assert!(is_ok(&outcome));
    assert_eq!(*answered_b.lock().expect("lock"), 1);
    assert_eq!(hub.connects_from(&a.id), 1);
    // Every relay-data the hub saw is a message of the channel, never a frame in the clear.
    for (_, frame) in hub.seen.lock().expect("lock").iter() {
        if let Frame::RelayData(data) = frame {
            assert!(matches!(
                decode_frame(&data.payload),
                Ok(Frame::ChannelInvite(_) | Frame::ChannelTls(_))
            ));
        }
    }
}

#[tokio::test]
async fn a_second_request_to_the_same_target_sends_no_second_relay_connect() {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = node(&hub, &answered_a).await;
    let b = node(&hub, &answered_b).await;
    for _ in 0..2 {
        let outcome = a
            .session
            .send_manage_request_via(b.id, echo(), scope(), None, Some(Duration::from_secs(5)))
            .await
            .expect("answered");
        assert!(is_ok(&outcome));
    }
    assert_eq!(hub.connects_from(&a.id), 1);
    assert_eq!(*answered_b.lock().expect("lock"), 2);
}

/// A device that is not a session: a relay client the test drives by hand, to send frames a session never would.
struct Raw {
    id: DeviceId,
    client: Arc<RelayClient>,
}

async fn raw(hub: &Arc<Hub>) -> Raw {
    let security = security();
    let id = security.local_device();
    let (to_node, mut inbound) = mpsc::unbounded_channel();
    hub.nodes.lock().expect("lock").insert(id, to_node);
    let link: Arc<dyn HubLink> = Arc::new(ConnectionLink(Arc::new(AsyncMutex::new(Box::new(
        HubConnection {
            from: id,
            hub: Arc::clone(hub),
            inbound: None,
        },
    )))));
    let client = RelayClient::new(
        link,
        Arc::new(security),
        Arc::new(Zero),
        RelayOptions::default(),
    );
    let pump = Arc::clone(&client);
    tokio::spawn(async move {
        while let Some(frame) = inbound.recv().await {
            pump.on_frame(&frame);
        }
    });
    Raw { id, client }
}

fn response(request_id: u64) -> Frame {
    Frame::ManageResponse(ManageResponseFrame {
        request_id,
        outcome: ManageOutcome::Ok(ManageOk {
            extra: CanonicalMap::new(),
        }),
    })
}

#[tokio::test]
async fn a_response_from_a_device_the_request_did_not_go_to_leaves_it_waiting() {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = node(&hub, &answered_a).await;
    let b = raw(&hub).await;
    let c = raw(&hub).await;
    // The request goes to b, who stays silent. c, who holds a channel with a of its own, answers request-id 0 on it.
    let asking = a.session.send_manage_request_via(
        b.id,
        echo(),
        scope(),
        None,
        Some(Duration::from_millis(1500)),
    );
    let forging = async {
        settle().await;
        within(c.client.send_to(a.id, &response(0), SealPurpose::Request))
            .await
            .expect("sent");
    };
    let (outcome, ()) = tokio::join!(asking, forging);
    match outcome.expect("an outcome") {
        ManageOutcome::Error(error) => assert_eq!(error.code, "timeout"),
        ManageOutcome::Ok(_) => panic!("a response from another device resolved the request"),
    }
    let _ = answered_b;
}

#[tokio::test]
async fn a_response_from_the_device_the_request_went_to_resolves_it() {
    let hub = Hub::new();
    let answered_a = Arc::default();
    let a = node(&hub, &answered_a).await;
    let b = raw(&hub).await;
    let asking = a.session.send_manage_request_via(
        b.id,
        echo(),
        scope(),
        None,
        Some(Duration::from_secs(5)),
    );
    let answering = async {
        settle().await;
        within(b.client.send_to(a.id, &response(0), SealPurpose::Reply))
            .await
            .expect("sent");
    };
    let (outcome, ()) = tokio::join!(asking, answering);
    assert!(is_ok(&outcome.expect("an outcome")));
}

#[tokio::test]
async fn a_timeout_forgets_the_pairing_so_the_next_request_pairs_afresh() {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = node(&hub, &answered_a).await;
    let b = node(&hub, &answered_b).await;
    // b is unreachable: its hub channel is gone, so a's request times out.
    let held = hub.nodes.lock().expect("lock").remove(&b.id);
    let outcome = a
        .session
        .send_manage_request_via(
            b.id,
            echo(),
            scope(),
            None,
            Some(Duration::from_millis(300)),
        )
        .await
        .expect("an outcome");
    assert!(matches!(outcome, ManageOutcome::Error(ref e) if e.code == "timeout"));
    assert_eq!(hub.connects_from(&a.id), 1);
    if let Some(held) = held {
        hub.nodes.lock().expect("lock").insert(b.id, held);
    }
    let outcome = a
        .session
        .send_manage_request_via(b.id, echo(), scope(), None, Some(Duration::from_secs(5)))
        .await
        .expect("answered");
    assert!(is_ok(&outcome));
    assert_eq!(hub.connects_from(&a.id), 2);
}

#[tokio::test]
async fn a_hub_that_stamps_another_device_makes_every_frame_open_under_nothing() {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = node(&hub, &answered_a).await;
    let b = node(&hub, &answered_b).await;
    *hub.stamp_as.lock().expect("lock") = Some(DeviceId([9; 32]));
    let outcome = a
        .session
        .send_manage_request_via(
            b.id,
            echo(),
            scope(),
            None,
            Some(Duration::from_millis(400)),
        )
        .await
        .expect("an outcome");
    assert!(matches!(outcome, ManageOutcome::Error(ref e) if e.code == "timeout"));
    assert_eq!(*answered_b.lock().expect("lock"), 0);
}

#[tokio::test]
async fn a_plaintext_manage_request_in_relay_data_is_never_answered() {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = node(&hub, &answered_a).await;
    let b = node(&hub, &answered_b).await;
    // a pairs with b so the hub would forward, then sends a manage-request in the clear inside relay-data.
    within(a.session.send_data_frame_via(
        b.id,
        DataFrame::Have(wire_mesh_kernel::wire::data::DataHaveFrame {
            peer: DeviceId([7; 32]),
            head_seq: 1,
        }),
    ))
    .await
    .expect("sent");
    settle().await;
    let plain = Frame::ManageRequest(Box::new(ManageRequestFrame {
        request_id: 77,
        command: echo(),
        scope: scope(),
        token: None,
    }));
    let connection = HubConnection {
        from: a.id,
        hub: Arc::clone(&hub),
        inbound: None,
    };
    connection
        .send(Frame::RelayData(RelayDataFrame {
            payload: encode_frame(&plain),
            to_device: Some(b.id),
            from_device: None,
        }))
        .await
        .expect("sent");
    settle().await;
    assert_eq!(*answered_b.lock().expect("lock"), 0);
}

/// A valid hello of the channel that agreed its keys with P-256 alone, from the Ed25519 device whose secret is `a1` repeated to the one whose secret is `b2` repeated.
const CLASSICAL_HELLO: &str = "\
    a664747970656c7365637572652d68656c6c6f656e6f6e636550a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0697369676e61\
    747572655840f072bad2755a9ee71f518ea76a230b5798b7531c1532eac6dab69836158e894dbdb1a9ac6eb4a11b2e91\
    29b465c243d05cf18081e44687d14d721c6c7cb8930b69746f2d6465766963655820b28baab33e1f95a78c7e9547554c\
    3e95a2e38030a2c64ce45378f15d33a4ddd66c6964656e746974792d6b6579a263616c67276a7075626c69632d6b6579\
    5820bc7cbcb5636375fa1d82434d466724d92377f53b980695dd49d26d0ce12205a56d657068656d6572616c2d6b6579\
    5841040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85a\
    a8765a56f45fc758599652f2897c65306e5794";

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// Asks `b` to echo, and says whether it did.
async fn echoes(a: &Node, b: DeviceId) -> bool {
    let wait = Some(Duration::from_secs(5));
    let outcome = a
        .session
        .send_manage_request_via(b, echo(), scope(), None, wait);
    matches!(within(outcome).await, Ok(ManageOutcome::Ok(_)))
}

#[tokio::test]
async fn a_device_whose_channel_is_of_the_retired_version_is_refused_and_told_which_one_is_spoken()
{
    let hub = Hub::new();
    let old = NodeIdentity::from_ed25519_secret(&[0xa1; 32]).expect("a secret");
    let old = *old.device_id();
    let own = NodeIdentity::from_ed25519_secret(&[0xb2; 32]).expect("a secret");
    let b = node_as(
        &hub,
        ChannelTls::of(&own).expect("tls"),
        &Arc::default(),
        |registry| registry,
        |options| options,
    )
    .await;
    hub.handle(
        old,
        Frame::RelayConnect(RelayConnectFrame {
            target_device: b.id,
            source_device: None,
        }),
    );
    let asking = b
        .session
        .send_manage_request_via(old, echo(), scope(), None, None);
    let answering = async {
        settle().await;
        hub.seen.lock().expect("lock").clear();
        hub.handle(
            old,
            Frame::RelayData(RelayDataFrame {
                payload: from_hex(CLASSICAL_HELLO),
                to_device: Some(b.id),
                from_device: None,
            }),
        );
        settle().await;
    };
    let (asked, ()) = within(async { tokio::join!(asking, answering) }).await;
    let error = asked.expect_err("there is no channel with it").to_string();
    assert!(error.contains("version 1"), "{error}");
    let seen = hub.seen.lock().expect("lock");
    let answers: Vec<Frame> = seen
        .iter()
        .filter_map(|(from, frame)| match frame {
            Frame::RelayData(data) if *from == b.id => decode_frame(&data.payload).ok(),
            _ => None,
        })
        .collect();
    assert_eq!(
        answers,
        [Frame::ChannelRefusal(ChannelRefusalFrame {
            version: CHANNEL_VERSION
        })]
    );
}

#[tokio::test]
async fn a_device_that_offers_only_a_classical_key_agreement_is_refused_whichever_side_starts() {
    for classical in [true, false] {
        for old_one_starts in [true, false] {
            let hub = Hub::new();
            let (old, new) = loop {
                let old = if classical {
                    ChannelTls::classical()
                } else {
                    ChannelTls::of(&NodeIdentity::generate_es256()).expect("tls")
                };
                let new = security();
                if (old.local_device().0 < new.local_device().0) == old_one_starts {
                    break (old, new);
                }
            };
            let answered = Arc::new(Mutex::new(0));
            let mut nodes = Vec::new();
            for security in [old, new] {
                nodes.push(
                    node_as(
                        &hub,
                        security,
                        &answered,
                        |registry| registry,
                        |options| options,
                    )
                    .await,
                );
            }
            assert_eq!(echoes(&nodes[0], nodes[1].id).await, !classical);
            assert_eq!(echoes(&nodes[1], nodes[0].id).await, !classical);
            assert_eq!(
                *answered.lock().expect("lock"),
                if classical { 0 } else { 2 }
            );
        }
    }
}

#[tokio::test]
async fn a_frame_the_hub_lost_ends_the_channel_at_once_and_the_next_request_makes_another() {
    let hub = Hub::new();
    let mut a = node(&hub, &Arc::default()).await;
    let mut b = node(&hub, &Arc::default()).await;
    assert!(echoes(&a, b.id).await);
    let stream = open_echo(&a, b.id).await;
    hub.hold();
    let have = DataFrame::Have(wire_mesh_kernel::wire::data::DataHaveFrame {
        peer: DeviceId([7; 32]),
        head_seq: 1,
    });
    within(a.session.send_data_frame_via(b.id, have))
        .await
        .expect("sent");
    hub.lose();
    // Fails when the other side reports the loss, with no timeout of its own.
    let after = a
        .session
        .send_manage_request_via(b.id, echo(), scope(), None, None);
    assert!(within(after).await.is_err());
    assert!(within(stream.recv()).await.is_err());
    let (a_id, b_id) = (a.id, b.id);
    for (node, peer) in [(&mut a, b_id), (&mut b, a_id)] {
        let lost = SessionEvent::ChannelLost { peer };
        within(async { while node.events.recv().await.expect("events") != lost {} }).await;
    }
    assert!(echoes(&a, b.id).await);
    assert!(echoes(&b, a.id).await);
}

#[tokio::test]
async fn a_core_data_frame_through_the_hub_arrives_as_the_device_its_channel_authenticated() {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = node(&hub, &answered_a).await;
    let mut b = node(&hub, &answered_b).await;
    let have = wire_mesh_kernel::wire::data::DataHaveFrame {
        peer: DeviceId([7; 32]),
        head_seq: 4,
    };
    within(
        a.session
            .send_data_frame_via(b.id, DataFrame::Have(have.clone())),
    )
    .await
    .expect("sent");
    let event = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(SessionEvent::RelayedData { from, frame, .. }) = b.events.recv().await {
                return (from, frame);
            }
        }
    })
    .await
    .expect("an event");
    assert_eq!(event, (a.id, DataFrame::Have(have)));
}

#[tokio::test]
async fn closing_the_session_ends_a_relayed_request_that_is_waiting_for_its_answer() {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = Arc::new(node(&hub, &answered_a).await);
    let b = node(&hub, &answered_b).await;
    let mut command = echo();
    command.verb = CapabilityVerb("relay:hang".to_owned());
    let asking = {
        let a = Arc::clone(&a);
        let target = b.id;
        tokio::spawn(async move {
            a.session
                .send_manage_request_via(target, command, scope(), None, None)
                .await
        })
    };
    settle().await;
    settle().await;
    a.session.close().await.expect("closed");
    let outcome = tokio::time::timeout(Duration::from_secs(5), asking)
        .await
        .expect("the request ended")
        .expect("task");
    assert!(outcome.is_err());
}

#[tokio::test]
async fn no_request_id_above_the_exact_integers_is_minted() {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = node(&hub, &answered_a).await;
    let b = node(&hub, &answered_b).await;
    a.session
        .next_request_id
        .store(MAX_EXACT_INTEGER, Ordering::SeqCst);
    let last = a
        .session
        .send_manage_request_via(b.id, echo(), scope(), None, Some(Duration::from_secs(5)))
        .await
        .expect("the largest exact id is minted");
    assert!(is_ok(&last));
    let beyond = a
        .session
        .send_manage_request_via(
            b.id,
            echo(),
            scope(),
            None,
            Some(Duration::from_millis(200)),
        )
        .await;
    assert!(beyond.is_err());
}

#[tokio::test]
async fn a_direct_response_carrying_the_id_of_a_relayed_request_leaves_it_waiting() {
    let hub = Hub::new();
    let answered_a = Arc::default();
    let a = node(&hub, &answered_a).await;
    let silent = raw(&hub).await;
    let asking = a.session.send_manage_request_via(
        silent.id,
        echo(),
        scope(),
        None,
        Some(Duration::from_millis(1500)),
    );
    let forging = async {
        settle().await;
        // The hub itself, or anything on the connection, sends a manage-response directly with the id the relayed request holds.
        hub.deliver(a.id, response(0));
    };
    let (outcome, ()) = tokio::join!(asking, forging);
    match within(async { outcome }).await.expect("an outcome") {
        ManageOutcome::Error(error) => assert_eq!(error.code, "timeout"),
        ManageOutcome::Ok(_) => panic!("a direct response resolved a relayed request"),
    }
}

#[tokio::test]
async fn a_direct_response_resolves_a_direct_request_and_a_relayed_one_does_not() {
    let hub = Hub::new();
    let answered_a = Arc::default();
    let a = node(&hub, &answered_a).await;
    let asking = a
        .session
        .send_manage_request(echo(), scope(), None, Some(Duration::from_secs(5)));
    let answering = async {
        settle().await;
        hub.deliver(a.id, response(0));
    };
    let (outcome, ()) = tokio::join!(asking, answering);
    assert!(is_ok(&within(async { outcome }).await.expect("an outcome")));
}

#[tokio::test]
async fn relay_frames_reach_the_relay_client_so_a_relayed_request_is_answered() {
    let hub = Hub::new();
    let (answered_a, answered_b) = (Arc::default(), Arc::new(Mutex::new(0)));
    let a = node(&hub, &answered_a).await;
    let b = node(&hub, &answered_b).await;
    let outcome = within(a.session.send_manage_request_via(
        b.id,
        echo(),
        scope(),
        None,
        Some(Duration::from_secs(5)),
    ))
    .await
    .expect("an outcome");
    assert!(is_ok(&outcome), "relay frames were not handled");
}

#[tokio::test]
async fn a_cancelled_relayed_request_leaves_no_entry_behind() {
    let hub = Hub::new();
    let answered_a = Arc::default();
    let a = Arc::new(node(&hub, &answered_a).await);
    let silent = raw(&hub).await;
    let asking = {
        let a = Arc::clone(&a);
        let target = silent.id;
        tokio::spawn(async move {
            a.session
                .send_manage_request_via(target, echo(), scope(), None, None)
                .await
        })
    };
    settle().await;
    assert_eq!(a.session.pending.lock().expect("lock").len(), 1);
    asking.abort();
    let _ = asking.await;
    assert!(a.session.pending.lock().expect("lock").is_empty());
}

const STREAM_MARKER: &[u8] = b"relayed-stream-marker";

/// Sends back on `out` what comes on `in`, and finishes when `in` ends.
struct EchoStream;

#[async_trait::async_trait]
impl ManageRequestHandler for EchoStream {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let stream = request.streams.open(1_000).expect("open");
        let mut extra = CanonicalMap::new();
        extra
            .insert("session".to_owned(), CborValue::UInt(stream.session().0))
            .expect("one key");
        tokio::spawn(async move {
            while let Ok(event) = stream.recv().await {
                match event {
                    StreamEvent::Data { bytes, .. } => {
                        if stream.send("out", &bytes).await.is_err() {
                            return;
                        }
                    }
                    StreamEvent::ChannelEnd { .. } => {
                        let _ = stream.end(StreamExit::Code(0)).await;
                        return;
                    }
                    StreamEvent::End(_) => return,
                }
            }
        });
        ManageOutcome::Ok(ManageOk { extra })
    }
}

pub(super) async fn open_echo(from: &Node, to: DeviceId) -> ByteStream {
    let mut command = echo();
    command.verb = CapabilityVerb("relay:stream".to_owned());
    let wait = Some(Duration::from_secs(5));
    within(
        from.session
            .open_stream_via(to, command, scope(), None, wait, 1_000),
    )
    .await
    .expect("open")
    .1
}

#[tokio::test(flavor = "multi_thread")]
async fn streams_through_the_hub_arrive_whole_at_once_and_the_hub_reads_none_of_them() {
    let hub = Hub::new();
    let a = Arc::new(node(&hub, &Arc::default()).await);
    let b = Arc::new(node(&hub, &Arc::default()).await);
    let mut running = Vec::new();
    // Both sides ask for streams, so each side's frames to the other are requests and replies at once.
    for (letter, (from, to)) in (b'a'..).zip([(&a, &b), (&a, &b), (&b, &a)]) {
        let stream = Arc::new(open_echo(from, to.id).await);
        running.push(tokio::spawn(async move {
            let line = [STREAM_MARKER, &[letter]].concat();
            let sent: Vec<u8> = line.into_iter().cycle().take(20_000).collect();
            let (sender, bytes) = (Arc::clone(&stream), sent.clone());
            let sending = tokio::spawn(async move {
                sender.send("in", &bytes).await?;
                sender.end_channel("in").await
            });
            let mut held = Vec::new();
            loop {
                match stream.recv().await.expect("the stream goes on") {
                    StreamEvent::Data { bytes, .. } => held.extend(bytes),
                    StreamEvent::ChannelEnd { .. } => {}
                    StreamEvent::End(exit) => {
                        assert_eq!(exit, StreamExit::Code(0));
                        break;
                    }
                }
            }
            sending.await.expect("task").expect("send");
            assert!(held == sent, "the stream came back changed");
        }));
    }
    for stream in running {
        within(stream).await.expect("stream");
    }
    let seen = hub.seen.lock().expect("lock");
    for (_, frame) in seen.iter() {
        assert!(
            !encode_frame(frame)
                .windows(STREAM_MARKER.len())
                .any(|window| window == STREAM_MARKER),
            "the hub read a stream"
        );
    }
}

#[tokio::test]
async fn a_stream_is_cut_off_when_the_channel_to_its_peer_is_forgotten() {
    let hub = Hub::new();
    let a = node(&hub, &Arc::default()).await;
    let b = node(&hub, &Arc::default()).await;
    let c = node(&hub, &Arc::default()).await;
    let (cut, kept) = (open_echo(&a, b.id).await, open_echo(&a, c.id).await);
    let mut hang = echo();
    hang.verb = CapabilityVerb("relay:hang".to_owned());
    let timed_out = a
        .session
        .send_manage_request_via(b.id, hang, scope(), None, Some(Duration::from_millis(50)))
        .await
        .expect("an outcome");
    assert!(matches!(timed_out, ManageOutcome::Error(error) if error.code == "timeout"));
    assert!(matches!(
        within(cut.recv()).await,
        Err(StreamError::Disconnected(_))
    ));
    within(kept.send("in", b"still here")).await.expect("send");
    assert!(matches!(
        within(kept.recv()).await,
        Ok(StreamEvent::Data { bytes, .. }) if bytes == b"still here"
    ));
}

/// A wall clock a self-advert accepts.
struct Fixed;

impl Clock for Fixed {
    fn now_unix_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

pub(super) fn gossip_as_anyone() -> GossipConfig {
    GossipConfig {
        identity: Arc::new(NodeIdentity::generate_ed25519()),
        clock: Arc::new(Fixed),
        addresses: Vec::new(),
        accepted: false,
        handshake_timeout: Duration::from_secs(5),
    }
}

impl Hub {
    /// Every device the last advert `device` sent names in its topology.
    pub(super) fn last_topology_of(
        &self,
        device: &DeviceId,
    ) -> wire_mesh_kernel::wire::introspection::TopologyPeers {
        let seen = self.seen.lock().expect("lock");
        let advert = seen
            .iter()
            .rev()
            .find_map(|(from, frame)| match frame {
                Frame::Gossip(gossip) if from == device => gossip.peers.first(),
                _ => None,
            })
            .expect("an advert");
        wire_mesh_kernel::domain::topology::read_topology_peers(advert).expect("a topology")
    }
}

#[tokio::test]
async fn a_registered_only_session_does_not_advertise_its_pairings() {
    for registered_only in [false, true] {
        let hub = Hub::new();
        let a = node_answering(
            &hub,
            &Arc::default(),
            |registry| {
                if registered_only {
                    registry.registered_only()
                } else {
                    registry
                }
            },
            |options| options.gossiping(gossip_as_anyone()),
        )
        .await;
        let b = node(&hub, &Arc::default()).await;
        a.session
            .send_manage_request_via(b.id, echo(), scope(), None, Some(Duration::from_secs(5)))
            .await
            .expect("answered");
        a.session
            .send_gossip_update(Vec::new())
            .await
            .expect("advertised");
        let topology = hub.last_topology_of(&a.id);
        let named: Vec<DeviceId> = topology.relayed.iter().map(|peer| peer.device).collect();
        assert_eq!(named, if registered_only { vec![] } else { vec![b.id] });
        assert!(topology.direct.is_empty());
    }
}
