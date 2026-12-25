//! The session side of a relay: the pairings a connection holds with a hub, the channels that ride them (`conformance/spec/secure-channel.md`), and what a frame from the hub means. The hub forwards `relay-data` payloads between paired devices as an opaque byte pipe and never holds a key: what rides a payload is the TLS of a channel between the two devices, so a hub sees ciphertext and can alter or drop a frame but not read or forge one.
//!
//! A `relay-connect` is sent once per target (it has no acknowledgement, and the hub gives no notice when a pairing is lost, so a pairing is forgotten when a request through it times out), `relay-inbound` is how the target role learns who dialled it, a `relay-data` payload that is no message of a channel is dropped, and only a frame [`is_sealable`] allows that opened under a channel is acted on, always as coming from the device that channel authenticated, never from the `from-device` the hub stamped.
//!
//! The connection to the hub is behind [`HubLink`], so the module has no transport. The pairings it holds are bounded ([`MAX_OWN_PAIRINGS`] and [`MAX_INBOUND_PAIRINGS`]), since a hub is not trusted to bound them.
//!
//! [`is_sealable`]: crate::domain::relay_channels::is_sealable

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Notify};
use wire_mesh_kernel::domain::device_id_to_hex;
use wire_mesh_kernel::domain::fault_report::{FaultReporter, Report};
use wire_mesh_kernel::ports::{Clock, CoreError};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::secure_channel::{ChannelId, PathDataFrame};
use wire_mesh_kernel::wire::transport::{RelayConnectFrame, RelayDataFrame};
use wire_mesh_kernel::wire::{encode_frame, Frame};

use crate::domain::relay_channels::{
    ChannelSecurity, Channels, Message, Received, RelayError, SealPurpose, Sealed, Signal,
    MAX_CHANNEL_FRAME_BYTES,
};

/// The connection to the hub, as far as the relay needs it: sending one frame.
#[async_trait::async_trait]
pub trait HubLink: Send + Sync {
    /// Sends `frame` to the hub over the connection this client is paired on.
    async fn send(&self, frame: Frame) -> Result<(), CoreError>;
}

/// Why [`RelayClient::send_to`] sent nothing, or not all of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelaySendError {
    /// There is no channel with the peer, or it could not seal the frame.
    Channel(RelayError),
    /// The hub connection, or the direct path, refused a frame.
    Link(CoreError),
}

impl std::fmt::Display for RelaySendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelaySendError::Channel(error) => write!(f, "{error}"),
            RelaySendError::Link(error) => write!(f, "the connection failed: {error}"),
        }
    }
}

impl std::error::Error for RelaySendError {}

/// What a frame from the hub yielded for the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayEvent {
    /// A frame that opened under a peer's channel and may be acted on.
    Frame {
        /// The device the channel authenticated. The `from-device` the hub stamped only chose which channel to try.
        from: DeviceId,
        /// The device the `relay-data` was explicitly addressed to, for a caller fronting several local devices behind one hub connection.
        to_device: Option<DeviceId>,
        /// The opened frame.
        frame: Frame,
    },
    /// The channel with a peer ended, and the next frame sent to it makes another. Whatever was on its way over it, in either direction, may be lost.
    Lost {
        /// The peer.
        peer: DeviceId,
        /// What ended it.
        error: CoreError,
    },
}

/// Something that kept a relay from doing its work: a message that could not be sent, a pairing displaced, or a handshake with a peer that failed, which is how this side learns of a peer whose version or key exchange it does not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayFault {
    /// What happened, as text.
    pub error: String,
    /// The peer it happened with, when it is known.
    pub peer: Option<DeviceId>,
}

/// What a fault report goes to: the report, with how many reports for the same peer were withheld since the last one.
pub type FaultCallback = Arc<dyn Fn(Report<RelayFault>) + Send + Sync>;

/// What a [`RelayClient`] is built from besides its link, security and clock.
#[derive(Clone, Default)]
pub struct RelayOptions {
    /// Told of faults, through the fault reporter: at most one report per peer per interval, with the number withheld, and at most the reporter's budget across all peers per interval. Reports held back at the end of an interval are delivered by [`RelayClient::deliver_due_faults`].
    pub on_fault: Option<FaultCallback>,
}

/// The most pairings this side made itself that one hub connection holds. A pairing is made by this side's own `relay-connect`, so what fills this table is this side's own volume of requests to distinct devices, and reaching the bound is the caller's own doing: a request beyond it is an error. A pairing is one 32-byte device-id and a sequence number in a hash table, about 64 bytes with the table's overhead, so a full table is about 64 KiB.
pub const MAX_OWN_PAIRINGS: usize = 1024;

/// The most pairings a hub told this side about (a `relay-inbound`) that one connection holds. A hub is not trusted to bound them, and an honest hub that fronts many devices sends one for each device that dials this side. Such a pairing only saves a redundant `relay-connect` (a second one is idempotent at the hub), so beyond the bound the oldest is dropped, no request is ever refused for it, and the drop is reported as a local fault. About 64 KiB at the bound, as for [`MAX_OWN_PAIRINGS`].
pub const MAX_INBOUND_PAIRINGS: usize = 1024;

/// The pairings of one hub connection: those this side made (`own`) and those a hub announced (`inbound`), each bounded on its own so that neither can keep the other from growing. Membership is a hash lookup, and the order the pairings were made in is kept for [`RelayClient::paired`].
#[derive(Debug, Default)]
struct Pairings {
    own: HashMap<DeviceId, u64>,
    inbound: HashMap<DeviceId, u64>,
    next: u64,
}

// The tables are hash tables, so membership never walks a list: a change of either to a linear structure stops this from compiling.
const _: fn(&Pairings) = |pairings| {
    let _: &HashMap<DeviceId, u64> = &pairings.own;
    let _: &HashMap<DeviceId, u64> = &pairings.inbound;
};

impl Pairings {
    fn has(&self, device: &DeviceId) -> bool {
        self.own.contains_key(device) || self.inbound.contains_key(device)
    }

    fn take_order(&mut self) -> u64 {
        let order = self.next;
        self.next += 1;
        order
    }

    /// Records a pairing this side made. A device already paired stays as it is. `false` when this side already holds [`MAX_OWN_PAIRINGS`] of its own.
    fn add_own(&mut self, device: DeviceId) -> bool {
        if self.has(&device) {
            return true;
        }
        if self.own.len() >= MAX_OWN_PAIRINGS {
            return false;
        }
        let order = self.take_order();
        self.own.insert(device, order);
        true
    }

    /// Records a pairing a hub announced. A device already paired stays as it is. At [`MAX_INBOUND_PAIRINGS`] the oldest announced pairing is dropped to make room, and its device is returned.
    fn add_inbound(&mut self, device: DeviceId) -> Option<DeviceId> {
        if self.has(&device) {
            return None;
        }
        let dropped = if self.inbound.len() >= MAX_INBOUND_PAIRINGS {
            let oldest = self
                .inbound
                .iter()
                .min_by_key(|(_, order)| **order)
                .map(|(device, _)| *device);
            if let Some(oldest) = oldest {
                self.inbound.remove(&oldest);
            }
            oldest
        } else {
            None
        };
        let order = self.take_order();
        self.inbound.insert(device, order);
        dropped
    }

    fn remove(&mut self, device: &DeviceId) {
        self.own.remove(device);
        self.inbound.remove(device);
    }

    fn clear(&mut self) {
        self.own.clear();
        self.inbound.clear();
    }

    /// Every paired device in the order the pairings were made.
    fn in_order(&self) -> Vec<DeviceId> {
        let mut all: Vec<(&u64, &DeviceId)> = self
            .own
            .iter()
            .chain(self.inbound.iter())
            .map(|(device, order)| (order, device))
            .collect();
        all.sort_unstable();
        all.into_iter().map(|(_, device)| *device).collect()
    }
}

/// A `relay-data` on its way to the hub connection.
struct Outgoing {
    message: Message,
    /// Told once the hub connection has it, or has refused it.
    sent: Option<oneshot::Sender<Result<(), CoreError>>>,
}

/// What every decision is made on, behind one lock that is never held across an `await`.
struct State {
    channels: Channels,
    pairings: Pairings,
    /// The direct path to each peer that has one, which carries its frames in place of the hub.
    paths: HashMap<DeviceId, Arc<dyn HubLink>>,
    reporter: FaultReporter<RelayFault>,
    /// The latest reading the clock has given, which the time never goes below: a clock that steps back lengthens every window by the size of the step and breaks no rule.
    latest: u64,
}

impl State {
    fn time(&mut self, clock: &dyn Clock) -> u64 {
        self.latest = self.latest.max(clock.now_unix_ms());
        self.latest
    }
}

/// The next step of a send.
enum Step {
    /// The hub connection is being given it.
    Relayed(oneshot::Receiver<Result<(), CoreError>>),
    Direct(Arc<dyn HubLink>, PathDataFrame),
    Wait(watch::Receiver<Signal>),
}

/// The relay half of a session over one hub connection.
pub struct RelayClient {
    link: Arc<dyn HubLink>,
    clock: Arc<dyn Clock>,
    on_fault: Option<FaultCallback>,
    state: Mutex<State>,
    /// Everything for a peer goes to the hub in the order the state it depends on changed, since a TLS record out of order ends the channel. So it is put here under the state's lock, and one task sends it.
    outbox: mpsc::UnboundedSender<Outgoing>,
    /// Held for a peer from counting a frame until the direct path has it, so the frames reach that peer in the order of their counters: it refuses one that arrives after a later one. Holds an entry only for a peer being sent to.
    sending: Mutex<HashMap<DeviceId, Arc<AsyncMutex<()>>>>,
    /// Told whenever the hub delivered something from a peer.
    delivered: Notify,
}

/// Sends what is put in the outbox of `client` until the client is dropped.
async fn send_outbox(
    client: Weak<RelayClient>,
    link: Arc<dyn HubLink>,
    mut outbox: mpsc::UnboundedReceiver<Outgoing>,
) {
    while let Some(Outgoing { message, sent }) = outbox.recv().await {
        let Message {
            peer,
            channel,
            payload,
        } = message;
        let outcome = link
            .send(Frame::RelayData(RelayDataFrame {
                payload,
                to_device: Some(peer),
                from_device: None,
            }))
            .await;
        if let (Err(error), Some(client)) = (&outcome, client.upgrade()) {
            client.not_sent(peer, channel, error, sent.is_none());
        }
        if let Some(sent) = sent {
            // The caller may have stopped waiting.
            let _ = sent.send(outcome);
        }
    }
}

impl RelayClient {
    /// A client sending through `link`, whose channels are those of the device `security` proves. `clock` gives milliseconds from any origin.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime, on which it runs the task that sends.
    #[must_use]
    pub fn new(
        link: Arc<dyn HubLink>,
        security: Arc<dyn ChannelSecurity>,
        clock: Arc<dyn Clock>,
        options: RelayOptions,
    ) -> Arc<Self> {
        let (outbox, messages) = mpsc::unbounded_channel();
        let client = Arc::new(RelayClient {
            link: Arc::clone(&link),
            clock,
            on_fault: options.on_fault,
            state: Mutex::new(State {
                channels: Channels::new(security),
                pairings: Pairings::default(),
                paths: HashMap::new(),
                reporter: FaultReporter::new(),
                latest: 0,
            }),
            outbox,
            sending: Mutex::default(),
            delivered: Notify::new(),
        });
        tokio::spawn(send_outbox(Arc::downgrade(&client), link, messages));
        client
    }

    fn turn_to_send(&self, target: DeviceId) -> Arc<AsyncMutex<()>> {
        // The map is complete at every point, so a panic elsewhere has not torn it.
        let mut sending = self.sending.lock().unwrap_or_else(|e| e.into_inner());
        sending.retain(|_, turn| Arc::strong_count(turn) > 1);
        Arc::clone(sending.entry(target).or_default())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every section leaves the state whole, so a panic elsewhere has not torn it.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Puts what the channels have to say in the outbox. `state` is locked, so nothing decided later goes before it.
    fn post(&self, state: &mut State) {
        for message in state.channels.take_messages() {
            self.put(Outgoing {
                message,
                sent: None,
            });
        }
    }

    fn put(&self, outgoing: Outgoing) {
        // The task that takes these ends before this client only with the runtime, and then nobody waits for the outcome.
        let _ = self.outbox.send(outgoing);
    }

    fn deliver(&self, reports: Vec<Report<RelayFault>>) {
        if let Some(callback) = &self.on_fault {
            for report in reports {
                callback(report);
            }
        }
    }

    fn report(&self, error: String, peer: Option<DeviceId>) {
        let reports = {
            let mut state = self.lock();
            let now = state.time(&*self.clock);
            let source = peer.as_ref().map(device_id_to_hex).unwrap_or_default();
            state
                .reporter
                .report(now, &source, RelayFault { error, peer })
        };
        self.deliver(reports);
    }

    /// Delivers the fault reports whose interval has ended since they were held back, and returns when the next one is due (on the clock this client was built with), if any. The reporter owns no timer, so a held report waits until this is called: call it when the time the last call returned has come.
    pub fn deliver_due_faults(&self) -> Option<u64> {
        let (reports, next) = {
            let mut state = self.lock();
            let now = state.time(&*self.clock);
            let reports = state.reporter.due(now);
            (reports, state.reporter.next_due())
        };
        self.deliver(reports);
        next
    }

    fn not_sent(
        &self,
        peer: DeviceId,
        channel: Option<ChannelId>,
        error: &CoreError,
        nobody_told: bool,
    ) {
        {
            let mut state = self.lock();
            let direct = state.paths.contains_key(&peer);
            state.channels.not_sent(&peer, channel, error, direct);
        }
        if nobody_told {
            self.report(error.to_string(), Some(peer));
        }
    }

    /// Sends what goes to `peer` from now on through `path`, as `path-data` frames, in place of the hub. `path` must have proved that its far end is `peer`. A frame being sent meanwhile goes one way or the other, and no later one overtakes it on the same way. The messages that make a channel always go through the hub.
    pub fn set_path(&self, peer: DeviceId, path: Arc<dyn HubLink>) {
        self.lock().paths.insert(peer, path);
    }

    /// Sends what goes to `peer` through the hub again.
    pub fn clear_path(&self, peer: &DeviceId) {
        self.lock().paths.remove(peer);
    }

    /// The device the channels speak for.
    pub fn local_device(&self) -> DeviceId {
        self.lock().channels.local_device()
    }

    /// Every device whose frames go over a direct path.
    #[must_use]
    pub fn direct(&self) -> Vec<DeviceId> {
        self.lock().paths.keys().copied().collect()
    }

    /// Whether what is sent to `device` goes over a direct path and not through the hub.
    #[must_use]
    pub fn is_direct(&self, device: &DeviceId) -> bool {
        self.lock().paths.contains_key(device)
    }

    /// Takes data that arrived over the direct path with `peer`, which must have proved that it is `peer`. It yields a frame only if the frame counts on a channel with the peer, no later one has arrived, and it is one a channel may carry.
    pub fn open_direct(&self, peer: DeviceId, data: &PathDataFrame) -> Option<Frame> {
        let mut state = self.lock();
        let now = state.time(&*self.clock);
        state.channels.accept_direct(now, peer, data)
    }

    /// Returns once every frame `peer` sent on `channel` before the one with `counter` has arrived through the hub. It never returns if one of them was lost, so the caller bounds the wait.
    pub async fn caught_up(&self, peer: DeviceId, channel: ChannelId, counter: u64) {
        loop {
            // Registered before the check, so a frame that arrives between the two is not missed.
            let mut delivered = std::pin::pin!(self.delivered.notified());
            delivered.as_mut().enable();
            let next = self.lock().channels.next_expected(&peer, channel);
            if next.is_some_and(|next| next >= counter) {
                return;
            }
            delivered.await;
        }
    }

    /// Every device this connection holds a pairing with, in establishment order, in either role.
    #[must_use]
    pub fn paired(&self) -> Vec<DeviceId> {
        self.lock().pairings.in_order()
    }

    /// Whether this connection holds a pairing with `device`.
    #[must_use]
    pub fn is_paired(&self, device: &DeviceId) -> bool {
        self.lock().pairings.has(device)
    }

    /// Establishes a `relay-connect` pairing to `target` if there is none, whether one was made by an earlier request or the target dialled this side first. A `relay-connect` has no acknowledgement, so the pairing is recorded once the frame is sent.
    ///
    /// # Errors
    ///
    /// The hub connection's error when the frame could not be sent (no pairing is recorded then), and a [`CoreError::Transport`] when this side already holds [`MAX_OWN_PAIRINGS`] pairings of its own. A pairing a hub announced never makes this fail.
    pub async fn ensure_pairing(&self, target: DeviceId) -> Result<(), CoreError> {
        {
            let state = self.lock();
            if state.pairings.has(&target) {
                return Ok(());
            }
            if state.pairings.own.len() >= MAX_OWN_PAIRINGS {
                return Err(CoreError::Transport(format!(
                    "this side already holds {MAX_OWN_PAIRINGS} pairings of its own on the connection"
                )));
            }
        }
        self.link
            .send(Frame::RelayConnect(RelayConnectFrame {
                target_device: target,
                source_device: None,
            }))
            .await?;
        self.lock().pairings.add_own(target);
        Ok(())
    }

    /// Seals `frame` for `target` on its channel and sends it to the hub as `relay-data` addressed to `target`, or sends it over the direct path with `target` when there is one. With no channel yet it asks for one and waits for it. A request pairs first when there is no pairing and marks the target chosen; a reply answers a frame the target sent, so it pairs nothing (a device that sent a frame through the hub is paired already, and one that is not has no pairing for the hub to deliver on).
    ///
    /// A call may be dropped at any point, and leaves the channel as fit for the next one. A frame it has sealed for the hub is still sent.
    ///
    /// # Errors
    ///
    /// [`RelaySendError`] when the pairing could not be made, there is no channel or it refuses the frame, or the hub connection or the direct path refuses it.
    pub async fn send_to(
        &self,
        target: DeviceId,
        frame: &Frame,
        purpose: SealPurpose,
    ) -> Result<(), RelaySendError> {
        if purpose == SealPurpose::Request {
            self.ensure_pairing(target)
                .await
                .map_err(RelaySendError::Link)?;
        }
        let encoded = encode_frame(frame);
        if encoded.len() > MAX_CHANNEL_FRAME_BYTES {
            return Err(RelaySendError::Channel(RelayError::TooLong {
                bytes: encoded.len(),
            }));
        }
        loop {
            let turn = self.turn_to_send(target);
            let held = turn.lock().await;
            let step = self
                .step(target, purpose, &encoded)
                .map_err(RelaySendError::Channel)?;
            match step {
                Step::Direct(path, data) => {
                    return path
                        .send(Frame::PathData(data))
                        .await
                        .map_err(RelaySendError::Link);
                }
                Step::Relayed(sent) => {
                    drop(held);
                    return sent
                        .await
                        .unwrap_or_else(|_| {
                            Err(CoreError::Transport("the relay client ended".to_owned()))
                        })
                        .map_err(RelaySendError::Link);
                }
                Step::Wait(mut signal) => {
                    drop(held);
                    if signal.changed().await.is_err() {
                        return Err(RelaySendError::Channel(RelayError::Abandoned(
                            "the entry was dropped".to_owned(),
                        )));
                    }
                    if let Some(failure) = signal.borrow().failure.clone() {
                        return Err(RelaySendError::Channel(failure));
                    }
                }
            }
        }
    }

    fn step(
        &self,
        target: DeviceId,
        purpose: SealPurpose,
        encoded: &[u8],
    ) -> Result<Step, RelayError> {
        let mut state = self.lock();
        let now = state.time(&*self.clock);
        let path = state.paths.get(&target).map(Arc::clone);
        let sealed = state.channels.seal(now, target, purpose, encoded, path);
        self.post(&mut state);
        Ok(match sealed? {
            Sealed::Path(path, data) => Step::Direct(path, data),
            Sealed::Relay(message) => {
                let (sent, outcome) = oneshot::channel();
                self.put(Outgoing {
                    message,
                    sent: Some(sent),
                });
                Step::Relayed(outcome)
            }
            Sealed::Wait(signal) => Step::Wait(signal),
        })
    }

    /// Handles a frame received from the hub, and returns what the session should act on. `relay-inbound` records the device that dialled this side; `relay-data` carrying a message of a channel is taken by that channel; every other frame, and any other payload, is ignored here. It never waits, and the calls must be made in the order the frames came.
    pub fn on_frame(&self, frame: &Frame) -> Option<RelayEvent> {
        match frame {
            Frame::RelayInbound(inbound) => {
                let dropped = self.lock().pairings.add_inbound(inbound.source_device);
                if dropped.is_some() {
                    // A hub names more devices than this connection remembers: the oldest announced pairing is forgotten (a later request to it sends one more, idempotent, relay-connect) and the owner is told.
                    // Reported with no peer, so every displacement shares one fault source: a flood of displacing frames then costs one report an interval and one tracked source, and cannot crowd the sources of real faults out of the reporter.
                    self.report(
                        format!("a relay-inbound displaced the oldest of the {MAX_INBOUND_PAIRINGS} pairings a hub announced"),
                        None,
                    );
                }
                None
            }
            Frame::RelayData(data) => self.on_relay_data(data),
            _ => None,
        }
    }

    fn on_relay_data(&self, data: &RelayDataFrame) -> Option<RelayEvent> {
        let from = data.from_device?;
        let received = {
            let mut state = self.lock();
            let now = state.time(&*self.clock);
            let direct = state.paths.contains_key(&from);
            let received = state.channels.receive(now, from, &data.payload, direct);
            self.post(&mut state);
            received
        };
        self.delivered.notify_waiters();
        match received {
            Received::Nothing => None,
            Received::Frame(frame) => Some(RelayEvent::Frame {
                from,
                to_device: data.to_device,
                frame,
            }),
            Received::Refused(error) => {
                self.report(error.to_string(), Some(from));
                None
            }
            Received::Lost(error) => {
                self.report(format!("the channel ended: {error}"), Some(from));
                Some(RelayEvent::Lost { peer: from, error })
            }
        }
    }

    /// Forgets the pairing with `target`, its channel and any direct path, so the next request to it establishes a fresh pairing. The hub gives no notice when a pairing is lost (the target reconnected, or the hub restarted), so a request that timed out is the only sign this side has.
    pub fn forget(&self, target: &DeviceId) {
        let mut state = self.lock();
        state.pairings.remove(target);
        state.paths.remove(target);
        state.channels.forget(target);
        self.post(&mut state);
    }

    /// Forgets every pairing and abandons every channel: a pairing is state the hub holds for one connection, so a session that gets a new connection starts with none.
    pub fn reset(&self, reason: &str) {
        let mut state = self.lock();
        state.pairings.clear();
        state.paths.clear();
        state.channels.reset(reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::ChannelTls;
    use crate::domain::relay_channels::HANDSHAKE_WINDOW_MS;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use wire_mesh_kernel::adapters::NodeIdentity;
    use wire_mesh_kernel::domain::fault_report::FAULT_REPORT_INTERVAL_MS;
    use wire_mesh_kernel::wire::bulk::{BulkAckFrame, BulkDataFrame, BulkEndFrame};
    use wire_mesh_kernel::wire::data::{DataEntriesFrame, DataHaveFrame, DataRequestFrame};
    use wire_mesh_kernel::wire::decode_frame;
    use wire_mesh_kernel::wire::exec::ExecList;
    use wire_mesh_kernel::wire::management::{
        ManageCommand, ManageError, ManageOutcome, ManageParams, ManageRequestFrame,
        ManageResponseFrame,
    };
    use wire_mesh_kernel::wire::streaming::{
        StreamAckFrame, StreamDataFrame, StreamEndFrame, StreamSession,
    };
    use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb};
    use wire_mesh_kernel::wire::transport::{
        CandidatesFrame, PingFrame, RelayInboundFrame, SyncPunchFrame,
    };

    struct ManualClock(AtomicU64);

    impl Clock for ManualClock {
        fn now_unix_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// A hub link that keeps what it was sent, so a test plays the hub.
    #[derive(Default)]
    struct Wire(Mutex<Vec<Frame>>, AtomicBool);

    #[async_trait::async_trait]
    impl HubLink for Wire {
        async fn send(&self, frame: Frame) -> Result<(), CoreError> {
            if self.1.swap(false, Ordering::SeqCst) {
                // Held up as a connection whose queue is full holds up a sender, while others get their turn.
                settle().await;
            }
            self.0.lock().expect("lock").push(frame);
            Ok(())
        }
    }

    impl Wire {
        fn take(&self) -> Vec<Frame> {
            std::mem::take(&mut *self.0.lock().expect("lock"))
        }
    }

    struct Node {
        id: DeviceId,
        client: Arc<RelayClient>,
        wire: Arc<Wire>,
    }

    fn node(clock: &Arc<ManualClock>) -> Node {
        node_with(clock, RelayOptions::default())
    }

    fn node_with(clock: &Arc<ManualClock>, options: RelayOptions) -> Node {
        let security = security();
        let wire = Arc::new(Wire::default());
        Node {
            id: security.local_device(),
            client: RelayClient::new(wire.clone(), security, clock.clone(), options),
            wire,
        }
    }

    fn security() -> Arc<ChannelTls> {
        Arc::new(ChannelTls::of(&NodeIdentity::generate_ed25519()).expect("tls"))
    }

    /// Carries what each side has sent to the other until both have gone quiet, and returns what it yielded.
    async fn exchange(a: &Node, b: &Node) -> Vec<RelayEvent> {
        let mut events = Vec::new();
        loop {
            settle().await;
            let (from_a, from_b) = (delivered(a), delivered(b));
            if from_a.is_empty() && from_b.is_empty() {
                return events;
            }
            events.extend(from_a.iter().filter_map(|frame| b.client.on_frame(frame)));
            events.extend(from_b.iter().filter_map(|frame| a.client.on_frame(frame)));
        }
    }

    fn frames(events: Vec<RelayEvent>) -> Vec<Frame> {
        events
            .into_iter()
            .map(|event| match event {
                RelayEvent::Frame { frame, .. } => frame,
                lost => panic!("{lost:?}"),
            })
            .collect()
    }

    fn have(head_seq: u64) -> Frame {
        Frame::DataHave(DataHaveFrame {
            peer: DeviceId([7; 32]),
            head_seq,
        })
    }

    /// One frame of each kind a channel may carry.
    fn sealable() -> Vec<Frame> {
        let peer = DeviceId([7; 32]);
        let session = StreamSession(1);
        let transfer_id = vec![3; 16];
        vec![
            Frame::ManageRequest(Box::new(ManageRequestFrame {
                request_id: 1,
                command: ManageCommand {
                    verb: CapabilityVerb("test:sealed".to_owned()),
                    params: ManageParams::ExecList(ExecList),
                },
                scope: CapabilityScope {
                    kind: "node".to_owned(),
                    path: None,
                },
                token: None,
            })),
            Frame::ManageResponse(ManageResponseFrame {
                request_id: 1,
                outcome: ManageOutcome::Error(ManageError {
                    code: "refused".to_owned(),
                    message: None,
                }),
            }),
            have(1),
            Frame::DataRequest(DataRequestFrame { peer, from_seq: 0 }),
            Frame::DataEntries(DataEntriesFrame {
                peer,
                from_seq: 0,
                entries: vec![vec![1]],
            }),
            Frame::BulkData(BulkDataFrame {
                transfer_id: transfer_id.clone(),
                seq: 0,
                bytes: vec![1],
            }),
            Frame::BulkAck(BulkAckFrame {
                transfer_id: transfer_id.clone(),
                ack_seq: 0,
                window: 1,
            }),
            Frame::BulkEnd(BulkEndFrame {
                transfer_id,
                digest: vec![5; 32],
            }),
            Frame::StreamData(StreamDataFrame {
                session,
                seq: 1,
                channel: "out".to_owned(),
                bytes: vec![1],
            }),
            Frame::StreamAck(StreamAckFrame {
                session,
                ack_seq: 0,
                window: 1,
            }),
            Frame::StreamEnd(StreamEndFrame {
                session,
                exit_code: Some(0),
                exit_signal: None,
            }),
            Frame::Candidates(CandidatesFrame {
                candidates: Vec::new(),
            }),
            Frame::SyncPunch(SyncPunchFrame {
                nonce: 1,
                deadline_unix_ms: 1,
            }),
        ]
    }

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    /// What the hub does for a frame `from` sent: the `relay-data` it holds goes to the device it names, stamped with the sender.
    fn forwarded(from: &DeviceId, frame: Frame) -> Option<(DeviceId, Frame)> {
        match frame {
            Frame::RelayData(mut data) => {
                let to = data.to_device?;
                data.from_device = Some(*from);
                Some((to, Frame::RelayData(data)))
            }
            _ => None,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_request_pairs_once_and_what_makes_a_channel_goes_to_the_target_alone() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        let sending = {
            let client = a.client.clone();
            let to = b.id;
            tokio::spawn(async move { client.send_to(to, &have(1), SealPurpose::Request).await })
        };
        settle().await;
        let first = a.wire.take();
        assert!(matches!(&first[0], Frame::RelayConnect(connect) if connect.target_device == b.id));
        assert!(a.client.is_paired(&b.id));
        // What starts a channel goes out as relay-data to the target, and nothing else yet.
        assert_eq!(first.len(), 2);
        let Frame::RelayData(hello) = &first[1] else {
            panic!("expected relay-data");
        };
        assert_eq!(hello.to_device, Some(b.id));
        assert!(matches!(
            decode_frame(&hello.payload),
            Ok(Frame::ChannelTls(_) | Frame::ChannelInvite(_))
        ));
        sending.abort();
        // A second request to the same target sends no second relay-connect.
        let again = {
            let client = a.client.clone();
            let to = b.id;
            tokio::spawn(async move { client.send_to(to, &have(2), SealPurpose::Request).await })
        };
        settle().await;
        assert!(a
            .wire
            .take()
            .iter()
            .all(|frame| !matches!(frame, Frame::RelayConnect(_))));
        again.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_request_reaches_the_target_as_the_device_its_channel_authenticated() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        let sending = {
            let client = a.client.clone();
            let to = b.id;
            tokio::spawn(async move { client.send_to(to, &have(1), SealPurpose::Request).await })
        };
        // b learns it was dialled.
        b.client.on_frame(&Frame::RelayInbound(RelayInboundFrame {
            source_device: a.id,
            target_device: None,
        }));
        assert!(b.client.is_paired(&a.id));
        assert_eq!(
            exchange(&a, &b).await,
            vec![RelayEvent::Frame {
                from: a.id,
                to_device: Some(b.id),
                frame: have(1),
            }]
        );
        sending.await.expect("task").expect("sent");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn frames_sent_at_once_to_one_peer_all_open_there() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        let send = |frame: Frame| {
            let client = a.client.clone();
            let to = b.id;
            tokio::spawn(async move { client.send_to(to, &frame, SealPurpose::Request).await })
        };
        let first = send(have(0));
        assert_eq!(exchange(&a, &b).await.len(), 1);
        first.await.expect("task").expect("sent");

        // The first is held up on its way out, and a frame of a kind a channel may not carry takes a counter among them.
        a.wire.1.store(true, Ordering::SeqCst);
        let mut mixed = sealable();
        mixed.insert(3, Frame::Ping(PingFrame));
        let sends: Vec<_> = mixed.into_iter().map(send).collect();
        for sent in sends {
            sent.await.expect("task").expect("sent");
        }
        assert_eq!(frames(exchange(&a, &b).await), sealable());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_relay_data_payload_that_is_no_message_of_a_channel_is_dropped() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let b = node(&clock);
        let intruder = DeviceId([9; 32]);
        for plaintext in sealable().into_iter().chain([Frame::Ping(PingFrame)]) {
            let events = b.client.on_frame(&Frame::RelayData(RelayDataFrame {
                payload: encode_frame(&plaintext),
                to_device: None,
                from_device: Some(intruder),
            }));
            assert!(events.is_none());
        }
        let garbage = b.client.on_frame(&Frame::RelayData(RelayDataFrame {
            payload: vec![0xff, 0x00],
            to_device: None,
            from_device: Some(intruder),
        }));
        assert!(garbage.is_none());
        settle().await;
        assert!(b.wire.take().is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn forgetting_a_target_and_resetting_clear_the_pairings() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let a = node(&clock);
        let (first, second) = (DeviceId([1; 32]), DeviceId([2; 32]));
        a.client.ensure_pairing(first).await.expect("pair");
        a.client.ensure_pairing(second).await.expect("pair");
        assert_eq!(a.client.paired(), vec![first, second]);
        a.client.forget(&first);
        assert_eq!(a.client.paired(), vec![second]);
        // The next request to it pairs afresh.
        a.wire.take();
        a.client.ensure_pairing(first).await.expect("pair");
        assert_eq!(a.wire.take().len(), 1);
        a.client.reset("the connection changed");
        assert!(a.client.paired().is_empty());
    }

    /// Opens a channel between `a` (asking) and `b`, through the hub.
    async fn open_channel(a: &Node, b: &Node) {
        let sending = {
            let client = a.client.clone();
            let to = b.id;
            tokio::spawn(async move { client.send_to(to, &have(1), SealPurpose::Request).await })
        };
        assert_eq!(frames(exchange(a, b).await), [have(1)]);
        sending.await.expect("task").expect("sent");
    }

    /// The `relay-data` the hub would deliver for the frames `from` sent last.
    fn delivered(from: &Node) -> Vec<Frame> {
        from.wire
            .take()
            .into_iter()
            .filter_map(|frame| forwarded(&from.id, frame))
            .map(|(_, frame)| frame)
            .collect()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_frame_a_channel_may_not_carry_is_dropped_even_when_it_opens() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        open_channel(&a, &b).await;
        // A ping sealed on the channel opens, and is still not acted on.
        a.client
            .send_to(b.id, &Frame::Ping(PingFrame), SealPurpose::Request)
            .await
            .expect("sent");
        for frame in delivered(&a) {
            assert!(b.client.on_frame(&frame).is_none());
        }
        // A manage-response is.
        a.client
            .send_to(b.id, &have(2), SealPurpose::Request)
            .await
            .expect("sent");
        assert_eq!(frames(exchange(&a, &b).await), [have(2)]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_sender_is_the_device_the_channel_authenticated_and_not_the_one_the_hub_stamped() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        open_channel(&a, &b).await;
        a.client
            .send_to(b.id, &have(3), SealPurpose::Request)
            .await
            .expect("sent");
        let Frame::RelayData(mut data) = delivered(&a).remove(0) else {
            panic!("relay-data");
        };
        // The hub stamps another device: the channel for that device does not exist, so nothing opens.
        data.from_device = Some(DeviceId([9; 32]));
        assert!(b.client.on_frame(&Frame::RelayData(data.clone())).is_none());
        // Stamped with the real sender it opens, and names the sender the channel authenticated.
        data.from_device = Some(a.id);
        let event = b.client.on_frame(&Frame::RelayData(data));
        assert!(matches!(event, Some(RelayEvent::Frame { from, .. }) if from == a.id));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_message_with_no_stamped_sender_is_dropped() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        let sending = {
            let client = a.client.clone();
            let to = b.id;
            tokio::spawn(async move { client.send_to(to, &have(1), SealPurpose::Request).await })
        };
        settle().await;
        let Frame::RelayData(mut data) = delivered(&a).remove(0) else {
            panic!("relay-data");
        };
        data.from_device = None;
        b.client.on_frame(&Frame::RelayData(data.clone()));
        settle().await;
        assert!(b.wire.take().is_empty());
        data.from_device = Some(a.id);
        b.client.on_frame(&Frame::RelayData(data));
        settle().await;
        assert_eq!(b.wire.take().len(), 1);
        sending.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_request_through_an_existing_inbound_pairing_sends_no_relay_connect() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        a.client.on_frame(&Frame::RelayInbound(RelayInboundFrame {
            source_device: b.id,
            target_device: None,
        }));
        let sending = {
            let client = a.client.clone();
            let to = b.id;
            tokio::spawn(async move { client.send_to(to, &have(1), SealPurpose::Request).await })
        };
        settle().await;
        assert!(a
            .wire
            .take()
            .iter()
            .all(|frame| !matches!(frame, Frame::RelayConnect(_))));
        sending.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_pairing_that_could_not_be_sent_is_not_recorded() {
        struct Refusing;

        #[async_trait::async_trait]
        impl HubLink for Refusing {
            async fn send(&self, _frame: Frame) -> Result<(), CoreError> {
                Err(CoreError::Transport("no connection".to_owned()))
            }
        }
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (told, options) = faults();
        let client = RelayClient::new(Arc::new(Refusing), security(), clock, options);
        let target = DeviceId([5; 32]);
        assert!(client.ensure_pairing(target).await.is_err());
        assert!(!client.is_paired(&target));
        // Nor does a wait for a channel that cannot be asked for go on.
        let refused = client.send_to(target, &have(1), SealPurpose::Reply).await;
        assert!(matches!(
            refused,
            Err(RelaySendError::Channel(RelayError::Handshake(_)))
        ));
        assert_eq!(told.lock().expect("lock").len(), 1);
    }

    /// Options that collect every fault.
    fn faults() -> (Told, RelayOptions) {
        let told = Told::default();
        let sink = Arc::clone(&told);
        let options = RelayOptions {
            on_fault: Some(Arc::new(move |report| {
                sink.lock().expect("lock").push(report);
            })),
        };
        (told, options)
    }

    type Told = Arc<Mutex<Vec<Report<RelayFault>>>>;

    fn device_number(n: usize) -> DeviceId {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
        DeviceId(bytes)
    }

    fn inbound(device: DeviceId) -> Frame {
        Frame::RelayInbound(RelayInboundFrame {
            source_device: device,
            target_device: None,
        })
    }

    /// A node whose faults are collected.
    fn node_with_faults(clock: &Arc<ManualClock>) -> (Node, Told) {
        let (told, options) = faults();
        (node_with(clock, options), told)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn announced_pairings_stop_growing_at_the_bound_and_displace_the_oldest_one_over() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, faults) = node_with_faults(&clock);
        for n in 0..MAX_INBOUND_PAIRINGS - 1 {
            a.client.on_frame(&inbound(device_number(n)));
        }
        assert_eq!(a.client.paired().len(), MAX_INBOUND_PAIRINGS - 1);
        assert!(faults.lock().expect("lock").is_empty());
        // At the bound: the last one still fits, nothing is displaced.
        a.client
            .on_frame(&inbound(device_number(MAX_INBOUND_PAIRINGS - 1)));
        assert_eq!(a.client.paired().len(), MAX_INBOUND_PAIRINGS);
        assert!(faults.lock().expect("lock").is_empty());
        // One over: the table does not grow, the oldest is the one dropped, and the owner is told.
        let beyond = device_number(MAX_INBOUND_PAIRINGS);
        a.client.on_frame(&inbound(beyond));
        assert_eq!(a.client.paired().len(), MAX_INBOUND_PAIRINGS);
        assert!(a.client.is_paired(&beyond));
        assert!(!a.client.is_paired(&device_number(0)));
        assert!(a.client.is_paired(&device_number(1)));
        assert_eq!(faults.lock().expect("lock").len(), 1);
        // A device that is paired already is not a new pairing, at the bound or not.
        a.client.on_frame(&inbound(device_number(1)));
        assert_eq!(a.client.paired().len(), MAX_INBOUND_PAIRINGS);
        assert!(a.client.is_paired(&device_number(1)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_full_table_of_announced_pairings_never_keeps_this_side_from_initiating() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, _faults) = node_with_faults(&clock);
        for n in 0..MAX_INBOUND_PAIRINGS + 5 {
            a.client.on_frame(&inbound(device_number(n)));
        }
        a.wire.take();
        let target = device_number(MAX_INBOUND_PAIRINGS + 1_000);
        a.client.ensure_pairing(target).await.expect("pairs");
        assert!(a.client.is_paired(&target));
        let sent = a.wire.take();
        assert!(
            matches!(&sent[..], [Frame::RelayConnect(connect)] if connect.target_device == target)
        );
        // Announced pairings arriving after do not displace the one this side made.
        for n in 0..MAX_INBOUND_PAIRINGS + 5 {
            a.client
                .on_frame(&inbound(device_number(MAX_INBOUND_PAIRINGS + 2_000 + n)));
        }
        assert!(a.client.is_paired(&target));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn this_sides_own_pairings_are_counted_apart_and_refused_at_their_own_bound() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, _faults) = node_with_faults(&clock);
        // Announced pairings do not count against the own bound.
        for n in 0..MAX_INBOUND_PAIRINGS {
            a.client.on_frame(&inbound(device_number(n)));
        }
        for n in 0..MAX_OWN_PAIRINGS {
            a.client
                .ensure_pairing(device_number(100_000 + n))
                .await
                .expect("one of this side's own");
        }
        assert_eq!(
            a.client.paired().len(),
            MAX_INBOUND_PAIRINGS + MAX_OWN_PAIRINGS
        );
        // One over this side's own bound is its own doing: an error, and no relay-connect.
        a.wire.take();
        let beyond = device_number(500_000);
        assert!(a.client.ensure_pairing(beyond).await.is_err());
        assert!(!a.client.is_paired(&beyond));
        assert!(a.wire.take().is_empty());
        // A device announced already needs no relay-connect and no room.
        a.client
            .ensure_pairing(device_number(3))
            .await
            .expect("already paired");
        assert!(a.wire.take().is_empty());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_pairing_is_forgotten_and_the_order_of_the_rest_is_kept() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, _faults) = node_with_faults(&clock);
        for n in 0..4 {
            a.client.on_frame(&inbound(device_number(n)));
        }
        a.client
            .ensure_pairing(device_number(10))
            .await
            .expect("pairs");
        a.client.on_frame(&inbound(device_number(4)));
        a.client.forget(&device_number(1));
        assert_eq!(
            a.client.paired(),
            vec![
                device_number(0),
                device_number(2),
                device_number(3),
                device_number(10),
                device_number(4),
            ]
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_reply_to_a_device_that_is_not_paired_sends_no_relay_connect() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        let replying = {
            let client = a.client.clone();
            let to = b.id;
            tokio::spawn(async move { client.send_to(to, &have(1), SealPurpose::Reply).await })
        };
        settle().await;
        let sent = a.wire.take();
        assert!(sent
            .iter()
            .all(|frame| !matches!(frame, Frame::RelayConnect(_))));
        assert!(!a.client.is_paired(&b.id));
        replying.abort();
    }

    #[test]
    fn the_table_refuses_an_own_pairing_at_its_own_bound_whatever_the_caller_checked() {
        let mut table = Pairings::default();
        for n in 0..MAX_OWN_PAIRINGS {
            assert!(table.add_own(device_number(n)));
        }
        assert!(!table.add_own(device_number(MAX_OWN_PAIRINGS)));
        assert!(
            table.add_own(device_number(0)),
            "a device already paired is not a new pairing"
        );
        assert_eq!(table.own.len(), MAX_OWN_PAIRINGS);
        // Announced pairings neither count against it nor are displaced by it.
        assert_eq!(table.add_inbound(device_number(1_000_000)), None);
        assert_eq!(table.own.len(), MAX_OWN_PAIRINGS);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_flood_of_displacing_announcements_is_one_fault_source_and_leaves_real_sources_alone()
    {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (node, told) = node_with_faults(&clock);
        let client = &node.client;
        // A real source: one delivered fault and two held ones.
        let real = device_number(7_000_000);
        for _ in 0..3 {
            client.report("a real fault".to_owned(), Some(real));
        }
        assert_eq!(client.lock().reporter.tracked_sources(), 1);
        // Fill the announced table, then flood it with frames that each displace one.
        for n in 0..MAX_INBOUND_PAIRINGS {
            client.on_frame(&inbound(device_number(n)));
        }
        for n in 0..10_000 {
            client.on_frame(&inbound(device_number(MAX_INBOUND_PAIRINGS + n)));
        }
        // The flood is one more source, not ten thousand, and the real one is still held.
        assert_eq!(client.lock().reporter.tracked_sources(), 2);
        // Within the interval the flood reached the owner once.
        let displaced = |told: &[Report<RelayFault>]| {
            told.iter()
                .filter(|report| report.fault.peer.is_none())
                .count()
        };
        assert_eq!(displaced(&told.lock().expect("lock")), 1);
        // When the interval ends the real source's held faults are told with their count.
        clock
            .0
            .fetch_add(FAULT_REPORT_INTERVAL_MS, Ordering::SeqCst);
        client.deliver_due_faults();
        let reports: Vec<(Option<DeviceId>, u64)> = told
            .lock()
            .expect("lock")
            .iter()
            .map(|report| (report.fault.peer, report.suppressed))
            .collect();
        // Each report carries the last held fault and counts the others: two held for the real source, 9,999 for the flood.
        assert!(reports.contains(&(Some(real), 1)), "{reports:?}");
        assert!(reports.contains(&(None, 9_998)), "{reports:?}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_send_that_is_dropped_leaves_the_channel_fit_for_the_next() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        let send = |seq: u64| {
            let client = a.client.clone();
            let to = b.id;
            tokio::spawn(async move { client.send_to(to, &have(seq), SealPurpose::Request).await })
        };
        // One dropped while the channel is being made.
        let dropped = send(1);
        settle().await;
        dropped.abort();
        assert_eq!(exchange(&a, &b).await, []);
        // One dropped while the hub connection holds it up.
        a.wire.1.store(true, Ordering::SeqCst);
        let dropped = send(2);
        tokio::task::yield_now().await;
        dropped.abort();
        assert!(dropped.await.is_err());
        let sent = send(3);
        assert_eq!(frames(exchange(&a, &b).await), [have(2), have(3)]);
        sent.await.expect("task").expect("sent");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_frame_too_long_for_a_channel_is_refused_and_the_channel_goes_on() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, b) = (node(&clock), node(&clock));
        open_channel(&a, &b).await;
        let chunk = |length| {
            Frame::BulkData(BulkDataFrame {
                transfer_id: vec![3; 16],
                seq: 0,
                bytes: vec![1; length],
            })
        };
        let envelope =
            encode_frame(&chunk(MAX_CHANNEL_FRAME_BYTES)).len() - MAX_CHANNEL_FRAME_BYTES;
        let longest = chunk(MAX_CHANNEL_FRAME_BYTES - envelope);
        let beyond = chunk(MAX_CHANNEL_FRAME_BYTES - envelope + 1);
        let refused = a.client.send_to(b.id, &beyond, SealPurpose::Request).await;
        assert_eq!(
            refused,
            Err(RelaySendError::Channel(RelayError::TooLong {
                bytes: MAX_CHANNEL_FRAME_BYTES + 1
            }))
        );
        a.client
            .send_to(b.id, &longest, SealPurpose::Request)
            .await
            .expect("sent");
        let carried = delivered(&a);
        assert!(encode_frame(&carried[0]).len() <= crate::adapters::tcp_transport::MAX_FRAME_BYTES);
        let event = b.client.on_frame(&carried[0]);
        assert!(matches!(event, Some(RelayEvent::Frame { frame, .. }) if frame == longest));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_clock_that_steps_back_is_held_at_its_latest_reading_so_a_window_is_never_cut_short()
    {
        let clock = Arc::new(ManualClock(AtomicU64::new(10_000)));
        let a = node(&clock);
        let to = DeviceId([5; 32]);
        let ask = || {
            let client = a.client.clone();
            tokio::spawn(async move { client.send_to(to, &have(1), SealPurpose::Reply).await })
        };
        let first = ask();
        settle().await;
        assert_eq!(a.wire.take().len(), 1);
        // A whole window passes by the clock's own reading, which has not reached the one the peer was asked at.
        clock.0.store(HANDSHAKE_WINDOW_MS, Ordering::SeqCst);
        let second = ask();
        settle().await;
        assert!(a.wire.take().is_empty());
        clock
            .0
            .store(10_000 + HANDSHAKE_WINDOW_MS, Ordering::SeqCst);
        let third = ask();
        settle().await;
        assert_eq!(a.wire.take().len(), 1);
        for asking in [first, second, third] {
            asking.abort();
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_loss_of_a_channel_is_told_to_the_session_and_to_whoever_is_told_of_faults() {
        let clock = Arc::new(ManualClock(AtomicU64::new(0)));
        let (a, (b, told)) = (node(&clock), node_with_faults(&clock));
        open_channel(&a, &b).await;
        a.client.forget(&b.id);
        let events = exchange(&a, &b).await;
        assert!(matches!(&events[..], [RelayEvent::Lost { peer, .. }] if *peer == a.id));
        assert_eq!(told.lock().expect("lock")[0].fault.peer, Some(a.id));
    }
}
