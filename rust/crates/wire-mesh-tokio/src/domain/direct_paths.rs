//! Direct paths to the peers a session reaches through a relay (`conformance/spec/transport.md`): when to try for one, the exchange of `candidates` and `sync-punch` that arranges it, and moving a peer's traffic onto it and back.
//!
//! A path is a connection of its own, on which each end has proved its device, so frames go over it without the TLS of the channel through the relay. They count on in the same channel, which is what keeps them in order when traffic moves from one way to the other. The relay keeps the pairing, carries every channel's handshake, and carries the traffic again when the path ends.
//!
//! Finding a path tells the peer this node's addresses and sends packets to the addresses the peer names, so nothing here happens with a peer the application has not allowed ([`DirectOptions::may_connect`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rand::Rng;
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::secure_channel::PathDataFrame;
use wire_mesh_kernel::wire::transport::{CandidatesFrame, SyncPunchFrame, WireCandidate};
use wire_mesh_kernel::wire::Frame;

use crate::domain::relay_channels::{SealPurpose, HANDSHAKE_WINDOW_MS};
use crate::domain::relay_client::{HubLink, RelayClient};
use wire_mesh_kernel::ports::{Clock, Connection, CoreError, PathFinder, PunchTerms};

/// The most addresses taken from one peer. Each is sent packets, so this bounds what a peer can have this node send, and where.
pub const MAX_CANDIDATES: usize = 16;

/// How long an attempt waits for the peer's half of the exchange. A peer that does not know of direct paths drops this side's half without a word.
const ANSWER_WINDOW: Duration = Duration::from_secs(10);

/// How long an attempt may take in all. A peer that starts over has this side probe afresh, and this bounds how long it can keep that up.
const ATTEMPT_WINDOW: Duration = Duration::from_secs(30);

/// How long after a failed attempt this side starts another, doubled for each failure in a row up to [`LONGEST_RETRY`]. What makes an attempt fail is most often the routers, which stay as they are.
const FIRST_RETRY: Duration = Duration::from_secs(30);
const LONGEST_RETRY: Duration = Duration::from_secs(600);

/// How long after a path ended this side starts another attempt.
const RETRY_AFTER_LOSS: Duration = Duration::from_secs(1);

/// The least time between two attempts started because the peer asked, so a peer cannot keep this side opening sockets.
const ANSWER_INTERVAL: Duration = Duration::from_secs(1);

/// The most peers this side keeps the state of an attempt or a path for.
const MAX_PEERS: usize = 1024;

/// How long the first frame of a path is held for the frames sent before it, which are still on their way through the relay. What has not arrived by then is taken as lost.
const CATCH_UP: Duration = Duration::from_millis(HANDSHAKE_WINDOW_MS);

/// How many frames of all the direct paths may wait for the session before their connections are held up.
pub(crate) const INPUT_QUEUE: usize = 64;

/// A nonce is below this, so that every implementation can hold it exactly.
const NONCE_BOUND: u64 = 1 << 53;

/// Whether this node may have a direct path with a device. It is asked before this node's addresses are sent to the device and before the device's own are used.
pub type PeerPolicy = Arc<dyn Fn(&DeviceId) -> bool + Send + Sync>;

/// What a session needs to open direct paths.
#[derive(Clone)]
pub struct DirectOptions {
    /// Opens the paths.
    pub finder: Arc<dyn PathFinder>,
    /// Which peers may have one. Anyone who can reach the relay can ask, so this names the peers that may know where this node is.
    pub may_connect: PeerPolicy,
    /// The wall clock `deadline-unix-ms` is read from.
    pub clock: Arc<dyn Clock>,
}

/// What the direct paths hand the session.
pub(crate) enum DirectInput {
    /// Data from the far end of the path with a peer.
    Data(DeviceId, PathDataFrame),
    /// The path numbered so ended, after everything it delivered.
    Ended(DeviceId, u64),
}

/// The peer's half of the exchange.
#[derive(Debug, Clone)]
struct Offer {
    nonce: u64,
    candidates: Vec<WireCandidate>,
}

struct Attempt {
    id: u64,
    offer: watch::Sender<Option<Offer>>,
    task: AbortHandle,
}

struct Path {
    id: u64,
    reader: AbortHandle,
    /// Whether a frame has arrived over it, after which the peer sends none through the relay.
    delivered: bool,
}

#[derive(Default)]
struct Peer {
    /// The peer's latest `candidates`, until its `sync-punch` arrives.
    candidates: Vec<WireCandidate>,
    attempt: Option<Attempt>,
    path: Option<Path>,
    failures: u32,
    /// When this side may start an attempt of its own.
    retry_at: Option<Instant>,
    /// When this side last started an attempt because the peer asked.
    answered_at: Option<Instant>,
}

#[derive(Default)]
struct State {
    peers: HashMap<DeviceId, Peer>,
    next_id: u64,
    ended: bool,
}

impl State {
    fn take_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// The state kept for `peer`, or `None` when this side can keep no more.
    fn peer(&mut self, peer: DeviceId) -> Option<&mut Peer> {
        if self.ended || (self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&peer)) {
            return None;
        }
        Some(self.peers.entry(peer).or_default())
    }
}

/// The far end of a direct path, as the relay client sends to it.
struct PathLink(Box<dyn Connection>);

#[async_trait::async_trait]
impl HubLink for PathLink {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.0.send(frame).await
    }
}

/// Told that a peer's traffic now goes over a direct path (`true`) or through the relay again (`false`). It is called with the state locked, so that a path's two calls come in order, and must not call back.
pub(crate) type OnChange = Box<dyn Fn(DeviceId, bool) + Send + Sync>;

/// The direct paths of one session.
pub(crate) struct DirectPaths {
    options: DirectOptions,
    relay: Arc<RelayClient>,
    input: mpsc::Sender<DirectInput>,
    on_change: OnChange,
    state: Mutex<State>,
}

impl DirectPaths {
    pub(crate) fn new(
        options: DirectOptions,
        relay: Arc<RelayClient>,
        input: mpsc::Sender<DirectInput>,
        on_change: OnChange,
    ) -> Arc<Self> {
        Arc::new(DirectPaths {
            options,
            relay,
            input,
            on_change,
            state: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every section leaves the state whole, so a panic elsewhere has not torn it.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts an attempt with `peer`, which this side has just exchanged frames with, unless it has a path, an attempt is under way or the last one failed too recently.
    pub(crate) fn consider(self: &Arc<Self>, peer: DeviceId) {
        let mut state = self.lock();
        let known = state.peers.get(&peer);
        if known.is_some_and(|held| {
            held.path.is_some()
                || held.attempt.is_some()
                || held.retry_at.is_some_and(|at| Instant::now() < at)
        }) || !(self.options.may_connect)(&peer)
        {
            return;
        }
        self.start(&mut state, peer, None);
    }

    /// Takes a `candidates` or `sync-punch` that opened under `peer`'s channel.
    pub(crate) fn on_signal(self: &Arc<Self>, peer: DeviceId, frame: Frame) {
        if !(self.options.may_connect)(&peer) {
            return;
        }
        let mut state = self.lock();
        let Some(held) = state.peer(peer) else {
            return;
        };
        match frame {
            Frame::Candidates(CandidatesFrame { mut candidates }) => {
                candidates.truncate(MAX_CANDIDATES);
                held.candidates = candidates;
            }
            Frame::SyncPunch(SyncPunchFrame { nonce, .. }) => {
                let offer = Offer {
                    nonce,
                    candidates: std::mem::take(&mut held.candidates),
                };
                // Each attempt sends its half once, and the peer's half either joins the attempt under way or starts one. So one exchange never sets off another.
                if let Some(attempt) = &held.attempt {
                    attempt.offer.send_replace(Some(offer));
                    return;
                }
                let now = Instant::now();
                if held
                    .answered_at
                    .is_some_and(|at| now < at + ANSWER_INTERVAL)
                {
                    return;
                }
                held.answered_at = Some(now);
                // The peer starts an attempt only when it has no path, so one still held here has ended and nothing more can go over it.
                self.close(peer, held, None);
                self.start(&mut state, peer, Some(offer));
            }
            _ => {}
        }
    }

    fn start(self: &Arc<Self>, state: &mut State, peer: DeviceId, offer: Option<Offer>) {
        let id = state.take_id();
        let Some(held) = state.peer(peer) else {
            return;
        };
        let (offer, offered) = watch::channel(offer);
        let paths = Arc::clone(self);
        // The task ends by taking the lock this call holds, so it cannot end before it is recorded.
        let task = tokio::spawn(async move {
            let outcome = tokio::time::timeout(ATTEMPT_WINDOW, paths.attempt(peer, offered))
                .await
                .unwrap_or_else(|_| {
                    Err(CoreError::Transport("the attempt took too long".to_owned()))
                });
            paths.settle(peer, id, outcome);
        })
        .abort_handle();
        held.attempt = Some(Attempt { id, offer, task });
    }

    async fn attempt(
        &self,
        peer: DeviceId,
        mut offered: watch::Receiver<Option<Offer>>,
    ) -> Result<Box<dyn Connection>, CoreError> {
        let mut attempt = self.options.finder.begin().await?;
        let nonce = rand::thread_rng().gen_range(0..NONCE_BOUND);
        let deadline_unix_ms = self
            .options
            .clock
            .now_unix_ms()
            .saturating_add(ANSWER_WINDOW.as_millis() as u64);
        for half in [
            Frame::Candidates(CandidatesFrame {
                candidates: attempt.candidates(),
            }),
            Frame::SyncPunch(SyncPunchFrame {
                nonce,
                deadline_unix_ms,
            }),
        ] {
            // The peer has a channel with this side already, so this pairs nothing and chooses nobody.
            self.relay
                .send_to(peer, &half, SealPurpose::Reply)
                .await
                .map_err(|error| CoreError::Transport(error.to_string()))?;
        }
        let gone = |_| CoreError::Transport("the attempt was dropped".to_owned());
        let mut offer = tokio::time::timeout(ANSWER_WINDOW, offered.wait_for(Option::is_some))
            .await
            .map_err(|_| CoreError::Transport("the peer did not answer".to_owned()))?
            .map_err(gone)?
            .clone();
        loop {
            let Some(Offer {
                nonce: peer_nonce,
                candidates,
            }) = offer
            else {
                return Err(CoreError::Transport("the peer made no offer".to_owned()));
            };
            let opening = attempt.open(PunchTerms {
                local: self.relay.local_device(),
                peer,
                local_nonce: nonce,
                peer_nonce,
                peer_candidates: candidates,
            });
            tokio::select! {
                opened = opening => return opened,
                changed = offered.changed() => changed.map_err(gone)?,
            }
            // The peer started again, so what this side was trying it no longer answers.
            offer = offered.borrow_and_update().clone();
        }
    }

    fn settle(
        self: &Arc<Self>,
        peer: DeviceId,
        id: u64,
        outcome: Result<Box<dyn Connection>, CoreError>,
    ) {
        let mut state = self.lock();
        let path = state.take_id();
        let Some(held) = state.peers.get_mut(&peer) else {
            return;
        };
        if held.attempt.as_ref().map(|attempt| attempt.id) != Some(id) {
            return;
        }
        held.attempt = None;
        if outcome
            .and_then(|connection| self.install(peer, held, path, connection))
            .is_err()
        {
            let wait = FIRST_RETRY.saturating_mul(1 << held.failures.min(8));
            held.failures = held.failures.saturating_add(1);
            held.retry_at = Some(Instant::now() + wait.min(LONGEST_RETRY));
        }
    }

    /// Moves `peer`'s traffic onto `connection`, as the path numbered `path`.
    fn install(
        self: &Arc<Self>,
        peer: DeviceId,
        held: &mut Peer,
        path: u64,
        mut connection: Box<dyn Connection>,
    ) -> Result<(), CoreError> {
        if connection.peer_device_id() != Some(peer) {
            return Err(CoreError::Crypto(
                "the far end of the path did not prove that it is the peer".to_owned(),
            ));
        }
        let mut frames = connection.receive()?;
        self.relay.set_path(peer, Arc::new(PathLink(connection)));
        let paths = Arc::clone(self);
        let reader = tokio::spawn(async move {
            let mut first = true;
            while let Some(frame) = std::future::poll_fn(|cx| frames.as_mut().poll_next(cx)).await {
                let Frame::PathData(data) = frame else {
                    continue;
                };
                if std::mem::take(&mut first) {
                    // The channel refuses a frame that arrives after a later one, so this one waits for those sent before it. An elapsed wait means that some were lost.
                    let arrived = paths.relay.caught_up(peer, data.channel, data.counter);
                    let _ = tokio::time::timeout(CATCH_UP, arrived).await;
                }
                if paths
                    .input
                    .send(DirectInput::Data(peer, data))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            // It fails only when the session has ended, which ends every path.
            let _ = paths.input.send(DirectInput::Ended(peer, path)).await;
        })
        .abort_handle();
        held.failures = 0;
        held.path = Some(Path {
            id: path,
            reader,
            delivered: false,
        });
        (self.on_change)(peer, true);
        Ok(())
    }

    /// Takes `connection` as a path to `peer` that this side did not arrange.
    #[cfg(test)]
    pub(crate) fn adopt(self: &Arc<Self>, peer: DeviceId, connection: Box<dyn Connection>) {
        let mut state = self.lock();
        let path = state.take_id();
        let held = state.peer(peer).expect("room for a peer");
        self.install(peer, held, path, connection)
            .expect("a connection not yet received from");
    }

    /// Notes that a frame from `peer` arrived over its path and was taken.
    pub(crate) fn on_delivered(&self, peer: DeviceId) {
        if let Some(path) = self
            .lock()
            .peers
            .get_mut(&peer)
            .and_then(|held| held.path.as_mut())
        {
            path.delivered = true;
        }
    }

    /// Notes that a frame from `peer` arrived through the relay and opened. If its path had delivered before, the peer has found the path lost, and an answer sent over it would be lost too. The channel refuses a frame that was only slow, so this one was sent after those the path delivered.
    pub(crate) fn on_relayed(&self, peer: DeviceId) {
        if let Some(held) = self.lock().peers.get_mut(&peer) {
            if held.path.as_ref().is_some_and(|path| path.delivered) {
                self.close(peer, held, None);
            }
        }
    }

    /// Moves `peer`'s traffic back to the relay because the path numbered `path` ended. A later path is left alone.
    pub(crate) fn on_ended(&self, peer: DeviceId, path: u64) {
        if let Some(held) = self.lock().peers.get_mut(&peer) {
            self.close(peer, held, Some(path));
        }
    }

    /// Drops the path and any attempt with `peer`, whose channel was forgotten.
    pub(crate) fn forget(&self, peer: DeviceId) {
        if let Some(held) = self.lock().peers.get_mut(&peer) {
            if let Some(attempt) = held.attempt.take() {
                attempt.task.abort();
            }
            self.close(peer, held, None);
        }
    }

    /// Closes the path held for `peer`, if there is one and `only` names it or names none.
    fn close(&self, peer: DeviceId, held: &mut Peer, only: Option<u64>) {
        let Some(path) = held
            .path
            .take_if(|path| only.is_none_or(|only| only == path.id))
        else {
            return;
        };
        path.reader.abort();
        held.retry_at = Some(Instant::now() + RETRY_AFTER_LOSS);
        self.relay.clear_path(&peer);
        (self.on_change)(peer, false);
    }

    /// Ends every path and attempt, for good.
    pub(crate) fn shut_down(&self) {
        let mut state = self.lock();
        state.ended = true;
        for (peer, held) in state.peers.drain() {
            if let Some(attempt) = held.attempt {
                attempt.task.abort();
            }
            if let Some(path) = held.path {
                path.reader.abort();
            }
            self.relay.clear_path(&peer);
        }
    }
}
