//! Flow-controlled byte streams over a session (`conformance/spec/streaming.md`): any number at once, in both directions, each with credit of its own, so a slow reader holds back its own stream and nothing else.
//!
//! A manage-request opens a stream. The side that answers it serves the stream: it names the session with [`StreamHost::open`] and returns that id in its answer, and the side that asked attaches to it. Nothing is sent on a stream until the side that asked has acknowledged it, so stream frames cannot overtake the answer that names it.
//!
//! The session's dispatch loop hands frames to a [`StreamTable`], which only changes state. Each stream has a task that sends its acknowledgements, so a peer that does not read cannot hold up the frames of any other stream.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rand::Rng;
use tokio::sync::{watch, Mutex as AsyncMutex};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::streaming::{
    StreamAckFrame, StreamDataFrame, StreamEndFrame, StreamSession,
};
use wire_mesh_kernel::wire::Frame;

use wire_mesh_kernel::domain::mint::MAX_EXACT_INTEGER;
use wire_mesh_kernel::ports::CoreError;

/// The credit a stream gives its peer unless a caller chooses another: the most bytes held for a reader that has stopped reading.
pub const DEFAULT_STREAM_WINDOW: u64 = 256 * 1024;

/// The most bytes one frame carries. A longer write is split, so the streams and transfers sharing a connection take turns.
pub const MAX_STREAM_CHUNK: usize = 64 * 1024;

/// The longest channel name the specification allows, in bytes. Credit does not count the name.
pub const MAX_CHANNEL_LENGTH: usize = 64;

/// How long a served stream waits for the side that asked for it to attach. That side does so as soon as it has the answer, so one that has not by now gave up on the request.
const ATTACH_TIMEOUT: Duration = Duration::from_secs(30);

/// How long to spend telling a peer that a stream was given up.
const GIVE_UP_TIMEOUT: Duration = Duration::from_secs(30);

/// How a stream's owner says it finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamExit {
    Code(i64),
    Signal(i64),
}

/// What [`ByteStream::recv`] yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    Data {
        channel: String,
        bytes: Vec<u8>,
    },
    /// The peer sends nothing more on this channel.
    ChannelEnd {
        channel: String,
    },
    /// The stream finished, after everything its owner sent on it.
    End(StreamExit),
}

/// Why a stream can carry nothing more, or could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    /// The peer gave the stream up before it finished.
    Abandoned,
    /// The stream finished, so nothing more can be sent on it.
    Finished,
    /// The connection the stream belongs to ended, or the way to the peer was lost.
    Disconnected(String),
    /// The peer broke the specification's rules, and the stream was given up.
    Protocol(&'static str),
    /// The peer that asked for the stream never attached to it.
    Unattached,
    /// The stream could not be opened, or the call is not one this side may make.
    Refused(&'static str),
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamError::Abandoned => f.write_str("the peer gave the stream up"),
            StreamError::Finished => f.write_str("the stream has finished"),
            StreamError::Disconnected(why) => write!(f, "the stream was cut off: {why}"),
            StreamError::Protocol(why) => write!(f, "the peer broke the stream's rules: {why}"),
            StreamError::Unattached => f.write_str("nobody attached to the stream"),
            StreamError::Refused(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for StreamError {}

/// Where a stream's frames go.
#[async_trait::async_trait]
pub(crate) trait StreamRoute: Send + Sync {
    async fn send(&self, frame: Frame) -> Result<(), CoreError>;
}

/// The device a stream's frames are authenticated as coming from: `None` for the connection's own peer.
type Peer = Option<DeviceId>;

/// What a frame costs in credit.
fn cost(bytes: &[u8]) -> u64 {
    (bytes.len() as u64).max(1)
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every section leaves the state complete, so a panic elsewhere has not torn it.
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closing {
    Open,
    /// This side is done with the stream before its end, and the peer is still to be told.
    GivingUp,
    /// This side has sent, or is sending, its `stream-end`.
    Ended,
}

struct State {
    /// Whether the peer is known to hold the stream, so that frames may be sent on it.
    attached: bool,
    closing: Closing,
    /// How the stream finished, when the peer or the connection ended it or its peer broke a rule.
    outcome: Option<Result<StreamExit, StreamError>>,

    next_seq: u64,
    /// The sequence and the running cost of each frame sent and not yet acknowledged.
    unacked: VecDeque<(u64, u64)>,
    /// The cost of everything sent, of everything acknowledged, and of the most that may be sent.
    sent: u64,
    acked: u64,
    send_limit: u64,

    received_seq: u64,
    received: u64,
    /// The most the peer was told it may send.
    receive_limit: u64,
    buffered: VecDeque<StreamEvent>,
    buffered_cost: u64,
    /// The sequence and window of the last acknowledgement sent.
    last_ack: Option<(u64, u64)>,
}

enum Step {
    Acknowledge(Frame),
    GiveUp,
    Done,
    Wait,
}

struct Shared {
    session: StreamSession,
    route: Arc<dyn StreamRoute>,
    window: u64,
    served: bool,
    state: Mutex<State>,
    changed: watch::Sender<()>,
    /// Held from taking a sequence number until its frame is sent, so frames leave in sequence.
    sending: Arc<AsyncMutex<()>>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        locked(&self.state)
    }

    fn update<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        let result = change(&mut self.state());
        self.changed.send_replace(());
        result
    }

    /// Ends the stream as `outcome` unless it has ended already.
    fn finish(&self, outcome: Result<StreamExit, StreamError>) {
        self.update(|state| {
            state.outcome.get_or_insert(outcome);
        });
    }

    /// Gives the stream up because the peer broke a rule.
    fn violated(state: &mut State, why: &'static str) {
        state.closing = Closing::GivingUp;
        state.outcome = Some(Err(StreamError::Protocol(why)));
    }

    fn on_data(&self, frame: StreamDataFrame) {
        self.update(|state| {
            if state.closing != Closing::Open || state.outcome.is_some() {
                return;
            }
            let cost = cost(&frame.bytes);
            if frame.seq != state.received_seq + 1 {
                return Self::violated(state, "a frame is missing or out of order");
            }
            if frame.channel.len() > MAX_CHANNEL_LENGTH {
                return Self::violated(state, "the channel name is too long");
            }
            if state.receive_limit - state.received < cost {
                return Self::violated(state, "a frame exceeds the credit given");
            }
            state.received_seq = frame.seq;
            state.received += cost;
            state.buffered_cost += cost;
            state.buffered.push_back(if frame.bytes.is_empty() {
                StreamEvent::ChannelEnd {
                    channel: frame.channel,
                }
            } else {
                StreamEvent::Data {
                    channel: frame.channel,
                    bytes: frame.bytes,
                }
            });
        });
    }

    fn on_ack(&self, frame: StreamAckFrame) {
        self.update(|state| {
            if state.outcome.is_some() {
                return;
            }
            if frame.ack_seq >= state.next_seq {
                return Self::violated(state, "a frame never sent was acknowledged");
            }
            state.attached = true;
            while let Some((_, sent)) = state
                .unacked
                .front()
                .filter(|(seq, _)| *seq <= frame.ack_seq)
            {
                state.acked = *sent;
                state.unacked.pop_front();
            }
            // Credit is never taken back, and an acknowledgement older than one already seen gives none.
            let current = state
                .unacked
                .front()
                .map_or(state.next_seq, |(seq, _)| *seq)
                == frame.ack_seq + 1;
            if current {
                let limit = state.acked.saturating_add(frame.window);
                state.send_limit = state.send_limit.max(limit);
            }
        });
    }

    fn on_end(&self, frame: StreamEndFrame) {
        self.finish(match (frame.exit_code, frame.exit_signal) {
            // Only the owner can say how a stream finished.
            (Some(code), _) if !self.served => Ok(StreamExit::Code(code)),
            (None, Some(signal)) if !self.served => Ok(StreamExit::Signal(signal)),
            _ => Err(StreamError::Abandoned),
        });
    }

    fn next_step(&self) -> Step {
        let mut state = self.state();
        match state.closing {
            Closing::Ended => return Step::Done,
            Closing::GivingUp if state.attached => return Step::GiveUp,
            Closing::GivingUp => return Step::Wait,
            Closing::Open if state.outcome.is_some() => return Step::Done,
            Closing::Open => {}
        }
        if !state.attached {
            return Step::Wait;
        }
        let window = self.window - state.buffered_cost;
        let due = match state.last_ack {
            None => true,
            Some((seq, told)) => {
                seq != state.received_seq || window.saturating_sub(told) >= (self.window / 2).max(1)
            }
        };
        if !due {
            return Step::Wait;
        }
        state.last_ack = Some((state.received_seq, window));
        state.receive_limit = state.received + window;
        Step::Acknowledge(Frame::StreamAck(StreamAckFrame {
            session: self.session,
            ack_seq: state.received_seq,
            window,
        }))
    }

    /// Sends the stream's acknowledgements, and tells the peer when this side gives the stream up. Returns once the stream needs neither.
    async fn run(&self) {
        let deadline = tokio::time::sleep(ATTACH_TIMEOUT);
        tokio::pin!(deadline);
        loop {
            let mut changed = self.changed.subscribe();
            match self.next_step() {
                Step::Done => return,
                Step::GiveUp => {
                    let end = self.route.send(Frame::StreamEnd(StreamEndFrame {
                        session: self.session,
                        exit_code: None,
                        exit_signal: None,
                    }));
                    // A connection that cannot carry it has ended the stream for the peer too, and a relayed peer that has gone never answers the handshake this may start.
                    let _ = tokio::time::timeout(GIVE_UP_TIMEOUT, end).await;
                    return;
                }
                Step::Acknowledge(frame) => {
                    if let Err(error) = self.route.send(frame).await {
                        self.finish(Err(StreamError::Disconnected(error.to_string())));
                    }
                }
                Step::Wait => {
                    let attached = self.state().attached;
                    tokio::select! {
                        _ = changed.changed() => {}
                        () = &mut deadline, if !attached => {
                            self.finish(Err(StreamError::Unattached));
                            return;
                        }
                    }
                }
            }
        }
    }

    /// Waits until `ready` yields a value, or the stream has ended.
    async fn until<T>(
        &self,
        mut ready: impl FnMut(&mut State) -> Option<T>,
    ) -> Result<T, StreamError> {
        loop {
            let mut changed = self.changed.subscribe();
            {
                let mut state = self.state();
                match &state.outcome {
                    Some(Ok(_)) => return Err(StreamError::Finished),
                    Some(Err(error)) => return Err(error.clone()),
                    None => {}
                }
                if let Some(value) = ready(&mut state) {
                    return Ok(value);
                }
            }
            // The sender is in `self`, so this wait ends only with a change.
            let _ = changed.changed().await;
        }
    }
}

/// One end of a stream. Every method takes `&self`, so one task can send while another receives. Dropping it before the stream has ended gives the stream up, and the peer is told.
pub struct ByteStream {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for ByteStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ByteStream")
            .field("session", &self.shared.session)
            .field("served", &self.shared.served)
            .finish_non_exhaustive()
    }
}

impl ByteStream {
    /// The id that names the stream on its connection, which the side serving it returns in its answer.
    #[must_use]
    pub fn session(&self) -> StreamSession {
        self.shared.session
    }

    /// Sends `bytes` on `channel`, waiting for the peer to give credit for them. Returns once the last of them is handed to the connection, not once the peer has them. A call that is dropped may have sent a leading part.
    ///
    /// # Errors
    ///
    /// Why the stream ended, or [`StreamError::Refused`] for a channel name over [`MAX_CHANNEL_LENGTH`].
    pub async fn send(&self, channel: &str, bytes: &[u8]) -> Result<(), StreamError> {
        let mut rest = bytes;
        while !rest.is_empty() {
            let sent = self.send_frame(channel, rest).await?;
            rest = &rest[sent..];
        }
        Ok(())
    }

    /// Tells the peer that this side sends nothing more on `channel`.
    ///
    /// # Errors
    ///
    /// As [`ByteStream::send`].
    pub async fn end_channel(&self, channel: &str) -> Result<(), StreamError> {
        self.send_frame(channel, &[]).await.map(|_| ())
    }

    /// Sends one frame with as much of `bytes` as the credit and [`MAX_STREAM_CHUNK`] allow, and returns how much.
    async fn send_frame(&self, channel: &str, bytes: &[u8]) -> Result<usize, StreamError> {
        if channel.len() > MAX_CHANNEL_LENGTH {
            return Err(StreamError::Refused("the channel name is too long"));
        }
        let turn = Arc::clone(&self.shared.sending).lock_owned().await;
        let (seq, count) = self
            .shared
            .until(|state| {
                let credit = state.send_limit - state.sent;
                if credit == 0 {
                    return None;
                }
                let count = bytes
                    .len()
                    .min(MAX_STREAM_CHUNK)
                    .min(usize::try_from(credit).unwrap_or(usize::MAX));
                let seq = state.next_seq;
                state.next_seq += 1;
                state.sent += cost(&bytes[..count]);
                state.unacked.push_back((seq, state.sent));
                Some((seq, count))
            })
            .await?;
        let frame = Frame::StreamData(StreamDataFrame {
            session: self.shared.session,
            seq,
            channel: channel.to_owned(),
            bytes: bytes[..count].to_vec(),
        });
        self.dispatch(frame, turn).await?;
        Ok(count)
    }

    /// Sends a frame on a task of its own, so that a caller dropping the call cannot leave a sequence number taken and its frame unsent.
    async fn dispatch(
        &self,
        frame: Frame,
        turn: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<(), StreamError> {
        let shared = Arc::clone(&self.shared);
        let sent = tokio::spawn(async move {
            let _turn = turn;
            shared.route.send(frame).await.map_err(|error| {
                let error = StreamError::Disconnected(error.to_string());
                shared.finish(Err(error.clone()));
                error
            })
        });
        sent.await
            .map_err(|error| StreamError::Disconnected(error.to_string()))?
    }

    /// The next thing the peer sent, waiting for one. Reading is what gives the peer more credit. After the end it returns the end again. A call that is dropped loses nothing.
    ///
    /// # Errors
    ///
    /// Why the stream ended, when it did not finish, once everything received before that has been returned.
    pub async fn recv(&self) -> Result<StreamEvent, StreamError> {
        loop {
            let mut changed = self.shared.changed.subscribe();
            let event = {
                let mut state = self.shared.state();
                match state.buffered.pop_front() {
                    Some(event) => {
                        state.buffered_cost -= match &event {
                            StreamEvent::Data { bytes, .. } => cost(bytes),
                            StreamEvent::ChannelEnd { .. } | StreamEvent::End(_) => cost(&[]),
                        };
                        Some(event)
                    }
                    None => match &state.outcome {
                        Some(Ok(exit)) => return Ok(StreamEvent::End(*exit)),
                        Some(Err(error)) => return Err(error.clone()),
                        None => None,
                    },
                }
            };
            if let Some(event) = event {
                self.shared.changed.send_replace(());
                return Ok(event);
            }
            // The sender is in `self`, so this wait ends only with a change.
            let _ = changed.changed().await;
        }
    }

    /// Finishes a stream this side serves, once the peer has received everything sent on it.
    ///
    /// # Errors
    ///
    /// Why the stream ended before that, or [`StreamError::Refused`] on a stream this side asked for: only its owner knows how it finished, and dropping the stream gives it up.
    pub async fn end(self, exit: StreamExit) -> Result<(), StreamError> {
        if !self.shared.served {
            return Err(StreamError::Refused("only a stream's owner can finish it"));
        }
        let turn = Arc::clone(&self.shared.sending).lock_owned().await;
        self.shared
            .until(|state| {
                (state.attached && state.unacked.is_empty()).then(|| state.closing = Closing::Ended)
            })
            .await?;
        let (exit_code, exit_signal) = match exit {
            StreamExit::Code(code) => (Some(code), None),
            StreamExit::Signal(signal) => (None, Some(signal)),
        };
        let frame = Frame::StreamEnd(StreamEndFrame {
            session: self.shared.session,
            exit_code,
            exit_signal,
        });
        self.shared.changed.send_replace(());
        self.dispatch(frame, turn).await
    }
}

impl Drop for ByteStream {
    fn drop(&mut self) {
        self.shared.update(|state| {
            if state.closing == Closing::Open && state.outcome.is_none() {
                state.closing = Closing::GivingUp;
            }
        });
    }
}

#[derive(Default)]
struct Live {
    streams: HashMap<(Peer, StreamSession), Arc<Shared>>,
    /// Why no stream can be opened any more, once the connection has ended.
    ended: Option<String>,
}

/// The streams of one connection.
#[derive(Default)]
pub(crate) struct StreamTable {
    live: Mutex<Live>,
}

impl StreamTable {
    fn add(
        self: &Arc<Self>,
        peer: Peer,
        named: Option<StreamSession>,
        route: Arc<dyn StreamRoute>,
        window: u64,
    ) -> Result<ByteStream, StreamError> {
        if window == 0 {
            return Err(StreamError::Refused("a stream needs a window"));
        }
        let mut live = locked(&self.live);
        if let Some(why) = &live.ended {
            return Err(StreamError::Disconnected(why.clone()));
        }
        let session = match named {
            Some(session) if live.streams.contains_key(&(peer, session)) => {
                return Err(StreamError::Refused(
                    "the peer named a stream that is already open",
                ));
            }
            Some(session) => session,
            None => loop {
                // Both sides name streams on one connection, so an id is drawn from a range where two sides do not draw the same one.
                let drawn = StreamSession(rand::thread_rng().gen_range(1..=MAX_EXACT_INTEGER));
                if !live.streams.contains_key(&(peer, drawn)) {
                    break drawn;
                }
            },
        };
        let shared = Arc::new(Shared {
            session,
            route,
            window,
            served: named.is_none(),
            state: Mutex::new(State {
                attached: named.is_some(),
                closing: Closing::Open,
                outcome: None,
                next_seq: 1,
                unacked: VecDeque::new(),
                sent: 0,
                acked: 0,
                send_limit: 0,
                received_seq: 0,
                received: 0,
                receive_limit: 0,
                buffered: VecDeque::new(),
                buffered_cost: 0,
                last_ack: None,
            }),
            changed: watch::channel(()).0,
            sending: Arc::default(),
        });
        live.streams.insert((peer, session), Arc::clone(&shared));
        drop(live);
        let table = Arc::clone(self);
        let running = Arc::clone(&shared);
        tokio::spawn(async move {
            running.run().await;
            locked(&table.live).streams.remove(&(peer, session));
        });
        Ok(ByteStream { shared })
    }

    /// A stream this side serves to `peer`, under a new id.
    pub(crate) fn serve(
        self: &Arc<Self>,
        peer: Peer,
        route: Arc<dyn StreamRoute>,
        window: u64,
    ) -> Result<ByteStream, StreamError> {
        self.add(peer, None, route, window)
    }

    /// The stream `peer` named `session` in its answer.
    pub(crate) fn attach(
        self: &Arc<Self>,
        peer: Peer,
        session: StreamSession,
        route: Arc<dyn StreamRoute>,
        window: u64,
    ) -> Result<ByteStream, StreamError> {
        self.add(peer, Some(session), route, window)
    }

    /// Applies a stream frame from `peer`. Any other frame, and one for a stream not open with that peer, changes nothing: frames of a stream this side has given up may still be on their way. Never waits.
    pub(crate) fn on_frame(&self, peer: Peer, frame: Frame) {
        let find = |session| locked(&self.live).streams.get(&(peer, session)).cloned();
        match frame {
            Frame::StreamData(frame) => {
                if let Some(stream) = find(frame.session) {
                    stream.on_data(frame);
                }
            }
            Frame::StreamAck(frame) => {
                if let Some(stream) = find(frame.session) {
                    stream.on_ack(frame);
                }
            }
            Frame::StreamEnd(frame) => {
                if let Some(stream) = find(frame.session) {
                    stream.on_end(frame);
                }
            }
            _ => {}
        }
    }

    /// Ends the streams with one relayed peer, because its secure channel was forgotten: what it sealed under that channel no longer opens, so frames are missing.
    pub(crate) fn cut_off(&self, peer: DeviceId, why: &str) {
        let streams: Vec<_> = locked(&self.live)
            .streams
            .iter()
            .filter(|((with, _), _)| *with == Some(peer))
            .map(|(_, stream)| Arc::clone(stream))
            .collect();
        for stream in streams {
            stream.update(|state| {
                if state.closing == Closing::Open && state.outcome.is_none() {
                    // The peer may still be there, and is told on whatever channel comes next.
                    state.closing = Closing::GivingUp;
                    state.outcome = Some(Err(StreamError::Disconnected(why.to_owned())));
                }
            });
        }
    }

    /// Ends every stream, and refuses new ones, because the connection has ended.
    pub(crate) fn disconnect(&self, why: &str) {
        let streams: Vec<_> = {
            let mut live = locked(&self.live);
            live.ended.get_or_insert_with(|| why.to_owned());
            live.streams.drain().map(|(_, stream)| stream).collect()
        };
        for stream in streams {
            stream.finish(Err(StreamError::Disconnected(why.to_owned())));
        }
    }
}

/// Opens streams to the peer that sent one manage-request.
#[derive(Clone)]
pub struct StreamHost {
    table: Arc<StreamTable>,
    peer: Peer,
    route: Arc<dyn StreamRoute>,
}

impl std::fmt::Debug for StreamHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamHost")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl StreamHost {
    pub(crate) fn new(table: Arc<StreamTable>, peer: Peer, route: Arc<dyn StreamRoute>) -> Self {
        Self { table, peer, route }
    }

    /// Opens a stream for the peer whose request is being answered, giving it `window` bytes of credit. The answer must carry the stream's [`ByteStream::session`] as `session`: until the peer has it, sending on the stream waits.
    ///
    /// # Errors
    ///
    /// [`StreamError`] when the connection has ended or `window` is zero.
    pub fn open(&self, window: u64) -> Result<ByteStream, StreamError> {
        self.table.serve(self.peer, Arc::clone(&self.route), window)
    }
}

#[cfg(test)]
#[path = "stream_tests.rs"]
mod tests;
