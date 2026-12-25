//! The channels a session holds with the devices it reaches through a relay (`conformance/spec/secure-channel.md`), and the rules by which they start, take over from one another and end.
//!
//! A channel is one TLS connection between two devices, whose records the relay carries as `channel-tls` frames. The TLS itself is behind [`ChannelSecurity`], and this module neither sends nor waits: what it would send it leaves in [`Channels::take_messages`], in the order it must go out.
//!
//! The device with the lower device-id is always the TLS client, so two devices that start at once start one channel and not two. The other one asks for a channel with a `channel-invite`. A new channel never replaces the current one until its handshake has proved the peer.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::watch;
use wire_mesh_kernel::ports::CoreError;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::secure_channel::{
    channel_version, ChannelId, ChannelInviteFrame, ChannelRefusalFrame, ChannelTlsFrame,
    PathDataFrame, CHANNEL_VERSION,
};
use wire_mesh_kernel::wire::{decode_frame, encode_frame, Frame};

/// How long a peer may take to answer before it is asked again, and the window every other rule here is measured in: a replaced channel still opens frames that were in flight for this long, and an entry younger than this is never reused.
pub const HANDSHAKE_WINDOW_MS: u64 = 3_000;

/// The most handshake messages this side computes or repeats in one window because one peer asked for them. An honest peer asks once, and again when it restarts or a message is lost.
pub const MAX_ANSWERS_PER_WINDOW: u32 = 4;

/// The most peers this side waits for a first channel with at once. A local resource budget: peers cannot reach it, only what the local application sends to. Past it the one asked longest ago is given up and whoever waits for it is told.
pub const MAX_PENDING_HANDSHAKES: usize = 256;

/// The most entries held for peers this side never sent anything to. A memory and CPU budget for peers this side did not choose; no safety property depends on its value, since peers this side chose are outside it.
pub const MAX_UNSOLICITED_PEERS: usize = 64;

/// The room a transport's longest frame has for what a channel, a `relay-data` and a direct path put around the longest frame sealed: TLS adds 22 bytes to each 16 KiB, and the envelopes less than a kilobyte.
pub(crate) const CHANNEL_OVERHEAD_BYTES: usize = 64 * 1024;

/// The longest encoded frame a channel or a direct path carries.
pub const MAX_CHANNEL_FRAME_BYTES: usize = 16 * 1024 * 1024 - CHANNEL_OVERHEAD_BYTES;

/// What a sealed frame is for: a request is this side choosing to talk to the peer, a reply answers a frame that peer sent and does not make the peer chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealPurpose {
    /// This side chose to talk to the peer, which makes the peer chosen for good. A consumer must not seal a request in reaction to a frame from a peer it did not choose.
    Request,
    /// An answer to a frame the peer sent.
    Reply,
}

/// Why nothing was sealed for a peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayError {
    /// A reply to a peer this side never chose, and no entry can be given it.
    NoChannel,
    /// What the call was waiting on was dropped: a reset, a lost pairing or a bound.
    Abandoned(String),
    /// The handshake could not be started or sent, or the far end is not the peer, or does not offer the key exchange a channel needs.
    Handshake(CoreError),
    /// The peer speaks another version of the channel, which this side does not.
    UnsupportedVersion {
        /// The version the peer speaks.
        theirs: u64,
    },
    /// The encoded frame is longer than [`MAX_CHANNEL_FRAME_BYTES`].
    TooLong {
        /// Its length.
        bytes: usize,
    },
    /// The channel refused the frame.
    Seal(CoreError),
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayError::NoChannel => f.write_str("there is no channel with this peer"),
            RelayError::Abandoned(why) => f.write_str(why),
            RelayError::Handshake(error) => write!(f, "the handshake failed: {error}"),
            RelayError::UnsupportedVersion { theirs } => write!(
                f,
                "the peer speaks version {theirs} of the channel between devices, and this side only version {CHANNEL_VERSION}"
            ),
            RelayError::TooLong { bytes } => write!(
                f,
                "a frame of {bytes} bytes is longer than a channel carries ({MAX_CHANNEL_FRAME_BYTES})"
            ),
            RelayError::Seal(error) => write!(f, "the channel could not seal the frame: {error}"),
        }
    }
}

impl std::error::Error for RelayError {}

/// What TLS records are, as far as the envelope around them needs to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    /// The client's first message, which opens a channel.
    Opening,
    /// The server's answer to it.
    Answer,
    /// Anything later.
    Later,
}

/// One end of one TLS connection, fed and drained by hand.
pub trait ChannelSession: Send {
    /// Whether the handshake is complete, and so the far end has proved that it is the peer.
    fn is_established(&self) -> bool;

    /// Takes the records of one message from the far end and returns the plaintext they carried.
    ///
    /// # Errors
    ///
    /// A [`CoreError`] when TLS refuses the records or the far end closed the connection. The connection carries nothing more, except an alert that [`outgoing`](ChannelSession::outgoing) may still return.
    fn receive(&mut self, records: &[u8]) -> Result<Vec<u8>, CoreError>;

    /// Seals `plaintext`, for [`outgoing`](ChannelSession::outgoing) to return.
    ///
    /// # Errors
    ///
    /// A [`CoreError`] when the connection takes nothing more.
    fn seal(&mut self, plaintext: &[u8]) -> Result<(), CoreError>;

    /// Tells the far end that this one sends and takes nothing more.
    fn close(&mut self);

    /// The records to send now, which may be none.
    fn outgoing(&mut self) -> Vec<u8>;
}

/// Makes the TLS connections of this device's channels. Both ends must prove their device, and a connection must refuse a far end that is not the peer it was made for.
pub trait ChannelSecurity: Send + Sync {
    /// The device this side proves it is.
    fn local_device(&self) -> DeviceId;

    /// The client's end of a connection with `peer`.
    ///
    /// # Errors
    ///
    /// A [`CoreError`] when TLS could not be set up.
    fn start(&self, peer: DeviceId) -> Result<Box<dyn ChannelSession>, CoreError>;

    /// The server's end of a connection with `peer`.
    ///
    /// # Errors
    ///
    /// A [`CoreError`] when TLS could not be set up.
    fn answer(&self, peer: DeviceId) -> Result<Box<dyn ChannelSession>, CoreError>;

    /// What `records` are.
    fn kind(&self, records: &[u8]) -> RecordKind;
}

/// Whether a frame may be acted on when it arrives sealed. Everything else belongs to the connection itself (its handshake, its relay pairings, the channels) or to rooms, whose frames a hub reads.
#[must_use]
pub fn is_sealable(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::ManageRequest(_)
            | Frame::ManageResponse(_)
            | Frame::DataHave(_)
            | Frame::DataRequest(_)
            | Frame::DataEntries(_)
            | Frame::BulkData(_)
            | Frame::BulkAck(_)
            | Frame::BulkEnd(_)
            | Frame::StreamData(_)
            | Frame::StreamAck(_)
            | Frame::StreamEnd(_)
            | Frame::Candidates(_)
            | Frame::SyncPunch(_)
    )
}

/// A payload to send to `peer` through the relay.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Message {
    pub(crate) peer: DeviceId,
    /// The channel that cannot go on without it, if any.
    pub(crate) channel: Option<ChannelId>,
    pub(crate) payload: Vec<u8>,
}

/// What became of a frame to seal, where `P` is a direct path.
pub(crate) enum Sealed<P> {
    /// It goes through the relay.
    Relay(Message),
    /// It goes over the direct path.
    Path(P, PathDataFrame),
    /// There is no channel yet: try again when this changes, unless it then names a failure.
    Wait(watch::Receiver<Signal>),
}

/// What a payload from a peer yielded.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Received {
    Nothing,
    Frame(Frame),
    /// A handshake failed. A channel already held goes on.
    Refused(RelayError),
    /// The channel with the peer ended, and what was on its way over it may be lost.
    Lost(CoreError),
}

/// How the wait for a channel is going.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Signal {
    generation: u64,
    pub(crate) failure: Option<RelayError>,
}

struct Channel {
    id: ChannelId,
    session: Box<dyn ChannelSession>,
    next_send: u64,
    next_expected: u64,
    /// Set when TLS ended while a direct path carried the peer's frames, which it goes on doing. Nothing more goes through the relay on this channel.
    broken: bool,
}

impl Channel {
    fn new(id: ChannelId, session: Box<dyn ChannelSession>) -> Self {
        Channel {
            id,
            session,
            next_send: 0,
            next_expected: 0,
            broken: false,
        }
    }

    fn take_counter(&mut self) -> u64 {
        let counter = self.next_send;
        self.next_send += 1;
        counter
    }

    /// Acts on a frame that arrived with `counter`, unless a later one arrived before it. The relay and a direct path are each in order and nothing holds them to one order between them.
    fn accept(&mut self, counter: u64, frame: &[u8]) -> Option<Frame> {
        if counter < self.next_expected {
            return None;
        }
        self.next_expected = counter.saturating_add(1);
        decode_frame(frame).ok().filter(is_sealable)
    }

    fn accept_sealed(&mut self, plaintext: &[u8]) -> Option<Frame> {
        let (counter, frame) = plaintext.split_first_chunk()?;
        self.accept(u64::from_be_bytes(*counter), frame)
    }
}

fn tls_message(peer: DeviceId, channel: ChannelId, records: Vec<u8>) -> Message {
    let frame = Frame::ChannelTls(ChannelTlsFrame {
        version: CHANNEL_VERSION,
        channel,
        records,
    });
    Message {
        peer,
        channel: Some(channel),
        payload: encode_frame(&frame),
    }
}

/// A channel whose handshake is under way.
struct Opening {
    channel: Channel,
    /// This side's first message, to repeat should it or its answer be lost.
    flight: Vec<u8>,
    sent_at: u64,
}

#[derive(Default)]
struct Answers {
    since: u64,
    given: u32,
}

impl Answers {
    fn allow(&mut self, now: u64) -> bool {
        if now >= self.since.saturating_add(HANDSHAKE_WINDOW_MS) {
            *self = Answers {
                since: now,
                given: 0,
            };
        }
        self.given = self.given.saturating_add(1);
        self.given <= MAX_ANSWERS_PER_WINDOW
    }
}

/// Everything held for one peer.
struct PeerChannels {
    /// The order the entry was made in, so ties between equally old entries break as insertion order does.
    seq: u64,
    chosen: bool,
    last_used: u64,
    /// What is sent goes on this one and no other.
    current: Option<Channel>,
    /// The channel the current one replaced, and until when it still opens frames that were in flight.
    replaced: Option<(Channel, u64)>,
    opening: Option<Opening>,
    /// When this side last asked for the channel it waits for.
    asked: Option<u64>,
    answers: Answers,
    /// When this side last told the peer that it does not speak the peer's version.
    refused_at: Option<u64>,
    waiters: watch::Sender<Signal>,
}

impl PeerChannels {
    fn new(seq: u64, now: u64) -> Self {
        PeerChannels {
            seq,
            chosen: false,
            last_used: now,
            current: None,
            replaced: None,
            opening: None,
            asked: None,
            answers: Answers {
                since: now,
                given: 0,
            },
            refused_at: None,
            waiters: watch::Sender::default(),
        }
    }

    fn settle(&mut self, failure: Option<RelayError>) {
        self.asked = None;
        self.waiters.send_modify(|signal| {
            signal.generation += 1;
            signal.failure = failure;
        });
    }

    /// Tells whoever waits for a channel that none is coming.
    fn give_up(&mut self, error: RelayError) {
        self.opening = None;
        self.settle(Some(error));
    }

    /// Makes the opened channel the current one.
    fn promote(&mut self, opened: Channel, now: u64) {
        self.replaced = self
            .current
            .replace(opened)
            .map(|old| (old, now.saturating_add(HANDSHAKE_WINDOW_MS)));
        self.settle(None);
    }

    fn drop_replaced(&mut self, now: u64) {
        self.replaced.take_if(|(_, until)| now >= *until);
    }

    fn channel(&mut self, id: ChannelId) -> Option<&mut Channel> {
        self.current
            .iter_mut()
            .chain(self.replaced.iter_mut().map(|(channel, _)| channel))
            .find(|channel| channel.id == id)
    }

    /// Whether `id` is a channel with the peer, or one that is being opened.
    fn holds(&self, id: ChannelId) -> bool {
        self.current
            .iter()
            .chain(self.replaced.iter().map(|(channel, _)| channel))
            .chain(self.opening.iter().map(|opening| &opening.channel))
            .any(|channel| channel.id == id)
    }

    fn asked_lately(&self, now: u64) -> bool {
        self.asked
            .is_some_and(|at| now < at.saturating_add(HANDSHAKE_WINDOW_MS))
    }
}

/// The channels of one session. Every method is given the time in milliseconds from any origin, which must not step back.
pub(crate) struct Channels {
    security: Arc<dyn ChannelSecurity>,
    peers: HashMap<DeviceId, PeerChannels>,
    next_seq: u64,
    messages: Vec<Message>,
}

impl Channels {
    pub(crate) fn new(security: Arc<dyn ChannelSecurity>) -> Self {
        Channels {
            security,
            peers: HashMap::new(),
            next_seq: 0,
            messages: Vec::new(),
        }
    }

    /// The device these channels speak for.
    pub(crate) fn local_device(&self) -> DeviceId {
        self.security.local_device()
    }

    /// What is to be sent through the relay since the last call, in order.
    pub(crate) fn take_messages(&mut self) -> Vec<Message> {
        std::mem::take(&mut self.messages)
    }

    /// Whether this side starts the channels with `peer`.
    fn starts(&self, peer: &DeviceId) -> bool {
        self.local_device().0 < peer.0
    }

    /// The entry of `peer`, made if there is room for one that this side did not choose.
    fn entry(&mut self, peer: DeviceId, chosen: bool, now: u64) -> Option<&mut PeerChannels> {
        if !self.peers.contains_key(&peer) {
            if !chosen {
                self.reserve_unsolicited_slot(now)?;
            }
            self.peers
                .insert(peer, PeerChannels::new(self.next_seq, now));
            self.next_seq += 1;
        }
        let entry = self.peers.get_mut(&peer)?;
        entry.chosen |= chosen;
        entry.last_used = now;
        entry.drop_replaced(now);
        Some(entry)
    }

    /// Makes room for a peer this side never sent anything to. An entry is reused only once it is older than the window, so a peer cannot outrun [`MAX_ANSWERS_PER_WINDOW`] by having its entry replaced.
    fn reserve_unsolicited_slot(&mut self, now: u64) -> Option<()> {
        let unsolicited = || self.peers.iter().filter(|(_, entry)| !entry.chosen);
        if unsolicited().count() < MAX_UNSOLICITED_PEERS {
            return Some(());
        }
        let (oldest, _) = unsolicited()
            .filter(|(_, entry)| now.saturating_sub(entry.last_used) >= HANDSHAKE_WINDOW_MS)
            .min_by_key(|(_, entry)| (entry.last_used, entry.seq))?;
        let oldest = *oldest;
        if let Some(mut entry) = self.peers.remove(&oldest) {
            entry.give_up(RelayError::Abandoned(
                "the entry was dropped to make room for others".to_owned(),
            ));
        }
        Some(())
    }

    /// Gives up the longest waits for a first channel beyond [`MAX_PENDING_HANDSHAKES`].
    fn enforce_pending_bound(&mut self, keep: DeviceId) {
        let mut pending: Vec<(u64, u64, DeviceId)> = self
            .peers
            .iter()
            .filter(|(_, entry)| entry.current.is_none())
            .filter_map(|(peer, entry)| Some((entry.asked?, entry.seq, *peer)))
            .collect();
        let excess = pending.len().saturating_sub(MAX_PENDING_HANDSHAKES);
        pending.retain(|(_, _, peer)| *peer != keep);
        pending.sort_unstable_by_key(|(asked, seq, _)| (*asked, *seq));
        for (_, _, peer) in pending.into_iter().take(excess) {
            if let Some(entry) = self.peers.get_mut(&peer) {
                entry.give_up(RelayError::Abandoned(
                    "the handshake was dropped to make room for others".to_owned(),
                ));
            }
        }
    }

    /// Seals an encoded frame for `peer`, or asks the peer for a channel when there is none. `path` is the direct path that carries the peer's frames, if there is one.
    ///
    /// # Errors
    ///
    /// A [`RelayError`] when no channel can be had or the channel refuses the frame.
    pub(crate) fn seal<P>(
        &mut self,
        now: u64,
        peer: DeviceId,
        purpose: SealPurpose,
        frame: &[u8],
        path: Option<P>,
    ) -> Result<Sealed<P>, RelayError> {
        let entry = self
            .entry(peer, purpose == SealPurpose::Request, now)
            .ok_or(RelayError::NoChannel)?;
        if path.is_none() {
            entry.current.take_if(|channel| channel.broken);
        }
        if let Some(channel) = entry.current.as_mut() {
            let counter = channel.take_counter();
            if let Some(path) = path {
                let data = PathDataFrame {
                    channel: channel.id,
                    counter,
                    frame: frame.to_vec(),
                };
                return Ok(Sealed::Path(path, data));
            }
            let plaintext = [counter.to_be_bytes().as_slice(), frame].concat();
            channel.session.seal(&plaintext).map_err(RelayError::Seal)?;
            let records = channel.session.outgoing();
            return Ok(Sealed::Relay(tls_message(peer, channel.id, records)));
        }
        let waiting = entry.waiters.subscribe();
        self.ask(now, peer)?;
        self.enforce_pending_bound(peer);
        Ok(Sealed::Wait(waiting))
    }

    /// Asks `peer` for a channel, unless this side did so lately or the peer is already opening one.
    fn ask(&mut self, now: u64, peer: DeviceId) -> Result<(), RelayError> {
        let starts = self.starts(&peer);
        let Some(entry) = self.peers.get_mut(&peer) else {
            return Ok(());
        };
        if entry.asked_lately(now) {
            return Ok(());
        }
        if starts {
            return self.start_or_repeat(now, peer);
        }
        let opening_lately = entry
            .opening
            .as_ref()
            .is_some_and(|opening| now < opening.sent_at.saturating_add(HANDSHAKE_WINDOW_MS));
        if !opening_lately {
            entry.asked = Some(now);
            self.messages.push(Message {
                peer,
                channel: None,
                payload: encode_frame(&Frame::ChannelInvite(ChannelInviteFrame {
                    version: CHANNEL_VERSION,
                })),
            });
        }
        Ok(())
    }

    /// Sends `peer` the first message of a new channel, or once more that of the channel this side is still opening: a relay may take longer than a window to carry the answer, and a new channel each time would then never be answered.
    fn start_or_repeat(&mut self, now: u64, peer: DeviceId) -> Result<(), RelayError> {
        let Some(entry) = self.peers.get_mut(&peer) else {
            return Ok(());
        };
        let opening = match &mut entry.opening {
            Some(opening) => opening,
            empty => {
                let mut session = self.security.start(peer).map_err(RelayError::Handshake)?;
                let flight = session.outgoing();
                empty.insert(Opening {
                    channel: Channel::new(ChannelId(rand::random()), session),
                    flight,
                    sent_at: now,
                })
            }
        };
        opening.sent_at = now;
        entry.asked = Some(now);
        self.messages.push(tls_message(
            peer,
            opening.channel.id,
            opening.flight.clone(),
        ));
        Ok(())
    }

    /// Takes a payload that the relay says came from `peer`. `direct` says that a direct path carries the peer's frames. What the relay says only picks the channel to try: a frame is returned only when the TLS of a channel with `peer` opened it.
    pub(crate) fn receive(
        &mut self,
        now: u64,
        peer: DeviceId,
        payload: &[u8],
        direct: bool,
    ) -> Received {
        let Some(version) = channel_version(payload) else {
            return Received::Nothing;
        };
        let frame = decode_frame(payload);
        if version != CHANNEL_VERSION {
            let refusal = matches!(frame, Ok(Frame::ChannelRefusal(_)));
            return self.refuse_version(now, peer, version, !refusal);
        }
        match frame {
            Ok(Frame::ChannelInvite(_)) => self.invited(now, peer),
            Ok(Frame::ChannelTls(tls)) => self.receive_tls(now, peer, &tls, direct),
            _ => Received::Nothing,
        }
    }

    /// Fails the wait for a channel with a peer of another version, and tells the peer if `answer`.
    fn refuse_version(&mut self, now: u64, peer: DeviceId, theirs: u64, answer: bool) -> Received {
        let Some(entry) = self.entry(peer, false, now) else {
            return Received::Nothing;
        };
        let error = RelayError::UnsupportedVersion { theirs };
        if entry.current.is_none() {
            entry.give_up(error.clone());
        }
        let told_lately = entry
            .refused_at
            .is_some_and(|at| now < at.saturating_add(HANDSHAKE_WINDOW_MS));
        if answer && !told_lately {
            entry.refused_at = Some(now);
            self.messages.push(Message {
                peer,
                channel: None,
                payload: encode_frame(&Frame::ChannelRefusal(ChannelRefusalFrame {
                    version: CHANNEL_VERSION,
                })),
            });
        }
        Received::Refused(error)
    }

    /// Starts a channel because `peer` asked. It has none, even if this side has: it may have restarted.
    fn invited(&mut self, now: u64, peer: DeviceId) -> Received {
        if !self.starts(&peer) {
            return Received::Nothing;
        }
        let Some(entry) = self.entry(peer, false, now) else {
            return Received::Nothing;
        };
        let opening_lately = entry
            .opening
            .as_ref()
            .is_some_and(|opening| now < opening.sent_at.saturating_add(HANDSHAKE_WINDOW_MS));
        if opening_lately || !entry.answers.allow(now) {
            return Received::Nothing;
        }
        match self.start_or_repeat(now, peer) {
            Ok(()) => Received::Nothing,
            Err(error) => Received::Refused(error),
        }
    }

    fn receive_tls(
        &mut self,
        now: u64,
        peer: DeviceId,
        tls: &ChannelTlsFrame,
        direct: bool,
    ) -> Received {
        let kind = self.security.kind(&tls.records);
        let held = self
            .peers
            .get_mut(&peer)
            .filter(|entry| entry.holds(tls.channel));
        let Some(entry) = held else {
            if kind == RecordKind::Opening && !self.starts(&peer) {
                return self.answer(now, peer, tls);
            }
            return Received::Nothing;
        };
        entry.last_used = now;
        entry.drop_replaced(now);
        if let Some(opening) = entry
            .opening
            .take_if(|opening| opening.channel.id == tls.channel)
        {
            return self.receive_opening(now, peer, opening, kind, &tls.records);
        }
        // An established channel sends neither, so this is a copy of a message that arrived before.
        if kind != RecordKind::Later {
            return Received::Nothing;
        }
        let Some(channel) = entry.channel(tls.channel).filter(|channel| !channel.broken) else {
            return Received::Nothing;
        };
        let opened = channel.session.receive(&tls.records);
        let records = channel.session.outgoing();
        if !records.is_empty() {
            self.messages.push(tls_message(peer, tls.channel, records));
        }
        let error = match opened {
            Ok(plaintext) => {
                return channel
                    .accept_sealed(&plaintext)
                    .map_or(Received::Nothing, Received::Frame)
            }
            Err(error) => error,
        };
        if direct {
            channel.broken = true;
            return Received::Nothing;
        }
        if entry
            .replaced
            .take_if(|(old, _)| old.id == tls.channel)
            .is_some()
        {
            return Received::Nothing;
        }
        entry.current = None;
        entry.asked = None;
        Received::Lost(error)
    }

    /// Takes a message for a channel this side is opening.
    fn receive_opening(
        &mut self,
        now: u64,
        peer: DeviceId,
        mut opening: Opening,
        kind: RecordKind,
        records: &[u8],
    ) -> Received {
        let starts = self.starts(&peer);
        let Some(entry) = self.peers.get_mut(&peer) else {
            return Received::Nothing;
        };
        if kind == RecordKind::Opening {
            // The peer repeats its message because the answer has not reached it. To the side that started, it is its own, sent back by the relay.
            if !starts && entry.answers.allow(now) {
                let flight = opening.flight.clone();
                self.messages
                    .push(tls_message(peer, opening.channel.id, flight));
            }
            entry.opening = Some(opening);
            return Received::Nothing;
        }
        let taken = opening.channel.session.receive(records);
        let answer = opening.channel.session.outgoing();
        if !answer.is_empty() {
            self.messages
                .push(tls_message(peer, opening.channel.id, answer));
        }
        match taken {
            Err(error) => {
                let error = RelayError::Handshake(error);
                entry.asked = None;
                if entry.current.is_none() {
                    entry.give_up(error.clone());
                }
                Received::Refused(error)
            }
            Ok(plaintext) if opening.channel.session.is_established() => {
                let frame = opening.channel.accept_sealed(&plaintext);
                entry.promote(opening.channel, now);
                frame.map_or(Received::Nothing, Received::Frame)
            }
            Ok(_) => {
                entry.opening = Some(opening);
                Received::Nothing
            }
        }
    }

    /// Answers the first message of a channel that `peer` starts, in place of any other channel it was starting.
    fn answer(&mut self, now: u64, peer: DeviceId, tls: &ChannelTlsFrame) -> Received {
        let Some(entry) = self.entry(peer, false, now) else {
            return Received::Nothing;
        };
        if !entry.answers.allow(now) {
            return Received::Nothing;
        }
        let answered = self.security.answer(peer).and_then(|mut session| {
            let taken = session.receive(&tls.records);
            let flight = session.outgoing();
            if !flight.is_empty() {
                self.messages
                    .push(tls_message(peer, tls.channel, flight.clone()));
            }
            taken.map(|_| Opening {
                channel: Channel::new(tls.channel, session),
                flight,
                sent_at: now,
            })
        });
        let Some(entry) = self.peers.get_mut(&peer) else {
            return Received::Nothing;
        };
        match answered {
            Ok(opening) => {
                entry.opening = Some(opening);
                Received::Nothing
            }
            Err(error) => {
                let error = RelayError::Handshake(error);
                if entry.current.is_none() && entry.opening.is_none() {
                    entry.give_up(error.clone());
                }
                Received::Refused(error)
            }
        }
    }

    /// Takes a frame that arrived over the direct path with `peer`, which proved the peer itself.
    pub(crate) fn accept_direct(
        &mut self,
        now: u64,
        peer: DeviceId,
        data: &PathDataFrame,
    ) -> Option<Frame> {
        let entry = self.peers.get_mut(&peer)?;
        entry.last_used = now;
        entry.drop_replaced(now);
        entry
            .channel(data.channel)?
            .accept(data.counter, &data.frame)
    }

    /// The counter the next frame on `channel` from `peer` carries if none before it is missing, or `None` when there is no such channel with it.
    pub(crate) fn next_expected(&mut self, peer: &DeviceId, channel: ChannelId) -> Option<u64> {
        let channel = self.peers.get_mut(peer)?.channel(channel)?;
        Some(channel.next_expected)
    }

    /// Acts on the failure to send a message: the channel it belonged to cannot go on without it.
    pub(crate) fn not_sent(
        &mut self,
        peer: &DeviceId,
        channel: Option<ChannelId>,
        error: &CoreError,
        direct: bool,
    ) {
        let Some(entry) = self.peers.get_mut(peer) else {
            return;
        };
        let opening = entry.opening.as_ref().map(|opening| opening.channel.id);
        if let Some(current) = entry
            .current
            .as_mut()
            .filter(|current| Some(current.id) == channel)
        {
            if direct {
                current.broken = true;
            } else {
                entry.current = None;
            }
        } else if entry.current.is_none() && (channel.is_none() || channel == opening) {
            entry.give_up(RelayError::Handshake(error.clone()));
        }
    }

    /// Ends every channel with one peer and tells it so. The next send starts afresh.
    pub(crate) fn forget(&mut self, peer: &DeviceId) {
        let Some(entry) = self.peers.get_mut(peer) else {
            return;
        };
        // The count of answers stays, or a peer could have itself forgotten to be answered without end.
        if let Some(mut channel) = entry.current.take().filter(|channel| !channel.broken) {
            channel.session.close();
            let records = channel.session.outgoing();
            self.messages.push(tls_message(*peer, channel.id, records));
        }
        entry.replaced = None;
        entry.give_up(RelayError::Abandoned(
            "the relay pairing was lost".to_owned(),
        ));
    }

    /// Forgets every peer without a word: a channel belongs to the connection it was made on, which has ended.
    pub(crate) fn reset(&mut self, reason: &str) {
        self.messages.clear();
        for (_, mut entry) in self.peers.drain() {
            entry.give_up(RelayError::Abandoned(reason.to_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::ChannelTls;
    use wire_mesh_kernel::adapters::NodeIdentity;
    use wire_mesh_kernel::wire::data::DataHaveFrame;
    use wire_mesh_kernel::wire::transport::PingFrame;

    struct Side {
        id: DeviceId,
        security: Arc<ChannelTls>,
        channels: Channels,
    }

    impl Side {
        fn new() -> Self {
            Self::of(Arc::new(
                ChannelTls::of(&NodeIdentity::generate_ed25519()).expect("tls"),
            ))
        }

        fn of(security: Arc<ChannelTls>) -> Self {
            Side {
                id: security.local_device(),
                channels: Channels::new(Arc::clone(&security) as Arc<dyn ChannelSecurity>),
                security,
            }
        }

        /// The same device after a restart.
        fn restarted(&self) -> Self {
            Self::of(Arc::clone(&self.security))
        }

        fn seal(&mut self, now: u64, to: DeviceId, seq: u64) -> Result<Sealed<()>, RelayError> {
            let frame = encode_frame(&have(seq));
            self.channels
                .seal(now, to, SealPurpose::Request, &frame, None)
        }

        /// Seals a frame on a channel there already is.
        fn sealed(&mut self, now: u64, to: DeviceId, seq: u64) -> Vec<u8> {
            match self.seal(now, to, seq) {
                Ok(Sealed::Relay(message)) => message.payload,
                _ => panic!("there is no channel"),
            }
        }

        /// Asks for a channel and returns what says how that goes.
        fn wait(&mut self, now: u64, to: DeviceId) -> watch::Receiver<Signal> {
            match self.seal(now, to, 0) {
                Ok(Sealed::Wait(signal)) => signal,
                _ => panic!("there is a channel already"),
            }
        }

        fn take(&mut self) -> Vec<Vec<u8>> {
            let messages = self.channels.take_messages();
            messages
                .into_iter()
                .map(|message| message.payload)
                .collect()
        }

        fn receive(&mut self, now: u64, from: DeviceId, payload: &[u8]) -> Received {
            self.channels.receive(now, from, payload, false)
        }

        fn channel(&self, peer: DeviceId) -> Option<ChannelId> {
            let current = self.channels.peers.get(&peer)?.current.as_ref()?;
            Some(current.id)
        }
    }

    /// Two devices, the one that starts their channels first.
    fn sides() -> (Side, Side) {
        let (a, b) = (Side::new(), Side::new());
        if a.id.0 < b.id.0 {
            (a, b)
        } else {
            (b, a)
        }
    }

    fn have(head_seq: u64) -> Frame {
        Frame::DataHave(DataHaveFrame {
            peer: DeviceId([7; 32]),
            head_seq,
        })
    }

    /// Carries what each side has to say to the other until neither has anything left, and returns everything it yielded.
    fn carry(now: u64, a: &mut Side, b: &mut Side) -> Vec<Received> {
        let mut yielded = Vec::new();
        loop {
            let (from_a, from_b) = (a.take(), b.take());
            if from_a.is_empty() && from_b.is_empty() {
                yielded.retain(|received| *received != Received::Nothing);
                return yielded;
            }
            for payload in from_a {
                yielded.push(b.receive(now, a.id, &payload));
            }
            for payload in from_b {
                yielded.push(a.receive(now, b.id, &payload));
            }
        }
    }

    fn connected() -> (Side, Side) {
        let (mut low, mut high) = sides();
        let _waiting = low.wait(0, high.id);
        assert_eq!(carry(0, &mut low, &mut high), []);
        assert!(low.channel(high.id).is_some());
        (low, high)
    }

    fn failure(signal: &watch::Receiver<Signal>) -> Option<RelayError> {
        signal.borrow().failure.clone()
    }

    #[test]
    fn whichever_side_sends_first_or_both_the_two_get_one_channel_that_goes_both_ways() {
        for first in [vec![0], vec![1], vec![0, 1]] {
            let (mut low, mut high) = sides();
            let mut waiting = Vec::new();
            for side in first {
                waiting.push(if side == 0 {
                    low.wait(0, high.id)
                } else {
                    high.wait(0, low.id)
                });
            }
            assert_eq!(carry(0, &mut low, &mut high), []);
            for signal in waiting {
                assert!(signal.has_changed().expect("the entry is kept"));
                assert_eq!(failure(&signal), None);
            }
            assert_eq!(low.channel(high.id), high.channel(low.id));
            for seq in 1..4 {
                let up = low.sealed(0, high.id, seq);
                assert_eq!(high.receive(0, low.id, &up), Received::Frame(have(seq)));
                let down = high.sealed(0, low.id, seq);
                assert_eq!(low.receive(0, high.id, &down), Received::Frame(have(seq)));
            }
        }
    }

    #[test]
    fn a_hello_or_its_answer_that_is_lost_is_repeated_once_the_window_has_passed() {
        for lost in 0..2 {
            let (mut low, mut high) = sides();
            let _waiting = low.wait(0, high.id);
            let hello = low.take().remove(0);
            if lost == 1 {
                high.receive(0, low.id, &hello);
                assert_eq!(high.take().len(), 1);
            }
            let _waiting = low.wait(HANDSHAKE_WINDOW_MS - 1, high.id);
            assert_eq!(low.take(), Vec::<Vec<u8>>::new());
            let _waiting = low.wait(HANDSHAKE_WINDOW_MS, high.id);
            assert_eq!(carry(HANDSHAKE_WINDOW_MS, &mut low, &mut high), []);
            assert!(low.channel(high.id).is_some());
            assert_eq!(low.channel(high.id), high.channel(low.id));
        }
    }

    #[test]
    fn an_invite_that_is_lost_is_repeated_once_the_window_has_passed() {
        let (mut low, mut high) = sides();
        let _waiting = high.wait(0, low.id);
        assert_eq!(high.take().len(), 1);
        let _waiting = high.wait(HANDSHAKE_WINDOW_MS - 1, low.id);
        assert_eq!(high.take(), Vec::<Vec<u8>>::new());
        let _waiting = high.wait(HANDSHAKE_WINDOW_MS, low.id);
        assert_eq!(carry(HANDSHAKE_WINDOW_MS, &mut low, &mut high), []);
        assert!(high.channel(low.id).is_some());
    }

    #[test]
    fn copies_of_the_two_hellos_change_nothing() {
        let (mut low, mut high) = sides();
        let _waiting = low.wait(0, high.id);
        let hello = low.take().remove(0);
        // The relay sends it back to its own sender.
        assert_eq!(low.receive(0, high.id, &hello), Received::Nothing);
        high.receive(0, low.id, &hello);
        let answer = high.take().remove(0);
        low.receive(0, high.id, &answer);
        assert_eq!(carry(0, &mut low, &mut high), []);
        assert_eq!(high.receive(0, low.id, &hello), Received::Nothing);
        assert_eq!(low.receive(0, high.id, &answer), Received::Nothing);
        assert_eq!((low.take().len(), high.take().len()), (0, 0));
        let sealed = low.sealed(0, high.id, 1);
        assert_eq!(high.receive(0, low.id, &sealed), Received::Frame(have(1)));
    }

    #[test]
    fn a_restarted_peer_gets_a_new_channel_and_the_old_one_opens_what_was_in_flight_for_one_window()
    {
        for low_restarts in [true, false] {
            let (mut low, mut high) = connected();
            let (staying, leaving) = if low_restarts {
                (&mut high, &mut low)
            } else {
                (&mut low, &mut high)
            };
            let in_flight = [1, 2].map(|seq| leaving.sealed(0, staying.id, seq));
            let old = staying.channel(leaving.id);
            let mut back = leaving.restarted();
            let _waiting = back.wait(0, staying.id);
            assert_eq!(carry(0, staying, &mut back), []);
            assert_ne!(staying.channel(back.id), old);
            assert_eq!(staying.channel(back.id), back.channel(staying.id));
            assert_eq!(
                staying.receive(HANDSHAKE_WINDOW_MS - 1, back.id, &in_flight[0]),
                Received::Frame(have(1))
            );
            assert_eq!(
                staying.receive(HANDSHAKE_WINDOW_MS, back.id, &in_flight[1]),
                Received::Nothing
            );
        }
    }

    #[test]
    fn until_a_new_channel_has_proved_the_peer_the_current_one_carries_on() {
        let (mut low, mut high) = connected();
        let mut back = low.restarted();
        let _waiting = back.wait(0, high.id);
        high.receive(0, low.id, &back.take().remove(0));
        let still = high.sealed(0, low.id, 1);
        assert_eq!(low.receive(0, high.id, &still), Received::Frame(have(1)));
    }

    #[test]
    fn a_message_stamped_with_another_device_opens_under_nothing() {
        let (mut low, mut high) = connected();
        let sealed = low.sealed(0, high.id, 1);
        let other = DeviceId([0; 32]);
        assert_eq!(high.receive(0, other, &sealed), Received::Nothing);
        assert_eq!(high.receive(0, low.id, &sealed), Received::Frame(have(1)));
    }

    #[test]
    fn a_message_lost_or_altered_ends_the_channel_for_both_and_the_next_frame_makes_another() {
        for altered in [true, false] {
            let (mut low, mut high) = connected();
            let mut payload = low.sealed(0, high.id, 1);
            if altered {
                let Ok(Frame::ChannelTls(mut tls)) = decode_frame(&payload) else {
                    panic!("a message of a channel");
                };
                *tls.records.last_mut().expect("records") ^= 1;
                payload = encode_frame(&Frame::ChannelTls(tls));
            } else {
                payload = low.sealed(0, high.id, 2);
            }
            assert!(matches!(
                high.receive(0, low.id, &payload),
                Received::Lost(_)
            ));
            // The alert tells the sender.
            assert!(matches!(
                carry(0, &mut low, &mut high)[..],
                [Received::Lost(_)]
            ));
            let _waiting = high.wait(0, low.id);
            assert_eq!(carry(0, &mut low, &mut high), []);
            let sealed = low.sealed(0, high.id, 3);
            assert_eq!(high.receive(0, low.id, &sealed), Received::Frame(have(3)));
        }
    }

    #[test]
    fn a_channel_that_fails_while_a_path_carries_the_frames_ends_with_the_path() {
        let (mut low, mut high) = connected();
        let _lost = low.sealed(0, high.id, 1);
        let after = low.sealed(0, high.id, 2);
        assert_eq!(
            high.channels.receive(0, low.id, &after, true),
            Received::Nothing
        );
        for payload in high.take() {
            assert_eq!(
                low.channels.receive(0, high.id, &payload, true),
                Received::Nothing
            );
        }
        let frame = encode_frame(&have(3));
        let reply = SealPurpose::Reply;
        let Ok(Sealed::Path((), data)) = low.channels.seal(0, high.id, reply, &frame, Some(()))
        else {
            panic!("the path goes on");
        };
        assert_eq!(high.channels.accept_direct(0, low.id, &data), Some(have(3)));
        let _waiting = low.wait(0, high.id);
        assert_eq!(carry(0, &mut low, &mut high), []);
        let sealed = low.sealed(0, high.id, 4);
        assert_eq!(high.receive(0, low.id, &sealed), Received::Frame(have(4)));
    }

    #[test]
    fn a_frame_is_not_taken_after_a_later_one_whichever_way_each_came() {
        let (mut low, mut high) = connected();
        let mut over_path = |seq: u64| {
            let frame = encode_frame(&have(seq));
            let purpose = SealPurpose::Request;
            match low.channels.seal(0, high.id, purpose, &frame, Some(())) {
                Ok(Sealed::Path((), data)) => data,
                _ => panic!("there is no channel"),
            }
        };
        let (first, second) = (over_path(1), over_path(2));
        let relayed = low.sealed(0, high.id, 3);
        let last = {
            let frame = encode_frame(&have(4));
            match low
                .channels
                .seal(0, high.id, SealPurpose::Request, &frame, Some(()))
            {
                Ok(Sealed::Path((), data)) => data,
                _ => panic!("there is no channel"),
            }
        };
        let id = last.channel;
        assert_eq!(high.channels.next_expected(&low.id, id), Some(0));
        assert_eq!(
            high.channels.accept_direct(0, low.id, &second),
            Some(have(2))
        );
        assert_eq!(high.channels.accept_direct(0, low.id, &first), None);
        assert_eq!(high.channels.accept_direct(0, low.id, &second), None);
        assert_eq!(high.receive(0, low.id, &relayed), Received::Frame(have(3)));
        assert_eq!(high.channels.next_expected(&low.id, id), Some(last.counter));
        let elsewhere = PathDataFrame {
            channel: ChannelId([0; 16]),
            ..last.clone()
        };
        assert_eq!(high.channels.accept_direct(0, low.id, &elsewhere), None);
        assert_eq!(high.channels.accept_direct(0, low.id, &last), Some(have(4)));
    }

    #[test]
    fn a_frame_a_channel_may_not_carry_is_dropped_whichever_way_it_came() {
        let (mut low, mut high) = connected();
        let ping = encode_frame(&Frame::Ping(PingFrame));
        for path in [None, Some(())] {
            let sealed = low
                .channels
                .seal(0, high.id, SealPurpose::Request, &ping, path)
                .expect("sealed");
            match sealed {
                Sealed::Relay(message) => {
                    assert_eq!(high.receive(0, low.id, &message.payload), Received::Nothing)
                }
                Sealed::Path((), data) => {
                    assert_eq!(high.channels.accept_direct(0, low.id, &data), None);
                }
                Sealed::Wait(_) => panic!("there is no channel"),
            }
        }
    }

    /// A message of version 1, whose types are all this side reads of it.
    fn retired() -> Vec<u8> {
        let mut encoder = minicbor::Encoder::new(Vec::new());
        encoder
            .map(1)
            .and_then(|e| e.str("type"))
            .and_then(|e| e.str("secure-hello"))
            .expect("encoded");
        encoder.into_writer()
    }

    fn refusal(version: u64) -> Vec<u8> {
        encode_frame(&Frame::ChannelRefusal(ChannelRefusalFrame { version }))
    }

    #[test]
    fn a_peer_of_another_version_is_refused_by_name_and_whoever_waits_for_it_is_told() {
        let newer = encode_frame(&Frame::ChannelInvite(ChannelInviteFrame { version: 3 }));
        for (message, theirs) in [(retired(), 1), (newer, 3)] {
            let (mut side, peer) = sides();
            let waiting = side.wait(0, peer.id);
            side.take();
            let error = RelayError::UnsupportedVersion { theirs };
            assert_eq!(
                side.receive(0, peer.id, &message),
                Received::Refused(error.clone())
            );
            assert_eq!(failure(&waiting), Some(error));
            assert_eq!(side.take(), [refusal(CHANNEL_VERSION)]);
            // One answer a window, so two devices of different versions cannot keep each other busy.
            side.receive(HANDSHAKE_WINDOW_MS - 1, peer.id, &message);
            assert_eq!(side.take(), Vec::<Vec<u8>>::new());
            side.receive(HANDSHAKE_WINDOW_MS, peer.id, &message);
            assert_eq!(side.take(), [refusal(CHANNEL_VERSION)]);
        }
    }

    #[test]
    fn a_refusal_ends_the_wait_and_is_not_answered() {
        let (mut side, peer) = sides();
        let waiting = side.wait(0, peer.id);
        side.take();
        side.receive(0, peer.id, &refusal(CHANNEL_VERSION));
        assert!(!waiting.has_changed().expect("the entry is kept"));
        side.receive(0, peer.id, &refusal(3));
        assert_eq!(
            failure(&waiting),
            Some(RelayError::UnsupportedVersion { theirs: 3 })
        );
        assert_eq!(side.take(), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn a_message_of_another_version_leaves_an_established_channel_alone() {
        let (mut low, mut high) = connected();
        low.receive(0, high.id, &retired());
        let sealed = low.sealed(0, high.id, 1);
        assert_eq!(high.receive(0, low.id, &sealed), Received::Frame(have(1)));
    }

    #[test]
    fn what_is_no_message_of_a_channel_is_dropped() {
        let (mut low, high) = sides();
        for payload in [
            encode_frame(&have(1)),
            encode_frame(&Frame::Ping(PingFrame)),
            vec![0xff, 0x00],
            Vec::new(),
        ] {
            assert_eq!(low.receive(0, high.id, &payload), Received::Nothing);
        }
        assert!(low.channels.peers.is_empty());
        assert_eq!(low.take(), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn forgetting_a_peer_tells_it_so_and_the_next_frame_makes_a_new_channel() {
        let (mut low, mut high) = connected();
        low.channels.forget(&high.id);
        assert!(matches!(
            carry(0, &mut low, &mut high)[..],
            [Received::Lost(_)]
        ));
        let _waiting = low.wait(0, high.id);
        assert_eq!(carry(0, &mut low, &mut high), []);
        let sealed = low.sealed(0, high.id, 1);
        assert_eq!(high.receive(0, low.id, &sealed), Received::Frame(have(1)));
    }

    #[test]
    fn a_reset_forgets_every_peer_and_tells_whoever_waits() {
        let (mut low, high) = sides();
        let waiting = low.wait(0, high.id);
        low.channels.reset("the connection ended");
        assert_eq!(
            failure(&waiting),
            Some(RelayError::Abandoned("the connection ended".to_owned()))
        );
        assert!(low.channels.peers.is_empty());
    }

    #[test]
    fn a_message_that_could_not_be_sent_ends_what_it_belonged_to() {
        let error = CoreError::Transport("no connection".to_owned());
        for low_asks in [true, false] {
            let (mut low, mut high) = sides();
            let (asking, other) = if low_asks {
                (&mut low, high.id)
            } else {
                (&mut high, low.id)
            };
            let waiting = asking.wait(0, other);
            let unsent = asking.channels.take_messages().remove(0);
            asking
                .channels
                .not_sent(&other, unsent.channel, &error, false);
            assert_eq!(
                failure(&waiting),
                Some(RelayError::Handshake(error.clone()))
            );
            // The next one asks again at once.
            let _waiting = asking.wait(0, other);
            assert_eq!(asking.take().len(), 1);
        }
        let (mut low, high) = connected();
        let id = low.channel(high.id);
        low.channels.not_sent(&high.id, id, &error, false);
        assert_eq!(low.channel(high.id), None);
    }

    #[test]
    fn the_waits_for_a_first_channel_are_bounded_and_the_oldest_is_told() {
        let mut side = Side::new();
        let mut waiting = Vec::new();
        for n in 0..=MAX_PENDING_HANDSHAKES {
            waiting.push(side.wait(n as u64, device_number(n)));
        }
        let given_up: Vec<bool> = waiting
            .iter()
            .map(|signal| failure(signal).is_some())
            .collect();
        assert!(given_up[0]);
        assert!(!given_up[1..].contains(&true));
    }

    fn device_number(n: usize) -> DeviceId {
        let mut bytes = [0x7f; 32];
        bytes[8..16].copy_from_slice(&(n as u64).to_be_bytes());
        DeviceId(bytes)
    }

    #[test]
    fn peers_this_side_did_not_choose_are_bounded_and_none_is_displaced_within_its_window() {
        // Every peer below starts its channels with this one.
        let mut side = loop {
            let side = Side::new();
            if side.id.0[0] >= 0xf0 {
                break side;
            }
        };
        let hello_from = |peer: &mut Side, to| {
            let _waiting = peer.wait(0, to);
            peer.take().remove(0)
        };
        let own = side.id;
        let stranger = || loop {
            let peer = Side::new();
            if peer.id.0 < own.0 {
                return peer;
            }
        };
        for _ in 0..MAX_UNSOLICITED_PEERS {
            let mut peer = stranger();
            let hello = hello_from(&mut peer, side.id);
            side.receive(0, peer.id, &hello);
        }
        assert_eq!(side.take().len(), MAX_UNSOLICITED_PEERS);
        let mut late = stranger();
        let hello = hello_from(&mut late, side.id);
        side.receive(HANDSHAKE_WINDOW_MS - 1, late.id, &hello);
        assert_eq!(side.take().len(), 0);
        let refused = side.channels.seal::<()>(
            HANDSHAKE_WINDOW_MS - 1,
            late.id,
            SealPurpose::Reply,
            &encode_frame(&have(1)),
            None,
        );
        assert!(matches!(refused, Err(RelayError::NoChannel)));
        side.receive(HANDSHAKE_WINDOW_MS, late.id, &hello);
        assert_eq!(side.take().len(), 1);
        assert_eq!(side.channels.peers.len(), MAX_UNSOLICITED_PEERS);
    }

    #[test]
    fn a_peer_is_answered_only_so_often_in_a_window_even_if_it_is_forgotten_meanwhile() {
        let (low, mut high) = sides();
        for n in 0..=MAX_ANSWERS_PER_WINDOW {
            let mut again = low.restarted();
            let _waiting = again.wait(0, high.id);
            high.receive(0, low.id, &again.take().remove(0));
            let answered = usize::from(n < MAX_ANSWERS_PER_WINDOW);
            assert_eq!(high.take().len(), answered, "hello {n}");
            high.channels.forget(&low.id);
        }
        let mut again = low.restarted();
        let _waiting = again.wait(0, high.id);
        high.receive(HANDSHAKE_WINDOW_MS, low.id, &again.take().remove(0));
        assert_eq!(high.take().len(), 1);
    }

    #[test]
    fn invites_are_answered_only_so_often_in_a_window() {
        let (mut low, high) = sides();
        let invite = encode_frame(&Frame::ChannelInvite(ChannelInviteFrame {
            version: CHANNEL_VERSION,
        }));
        for n in 0..=MAX_ANSWERS_PER_WINDOW {
            low.receive(0, high.id, &invite);
            let answered = usize::from(n < MAX_ANSWERS_PER_WINDOW);
            assert_eq!(low.take().len(), answered, "invite {n}");
            low.channels.forget(&high.id);
        }
    }

    #[test]
    fn a_device_that_offers_only_a_classical_key_agreement_gets_no_channel_in_either_role() {
        let hybrid = || Arc::new(ChannelTls::of(&NodeIdentity::generate_es256()).expect("tls"));
        for classical in [true, false] {
            for the_new_one_starts in [true, false] {
                let (mut own, mut other) = loop {
                    let own = Side::new();
                    let other = Side::of(if classical {
                        Arc::new(ChannelTls::classical())
                    } else {
                        hybrid()
                    });
                    if (own.id.0 < other.id.0) == the_new_one_starts {
                        break (own, other);
                    }
                };
                let waiting = own.wait(0, other.id);
                let yielded = carry(0, &mut own, &mut other);
                assert_eq!(own.channel(other.id).is_some(), !classical);
                assert_eq!(other.channel(own.id).is_some(), !classical);
                assert_eq!(
                    matches!(failure(&waiting), Some(RelayError::Handshake(_))),
                    classical
                );
                assert_eq!(yielded.is_empty(), !classical);
            }
        }
    }
}
