//! Bounds what waits to be sent.
//!
//! The runtime holds every message given to a socket until the client has taken it, in the memory all of the hub's clients share (128 MB, <https://developers.cloudflare.com/workers/platform/limits/>), and ends an object that goes over. Closing a socket frees nothing: the close waits behind the messages. So the bound is on what a socket is given, and what a closed one still holds counts until the runtime lets go of it.
//!
//! Every limit counts [`MESSAGE_COST_BYTES`] for a message besides its length.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use wire_mesh_kernel::ports::{Clock, SourceTag};

use crate::hibernating_hub::{HubSocket, SocketId};

const MIB: usize = 1024 * 1024;

/// The longest message taken from a client, which is the longest a client of this protocol sends or reads.
pub const MAX_MESSAGE_BYTES: usize = 16 * MIB;

/// What a message is counted for besides its length: somewhat more than the runtime and the hub keep with each. A pong is a few bytes long, so its length alone says little of what it takes.
pub const MESSAGE_COST_BYTES: usize = 256;

/// How much may wait for one client behind the message it is being sent. That one is left out because the runtime counts it whole until its last byte is taken, so that a client in the middle of a long one looks like one that takes nothing.
pub const MAX_BEHIND_BYTES: usize = 8 * MIB;

/// The same for adverts, which leave the rest for what a client cannot do without.
pub const MAX_ADVERTS_BEHIND_BYTES: usize = 2 * MIB;

/// How much may wait for the clients of one source together before each is only spared some ([`MAX_SPARED_BYTES`], [`MAX_SOURCE_WITH_LONG_BYTES`]).
pub const MAX_SOURCE_BYTES: usize = 16 * MIB;

/// How much may wait for all clients together before each is only spared some. The rest of the memory is for the hub itself, which holds a message several times over while it relays it.
pub const MAX_TOTAL_BYTES: usize = 32 * MIB;

/// Above how much of a source a client is only spared [`MAX_SPARED_ADVERTS_BYTES`] of adverts.
pub const MAX_SOURCE_WITH_ADVERTS_BYTES: usize = 12 * MIB;

/// The same in total.
pub const MAX_TOTAL_WITH_ADVERTS_BYTES: usize = 24 * MIB;

/// How much may wait for one client behind the message it is being sent even when [`MAX_SOURCE_BYTES`] or [`MAX_TOTAL_BYTES`] do, so that those who take nothing do not silence the rest. The machines of one site share an address, and one of them that is stuck must not cost the others their short messages.
pub const MAX_SPARED_BYTES: usize = MIB / 4;

/// The same for adverts.
pub const MAX_SPARED_ADVERTS_BYTES: usize = MIB / 16;

/// How much may wait beyond [`MAX_SOURCE_BYTES`] for the clients of a source that are spared. What is spared adds up, so it has a bound too. Adverts are left out once half of it waits.
pub const MAX_SOURCE_SPARED_BYTES: usize = 4 * MIB;

/// Up to how much of a source a message longer than [`MAX_SPARED_BYTES`] is sent to a client for which nothing waits. The rest of what is spared is for short ones and adverts.
pub const MAX_SOURCE_WITH_LONG_BYTES: usize = MAX_SOURCE_BYTES + MIB;

/// How much may wait beyond [`MAX_TOTAL_BYTES`] for all clients that are spared.
pub const MAX_TOTAL_SPARED_BYTES: usize = 8 * MIB;

/// As much as can wait for one source.
const MOST_OF_A_SOURCE: usize = MAX_SOURCE_BYTES + MAX_SOURCE_SPARED_BYTES;

// The longest message can be sent when nothing waits for its source.
const _: () = assert!(MAX_MESSAGE_BYTES + MESSAGE_COST_BYTES <= MAX_SOURCE_WITH_LONG_BYTES);
// Long messages leave a source room for adverts.
const _: () = assert!(MAX_SOURCE_WITH_LONG_BYTES < MAX_SOURCE_BYTES + MAX_SOURCE_SPARED_BYTES / 2);
// One source that takes nothing leaves half of everything to the others, and to one of them all that may wait behind a message, adverts included.
const _: () = assert!(2 * MOST_OF_A_SOURCE <= MAX_TOTAL_BYTES + MAX_TOTAL_SPARED_BYTES);
const _: () = assert!(MOST_OF_A_SOURCE + MAX_BEHIND_BYTES < MAX_TOTAL_BYTES);
const _: () = assert!(MOST_OF_A_SOURCE + MAX_ADVERTS_BEHIND_BYTES < MAX_TOTAL_WITH_ADVERTS_BYTES);

/// How long what waited when a connection ended counts at most, in milliseconds. The runtime does not tell of a socket that the hub had closed and whose sending failed before the connection ended, so without this it would count for ever, against every other client of its source.
pub const ENDED_COUNTS_MS: u64 = 5 * 60 * 1_000;

/// Whether a client can do without a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Wanted,
    Spare,
}

struct Waiting<S> {
    socket: Arc<S>,
    source: Option<SourceTag>,
    /// The length of each message the client has not taken, the one it is being sent first.
    messages: VecDeque<usize>,
    /// The sum of `messages`, as the runtime counts.
    bytes: usize,
    /// Whether the hub is done with the socket, which stays here only for what it holds.
    leaving: bool,
    /// When its connection ended.
    ended_at_ms: Option<u64>,
}

impl<S: HubSocket> Waiting<S> {
    /// Leaves out what no longer waits at `now_ms`.
    fn refresh(&mut self, now_ms: u64) {
        if self.messages.is_empty() {
            return;
        }
        let let_go = match self.ended_at_ms {
            None => self.socket.broken(),
            Some(at_ms) => {
                self.socket.released() || now_ms.saturating_sub(at_ms) >= ENDED_COUNTS_MS
            }
        };
        // Without a count from the runtime there is nothing to bound. The health answer says so.
        let unsent = match self.socket.unsent() {
            Some(unsent) if !let_go => unsent,
            _ => 0,
        };
        while let Some(first) = self.messages.front() {
            let without = self.bytes - first;
            if without < unsent {
                break;
            }
            self.bytes = without;
            self.messages.pop_front();
        }
    }

    fn cost(&self) -> usize {
        self.bytes + self.messages.len() * MESSAGE_COST_BYTES
    }

    fn cost_behind(&self) -> usize {
        self.messages
            .front()
            .map_or(0, |first| self.cost() - first - MESSAGE_COST_BYTES)
    }
}

/// What waits for each socket of a hub.
pub struct Unsent<S> {
    waiting: HashMap<SocketId, Waiting<S>>,
    clock: Arc<dyn Clock>,
}

impl<S: HubSocket> Unsent<S> {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            waiting: HashMap::new(),
            clock,
        }
    }

    /// Counts what `socket` is given from now on.
    pub fn add(&mut self, id: SocketId, socket: Arc<S>) {
        let source = socket.source();
        self.waiting.insert(
            id,
            Waiting {
                socket,
                source,
                messages: VecDeque::new(),
                bytes: 0,
                leaving: false,
                ended_at_ms: None,
            },
        );
    }

    /// Whether the socket `id` may be given a message of `length` bytes. One of an unknown source is held to every limit but that of a source.
    pub fn may_send(&mut self, id: SocketId, length: usize, need: Need) -> bool {
        self.refresh();
        let Some(own) = self.waiting.get(&id).filter(|own| !own.leaving) else {
            return false;
        };
        let cost = length + MESSAGE_COST_BYTES;
        let behind = if own.messages.is_empty() {
            0
        } else {
            own.cost_behind() + cost
        };
        let of_source = cost
            + self
                .waiting
                .values()
                .filter(|other| own.source.is_some() && other.source == own.source)
                .map(Waiting::cost)
                .sum::<usize>();
        let total = cost + self.waiting.values().map(Waiting::cost).sum::<usize>();
        let (most_behind, most_of_source, most) = match need {
            Need::Wanted if behind <= MAX_SPARED_BYTES => (
                MAX_SPARED_BYTES,
                if cost <= MAX_SPARED_BYTES {
                    MOST_OF_A_SOURCE
                } else {
                    MAX_SOURCE_WITH_LONG_BYTES
                },
                MAX_TOTAL_BYTES + MAX_TOTAL_SPARED_BYTES,
            ),
            Need::Wanted => (MAX_BEHIND_BYTES, MAX_SOURCE_BYTES, MAX_TOTAL_BYTES),
            Need::Spare if behind <= MAX_SPARED_ADVERTS_BYTES => (
                MAX_SPARED_ADVERTS_BYTES,
                MAX_SOURCE_BYTES + MAX_SOURCE_SPARED_BYTES / 2,
                MAX_TOTAL_BYTES + MAX_TOTAL_SPARED_BYTES / 2,
            ),
            Need::Spare => (
                MAX_ADVERTS_BEHIND_BYTES,
                MAX_SOURCE_WITH_ADVERTS_BYTES,
                MAX_TOTAL_WITH_ADVERTS_BYTES,
            ),
        };
        behind <= most_behind && of_source <= most_of_source && total <= most
    }

    /// Notes that the socket `id` was given a message of `length` bytes.
    pub fn sent(&mut self, id: SocketId, length: usize) {
        if let Some(own) = self.waiting.get_mut(&id) {
            own.messages.push_back(length);
            own.bytes += length;
        }
    }

    /// Notes that the hub is about to close the socket `id`, or has. What it holds counts until its client has taken it or its connection has ended.
    pub fn leave(&mut self, id: SocketId) {
        if let Some(own) = self.waiting.get_mut(&id) {
            own.leaving = true;
        }
    }

    /// Notes that the connection of the socket `id` ended, before the hub answers it. What it holds may still wait, as when the client has only ended its own side.
    pub fn ended(&mut self, id: SocketId) {
        let now_ms = self.clock.now_unix_ms();
        let Some(own) = self.waiting.get_mut(&id) else {
            return;
        };
        // Of a socket that the hub has closed, this says nothing once the client has too.
        if !own.leaving && own.socket.broken() {
            self.waiting.remove(&id);
            return;
        }
        own.leaving = true;
        own.ended_at_ms = Some(now_ms);
    }

    /// How much waits for all clients together, as the limits count it.
    pub fn total(&mut self) -> usize {
        self.refresh();
        self.waiting.values().map(Waiting::cost).sum()
    }

    fn refresh(&mut self) {
        let now_ms = self.clock.now_unix_ms();
        self.waiting.retain(|_, waiting| {
            waiting.refresh(now_ms);
            !waiting.leaving || !waiting.messages.is_empty()
        });
    }
}

#[cfg(test)]
mod tests;
