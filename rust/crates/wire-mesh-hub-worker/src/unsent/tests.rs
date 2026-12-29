use super::*;

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use wire_mesh_kernel::ports::CoreError;
use wire_mesh_kernel::wire::value::CborValue;

use crate::hibernating_hub::Kept;

/// A socket of which only the count matters.
struct Counted {
    unsent: AtomicUsize,
    broken: AtomicBool,
    released: AtomicBool,
    source: Option<SourceTag>,
}

impl HubSocket for Counted {
    fn send(&self, _message: &[u8]) -> Result<(), CoreError> {
        Ok(())
    }

    fn unsent(&self) -> Option<usize> {
        Some(self.unsent.load(Ordering::Relaxed))
    }

    fn broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }

    fn released(&self) -> bool {
        self.released.load(Ordering::Relaxed)
    }

    fn close(&self, _code: u16, _reason: &str) -> Result<(), CoreError> {
        Ok(())
    }

    fn keep(&self, _state: Option<&CborValue>) -> Result<(), CoreError> {
        Ok(())
    }

    fn kept(&self) -> Kept {
        Kept::Nothing
    }

    fn source(&self) -> Option<SourceTag> {
        self.source
    }
}

struct SetClock(AtomicU64);

impl Clock for SetClock {
    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

struct Hub {
    unsent: Unsent<Counted>,
    sockets: Vec<Arc<Counted>>,
    clock: Arc<SetClock>,
}

impl Hub {
    /// A hub with a client at each of the addresses 192.0.2.`from`.
    fn new(from: &[u8]) -> Self {
        let clock = Arc::new(SetClock(AtomicU64::new(1)));
        let mut unsent = Unsent::new(Arc::clone(&clock) as Arc<dyn Clock>);
        let sockets: Vec<_> = from
            .iter()
            .map(|host| {
                Arc::new(Counted {
                    unsent: AtomicUsize::new(0),
                    broken: AtomicBool::new(false),
                    released: AtomicBool::new(false),
                    source: Some(SourceTag::of(IpAddr::from([192, 0, 2, *host]))),
                })
            })
            .collect();
        for (id, socket) in (0..).zip(&sockets) {
            unsent.add(id, Arc::clone(socket));
        }
        Self {
            unsent,
            sockets,
            clock,
        }
    }

    /// Sends to a client that takes nothing, if the limits let it.
    fn send(&mut self, id: SocketId, length: usize) -> bool {
        self.send_needed(id, length, Need::Wanted)
    }

    fn send_needed(&mut self, id: SocketId, length: usize, need: Need) -> bool {
        let may = self.unsent.may_send(id, length, need);
        if may {
            self.unsent.sent(id, length);
            self.count(id).fetch_add(length, Ordering::Relaxed);
        }
        may
    }

    /// Has the client take all of its next message, `length` bytes long.
    fn take(&self, id: SocketId, length: usize) {
        self.count(id).fetch_sub(length, Ordering::Relaxed);
    }

    fn count(&self, id: SocketId) -> &AtomicUsize {
        &self.sockets[id as usize].unsent
    }
}

/// The length of the message that counts for `cost` bytes.
const fn length_of(cost: usize) -> usize {
    cost - MESSAGE_COST_BYTES
}

/// The length of a message that is all a source may have before its clients are only spared some.
const LONG: usize = length_of(MAX_SOURCE_BYTES);

#[test]
fn a_client_in_the_middle_of_a_long_message_can_be_sent_more() {
    let mut hub = Hub::new(&[1]);
    assert!(hub.send(0, LONG));
    for _ in 0..2 {
        assert!(hub.send(0, length_of(MAX_SPARED_BYTES / 2)));
    }
    assert!(!hub.send(0, 0));
    hub.take(0, LONG);
    assert!(hub.send(0, length_of(MAX_BEHIND_BYTES / 2)));
}

#[test]
fn a_client_can_be_sent_the_longest_message_when_nothing_waits() {
    let mut hub = Hub::new(&[1]);
    assert!(hub.send(0, MAX_MESSAGE_BYTES));
}

#[test]
fn what_waits_behind_the_message_on_its_way_is_bounded() {
    let mut hub = Hub::new(&[1]);
    assert!(hub.send(0, length_of(MAX_BEHIND_BYTES)));
    for _ in 0..2 {
        assert!(hub.send(0, length_of(MAX_BEHIND_BYTES / 2)));
    }
    assert!(!hub.send(0, 0));
}

#[test]
fn a_client_that_asks_for_many_short_messages_is_bounded_too() {
    let mut hub = Hub::new(&[1]);
    let mut sent = 0;
    while hub.send(0, 11) {
        sent += 1;
    }
    let cost = 11 + MESSAGE_COST_BYTES;
    assert_eq!(sent, 1 + MAX_BEHIND_BYTES / cost);
    assert_eq!(hub.unsent.total(), sent * cost);
}

#[test]
fn a_stuck_client_does_not_silence_the_others_of_its_source() {
    let mut hub = Hub::new(&[1, 1]);
    assert!(hub.send(0, LONG));
    let first = length_of(MIB);
    let advert = length_of(MAX_SPARED_ADVERTS_BYTES);
    let rest = length_of(MAX_SPARED_BYTES - MAX_SPARED_ADVERTS_BYTES);
    for _ in 0..2 {
        // The client can take nothing between messages that are sent at once.
        assert!(hub.send(1, first));
        assert!(hub.send_needed(1, advert, Need::Spare));
        assert!(!hub.send_needed(1, 0, Need::Spare));
        assert!(hub.send(1, rest));
        assert!(!hub.send(1, 0));
        for length in [first, advert, rest] {
            hub.take(1, length);
        }
    }
}

#[test]
fn long_messages_to_stuck_clients_leave_their_source_room_for_short_ones() {
    let mut hub = Hub::new(&[1, 1, 1]);
    assert!(hub.send(0, LONG));
    assert!(!hub.send(1, length_of(3 * MIB)));
    assert!(hub.send(1, length_of(MIB)));
    assert!(!hub.send(2, length_of(MIB)));
    assert!(hub.send_needed(2, length_of(MAX_SPARED_ADVERTS_BYTES), Need::Spare));
    assert!(hub.send(2, length_of(MAX_SPARED_BYTES)));
}

/// How many clients of one source can be spared all they may.
const SPARED: usize = MAX_SOURCE_SPARED_BYTES / MAX_SPARED_BYTES;

/// The one client of [`with_a_stuck_source`] that is at another address.
const OTHER: SocketId = 0;

/// A hub that holds as much as it does at most for the clients of one source, which take nothing.
fn with_a_stuck_source() -> Hub {
    let mut from = [1; SPARED + 3];
    from[0] = 2;
    let mut hub = Hub::new(&from);
    assert!(hub.send(1, LONG));
    let sent = (2..)
        .take(SPARED + 1)
        .filter(|id| hub.send(*id, length_of(MAX_SPARED_BYTES)))
        .count();
    assert_eq!(sent, SPARED);
    assert_eq!(hub.unsent.total(), MOST_OF_A_SOURCE);
    hub
}

#[test]
fn a_stuck_source_leaves_another_client_all_that_may_wait_behind_a_message() {
    let mut hub = with_a_stuck_source();
    assert!(hub.send(OTHER, 1));
    for _ in 0..2 {
        assert!(hub.send(OTHER, length_of(MAX_BEHIND_BYTES / 2)));
    }
}

#[test]
fn a_stuck_source_leaves_another_client_its_adverts() {
    let mut hub = with_a_stuck_source();
    let half = length_of(MAX_ADVERTS_BEHIND_BYTES / 2);
    for length in [1, half, half] {
        assert!(hub.send_needed(OTHER, length, Need::Spare));
    }
    // And they leave room for what is wanted.
    assert!(!hub.send_needed(OTHER, 0, Need::Spare));
    assert!(hub.send(OTHER, half));
}

#[test]
fn no_number_of_sources_goes_over_what_is_spared_in_all() {
    let hosts: Vec<u8> = (0..=u8::MAX).collect();
    let mut hub = Hub::new(&hosts);
    for id in 0..2 {
        assert!(hub.send(id, LONG));
    }
    // A client still gets short adverts.
    let short = length_of(MAX_SPARED_ADVERTS_BYTES);
    for _ in 0..2 {
        assert!(hub.send_needed(2, short, Need::Spare));
    }
    assert!(!hub.send_needed(2, 0, Need::Spare));
    for _ in 0..2 {
        hub.take(2, short);
    }
    let spared = (2..)
        .take(hosts.len() - 2)
        .filter(|id| hub.send(*id, length_of(MAX_SPARED_BYTES)))
        .count();
    assert_eq!(spared, MAX_TOTAL_SPARED_BYTES / MAX_SPARED_BYTES);
    assert_eq!(hub.unsent.total(), MAX_TOTAL_BYTES + MAX_TOTAL_SPARED_BYTES);
}

#[test]
fn a_closed_socket_counts_for_what_it_holds() {
    let mut hub = Hub::new(&[1, 1]);
    assert!(hub.send(0, LONG));
    hub.unsent.leave(0);
    assert!(!hub.send(0, 0));
    assert!(!hub.send(1, MAX_BEHIND_BYTES));
    assert_eq!(hub.unsent.total(), MAX_SOURCE_BYTES);
    hub.take(0, LONG);
    assert_eq!(hub.unsent.total(), 0);
    assert!(hub.send(1, MAX_BEHIND_BYTES));
}

#[test]
fn what_failed_to_be_sent_counts_no_more() {
    // Whether the hub hears of it before the connection ends, as it does, or not at all.
    for (leaves, ends) in [(false, false), (true, false), (false, true)] {
        let mut hub = Hub::new(&[1]);
        assert!(hub.send(0, 1));
        if leaves {
            hub.unsent.leave(0);
        }
        hub.sockets[0].broken.store(true, Ordering::Relaxed);
        if ends {
            hub.unsent.ended(0);
        }
        assert_eq!(hub.unsent.total(), 0);
    }
}

#[test]
fn what_waits_when_a_connection_ends_counts_until_the_runtime_lets_go() {
    let mut hub = Hub::new(&[1]);
    assert!(hub.send(0, 1));
    hub.unsent.ended(0);
    // Once both sides have closed it, this says nothing.
    hub.sockets[0].broken.store(true, Ordering::Relaxed);
    assert_eq!(hub.unsent.total(), 1 + MESSAGE_COST_BYTES);
    hub.sockets[0].released.store(true, Ordering::Relaxed);
    assert_eq!(hub.unsent.total(), 0);
}

#[test]
fn what_the_runtime_never_lets_go_of_counts_for_a_while() {
    let mut hub = Hub::new(&[1]);
    assert!(hub.send(0, 1));
    hub.unsent.leave(0);
    hub.unsent.ended(0);
    let clock = Arc::clone(&hub.clock);
    clock.0.fetch_add(ENDED_COUNTS_MS - 1, Ordering::Relaxed);
    assert_eq!(hub.unsent.total(), 1 + MESSAGE_COST_BYTES);
    clock.0.fetch_add(1, Ordering::Relaxed);
    assert_eq!(hub.unsent.total(), 0);
}
