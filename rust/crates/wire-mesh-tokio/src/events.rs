//! What has arrived and nobody has read yet. Whoever delivers waits for room, so a connection is read no faster than its events are.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex as StdMutex, MutexGuard, PoisonError};

use fabric_schema::identity::HostId;
use fabric_traits::TransportEvent;
use tokio::sync::Notify;
use wire_mesh_kernel::state::{
    buffered_cost, MAX_STREAMS_PER_PEER, MAX_STREAM_PAYLOAD, STREAM_BUFFER_BYTES,
};

// Each event is counted as at least the memory it takes.
const _: () = assert!(size_of::<TransportEvent>() <= buffered_cost(0));

#[derive(Debug, Default)]
struct Held {
    queue: VecDeque<TransportEvent>,
    /// What each stream's data counts for.
    data: BTreeMap<[u8; 16], usize>,
    /// How many streams each peer has opened.
    opened: BTreeMap<HostId, usize>,
    /// Peers whose last event here says that they disconnected.
    gone: BTreeSet<HostId>,
    /// Streams being resumed, and by how many callers.
    resuming: BTreeMap<[u8; 16], usize>,
}

#[derive(Debug, Default)]
pub(crate) struct Events {
    held: StdMutex<Held>,
    room: Notify,
}

/// Lets a stream's buffer hold one whole replay more than usual, until it is dropped. The caller of a resume waits for the replay and cannot read events meanwhile.
#[derive(Debug)]
pub(crate) struct Resuming<'a> {
    events: &'a Events,
    stream_id: [u8; 16],
}

impl Drop for Resuming<'_> {
    fn drop(&mut self) {
        let mut held = self.events.held();
        if let Some(callers) = held.resuming.get_mut(&self.stream_id) {
            *callers -= 1;
            if *callers == 0 {
                held.resuming.remove(&self.stream_id);
            }
        }
    }
}

impl Events {
    fn held(&self) -> MutexGuard<'_, Held> {
        // No code panics while it holds this.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn resuming(&self, stream_id: [u8; 16]) -> Resuming<'_> {
        *self.held().resuming.entry(stream_id).or_default() += 1;
        self.room.notify_waiters();
        Resuming {
            events: self,
            stream_id,
        }
    }

    /// Runs `add` once `fits` says there is room.
    async fn when(&self, fits: impl Fn(&Held) -> bool, add: impl FnOnce(&mut Held)) {
        loop {
            let mut freed = std::pin::pin!(self.room.notified());
            // Registered before the check, so room made after it is not missed.
            freed.as_mut().enable();
            {
                let mut held = self.held();
                if fits(&held) {
                    return add(&mut held);
                }
            }
            freed.await;
        }
    }

    /// Adds data that came on a stream, once the stream's unread data leaves room for it. One payload is taken whatever its size when there is no other.
    pub(crate) async fn data(&self, stream_id: [u8; 16], seq: u64, payload: Vec<u8>) {
        let cost = buffered_cost(payload.len());
        let fits = |held: &Held| {
            let unread = held.data.get(&stream_id).copied().unwrap_or(0);
            let replays = held.resuming.get(&stream_id).copied().unwrap_or(0);
            let limit = STREAM_BUFFER_BYTES + replays * buffered_cost(MAX_STREAM_PAYLOAD);
            unread == 0 || unread + cost <= limit
        };
        self.when(fits, |held| {
            *held.data.entry(stream_id).or_default() += cost;
            held.queue.push_back(TransportEvent::StreamData {
                stream_id,
                seq,
                payload,
            });
        })
        .await;
    }

    /// Adds `event`, that `peer` opened a stream, once fewer than the most it may have open are unread.
    pub(crate) async fn opened(&self, peer: HostId, event: TransportEvent) {
        let fits = |held: &Held| {
            held.opened
                .get(&peer)
                .is_none_or(|unread| *unread < MAX_STREAMS_PER_PEER)
        };
        self.when(fits, |held| {
            *held.opened.entry(peer).or_default() += 1;
            held.gone.remove(&peer);
            held.queue.push_back(event);
        })
        .await;
    }

    /// Says that a connection from `peer` ended, unless that is already the last thing said of it.
    pub(crate) fn disconnected(&self, peer_id: HostId, reason: String) {
        let mut held = self.held();
        if held.gone.insert(peer_id) {
            held.queue
                .push_back(TransportEvent::PeerDisconnected { peer_id, reason });
        }
    }

    pub(crate) fn relay_promoted(&self, peer_id: HostId, relay_id: HostId) {
        self.held()
            .queue
            .push_back(TransportEvent::RelayPromoted { peer_id, relay_id });
    }

    /// Takes every event, which makes room for more.
    pub(crate) fn take(&self) -> Vec<TransportEvent> {
        let mut held = self.held();
        held.data.clear();
        held.opened.clear();
        held.gone.clear();
        let taken = std::mem::take(&mut held.queue).into();
        drop(held);
        self.room.notify_waiters();
        taken
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    const STREAM: [u8; 16] = [1; 16];
    const PEER: HostId = HostId([2; 32]);
    /// Long enough to show that a caller is waiting. The clock is paused, so it takes no time.
    const WHILE: Duration = Duration::from_secs(1);

    async fn waits(delivery: impl std::future::Future) -> bool {
        timeout(WHILE, delivery).await.is_err()
    }

    async fn fill(events: &Events) {
        let mut seq = 0;
        while !waits(events.data(STREAM, seq, vec![0; 64 * 1024])).await {
            seq += 1;
        }
        let unread = events.held().data[&STREAM];
        assert!(unread <= STREAM_BUFFER_BYTES, "{unread}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_stream_waits_until_its_data_is_read_and_holds_up_no_other() {
        let events = Events::default();
        fill(&events).await;
        assert!(!waits(events.data([9; 16], 1, vec![0; 64 * 1024])).await);
        let (delivered, ()) = tokio::join!(
            timeout(WHILE, events.data(STREAM, 99, vec![0; 64 * 1024])),
            async {
                tokio::task::yield_now().await;
                events.take();
            }
        );
        assert!(delivered.is_ok());
        assert_eq!(events.take().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_stream_still_takes_a_whole_replay() {
        for frames in [
            vec![MAX_STREAM_PAYLOAD],
            vec![0; STREAM_BUFFER_BYTES / buffered_cost(0)],
        ] {
            let events = Events::default();
            fill(&events).await;
            let resuming = events.resuming(STREAM);
            for (seq, len) in (1..).zip(frames) {
                assert!(!waits(events.data(STREAM, seq, vec![0; len])).await);
            }
            drop(resuming);
            assert!(waits(events.data(STREAM, 0, Vec::new())).await);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unread_openings_and_disconnections_are_bounded() {
        let events = Events::default();
        let opened = || TransportEvent::PeerDisconnected {
            peer_id: PEER,
            reason: "stands for an opening".to_owned(),
        };
        for _ in 0..MAX_STREAMS_PER_PEER {
            assert!(!waits(events.opened(PEER, opened())).await);
        }
        assert!(waits(events.opened(PEER, opened())).await);
        for _ in 0..1_000 {
            events.disconnected(PEER, String::new());
        }
        assert_eq!(events.take().len(), MAX_STREAMS_PER_PEER + 1);
    }
}
