//! The announcer role of a relay hub (`conformance/spec/discovery.md` mailboxes,
//! `conformance/spec/data-domain.md`), mirrored from
//! the TypeScript core's `domain/hub-mailbox.ts`.
//!
//! A `HubMailbox` holds other devices' `core/data` logs while those devices
//! are offline so peers reconnecting later can catch up from the hub. Only the
//! device that owns a log may append to it (`data-have` / `data-entries`), while
//! any registered peer may read from it (`data-request`). The hub says which
//! device a frame comes from, and decides how sure of that it must be. Configurable bounds prevent unbounded
//! growth: max log count, max total bytes and entries per log, and max single
//! entry size.

use std::sync::Arc;

use wire_mesh_wire::data::{DataEntriesFrame, DataHaveFrame};
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::Frame;

use crate::domain::data_sync::{
    handle_data_entries, handle_data_have, handle_data_request, head_seq_for, DataEntriesOutcome,
};
use crate::domain::room_path::device_id_to_hex;
use crate::ports::{CoreError, KeyValueStorage};

const LOG_COUNT_KEY: &str = "mailbox/log-count";

fn log_bytes_key(peer: &DeviceId) -> String {
    format!("mailbox/{}/bytes", device_id_to_hex(peer))
}

fn encode_count(value: usize) -> Vec<u8> {
    value.to_string().into_bytes()
}

async fn read_count(storage: &dyn KeyValueStorage, key: &str) -> Result<usize, CoreError> {
    let Some(raw) = storage.get(key).await? else {
        return Ok(0);
    };
    let text = std::str::from_utf8(&raw)
        .map_err(|_| CoreError::Storage(format!("mailbox counter at {key} is not valid UTF-8")))?;
    text.parse::<usize>()
        .map_err(|_| CoreError::Storage(format!("mailbox counter at {key} is not an integer")))
}

/// Capacity bounds for a [`HubMailbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxLimits {
    /// How many devices' logs the mailbox will hold at once.
    pub max_logs: usize,
    /// How many bytes of entries one log may hold in total.
    pub max_log_bytes: usize,
    /// How many entries one log may hold. Each takes storage of its own besides its bytes, even when it has none.
    pub max_log_entries: u64,
    /// How large one entry may be.
    pub max_entry_bytes: usize,
    /// Maximum number of entries returned per `data-entries` response.
    pub read_batch: u64,
}

impl Default for MailboxLimits {
    fn default() -> Self {
        Self {
            max_logs: 1_000,
            max_log_bytes: 16 * 1024 * 1024,
            max_log_entries: 256 * 1024,
            max_entry_bytes: 1024 * 1024,
            read_batch: 64,
        }
    }
}

/// Reason a mailbox refused an incoming `core/data` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxRefusalReason {
    NotTheOwner,
    UnregisteredSender,
    /// The writer has not proven it speaks for the log's device, and must.
    Unproven,
    LogLimit,
    SizeLimit,
    /// The log would hold more bytes or more entries than it may.
    EntryLimit,
    Gap,
}

impl MailboxRefusalReason {
    /// The name the refusal is logged under.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            MailboxRefusalReason::NotTheOwner => "not-the-owner",
            MailboxRefusalReason::UnregisteredSender => "unregistered-sender",
            MailboxRefusalReason::Unproven => "unproven",
            MailboxRefusalReason::LogLimit => "log-limit",
            MailboxRefusalReason::SizeLimit => "size-limit",
            MailboxRefusalReason::EntryLimit => "entry-limit",
            MailboxRefusalReason::Gap => "gap",
        }
    }
}

/// Whether `frame` is one of the `core/data` frames a mailbox handles.
#[must_use]
pub fn is_data_frame(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::DataHave(_) | Frame::DataRequest(_) | Frame::DataEntries(_)
    )
}

/// A quota-bounded store-and-forward `core/data` replicator for a relay hub.
#[derive(Clone)]
pub struct HubMailbox {
    storage: Arc<dyn KeyValueStorage>,
    limits: MailboxLimits,
    /// Held while a log is written, by every clone: what a write is checked against must still hold when it is recorded.
    writing: Arc<tokio::sync::Mutex<()>>,
}

impl core::fmt::Debug for HubMailbox {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HubMailbox")
            .field("limits", &self.limits)
            .finish()
    }
}

impl HubMailbox {
    /// Creates a new mailbox backed by `storage` enforcing `limits`.
    #[must_use]
    pub fn new(storage: Arc<dyn KeyValueStorage>, limits: MailboxLimits) -> Self {
        Self {
            storage,
            limits,
            writing: Arc::default(),
        }
    }

    /// Handles one incoming `core/data` frame (`DataHave`, `DataRequest`, or
    /// `DataEntries`). Returns `Ok(None)` for non-data frames, writes, or
    /// refused frames; invokes `on_refused` on refusal.
    ///
    /// # Errors
    ///
    /// Propagates storage I/O failures from `KeyValueStorage`.
    pub async fn handle(
        &self,
        sender: Option<&DeviceId>,
        frame: &Frame,
        mut on_refused: impl FnMut(MailboxRefusalReason),
    ) -> Result<Option<Frame>, CoreError> {
        let Some(sender) = sender else {
            if is_data_frame(frame) {
                on_refused(MailboxRefusalReason::UnregisteredSender);
            }
            return Ok(None);
        };
        match frame {
            Frame::DataHave(have) => self.handle_have(sender, have, &mut on_refused).await,
            Frame::DataEntries(entries) => {
                self.handle_entries(sender, entries, &mut on_refused).await
            }
            Frame::DataRequest(request) => {
                handle_data_request(self.storage.as_ref(), request, self.limits.read_batch)
                    .await
                    .map(|opt| opt.map(Frame::DataEntries))
            }
            _ => Ok(None),
        }
    }

    async fn handle_have(
        &self,
        sender: &DeviceId,
        frame: &DataHaveFrame,
        on_refused: &mut impl FnMut(MailboxRefusalReason),
    ) -> Result<Option<Frame>, CoreError> {
        if sender != &frame.peer {
            on_refused(MailboxRefusalReason::NotTheOwner);
            return Ok(None);
        }
        if head_seq_for(self.storage.as_ref(), &frame.peer).await? == 0
            && read_count(self.storage.as_ref(), LOG_COUNT_KEY).await? >= self.limits.max_logs
        {
            on_refused(MailboxRefusalReason::LogLimit);
            return Ok(None);
        }
        handle_data_have(self.storage.as_ref(), frame)
            .await
            .map(|opt| opt.map(Frame::DataRequest))
    }

    async fn handle_entries(
        &self,
        sender: &DeviceId,
        frame: &DataEntriesFrame,
        on_refused: &mut impl FnMut(MailboxRefusalReason),
    ) -> Result<Option<Frame>, CoreError> {
        if sender != &frame.peer {
            on_refused(MailboxRefusalReason::NotTheOwner);
            return Ok(None);
        }
        if frame
            .entries
            .iter()
            .any(|entry| entry.len() > self.limits.max_entry_bytes)
        {
            on_refused(MailboxRefusalReason::SizeLimit);
            return Ok(None);
        }
        if frame.entries.is_empty() {
            return Ok(None);
        }
        let _writing = self.writing.lock().await;
        let held = read_count(self.storage.as_ref(), &log_bytes_key(&frame.peer)).await?;
        let added: usize = frame.entries.iter().map(Vec::len).sum();
        if held.saturating_add(added) > self.limits.max_log_bytes {
            on_refused(MailboxRefusalReason::EntryLimit);
            return Ok(None);
        }
        let head = head_seq_for(self.storage.as_ref(), &frame.peer).await?;
        // The head counts the entries, since a log starts at one and has no gaps.
        if head.saturating_add(frame.entries.len() as u64) > self.limits.max_log_entries {
            on_refused(MailboxRefusalReason::EntryLimit);
            return Ok(None);
        }
        let is_new_log = head == 0;
        if is_new_log
            && read_count(self.storage.as_ref(), LOG_COUNT_KEY).await? >= self.limits.max_logs
        {
            on_refused(MailboxRefusalReason::LogLimit);
            return Ok(None);
        }
        let outcome = handle_data_entries(self.storage.as_ref(), frame).await?;
        if outcome != DataEntriesOutcome::Applied {
            on_refused(MailboxRefusalReason::Gap);
            return Ok(None);
        }
        self.storage
            .set(
                &log_bytes_key(&frame.peer),
                encode_count(held.saturating_add(added)),
            )
            .await?;
        if is_new_log {
            let count = read_count(self.storage.as_ref(), LOG_COUNT_KEY).await?;
            self.storage
                .set(LOG_COUNT_KEY, encode_count(count + 1))
                .await?;
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::memory_storage::MemoryStorage;
    use wire_mesh_wire::data::DataRequestFrame;

    fn dev(byte: u8) -> DeviceId {
        DeviceId([byte; 32])
    }

    #[tokio::test]
    async fn enforces_owner_and_quotas_and_serves_reads() {
        let storage = Arc::new(MemoryStorage::new());
        let mailbox = HubMailbox::new(
            storage,
            MailboxLimits {
                max_logs: 1,
                max_log_bytes: 10,
                max_log_entries: 10,
                max_entry_bytes: 6,
                read_batch: 4,
            },
        );
        let alice = dev(1);
        let bob = dev(2);

        // Unregistered sender is refused.
        let mut refused = Vec::new();
        let reply = mailbox
            .handle(
                None,
                &Frame::DataHave(DataHaveFrame {
                    peer: alice,
                    head_seq: 1,
                }),
                |r| refused.push(r),
            )
            .await
            .expect("handle");
        assert!(reply.is_none());
        assert_eq!(refused, vec![MailboxRefusalReason::UnregisteredSender]);

        // Bob cannot write to Alice's log.
        refused.clear();
        mailbox
            .handle(
                Some(&bob),
                &Frame::DataEntries(DataEntriesFrame {
                    peer: alice,
                    from_seq: 0,
                    entries: vec![b"hi".to_vec()],
                }),
                |r| refused.push(r),
            )
            .await
            .expect("handle");
        assert_eq!(refused, vec![MailboxRefusalReason::NotTheOwner]);

        // Entry exceeding max_entry_bytes is refused as SizeLimit.
        refused.clear();
        mailbox
            .handle(
                Some(&alice),
                &Frame::DataEntries(DataEntriesFrame {
                    peer: alice,
                    from_seq: 0,
                    entries: vec![vec![0xaa; 7]],
                }),
                |r| refused.push(r),
            )
            .await
            .expect("handle");
        assert_eq!(refused, vec![MailboxRefusalReason::SizeLimit]);

        // Alice writes two valid 5-byte entries (total 10 == max_log_bytes).
        refused.clear();
        mailbox
            .handle(
                Some(&alice),
                &Frame::DataEntries(DataEntriesFrame {
                    peer: alice,
                    from_seq: 0,
                    entries: vec![b"hello".to_vec(), b"world".to_vec()],
                }),
                |r| refused.push(r),
            )
            .await
            .expect("handle");
        assert!(refused.is_empty());

        // Next entry exceeds max_log_bytes -> EntryLimit.
        mailbox
            .handle(
                Some(&alice),
                &Frame::DataEntries(DataEntriesFrame {
                    peer: alice,
                    from_seq: 2,
                    entries: vec![b"x".to_vec()],
                }),
                |r| refused.push(r),
            )
            .await
            .expect("handle");
        assert_eq!(refused, vec![MailboxRefusalReason::EntryLimit]);

        // Second log exceeds max_logs=1 -> LogLimit.
        refused.clear();
        mailbox
            .handle(
                Some(&bob),
                &Frame::DataHave(DataHaveFrame {
                    peer: bob,
                    head_seq: 1,
                }),
                |r| refused.push(r),
            )
            .await
            .expect("handle");
        assert_eq!(refused, vec![MailboxRefusalReason::LogLimit]);

        // Bob can read Alice's stored entries.
        let reply = mailbox
            .handle(
                Some(&bob),
                &Frame::DataRequest(DataRequestFrame {
                    peer: alice,
                    from_seq: 0,
                }),
                |r| refused.push(r),
            )
            .await
            .expect("read");
        assert_eq!(
            reply,
            Some(Frame::DataEntries(DataEntriesFrame {
                peer: alice,
                from_seq: 0,
                entries: vec![b"hello".to_vec(), b"world".to_vec()],
            }))
        );
    }

    fn entries(peer: DeviceId, from_seq: u64, entries: Vec<Vec<u8>>) -> Frame {
        Frame::DataEntries(DataEntriesFrame {
            peer,
            from_seq,
            entries,
        })
    }

    #[tokio::test]
    async fn a_log_holds_a_bounded_number_of_entries_however_small() {
        let mailbox = HubMailbox::new(
            Arc::new(MemoryStorage::new()),
            MailboxLimits {
                max_log_entries: 20,
                ..MailboxLimits::default()
            },
        );
        let mut refused = Vec::new();
        for from_seq in [0, 10, 20] {
            mailbox
                .handle(
                    Some(&dev(1)),
                    &entries(dev(1), from_seq, vec![Vec::new(); 10]),
                    |r| refused.push(r),
                )
                .await
                .expect("handle");
        }
        assert_eq!(refused, [MailboxRefusalReason::EntryLimit]);
    }

    #[tokio::test]
    async fn a_frame_without_entries_takes_no_storage() {
        let storage = Arc::new(MemoryStorage::new());
        let mailbox = HubMailbox::new(storage.clone(), MailboxLimits::default());
        mailbox
            .handle(Some(&dev(1)), &entries(dev(1), 0, Vec::new()), |_| ())
            .await
            .expect("handle");
        assert!(storage.keys("").await.expect("keys").is_empty());
    }

    /// Storage that lets other tasks run before each operation, as one that does I/O does.
    struct Yielding(MemoryStorage);

    #[async_trait::async_trait]
    impl KeyValueStorage for Yielding {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
            tokio::task::yield_now().await;
            self.0.get(key).await
        }

        async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
            tokio::task::yield_now().await;
            self.0.set(key, value).await
        }

        async fn delete(&self, key: &str) -> Result<(), CoreError> {
            tokio::task::yield_now().await;
            self.0.delete(key).await
        }

        async fn keys(&self, prefix: &str) -> Result<Vec<String>, CoreError> {
            self.0.keys(prefix).await
        }
    }

    #[tokio::test]
    async fn logs_started_at_once_are_counted_one_by_one() {
        let mailbox = HubMailbox::new(
            Arc::new(Yielding(MemoryStorage::new())),
            MailboxLimits {
                max_logs: 1,
                ..MailboxLimits::default()
            },
        );
        let start = |byte: u8| {
            let mailbox = mailbox.clone();
            async move {
                let mut refused = 0;
                mailbox
                    .handle(
                        Some(&dev(byte)),
                        &entries(dev(byte), 0, vec![vec![byte]]),
                        |_| refused += 1,
                    )
                    .await
                    .expect("handle");
                refused
            }
        };
        let (a, b, c) = tokio::join!(start(1), start(2), start(3));
        assert_eq!(a + b + c, 2);
    }
}
