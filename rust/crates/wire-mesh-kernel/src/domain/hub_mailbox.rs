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
//!
//! A log is never dropped for being full or old alone. When a new one needs
//! room, one that has gone unheard for long enough makes way for it, unless its
//! device has proven itself to the hub.

use std::collections::HashMap;
use std::sync::Arc;

use crate::wire::data::{DataEntriesFrame, DataHaveFrame, DataResetFrame};
use crate::wire::identity::DeviceId;
use crate::wire::Frame;

use crate::domain::data_sync::{
    clear_log, handle_data_entries, handle_data_have, handle_data_request, head_seq_for,
    DataEntriesOutcome,
};
use crate::domain::proven_devices::ProvenDevices;
use crate::domain::room_path::{device_id_from_hex, device_id_to_hex};
use crate::ports::{CoreError, KeyValueStorage, SourceTag};

const PREFIX: &str = "mailbox/";
/// Written for the versions that count logs by it. This one counts the logs it finds.
const LOG_COUNT_KEY: &str = "mailbox/log-count";

fn log_bytes_key(peer: &DeviceId) -> String {
    format!("mailbox/{}/bytes", device_id_to_hex(peer))
}

/// Every log has this key from its first entry on, also once it has been reset.
fn device_of_bytes_key(key: &str) -> Option<DeviceId> {
    device_id_from_hex(key.strip_prefix(PREFIX)?.strip_suffix("/bytes")?)
}

/// Under it is when the log's device was last heard from, in Unix milliseconds, followed by the source the log was started from when that is known.
fn log_info_key(peer: &DeviceId) -> String {
    format!("mailbox/{}/info", device_id_to_hex(peer))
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

const MS_PER_DAY: u64 = 24 * 60 * 60 * 1_000;

/// How far the time a device was last heard from may lag behind, so that an announcement seldom takes a write.
const HEARD_GRANULARITY_MS: u64 = MS_PER_DAY;

/// Capacity bounds for a [`HubMailbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxLimits {
    /// How many devices' logs the mailbox will hold at once.
    pub max_logs: usize,
    /// How many of them may have been started from one source ([`SourceTag`]). It does not hold for a sender whose source is not known.
    pub max_logs_per_source: usize,
    /// How long a device that has not proven itself goes unheard, in milliseconds, before its log may make way for a new one.
    pub idle_ms: u64,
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
            max_logs_per_source: 64,
            idle_ms: 30 * MS_PER_DAY,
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
    /// The hub's operator has banned the log's device.
    Banned,
    LogLimit,
    /// As many logs as may come from the sender's source were started from it.
    SourceLimit,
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
            MailboxRefusalReason::Banned => "banned",
            MailboxRefusalReason::LogLimit => "log-limit",
            MailboxRefusalReason::SourceLimit => "source-limit",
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
        Frame::DataHave(_) | Frame::DataRequest(_) | Frame::DataEntries(_) | Frame::DataReset(_)
    )
}

/// Who sent a frame, as the hub knows it, and when.
#[derive(Debug, Clone, Copy)]
pub struct MailboxSender<'a> {
    /// The device the hub takes the frame to come from.
    pub device: DeviceId,
    /// Where its connection comes from.
    pub source: Option<SourceTag>,
    /// The time, in Unix milliseconds.
    pub now_ms: u64,
    /// The devices whose logs never make way for others, when the hub has clients prove their devices.
    pub proven: Option<&'a ProvenDevices>,
}

/// What the mailbox knows of a log besides its entries.
#[derive(Debug, Clone, Copy)]
struct Log {
    /// Where the connection that started it came from.
    source: Option<SourceTag>,
    heard_at_ms: u64,
    /// Whether its device is known to have proven itself. It is looked up when it matters, and a device that has stays so.
    proven: bool,
}

type Logs = HashMap<DeviceId, Log>;

/// Whether a new log has a place.
enum Room {
    Free,
    /// Once this log is gone.
    InPlaceOf(DeviceId),
    None(MailboxRefusalReason),
}

/// A quota-bounded store-and-forward `core/data` replicator for a relay hub.
#[derive(Clone)]
pub struct HubMailbox {
    storage: Arc<dyn KeyValueStorage>,
    limits: MailboxLimits,
    /// Held while a log is written, by every clone: what a write is checked against must still hold when it is recorded. It holds the logs there are, once they have been read from the storage.
    writing: Arc<tokio::sync::Mutex<Option<Logs>>>,
}

impl core::fmt::Debug for HubMailbox {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HubMailbox")
            .field("limits", &self.limits)
            .finish()
    }
}

impl HubMailbox {
    /// Creates a new mailbox backed by `storage` enforcing `limits`. Nothing else may write to the logs in `storage` meanwhile.
    #[must_use]
    pub fn new(storage: Arc<dyn KeyValueStorage>, limits: MailboxLimits) -> Self {
        Self {
            storage,
            limits,
            writing: Arc::default(),
        }
    }

    /// Whether the mailbox holds a log of `device`, which it does from the first entry on, also once the log has been reset.
    ///
    /// # Errors
    ///
    /// Propagates storage I/O failures from `KeyValueStorage`.
    pub async fn holds_log_of(&self, device: &DeviceId) -> Result<bool, CoreError> {
        Ok(self.storage.get(&log_bytes_key(device)).await?.is_some())
    }

    /// Notes that `devices` have announced themselves at `now_ms`, so that the log of one that has nothing new to write is not taken for abandoned.
    ///
    /// It reads no log but theirs. A hub that sleeps between messages has none in memory when an announcement wakes it, and reading them all each time would cost far more than the announcement.
    ///
    /// # Errors
    ///
    /// Propagates storage I/O failures from `KeyValueStorage`.
    pub async fn heard_from(&self, devices: &[DeviceId], now_ms: u64) -> Result<(), CoreError> {
        let mut writing = self.writing.lock().await;
        if let Some(mut logs) = writing.take() {
            for device in devices {
                self.hear(&mut logs, device, now_ms).await?;
            }
            *writing = Some(logs);
            return Ok(());
        }
        for device in devices {
            if let Some(log) = self.stored_log(device).await? {
                self.hear(&mut Logs::from([(*device, log)]), device, now_ms)
                    .await?;
            }
        }
        Ok(())
    }

    /// Handles one incoming `core/data` frame. A `DataHave` is answered with a
    /// `DataRequest` for what the log lacks, a `DataRequest` with
    /// `DataEntries`, and a `DataReset` with a `DataHave` once the log is
    /// empty; the caller must have made sure that the sender of a `DataReset`
    /// is the device. Returns `Ok(None)` for non-data frames, writes, or
    /// refused frames; invokes `on_refused` on refusal.
    ///
    /// # Errors
    ///
    /// Propagates storage I/O failures from `KeyValueStorage`.
    pub async fn handle(
        &self,
        sender: Option<&MailboxSender<'_>>,
        frame: &Frame,
        mut on_refused: impl FnMut(MailboxRefusalReason),
    ) -> Result<Option<Frame>, CoreError> {
        let Some(sender) = sender else {
            if is_data_frame(frame) {
                on_refused(MailboxRefusalReason::UnregisteredSender);
            }
            return Ok(None);
        };
        let owner = match frame {
            Frame::DataRequest(request) => {
                return handle_data_request(self.storage.as_ref(), request, self.limits.read_batch)
                    .await
                    .map(|opt| opt.map(Frame::DataEntries));
            }
            Frame::DataHave(have) => have.peer,
            Frame::DataEntries(entries) => entries.peer,
            Frame::DataReset(reset) => reset.peer,
            _ => return Ok(None),
        };
        if sender.device != owner {
            on_refused(MailboxRefusalReason::NotTheOwner);
            return Ok(None);
        }
        let mut writing = self.writing.lock().await;
        // Put back only when all went well: after a failure the storage says what there is.
        let mut logs = match writing.take() {
            Some(logs) => logs,
            None => self.load(sender.now_ms).await?,
        };
        let handled = match frame {
            Frame::DataHave(have) => self.handle_have(&mut logs, sender, have).await?,
            Frame::DataEntries(entries) => self.handle_entries(&mut logs, sender, entries).await?,
            Frame::DataReset(reset) => Ok(Some(self.reset(&mut logs, sender, reset).await?)),
            _ => Ok(None),
        };
        *writing = Some(logs);
        Ok(handled.unwrap_or_else(|reason| {
            on_refused(reason);
            None
        }))
    }

    /// The logs in the storage. One that a version without this information wrote counts as heard from now, since nothing says how long ago it was.
    async fn load(&self, now_ms: u64) -> Result<Logs, CoreError> {
        let mut logs = Logs::new();
        for key in self.storage.keys(PREFIX).await? {
            let Some(device) = device_of_bytes_key(&key) else {
                continue;
            };
            let log = match self.stored_log(&device).await? {
                Some(log) => log,
                None => {
                    let log = Log {
                        source: None,
                        heard_at_ms: now_ms,
                        proven: false,
                    };
                    self.write_info(&device, &log).await?;
                    log
                }
            };
            logs.insert(device, log);
        }
        Ok(logs)
    }

    /// What is stored about `device`'s log, or `None` when it has none or a version without this information wrote it.
    async fn stored_log(&self, device: &DeviceId) -> Result<Option<Log>, CoreError> {
        let info_key = log_info_key(device);
        let Some(raw) = self.storage.get(&info_key).await? else {
            return Ok(None);
        };
        log_from_info(&raw).map(Some).ok_or_else(|| {
            CoreError::Storage(format!("what is stored under {info_key} cannot be read"))
        })
    }

    async fn write_info(&self, device: &DeviceId, log: &Log) -> Result<(), CoreError> {
        let info = match log.source {
            Some(source) => format!("{} {source}", log.heard_at_ms),
            None => log.heard_at_ms.to_string(),
        };
        self.storage
            .set(&log_info_key(device), info.into_bytes())
            .await
    }

    /// Notes that `device`'s log, if there is one, is still in use.
    async fn hear(&self, logs: &mut Logs, device: &DeviceId, now_ms: u64) -> Result<(), CoreError> {
        let Some(log) = logs.get_mut(device) else {
            return Ok(());
        };
        if now_ms.saturating_sub(log.heard_at_ms) < HEARD_GRANULARITY_MS {
            return Ok(());
        }
        log.heard_at_ms = now_ms;
        self.write_info(device, log).await
    }

    /// Whether a log of `sender`'s, which has none, can be started.
    async fn room(&self, logs: &mut Logs, sender: &MailboxSender<'_>) -> Result<Room, CoreError> {
        let from_source = |log: &Log| sender.source.is_some() && log.source == sender.source;
        let started = logs.values().filter(|log| from_source(log)).count();
        let source_is_full = started >= self.limits.max_logs_per_source && sender.source.is_some();
        let reason = if source_is_full {
            MailboxRefusalReason::SourceLimit
        } else if logs.len() >= self.limits.max_logs {
            MailboxRefusalReason::LogLimit
        } else {
            return Ok(Room::Free);
        };
        loop {
            let longest_unheard = logs
                .iter_mut()
                .filter(|(_, log)| !log.proven && (!source_is_full || from_source(log)))
                .min_by_key(|(_, log)| log.heard_at_ms)
                .filter(|(_, log)| {
                    sender.now_ms.saturating_sub(log.heard_at_ms) >= self.limits.idle_ms
                });
            let Some((device, log)) = longest_unheard else {
                return Ok(Room::None(reason));
            };
            log.proven = match sender.proven {
                Some(proven) => proven.contains(device).await?,
                None => false,
            };
            if !log.proven {
                return Ok(Room::InPlaceOf(*device));
            }
        }
    }

    async fn remove(&self, logs: &mut Logs, device: &DeviceId) -> Result<(), CoreError> {
        clear_log(self.storage.as_ref(), device).await?;
        self.storage.delete(&log_info_key(device)).await?;
        self.storage.delete(&log_bytes_key(device)).await?;
        logs.remove(device);
        Ok(())
    }

    /// Starts the sender's log, empty, or says why it cannot.
    async fn start(
        &self,
        logs: &mut Logs,
        sender: &MailboxSender<'_>,
    ) -> Result<Result<(), MailboxRefusalReason>, CoreError> {
        loop {
            match self.room(logs, sender).await? {
                Room::Free => break,
                Room::InPlaceOf(idle) => self.remove(logs, &idle).await?,
                Room::None(reason) => return Ok(Err(reason)),
            }
        }
        let log = Log {
            source: sender.source,
            heard_at_ms: sender.now_ms,
            proven: false,
        };
        self.write_info(&sender.device, &log).await?;
        self.storage
            .set(&log_bytes_key(&sender.device), encode_count(0))
            .await?;
        logs.insert(sender.device, log);
        self.storage
            .set(LOG_COUNT_KEY, encode_count(logs.len()))
            .await?;
        Ok(Ok(()))
    }

    async fn handle_have(
        &self,
        logs: &mut Logs,
        sender: &MailboxSender<'_>,
        frame: &DataHaveFrame,
    ) -> Result<Result<Option<Frame>, MailboxRefusalReason>, CoreError> {
        if logs.contains_key(&frame.peer) {
            self.hear(logs, &sender.device, sender.now_ms).await?;
        } else if let Room::None(reason) = self.room(logs, sender).await? {
            return Ok(Err(reason));
        }
        let request = handle_data_have(self.storage.as_ref(), frame).await?;
        Ok(Ok(request.map(Frame::DataRequest)))
    }

    async fn handle_entries(
        &self,
        logs: &mut Logs,
        sender: &MailboxSender<'_>,
        frame: &DataEntriesFrame,
    ) -> Result<Result<Option<Frame>, MailboxRefusalReason>, CoreError> {
        if frame
            .entries
            .iter()
            .any(|entry| entry.len() > self.limits.max_entry_bytes)
        {
            return Ok(Err(MailboxRefusalReason::SizeLimit));
        }
        if frame.entries.is_empty() {
            return Ok(Ok(None));
        }
        let held = read_count(self.storage.as_ref(), &log_bytes_key(&frame.peer)).await?;
        let added: usize = frame.entries.iter().map(Vec::len).sum();
        if held.saturating_add(added) > self.limits.max_log_bytes {
            return Ok(Err(MailboxRefusalReason::EntryLimit));
        }
        let head = head_seq_for(self.storage.as_ref(), &frame.peer).await?;
        // The head counts the entries, since a log starts at one and has no gaps.
        if head.saturating_add(frame.entries.len() as u64) > self.limits.max_log_entries {
            return Ok(Err(MailboxRefusalReason::EntryLimit));
        }
        // Checked before a log makes way for this one.
        if frame.from_seq != head {
            return Ok(Err(MailboxRefusalReason::Gap));
        }
        if logs.contains_key(&frame.peer) {
            self.hear(logs, &sender.device, sender.now_ms).await?;
        } else if let Err(reason) = self.start(logs, sender).await? {
            return Ok(Err(reason));
        }
        if handle_data_entries(self.storage.as_ref(), frame).await? != DataEntriesOutcome::Applied {
            return Ok(Err(MailboxRefusalReason::Gap));
        }
        self.storage
            .set(
                &log_bytes_key(&frame.peer),
                encode_count(held.saturating_add(added)),
            )
            .await?;
        Ok(Ok(None))
    }

    /// Empties the sender's log. It keeps its place among the logs, so that starting over is no way to have started more of them.
    async fn reset(
        &self,
        logs: &mut Logs,
        sender: &MailboxSender<'_>,
        frame: &DataResetFrame,
    ) -> Result<Frame, CoreError> {
        clear_log(self.storage.as_ref(), &frame.peer).await?;
        if logs.contains_key(&frame.peer) {
            self.storage
                .set(&log_bytes_key(&frame.peer), encode_count(0))
                .await?;
            self.hear(logs, &sender.device, sender.now_ms).await?;
        }
        Ok(Frame::DataHave(DataHaveFrame {
            peer: frame.peer,
            head_seq: 0,
        }))
    }
}

fn log_from_info(raw: &[u8]) -> Option<Log> {
    let text = std::str::from_utf8(raw).ok()?;
    let (heard, source) = match text.split_once(' ') {
        Some((heard, source)) => (heard, Some(source.parse().ok()?)),
        None => (text, None),
    };
    Some(Log {
        source,
        heard_at_ms: heard.parse().ok()?,
        proven: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::memory_storage::MemoryStorage;
    use crate::domain::proven_devices::ProvenLimits;
    use crate::wire::data::DataRequestFrame;

    fn dev(byte: u8) -> DeviceId {
        DeviceId([byte; 32])
    }

    fn by(device: DeviceId) -> MailboxSender<'static> {
        MailboxSender {
            device,
            source: None,
            now_ms: 0,
            proven: None,
        }
    }

    #[tokio::test]
    async fn enforces_owner_and_quotas_and_serves_reads() {
        let storage = Arc::new(MemoryStorage::new());
        let mailbox = HubMailbox::new(
            storage,
            MailboxLimits {
                max_logs: 1,
                max_logs_per_source: 1,
                idle_ms: MS_PER_DAY,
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
                Some(&by(bob)),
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
                Some(&by(alice)),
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
                Some(&by(alice)),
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
                Some(&by(alice)),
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
                Some(&by(bob)),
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
                Some(&by(bob)),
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
                    Some(&by(dev(1))),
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
            .handle(Some(&by(dev(1))), &entries(dev(1), 0, Vec::new()), |_| ())
            .await
            .expect("handle");
        assert!(storage.keys("").await.expect("keys").is_empty());
    }

    /// Storage that cannot be listed.
    struct Unlistable(Arc<MemoryStorage>);

    #[async_trait::async_trait]
    impl KeyValueStorage for Unlistable {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
            self.0.get(key).await
        }

        async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
            self.0.set(key, value).await
        }

        async fn delete(&self, key: &str) -> Result<(), CoreError> {
            self.0.delete(key).await
        }

        async fn keys(&self, _: &str) -> Result<Vec<String>, CoreError> {
            Err(CoreError::Storage("listed".to_owned()))
        }
    }

    #[tokio::test]
    async fn an_announcement_to_a_hub_that_just_woke_reads_no_log_but_its_own() {
        const NOW: u64 = 1_900_000_000_000;
        let storage = Arc::new(MemoryStorage::new());
        let key = log_info_key(&dev(1));
        storage
            .set(&key, NOW.to_string().into_bytes())
            .await
            .expect("set");
        let woken = || {
            HubMailbox::new(
                Arc::new(Unlistable(Arc::clone(&storage))),
                MailboxLimits::default(),
            )
        };
        for (now_ms, heard_at_ms) in [
            (NOW + HEARD_GRANULARITY_MS - 1, NOW),
            (NOW + HEARD_GRANULARITY_MS, NOW + HEARD_GRANULARITY_MS),
        ] {
            woken()
                .heard_from(&[dev(1), dev(2)], now_ms)
                .await
                .expect("heard without a listing");
            assert_eq!(
                storage.get(&key).await.expect("get"),
                Some(heard_at_ms.to_string().into_bytes())
            );
        }
        assert_eq!(
            storage.get(&log_info_key(&dev(2))).await.expect("get"),
            None,
            "a device without a log gets none"
        );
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
                        Some(&by(dev(byte))),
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

    fn from(address: &str) -> Option<SourceTag> {
        Some(SourceTag::of(address.parse().expect("an address")))
    }

    /// What became of a frame that adds one entry to the log of `sender`'s device.
    async fn append(
        mailbox: &HubMailbox,
        sender: &MailboxSender<'_>,
        from_seq: u64,
    ) -> Option<MailboxRefusalReason> {
        let mut refused = None;
        let frame = entries(sender.device, from_seq, vec![vec![1]]);
        mailbox
            .handle(Some(sender), &frame, |reason| refused = Some(reason))
            .await
            .expect("handle");
        refused
    }

    /// How a `data-have` of one entry is answered: with a request from `Ok`, or a refusal.
    async fn offer(
        mailbox: &HubMailbox,
        sender: &MailboxSender<'_>,
    ) -> Result<Option<u64>, MailboxRefusalReason> {
        let mut refused = None;
        let frame = Frame::DataHave(DataHaveFrame {
            peer: sender.device,
            head_seq: 1,
        });
        let reply = mailbox
            .handle(Some(sender), &frame, |reason| refused = Some(reason))
            .await
            .expect("handle");
        match (refused, reply) {
            (Some(reason), None) => Err(reason),
            (None, Some(Frame::DataRequest(request))) => Ok(Some(request.from_seq)),
            (None, None) => Ok(None),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn one_source_starts_a_bounded_number_of_logs() {
        let limits = MailboxLimits {
            max_logs_per_source: 2,
            ..MailboxLimits::default()
        };
        let storage = Arc::new(MemoryStorage::new());
        let mailbox = HubMailbox::new(storage.clone(), limits);
        let sender = |byte, source| MailboxSender {
            source,
            ..by(dev(byte))
        };
        let (here, there) = (from("192.0.2.1"), from("192.0.2.2"));
        let limited = Some(MailboxRefusalReason::SourceLimit);
        for byte in [1, 2] {
            assert_eq!(append(&mailbox, &sender(byte, here), 0).await, None);
        }
        // Also for a mailbox that finds the logs in its storage.
        for mailbox in [mailbox, HubMailbox::new(storage, limits)] {
            assert_eq!(append(&mailbox, &sender(3, here), 0).await, limited);
            assert_eq!(
                offer(&mailbox, &sender(3, here)).await,
                Err(MailboxRefusalReason::SourceLimit)
            );
            assert_eq!(offer(&mailbox, &sender(3, there)).await, Ok(Some(0)));
        }
    }

    #[tokio::test]
    async fn the_logs_of_one_source_keep_no_other_from_starting_one() {
        let mailbox = HubMailbox::new(
            Arc::new(MemoryStorage::new()),
            MailboxLimits {
                max_logs_per_source: 1,
                ..MailboxLimits::default()
            },
        );
        for (byte, source) in [
            (1, from("192.0.2.1")),
            (2, from("192.0.2.2")),
            (3, None),
            (4, None),
        ] {
            let sender = MailboxSender {
                source,
                ..by(dev(byte))
            };
            assert_eq!(append(&mailbox, &sender, 0).await, None);
        }
        // Whoever has a log goes on writing it.
        let sender = MailboxSender {
            source: from("192.0.2.1"),
            ..by(dev(1))
        };
        assert_eq!(append(&mailbox, &sender, 1).await, None);
    }

    #[tokio::test]
    async fn only_an_unproven_log_left_alone_for_long_makes_way() {
        const IDLE: u64 = 10 * MS_PER_DAY;
        let storage = Arc::new(MemoryStorage::new());
        let mailbox = HubMailbox::new(
            storage.clone(),
            MailboxLimits {
                max_logs: 3,
                idle_ms: IDLE,
                ..MailboxLimits::default()
            },
        );
        let proven = ProvenDevices::new(storage.clone(), ProvenLimits::default());
        proven.remember_owner(&dev(1)).await.expect("remember");
        let at = |byte, now_ms| MailboxSender {
            now_ms,
            proven: Some(&proven),
            ..by(dev(byte))
        };
        // The first has proven itself, the second is heard from again, and the third is neither.
        for byte in [1, 2, 3] {
            assert_eq!(append(&mailbox, &at(byte, 0), 0).await, None);
        }
        assert_eq!(offer(&mailbox, &at(2, MS_PER_DAY)).await, Ok(None));

        let full = Some(MailboxRefusalReason::LogLimit);
        assert_eq!(append(&mailbox, &at(4, IDLE - 1), 0).await, full);
        // Neither an offer nor entries that cannot be taken remove anything.
        assert_eq!(offer(&mailbox, &at(4, IDLE)).await, Ok(Some(0)));
        assert_eq!(
            append(&mailbox, &at(4, IDLE), 5).await,
            Some(MailboxRefusalReason::Gap)
        );
        for byte in [1, 2, 3] {
            assert_eq!(mailbox.holds_log_of(&dev(byte)).await, Ok(true));
        }
        assert_eq!(append(&mailbox, &at(4, IDLE), 0).await, None);
        for (byte, held) in [(1, true), (2, true), (3, false), (4, true)] {
            assert_eq!(mailbox.holds_log_of(&dev(byte)).await, Ok(held), "{byte}");
        }
        let gone = device_id_to_hex(&dev(3));
        let keys = storage.keys("").await.expect("keys");
        assert!(keys.iter().all(|key| !key.contains(&gone)), "{keys:?}");
        assert_eq!(
            storage.get(LOG_COUNT_KEY).await,
            Ok(Some(encode_count(3))),
            "an earlier version counts by this"
        );
        assert_eq!(append(&mailbox, &at(5, IDLE), 0).await, full);
    }

    #[tokio::test]
    async fn a_log_an_earlier_version_wrote_counts_as_heard_from_when_it_is_found() {
        const NOW: u64 = 1_861_833_600_000;
        let storage = Arc::new(MemoryStorage::new());
        let old = device_id_to_hex(&dev(1));
        for (key, value) in [
            (format!("data/{old}/head"), "1"),
            (format!("data/{old}/entry/1"), "x"),
            (format!("mailbox/{old}/bytes"), "1"),
            (LOG_COUNT_KEY.to_owned(), "1"),
        ] {
            storage
                .set(&key, value.as_bytes().to_vec())
                .await
                .expect("set");
        }
        let limits = MailboxLimits {
            max_logs: 1,
            ..MailboxLimits::default()
        };
        let at = |now_ms| MailboxSender {
            now_ms,
            ..by(dev(2))
        };
        let full = Some(MailboxRefusalReason::LogLimit);
        for now_ms in [NOW, NOW + limits.idle_ms - 1] {
            let mailbox = HubMailbox::new(storage.clone(), limits);
            assert_eq!(append(&mailbox, &at(now_ms), 0).await, full);
        }
        let mailbox = HubMailbox::new(storage, limits);
        let owner = MailboxSender {
            now_ms: NOW,
            ..by(dev(1))
        };
        assert_eq!(append(&mailbox, &owner, 1).await, None);
        assert_eq!(append(&mailbox, &at(NOW + limits.idle_ms), 0).await, None);
    }

    #[tokio::test]
    async fn a_reset_log_is_empty_and_keeps_its_place() {
        let storage = Arc::new(MemoryStorage::new());
        let limits = MailboxLimits {
            max_logs: 1,
            max_log_entries: 1,
            ..MailboxLimits::default()
        };
        let mailbox = HubMailbox::new(storage.clone(), limits);
        assert_eq!(append(&mailbox, &by(dev(1)), 0).await, None);
        assert_eq!(
            append(&mailbox, &by(dev(1)), 1).await,
            Some(MailboxRefusalReason::EntryLimit)
        );
        let reset = Frame::DataReset(DataResetFrame { peer: dev(1) });
        let mut refused = Vec::new();
        let reply = mailbox
            .handle(Some(&by(dev(2))), &reset, |reason| refused.push(reason))
            .await;
        assert_eq!(reply, Ok(None));
        assert_eq!(refused, [MailboxRefusalReason::NotTheOwner]);
        let reply = mailbox
            .handle(Some(&by(dev(1))), &reset, |reason| refused.push(reason))
            .await;
        let empty = Frame::DataHave(DataHaveFrame {
            peer: dev(1),
            head_seq: 0,
        });
        assert_eq!(reply, Ok(Some(empty)));
        assert_eq!(refused.len(), 1);
        assert!(storage.keys("data/").await.expect("keys").is_empty());
        for mailbox in [&mailbox, &HubMailbox::new(storage, limits)] {
            assert_eq!(
                append(mailbox, &by(dev(2)), 0).await,
                Some(MailboxRefusalReason::LogLimit)
            );
        }
        assert_eq!(append(&mailbox, &by(dev(1)), 0).await, None);
    }
}
