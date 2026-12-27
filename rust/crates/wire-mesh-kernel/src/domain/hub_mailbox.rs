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
//! entry size. A hub that pays for what it writes can bound that too, with a
//! [`WriteBudget`].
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
    read_entries, records_to_clear, shorten_log, DataEntriesOutcome, CLEARED_AT_ONCE,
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

/// Under it are the number of the log's entries, the oldest, that were stored without paying for their removal ([`WriteBudget`]), and their size in bytes. All of them were when a log has no such note: nothing bounded its writes. Entries stored by a version that knows no budget, after this one noted something, pass for paid.
fn log_unpaid_key(peer: &DeviceId) -> String {
    format!("mailbox/{}/unpaid", device_id_to_hex(peer))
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

/// Bounds how much the senders of one source have a [`HubMailbox`] write, for a hub whose storage charges for each record written or removed.
pub trait WriteBudget: Send + Sync {
    /// Whether a sender from `source` may, at `now_ms` in Unix milliseconds, have `records` more records written or removed. When it may, they count as spent.
    fn spend(&self, source: Option<SourceTag>, now_ms: u64, records: u64) -> bool;
}

/// What an entry costs: it is written, and removed again when its log is. Paying for both at once leaves little to pay when a log is emptied or makes way.
const RECORDS_PER_ENTRY: u64 = 2;

/// What a frame of entries costs besides them: the head and the size of the log.
const RECORDS_PER_APPEND: u64 = 2;

/// What a new log costs besides its entries: its information, its size, its note of unpaid entries, the number of logs and the record of its proven device are written, and the first three removed again.
const RECORDS_PER_LOG: u64 = 8;

/// What emptying a log costs besides its entries and its head: its size is written before and after, and its note of unpaid entries.
const RECORDS_PER_CLEARING: u64 = 3;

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
    /// The sender's source has had the hub write as much as its [`WriteBudget`] allows for now.
    WriteBudget,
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
            MailboxRefusalReason::WriteBudget => "write-budget",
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

/// The oldest entries of a log, whose removal is not paid for.
#[derive(Debug, Clone, Copy)]
struct Unpaid {
    entries: u64,
    bytes: usize,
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
    budget: Option<Arc<dyn WriteBudget>>,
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
            budget: None,
            writing: Arc::default(),
        }
    }

    /// Has every entry, every reset and every log that makes way spend from `budget`, and refuses what it does not allow. What has been removed of a log when the budget ends stays removed, and the next attempt goes on from there. Reading a log costs nothing. Neither does noting that its device was heard from, which is done once a day at most, or for a log of an earlier version that has no such note, once.
    #[must_use]
    pub fn with_budget(mut self, budget: Arc<dyn WriteBudget>) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Whether `sender` may have `records` written or removed, which it has then spent.
    fn spend(&self, sender: &MailboxSender<'_>, records: u64) -> bool {
        self.budget
            .as_ref()
            .is_none_or(|budget| budget.spend(sender.source, sender.now_ms, records))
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
            Frame::DataReset(reset) => self.reset(&mut logs, sender, reset).await?,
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

    /// What is noted of the unpaid entries of `device`'s log.
    async fn unpaid(&self, device: &DeviceId) -> Result<Option<Unpaid>, CoreError> {
        let key = log_unpaid_key(device);
        let Some(raw) = self.storage.get(&key).await? else {
            return Ok(None);
        };
        let noted = std::str::from_utf8(&raw)
            .ok()
            .and_then(|text| text.split_once(' '))
            .and_then(|(entries, bytes)| {
                Some(Unpaid {
                    entries: entries.parse().ok()?,
                    bytes: bytes.parse().ok()?,
                })
            });
        noted
            .map(Some)
            .ok_or_else(|| CoreError::Storage(format!("what is stored under {key} cannot be read")))
    }

    /// Whether the note of the unpaid entries of `device`'s log is missing or names more than `head`, the number it holds.
    async fn lacks_unpaid_note(&self, device: &DeviceId, head: u64) -> Result<bool, CoreError> {
        if self.budget.is_none() {
            return Ok(false);
        }
        let noted = self.unpaid(device).await?;
        Ok(noted.is_none_or(|unpaid| unpaid.entries > head))
    }

    async fn note_bytes(&self, device: &DeviceId, bytes: usize) -> Result<(), CoreError> {
        self.storage
            .set(&log_bytes_key(device), encode_count(bytes))
            .await
    }

    async fn note_unpaid(&self, device: &DeviceId, unpaid: Unpaid) -> Result<(), CoreError> {
        let Unpaid { entries, bytes } = unpaid;
        self.storage
            .set(
                &log_unpaid_key(device),
                format!("{entries} {bytes}").into_bytes(),
            )
            .await
    }

    /// Removes the entries of `device`'s log as far as `sender` may have that done, and says whether that was all of them. What it removed stays removed, so that asking again goes on from there, and what is left is a shorter log.
    async fn clear(
        &self,
        sender: &MailboxSender<'_>,
        device: &DeviceId,
    ) -> Result<bool, CoreError> {
        let storage = self.storage.as_ref();
        let mut head = head_seq_for(storage, device).await?;
        let noted = self.unpaid(device).await?;
        // The entries that are paid for are the newest.
        let mut unpaid = match noted.filter(|unpaid| unpaid.entries <= head) {
            Some(unpaid) => unpaid,
            None => Unpaid {
                entries: head,
                bytes: read_count(storage, &log_bytes_key(device)).await?,
            },
        };
        // The size and the head are written besides.
        let next_step = |entries: u64| match entries.min(CLEARED_AT_ONCE) {
            0 => 0,
            removed => removed + 2,
        };
        // With the first step, so that whatever is spent gets the log shorter.
        let records = records_to_clear(head - unpaid.entries)
            .saturating_add(RECORDS_PER_CLEARING)
            .saturating_add(next_step(unpaid.entries));
        if !self.spend(sender, records) {
            return Ok(false);
        }
        // The size goes down before the entries it counted are removed, so that a failure part way leaves one that keeps nobody from writing on.
        if head > unpaid.entries {
            self.note_bytes(device, unpaid.bytes).await?;
        }
        while head > unpaid.entries {
            head = shorten_log(storage, device, head, unpaid.entries).await?;
        }
        while head > 0 {
            let kept = head.saturating_sub(CLEARED_AT_ONCE);
            let removed = read_entries(storage, device, kept).await?;
            let bytes: usize = removed.iter().map(Vec::len).sum();
            unpaid = Unpaid {
                entries: kept,
                bytes: unpaid.bytes.saturating_sub(bytes),
            };
            self.note_bytes(device, unpaid.bytes).await?;
            head = shorten_log(storage, device, head, kept).await?;
            if head > 0 && !self.spend(sender, next_step(head)) {
                self.note_unpaid(device, unpaid).await?;
                return Ok(false);
            }
        }
        clear_log(storage, device).await?;
        Ok(true)
    }

    /// Has idle logs make way until there is a place for a log of `sender`'s, which has none, or says why there is none.
    async fn make_room(
        &self,
        logs: &mut Logs,
        sender: &MailboxSender<'_>,
    ) -> Result<Result<(), MailboxRefusalReason>, CoreError> {
        loop {
            let idle = match self.room(logs, sender).await? {
                Room::Free => return Ok(Ok(())),
                Room::InPlaceOf(idle) => idle,
                Room::None(reason) => return Ok(Err(reason)),
            };
            if !self.clear(sender, &idle).await? {
                return Ok(Err(MailboxRefusalReason::WriteBudget));
            }
            for key in [
                log_info_key(&idle),
                log_unpaid_key(&idle),
                log_bytes_key(&idle),
            ] {
                self.storage.delete(&key).await?;
            }
            logs.remove(&idle);
        }
    }

    /// Starts the sender's log, empty, in the place there is for it.
    async fn start(&self, logs: &mut Logs, sender: &MailboxSender<'_>) -> Result<(), CoreError> {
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
            .await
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
        let starts = !logs.contains_key(&frame.peer);
        if starts {
            if let Err(reason) = self.make_room(logs, sender).await? {
                return Ok(Err(reason));
            }
        }
        let lacks_note = self.lacks_unpaid_note(&frame.peer, head).await?;
        let besides = if starts {
            RECORDS_PER_LOG
        } else {
            u64::from(lacks_note)
        };
        let records = (frame.entries.len() as u64)
            .saturating_mul(RECORDS_PER_ENTRY)
            .saturating_add(RECORDS_PER_APPEND + besides);
        if !self.spend(sender, records) {
            return Ok(Err(MailboxRefusalReason::WriteBudget));
        }
        if starts {
            self.start(logs, sender).await?;
        } else {
            self.hear(logs, &sender.device, sender.now_ms).await?;
        }
        if lacks_note {
            let unpaid = Unpaid {
                entries: head,
                bytes: held,
            };
            self.note_unpaid(&frame.peer, unpaid).await?;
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
    ) -> Result<Result<Option<Frame>, MailboxRefusalReason>, CoreError> {
        if !self.clear(sender, &frame.peer).await? {
            return Ok(Err(MailboxRefusalReason::WriteBudget));
        }
        if logs.contains_key(&frame.peer) {
            self.storage
                .set(&log_bytes_key(&frame.peer), encode_count(0))
                .await?;
            if self.lacks_unpaid_note(&frame.peer, 0).await? {
                let none = Unpaid {
                    entries: 0,
                    bytes: 0,
                };
                self.note_unpaid(&frame.peer, none).await?;
            }
            self.hear(logs, &sender.device, sender.now_ms).await?;
        }
        Ok(Ok(Some(Frame::DataHave(DataHaveFrame {
            peer: frame.peer,
            head_seq: 0,
        }))))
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

    /// Allows a number of records, whoever asks.
    struct Purse(std::sync::Mutex<u64>);

    impl Purse {
        fn holding(records: u64) -> Arc<Self> {
            Arc::new(Self(std::sync::Mutex::new(records)))
        }

        fn left(&self) -> u64 {
            *self.0.lock().expect("purse")
        }
    }

    impl WriteBudget for Purse {
        fn spend(&self, _: Option<SourceTag>, _: u64, records: u64) -> bool {
            let mut left = self.0.lock().expect("purse");
            let rest = left.checked_sub(records);
            *left = rest.unwrap_or(*left);
            rest.is_some()
        }
    }

    /// A storage that counts the records written and removed.
    struct Counting(MemoryStorage, std::sync::atomic::AtomicU64);

    impl Counting {
        fn count(&self, records: usize) {
            self.1
                .fetch_add(records as u64, std::sync::atomic::Ordering::Relaxed);
        }

        fn counted(&self) -> u64 {
            self.1.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    #[async_trait::async_trait]
    impl KeyValueStorage for Counting {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
            self.0.get(key).await
        }

        async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
            self.count(1);
            self.0.set(key, value).await
        }

        async fn delete(&self, key: &str) -> Result<(), CoreError> {
            self.count(1);
            self.0.delete(key).await
        }

        async fn delete_all(&self, keys: &[String]) -> Result<(), CoreError> {
            self.count(keys.len());
            self.0.delete_all(keys).await
        }

        async fn keys(&self, prefix: &str) -> Result<Vec<String>, CoreError> {
            self.0.keys(prefix).await
        }
    }

    /// What became of `frame`.
    async fn refusal(
        mailbox: &HubMailbox,
        sender: &MailboxSender<'_>,
        frame: &Frame,
    ) -> Option<MailboxRefusalReason> {
        let mut refused = None;
        mailbox
            .handle(Some(sender), frame, |reason| refused = Some(reason))
            .await
            .expect("handle");
        refused
    }

    #[tokio::test]
    async fn whatever_is_written_and_removed_was_paid_for() {
        const PURSE: u64 = 1_000_000;
        let storage = Arc::new(Counting(MemoryStorage::new(), Default::default()));
        let purse = Purse::holding(PURSE);
        let limits = MailboxLimits {
            max_logs: 1,
            idle_ms: MS_PER_DAY,
            ..MailboxLimits::default()
        };
        let mailbox = HubMailbox::new(storage.clone(), limits).with_budget(purse.clone());
        // Each device takes the place of the one before.
        for device in 1..=4 {
            let sender = MailboxSender {
                now_ms: u64::from(device) * limits.idle_ms,
                ..by(dev(device))
            };
            // Enough that emptying the log takes more than one step.
            let (many, one) = (vec![vec![1]; 300], vec![vec![1]]);
            for frame in [
                entries(sender.device, 0, many.clone()),
                entries(sender.device, 300, one),
                Frame::DataReset(DataResetFrame {
                    peer: sender.device,
                }),
                entries(sender.device, 0, many),
            ] {
                assert_eq!(refusal(&mailbox, &sender, &frame).await, None);
                assert!(storage.counted() <= PURSE - purse.left());
            }
        }
        assert_eq!(storage.keys(PREFIX).await.expect("keys").len(), 4);
    }

    #[tokio::test]
    async fn a_budget_that_is_spent_stops_writes_and_no_reads() {
        let storage = Arc::new(Counting(MemoryStorage::new(), Default::default()));
        let cost = RECORDS_PER_LOG + RECORDS_PER_APPEND + RECORDS_PER_ENTRY;
        let purse = Purse::holding(cost);
        let mailbox =
            HubMailbox::new(storage.clone(), MailboxLimits::default()).with_budget(purse.clone());
        let (owner, other) = (by(dev(1)), by(dev(2)));
        // One entry more than there is for writes nothing at all.
        let two = entries(owner.device, 0, vec![Vec::new(); 2]);
        let spent = Some(MailboxRefusalReason::WriteBudget);
        assert_eq!(refusal(&mailbox, &owner, &two).await, spent);
        assert_eq!((storage.counted(), purse.left()), (0, cost));
        assert_eq!(append(&mailbox, &owner, 0).await, None);
        assert_eq!(purse.left(), 0);

        let written = storage.counted();
        let reset = Frame::DataReset(DataResetFrame { peer: owner.device });
        assert_eq!(append(&mailbox, &owner, 1).await, spent);
        assert_eq!(append(&mailbox, &other, 0).await, spent);
        assert_eq!(refusal(&mailbox, &owner, &reset).await, spent);
        assert_eq!(storage.counted(), written);
        let read = Frame::DataRequest(DataRequestFrame {
            peer: owner.device,
            from_seq: 0,
        });
        let reply = mailbox.handle(Some(&other), &read, |_| {}).await;
        assert_eq!(reply, Ok(Some(entries(owner.device, 0, vec![vec![1]]))));
    }

    #[tokio::test]
    async fn entries_stored_before_there_was_a_budget_pay_for_their_removal() {
        let storage = Arc::new(Counting(MemoryStorage::new(), Default::default()));
        let limits = MailboxLimits::default();
        let owner = by(dev(1));
        let many = entries(owner.device, 0, vec![vec![1]; 300]);
        let unbounded = HubMailbox::new(storage.clone(), limits);
        assert_eq!(refusal(&unbounded, &owner, &many).await, None);
        let before = storage.counted();

        let (first, second) = (Purse::holding(200), Purse::holding(1_000));
        let mailbox = HubMailbox::new(storage.clone(), limits).with_budget(first.clone());
        assert_eq!(append(&mailbox, &owner, 300).await, None);
        let reset = Frame::DataReset(DataResetFrame { peer: owner.device });
        let spent = Some(MailboxRefusalReason::WriteBudget);
        assert_eq!(refusal(&mailbox, &owner, &reset).await, spent);
        assert!(storage.counted() - before <= 200 - first.left());
        let head = head_seq_for(storage.as_ref(), &owner.device).await;
        assert_eq!(head, Ok(300 - CLEARED_AT_ONCE));

        // The next object goes on from there.
        let mailbox = HubMailbox::new(storage.clone(), limits).with_budget(second.clone());
        assert_eq!(refusal(&mailbox, &owner, &reset).await, None);
        let paid = (200 - first.left()) + (1_000 - second.left());
        assert!(storage.counted() - before <= paid);
        assert!(storage.keys("data/").await.expect("keys").is_empty());

        // What is stored from now on has paid.
        assert_eq!(refusal(&mailbox, &owner, &many).await, None);
        let left = second.left();
        assert_eq!(refusal(&mailbox, &owner, &reset).await, None);
        assert_eq!(
            left - second.left(),
            records_to_clear(300) + RECORDS_PER_CLEARING
        );
    }

    #[tokio::test]
    async fn a_log_that_made_way_in_part_can_be_written_on() {
        let storage = Arc::new(Counting(MemoryStorage::new(), Default::default()));
        let limits = MailboxLimits {
            max_logs: 1,
            max_log_bytes: 300,
            ..MailboxLimits::default()
        };
        let owner = by(dev(1));
        let unbounded = HubMailbox::new(storage.clone(), limits);
        let full = entries(owner.device, 0, vec![vec![1]; 300]);
        assert_eq!(refusal(&unbounded, &owner, &full).await, None);

        let newcomer = MailboxSender {
            now_ms: limits.idle_ms,
            ..by(dev(2))
        };
        let step = records_to_clear(0) + RECORDS_PER_CLEARING + CLEARED_AT_ONCE + 2;
        let spent = Some(MailboxRefusalReason::WriteBudget);
        // Too little for one step costs nothing, and whatever costs something removes something.
        for (held, left, head) in [(step - 1, step - 1, 300), (step + 5, 5, 172)] {
            let purse = Purse::holding(held);
            let mailbox = HubMailbox::new(storage.clone(), limits).with_budget(purse.clone());
            assert_eq!(append(&mailbox, &newcomer, 0).await, spent);
            assert_eq!(purse.left(), left);
            let now = head_seq_for(storage.as_ref(), &owner.device).await;
            assert_eq!(now, Ok(head));
            let bytes = read_count(storage.as_ref(), &log_bytes_key(&owner.device)).await;
            assert_eq!(bytes.map(|bytes| bytes as u64), Ok(head));
            let noted = mailbox.unpaid(&owner.device).await.expect("note");
            assert!(
                noted.is_none_or(|unpaid| (unpaid.entries, unpaid.bytes as u64) == (head, head))
            );
        }

        let mailbox = HubMailbox::new(storage, limits).with_budget(Purse::holding(1_000));
        let rest = entries(owner.device, 172, vec![vec![1]; 128]);
        assert_eq!(refusal(&mailbox, &owner, &rest).await, None);
        let full = Some(MailboxRefusalReason::EntryLimit);
        assert_eq!(append(&mailbox, &owner, 300).await, full);
    }

    #[tokio::test]
    async fn a_log_that_cannot_be_started_costs_nothing() {
        let limits = MailboxLimits {
            max_logs: 1,
            ..MailboxLimits::default()
        };
        let purse = Purse::holding(1_000);
        let mailbox =
            HubMailbox::new(Arc::new(MemoryStorage::new()), limits).with_budget(purse.clone());
        assert_eq!(append(&mailbox, &by(dev(1)), 0).await, None);
        let left = purse.left();
        let refused = Some(MailboxRefusalReason::LogLimit);
        assert_eq!(append(&mailbox, &by(dev(2)), 0).await, refused);
        assert_eq!(purse.left(), left);
    }
}
