//! Resumable, flow-controlled bulk transfer (`core/bulk`, `conformance/spec/bulk.md`), mirrored from the TypeScript core's `domain/bulk.ts`.
//!
//! Control verbs (`bulk.open`, `bulk.resume`, `bulk.cancel`) ride `manage-request-frame` as `ManageParams::Json` maps, while bulk payload, acknowledgement and completion frames (`bulk-data`, `bulk-ack`, `bulk-end`) travel directly over the connection.
//!
//! All three verifier obligations from `conformance/spec/bulk.md` are enforced here:
//! 1. A receiver persists each contiguous chunk and its updated `ack-seq` before emitting a `bulk-ack` frame advertising that `ack-seq`.
//! 2. A sender refuses any `bulk.resume` whose authenticated requesting device does not match the peer device the corresponding `bulk.open` was originally addressed to.
//! 3. A receiver verifies `bulk-end-frame`'s SHA-256 digest against its durably persisted chunks before reporting the transfer complete.

use core::time::Duration;
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::fs::File;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{ErrorKind, Read, Seek, SeekFrom};
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use wire_mesh_wire::bulk::{BulkAckFrame, BulkDataFrame, BulkEndFrame};
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::management::{
    ManageCommand, ManageError, ManageOk, ManageOutcome, ManageParams,
};
use wire_mesh_wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_wire::value::{CanonicalMap, CborValue};
use wire_mesh_wire::Frame;

use crate::domain::path_trace::ManageRequestSender;
use crate::domain::room_path::{bytes_to_hex, device_id_from_hex};
use crate::ports::{Connection, CoreError, KeyValueStorage};

/// Byte length of every `core/bulk` `transfer-id`.
pub const TRANSFER_ID_BYTE_LENGTH: usize = wire_mesh_wire::bulk::TRANSFER_ID_BYTE_LENGTH;

/// Capability proving write authority to open or cancel a bulk transfer.
pub const BULK_WRITE_CAPABILITY: &str = "bulk:write";

/// Capability proving read authority to resume or cancel a bulk transfer.
pub const BULK_READ_CAPABILITY: &str = "bulk:read";

/// Default duration a sender waits for the receiver's next `bulk-ack` before settling as incomplete.
pub const DEFAULT_ACK_TIMEOUT: Duration = Duration::from_secs(60);

/// Default chunk size (64 KiB) used by slice and file bulk sources when no chunk size is given.
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Fixed-width 16-byte bulk transfer identifier.
pub type TransferId = [u8; TRANSFER_ID_BYTE_LENGTH];

static NEXT_BULK_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Generates a random 16-byte `TransferId`.
#[must_use]
pub fn random_transfer_id() -> TransferId {
    let mut id = [0u8; TRANSFER_ID_BYTE_LENGTH];
    rand::thread_rng().fill_bytes(&mut id);
    id
}

/// Formats a `TransferId` as lowercase hexadecimal.
#[must_use]
pub fn transfer_id_hex(transfer_id: &TransferId) -> String {
    bytes_to_hex(transfer_id)
}

/// Converts a byte slice into a `TransferId` when its length equals [`TRANSFER_ID_BYTE_LENGTH`].
#[must_use]
pub fn transfer_id_from_slice(bytes: &[u8]) -> Option<TransferId> {
    bytes.try_into().ok()
}

/// Key under which the receiver stores the authenticated opener `DeviceId` bytes (`bulk/<id-hex>/opener`).
#[must_use]
pub fn bulk_opener_key(transfer_id: &TransferId) -> String {
    format!("bulk/{}/opener", transfer_id_hex(transfer_id))
}

/// Key under which the receiver stores the persisted chunk count as decimal text (`bulk/<id-hex>/ack-seq`).
#[must_use]
pub fn bulk_ack_seq_key(transfer_id: &TransferId) -> String {
    format!("bulk/{}/ack-seq", transfer_id_hex(transfer_id))
}

/// Key under which the receiver stores the flow-control credit window as decimal text (`bulk/<id-hex>/window`).
#[must_use]
pub fn bulk_window_key(transfer_id: &TransferId) -> String {
    format!("bulk/{}/window", transfer_id_hex(transfer_id))
}

/// Key under which the receiver stores chunk `seq` (`bulk/<id-hex>/chunk/<seq>`).
#[must_use]
pub fn bulk_chunk_key(transfer_id: &TransferId, seq: u64) -> String {
    format!("bulk/{}/chunk/{seq}", transfer_id_hex(transfer_id))
}

fn is_plain_decimal(text: &str) -> bool {
    match text.as_bytes() {
        [] => false,
        [b'0'] => true,
        [first, rest @ ..] => (b'1'..=b'9').contains(first) && rest.iter().all(u8::is_ascii_digit),
    }
}

async fn read_uint(storage: &dyn KeyValueStorage, key: &str) -> Result<Option<u64>, CoreError> {
    let Some(raw) = storage.get(key).await? else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&raw)
        .map_err(|_| CoreError::Storage(format!("bulk integer at {key} is not valid UTF-8")))?;
    if !is_plain_decimal(text) {
        return Err(CoreError::Storage(format!(
            "bulk integer at {key} is not a plain decimal integer"
        )));
    }
    let value = text
        .parse::<u64>()
        .map_err(|_| CoreError::Storage(format!("bulk integer at {key} overflows u64")))?;
    Ok(Some(value))
}

async fn read_ack_seq(storage: &dyn KeyValueStorage, id: &TransferId) -> Result<u64, CoreError> {
    Ok(read_uint(storage, &bulk_ack_seq_key(id))
        .await?
        .unwrap_or(0))
}

fn encode_uint(value: u64) -> Vec<u8> {
    value.to_string().into_bytes()
}

fn cbor_uint(value: &CborValue) -> Option<u64> {
    match value {
        CborValue::UInt(v) => Some(*v),
        CborValue::Int(i) => u64::try_from(*i).ok(),
        _ => None,
    }
}

/* ---------------------------------------------------------------------
Command builders and parsers
--------------------------------------------------------------------- */

/// Optional metadata fields carried by `bulk.open`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BulkOpenParams {
    pub total_size: Option<u64>,
    pub content_type: Option<String>,
}

/// Builds a `bulk.open` manage command under `bulk:write`.
#[must_use]
pub fn build_bulk_open_command(transfer_id: &TransferId, options: BulkOpenParams) -> ManageCommand {
    let mut params = CanonicalMap::new();
    let _ = params.insert("verb".to_owned(), CborValue::Text("bulk.open".to_owned()));
    let _ = params.insert(
        "transfer-id".to_owned(),
        CborValue::Bytes(transfer_id.to_vec()),
    );
    if let Some(total_size) = options.total_size {
        let _ = params.insert("total-size".to_owned(), CborValue::UInt(total_size));
    }
    if let Some(content_type) = options.content_type {
        let _ = params.insert("content-type".to_owned(), CborValue::Text(content_type));
    }
    ManageCommand {
        verb: CapabilityVerb(BULK_WRITE_CAPABILITY.to_owned()),
        params: ManageParams::Json(params),
    }
}

/// Builds a `bulk.resume` manage command under `bulk:read`.
#[must_use]
pub fn build_bulk_resume_command(transfer_id: &TransferId, ack_seq: u64) -> ManageCommand {
    let mut params = CanonicalMap::new();
    let _ = params.insert("verb".to_owned(), CborValue::Text("bulk.resume".to_owned()));
    let _ = params.insert(
        "transfer-id".to_owned(),
        CborValue::Bytes(transfer_id.to_vec()),
    );
    let _ = params.insert("ack-seq".to_owned(), CborValue::UInt(ack_seq));
    ManageCommand {
        verb: CapabilityVerb(BULK_READ_CAPABILITY.to_owned()),
        params: ManageParams::Json(params),
    }
}

/// Builds a `bulk.cancel` manage command under the caller-chosen capability verb.
#[must_use]
pub fn build_bulk_cancel_command(
    transfer_id: &TransferId,
    capability: &str,
    reason: Option<&str>,
) -> ManageCommand {
    let mut params = CanonicalMap::new();
    let _ = params.insert("verb".to_owned(), CborValue::Text("bulk.cancel".to_owned()));
    let _ = params.insert(
        "transfer-id".to_owned(),
        CborValue::Bytes(transfer_id.to_vec()),
    );
    if let Some(reason) = reason {
        let _ = params.insert("reason".to_owned(), CborValue::Text(reason.to_owned()));
    }
    ManageCommand {
        verb: CapabilityVerb(capability.to_owned()),
        params: ManageParams::Json(params),
    }
}

/// Decoded `bulk.open` command parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBulkOpen {
    pub transfer_id: TransferId,
    pub total_size: Option<u64>,
    pub content_type: Option<String>,
}

/// Decoded `bulk.resume` command parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBulkResume {
    pub transfer_id: TransferId,
    pub ack_seq: u64,
}

/// Decoded `bulk.cancel` command parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBulkCancel {
    pub transfer_id: TransferId,
    pub reason: Option<String>,
}

fn json_params_for<'a>(
    params: &'a ManageParams,
    expected_verb: &str,
) -> Option<&'a CanonicalMap<String, CborValue>> {
    let ManageParams::Json(map) = params else {
        return None;
    };
    let verb = match map.get(&"verb".to_owned()) {
        Some(CborValue::Text(s)) => s.as_str(),
        _ => return None,
    };
    if verb == expected_verb {
        Some(map)
    } else {
        None
    }
}

fn transfer_id_from_map(map: &CanonicalMap<String, CborValue>) -> Option<TransferId> {
    match map.get(&"transfer-id".to_owned()) {
        Some(CborValue::Bytes(bytes)) => transfer_id_from_slice(bytes),
        _ => None,
    }
}

/// Parses `bulk.open` parameters from `ManageParams`, allowing an open `* tstr => any` extension tail.
#[must_use]
pub fn parse_bulk_open(params: &ManageParams) -> Option<ParsedBulkOpen> {
    let map = json_params_for(params, "bulk.open")?;
    let transfer_id = transfer_id_from_map(map)?;
    let total_size = match map.get(&"total-size".to_owned()) {
        None => None,
        Some(val) => Some(cbor_uint(val)?),
    };
    let content_type = match map.get(&"content-type".to_owned()) {
        None => None,
        Some(CborValue::Text(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    Some(ParsedBulkOpen {
        transfer_id,
        total_size,
        content_type,
    })
}

/// Parses `bulk.resume` parameters from `ManageParams`, allowing an open `* tstr => any` extension tail.
#[must_use]
pub fn parse_bulk_resume(params: &ManageParams) -> Option<ParsedBulkResume> {
    let map = json_params_for(params, "bulk.resume")?;
    let transfer_id = transfer_id_from_map(map)?;
    let ack_seq = map.get(&"ack-seq".to_owned()).and_then(cbor_uint)?;
    Some(ParsedBulkResume {
        transfer_id,
        ack_seq,
    })
}

/// Parses `bulk.cancel` parameters from `ManageParams`, allowing an open `* tstr => any` extension tail.
#[must_use]
pub fn parse_bulk_cancel(params: &ManageParams) -> Option<ParsedBulkCancel> {
    let map = json_params_for(params, "bulk.cancel")?;
    let transfer_id = transfer_id_from_map(map)?;
    let reason = match map.get(&"reason".to_owned()) {
        None => None,
        Some(CborValue::Text(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    Some(ParsedBulkCancel {
        transfer_id,
        reason,
    })
}

/* ---------------------------------------------------------------------
Sources and SHA-256 verification
--------------------------------------------------------------------- */

/// Sequential reader yielding chunks starting from a caller-chosen sequence number.
#[async_trait::async_trait]
pub trait BulkChunkStream: Send {
    /// Returns the next chunk, or `None` once the source is exhausted.
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, CoreError>;
}

/// Re-readable chunk source for [`BulkSender`]. Every `open_from(from_seq)` call MUST yield the exact same sequence of chunk byte vectors starting at `from_seq` so both mid-transfer resumption and full-payload SHA-256 computation remain consistent.
#[async_trait::async_trait]
pub trait BulkSource: Send + Sync {
    /// Opens a fresh chunk stream beginning at chunk sequence `from_seq` (`0` for the start).
    async fn open_from(&self, from_seq: u64) -> Result<Box<dyn BulkChunkStream>, CoreError>;
}

#[derive(Clone)]
enum SliceBacking {
    Bytes { data: Arc<[u8]>, chunk_size: usize },
    Chunks(Arc<[Vec<u8>]>),
}

/// In-memory [`BulkSource`] backed either by a byte slice split at a fixed chunk size or by explicit pre-chunked buffers.
#[derive(Clone)]
pub struct SliceBulkSource {
    backing: SliceBacking,
}

impl SliceBulkSource {
    /// Creates a source slicing `data` into chunks of at most `chunk_size` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Wire`] when `chunk_size` is zero.
    pub fn new(data: impl Into<Vec<u8>>, chunk_size: usize) -> Result<Self, CoreError> {
        if chunk_size == 0 {
            return Err(CoreError::Wire("chunk_size must be positive".to_owned()));
        }
        let vec: Vec<u8> = data.into();
        Ok(Self {
            backing: SliceBacking::Bytes {
                data: Arc::from(vec.into_boxed_slice()),
                chunk_size,
            },
        })
    }

    /// Creates a source from `data` using [`DEFAULT_CHUNK_SIZE`].
    #[must_use]
    pub fn from_slice(data: &[u8]) -> Self {
        Self {
            backing: SliceBacking::Bytes {
                data: Arc::from(data.to_vec().into_boxed_slice()),
                chunk_size: DEFAULT_CHUNK_SIZE,
            },
        }
    }

    /// Creates a source yielding the exact chunks provided.
    #[must_use]
    pub fn from_chunks(chunks: Vec<Vec<u8>>) -> Self {
        Self {
            backing: SliceBacking::Chunks(Arc::from(chunks.into_boxed_slice())),
        }
    }
}

struct SliceChunkStream {
    backing: SliceBacking,
    seq: u64,
}

#[async_trait::async_trait]
impl BulkChunkStream for SliceChunkStream {
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, CoreError> {
        match &self.backing {
            SliceBacking::Bytes { data, chunk_size } => {
                let Some(offset) = self
                    .seq
                    .checked_mul(*chunk_size as u64)
                    .and_then(|o| usize::try_from(o).ok())
                else {
                    return Ok(None);
                };
                if offset >= data.len() {
                    return Ok(None);
                }
                let end = offset.saturating_add(*chunk_size).min(data.len());
                self.seq += 1;
                Ok(Some(data[offset..end].to_vec()))
            }
            SliceBacking::Chunks(chunks) => {
                let Ok(idx) = usize::try_from(self.seq) else {
                    return Ok(None);
                };
                let Some(chunk) = chunks.get(idx) else {
                    return Ok(None);
                };
                self.seq += 1;
                Ok(Some(chunk.clone()))
            }
        }
    }
}

#[async_trait::async_trait]
impl BulkSource for SliceBulkSource {
    async fn open_from(&self, from_seq: u64) -> Result<Box<dyn BulkChunkStream>, CoreError> {
        Ok(Box::new(SliceChunkStream {
            backing: self.backing.clone(),
            seq: from_seq,
        }))
    }
}

/// Filesystem-backed [`BulkSource`] reading fixed-size chunks from a local file without buffering the whole payload in memory.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct FileBulkSource {
    path: PathBuf,
    chunk_size: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl FileBulkSource {
    /// Creates a file-backed source reading chunks of at most `chunk_size` bytes from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Storage`] when `chunk_size` is zero.
    pub fn new(path: impl Into<PathBuf>, chunk_size: usize) -> Result<Self, CoreError> {
        if chunk_size == 0 {
            return Err(CoreError::Storage("chunk_size must be positive".to_owned()));
        }
        Ok(Self {
            path: path.into(),
            chunk_size,
        })
    }

    /// Creates a file-backed source using [`DEFAULT_CHUNK_SIZE`].
    #[must_use]
    pub fn with_default_chunk_size(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            chunk_size: DEFAULT_CHUNK_SIZE,
        }
    }

    /// Reads the file's byte length from filesystem metadata.
    ///
    /// # Errors
    ///
    /// Propagates filesystem metadata errors as [`CoreError::Storage`].
    pub fn total_size(&self) -> Result<u64, CoreError> {
        std::fs::metadata(&self.path)
            .map(|meta| meta.len())
            .map_err(|error| {
                CoreError::Storage(format!("cannot stat {}: {error}", self.path.display()))
            })
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct FileChunkStream {
    file: Option<File>,
    path: PathBuf,
    chunk_size: usize,
}

#[cfg(not(target_arch = "wasm32"))]
#[async_trait::async_trait]
impl BulkChunkStream for FileChunkStream {
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, CoreError> {
        let Some(file) = self.file.as_mut() else {
            return Ok(None);
        };
        let mut buf = vec![0u8; self.chunk_size];
        let mut filled = 0usize;
        while filled < self.chunk_size {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(CoreError::Storage(format!(
                        "cannot read {}: {error}",
                        self.path.display()
                    )));
                }
            }
        }
        if filled == 0 {
            self.file = None;
            return Ok(None);
        }
        buf.truncate(filled);
        Ok(Some(buf))
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[async_trait::async_trait]
impl BulkSource for FileBulkSource {
    async fn open_from(&self, from_seq: u64) -> Result<Box<dyn BulkChunkStream>, CoreError> {
        let mut file = File::open(&self.path).map_err(|error| {
            CoreError::Storage(format!("cannot open {}: {error}", self.path.display()))
        })?;
        let file_len = file
            .metadata()
            .map_err(|error| {
                CoreError::Storage(format!("cannot stat {}: {error}", self.path.display()))
            })?
            .len();
        let offset = from_seq.checked_mul(self.chunk_size as u64);
        let past_end = offset.is_none_or(|off| off >= file_len);
        if past_end {
            return Ok(Box::new(FileChunkStream {
                file: None,
                path: self.path.clone(),
                chunk_size: self.chunk_size,
            }));
        }
        if let Some(off) = offset {
            if off > 0 {
                file.seek(SeekFrom::Start(off)).map_err(|error| {
                    CoreError::Storage(format!("cannot seek {}: {error}", self.path.display()))
                })?;
            }
        }
        Ok(Box::new(FileChunkStream {
            file: Some(file),
            path: self.path.clone(),
            chunk_size: self.chunk_size,
        }))
    }
}

/// [`BulkSource`] reading back a transfer durably persisted into a [`KeyValueStorage`] by [`BulkReceiver`], sharing the exact storage keys (`bulk/<id-hex>/ack-seq` and `bulk/<id-hex>/chunk/<seq>`).
#[derive(Clone)]
pub struct StoredTransferSource {
    storage: Arc<dyn KeyValueStorage>,
    transfer_id: TransferId,
}

impl StoredTransferSource {
    /// Creates a source reading chunks of `transfer_id` from `storage`.
    #[must_use]
    pub fn new(storage: Arc<dyn KeyValueStorage>, transfer_id: TransferId) -> Self {
        Self {
            storage,
            transfer_id,
        }
    }
}

struct StoredChunkStream {
    storage: Arc<dyn KeyValueStorage>,
    transfer_id: TransferId,
    seq: u64,
}

#[async_trait::async_trait]
impl BulkChunkStream for StoredChunkStream {
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, CoreError> {
        let acked_count = read_ack_seq(self.storage.as_ref(), &self.transfer_id).await?;
        if self.seq >= acked_count {
            return Ok(None);
        }
        let key = bulk_chunk_key(&self.transfer_id, self.seq);
        let Some(chunk) = self.storage.get(&key).await? else {
            return Err(CoreError::Storage(format!(
                "stored transfer {} is missing chunk {} though ack-seq claims {} durable",
                transfer_id_hex(&self.transfer_id),
                self.seq,
                acked_count
            )));
        };
        self.seq += 1;
        Ok(Some(chunk))
    }
}

#[async_trait::async_trait]
impl BulkSource for StoredTransferSource {
    async fn open_from(&self, from_seq: u64) -> Result<Box<dyn BulkChunkStream>, CoreError> {
        Ok(Box::new(StoredChunkStream {
            storage: Arc::clone(&self.storage),
            transfer_id: self.transfer_id,
            seq: from_seq,
        }))
    }
}

/// Computes the SHA-256 digest of a sequence of chunks as concatenated bytes.
#[must_use]
pub fn sha256_chunks<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for chunk in chunks {
        hasher.update(chunk);
    }
    hasher.finalize().into()
}

/// Computes the SHA-256 digest of a [`BulkSource`] by reading every chunk from sequence `0`.
///
/// # Errors
///
/// Propagates any error from reading the source.
pub async fn compute_source_digest(source: &dyn BulkSource) -> Result<[u8; 32], CoreError> {
    let mut stream = source.open_from(0).await?;
    let mut hasher = Sha256::new();
    while let Some(chunk) = stream.next_chunk().await? {
        hasher.update(&chunk);
    }
    Ok(hasher.finalize().into())
}

/// Verifies `expected_digest` against every durably persisted chunk (`0..ack-seq`) for `transfer_id` in `storage` (`conformance/spec/bulk.md` obligation 3).
///
/// # Errors
///
/// Propagates storage faults (including corrupt `ack-seq` values).
pub async fn verify_stored_transfer_digest(
    storage: &dyn KeyValueStorage,
    transfer_id: &TransferId,
    expected_digest: &[u8],
) -> Result<BulkReceiveResult, CoreError> {
    let acked_count = read_ack_seq(storage, transfer_id).await?;
    let mut hasher = Sha256::new();
    let mut all_present = true;
    for seq in 0..acked_count {
        match storage.get(&bulk_chunk_key(transfer_id, seq)).await? {
            Some(chunk) => hasher.update(&chunk),
            None => {
                all_present = false;
                break;
            }
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(BulkReceiveResult {
        ok: all_present && digest.as_slice() == expected_digest,
        chunk_count: acked_count,
    })
}

/* ---------------------------------------------------------------------
Connection link abstraction
--------------------------------------------------------------------- */

/// Minimal transport link required by [`BulkSender`] and [`BulkReceiver`] to send bulk frames without depending on runtime-specific session types.
#[async_trait::async_trait]
pub trait BulkLink: Send + Sync {
    /// Sends one bulk frame (`BulkData`, `BulkAck`, or `BulkEnd`).
    async fn send(&self, frame: Frame) -> Result<(), CoreError>;

    /// Optional transport-authenticated remote device identifier.
    fn peer_device_id(&self) -> Option<DeviceId> {
        None
    }
}

struct ConnectionLink(Arc<dyn Connection>);

#[async_trait::async_trait]
impl BulkLink for ConnectionLink {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.0.send(frame).await
    }

    fn peer_device_id(&self) -> Option<DeviceId> {
        self.0.peer_device_id()
    }
}

/// Opaque handle to a connection tracked by [`BulkSender`] and [`BulkReceiver`], using a unique monotonic ID for safe equality and hashing.
#[derive(Clone)]
pub struct BulkConnection {
    id: u64,
    link: Arc<dyn BulkLink>,
}

impl BulkConnection {
    /// Wraps an `Arc<dyn Connection>` with a fresh unique handle ID.
    #[must_use]
    pub fn new(conn: Arc<dyn Connection>) -> Self {
        Self::from_link(Arc::new(ConnectionLink(conn)))
    }

    /// Wraps a custom [`BulkLink`] (such as a relayed session link) with a fresh unique handle ID.
    #[must_use]
    pub fn from_link(link: Arc<dyn BulkLink>) -> Self {
        Self {
            id: NEXT_BULK_CONN_ID.fetch_add(1, Ordering::Relaxed),
            link,
        }
    }

    /// Sends `frame` over the underlying link.
    ///
    /// # Errors
    ///
    /// Propagates any transport error from [`BulkLink::send`].
    pub async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.link.send(frame).await
    }

    /// Returns the transport-authenticated peer `DeviceId`, if known.
    #[must_use]
    pub fn peer_device_id(&self) -> Option<DeviceId> {
        self.link.peer_device_id()
    }

    /// Unique identifier for this registered handle.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl From<Arc<dyn Connection>> for BulkConnection {
    fn from(conn: Arc<dyn Connection>) -> Self {
        Self::new(conn)
    }
}

impl core::fmt::Debug for BulkConnection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BulkConnection")
            .field("id", &self.id)
            .finish()
    }
}

impl PartialEq for BulkConnection {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for BulkConnection {}

impl core::hash::Hash for BulkConnection {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

/* ---------------------------------------------------------------------
Sender
--------------------------------------------------------------------- */

/// Outcome status of a [`BulkSender::open`] or [`BulkSender::continue_from`] stream attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkSendStatus {
    Complete,
    Incomplete,
    Rejected,
}

/// Settled result of sending (or opening) a bulk transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BulkSendOutcome {
    pub status: BulkSendStatus,
    /// Number of chunks durably acknowledged when the call settled.
    pub acked_count: u64,
    /// Present only when `status` is [`BulkSendStatus::Rejected`].
    pub code: Option<String>,
}

/// Construction options for [`BulkSender`].
#[derive(Clone)]
pub struct BulkSenderOptions {
    pub source: Arc<dyn BulkSource>,
    pub ack_timeout: Duration,
}

impl BulkSenderOptions {
    /// Creates sender options over `source` with [`DEFAULT_ACK_TIMEOUT`].
    #[must_use]
    pub fn new(source: Arc<dyn BulkSource>) -> Self {
        Self {
            source,
            ack_timeout: DEFAULT_ACK_TIMEOUT,
        }
    }
}

/// Per-call options for [`BulkSender::open`].
#[derive(Debug, Clone, Default)]
pub struct BulkOpenOptions {
    pub transfer_id: Option<TransferId>,
    pub total_size: Option<u64>,
    pub content_type: Option<String>,
    /// Peer device-id the transfer is opened toward (`conformance/spec/bulk.md` obligation 2).
    pub target_device: Option<DeviceId>,
    pub token: Option<CoseSign1>,
    pub timeout: Option<Duration>,
}

struct InFlightChunk {
    seq: u64,
    length: u64,
}

struct ActiveTransfer {
    id_hex: String,
    connection_id: u64,
    target_device: Option<DeviceId>,
    latest_ack: Option<BulkAckFrame>,
    waiters: VecDeque<oneshot::Sender<Result<BulkAckFrame, ()>>>,
}

#[derive(Default)]
struct SenderState {
    active: Option<ActiveTransfer>,
    cancelled: HashSet<String>,
    ended: HashSet<u64>,
}

impl SenderState {
    fn abort_active_waiters(&mut self) {
        if let Some(active) = &mut self.active {
            active.latest_ack = None;
            while let Some(waiter) = active.waiters.pop_front() {
                let _ = waiter.send(Err(()));
            }
        }
    }
}

/// Flow-controlled, resumable bulk sender over one re-readable [`BulkSource`].
#[derive(Clone)]
pub struct BulkSender {
    source: Arc<dyn BulkSource>,
    ack_timeout: Duration,
    state: Arc<Mutex<SenderState>>,
}

impl BulkSender {
    /// Creates a sender coordinator for one [`BulkSource`].
    #[must_use]
    pub fn new(options: BulkSenderOptions) -> Self {
        Self {
            source: options.source,
            ack_timeout: options.ack_timeout,
            state: Arc::new(Mutex::new(SenderState::default())),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, SenderState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn is_cancelled(&self, id_hex: &str) -> bool {
        self.lock_state().cancelled.contains(id_hex)
    }

    /// Observes incoming frames for `connection`, delivering `bulk-ack` credits to the active transfer.
    pub fn on_frame(&self, connection: &BulkConnection, frame: &Frame) {
        let Frame::BulkAck(ack) = frame else {
            return;
        };
        let id_hex = bytes_to_hex(&ack.transfer_id);
        let mut st = self.lock_state();
        let Some(active) = st.active.as_mut() else {
            return;
        };
        if active.id_hex != id_hex || active.connection_id != connection.id() {
            return;
        }
        while let Some(waiter) = active.waiters.pop_front() {
            if waiter.send(Ok(ack.clone())).is_ok() {
                return;
            }
        }
        active.latest_ack = Some(ack.clone());
    }

    /// Marks `connection` as ended so any pending `bulk-ack` wait settles immediately as incomplete.
    pub fn on_connection_end(&self, connection: &BulkConnection) {
        let mut st = self.lock_state();
        st.ended.insert(connection.id());
        if st
            .active
            .as_ref()
            .is_some_and(|active| active.connection_id == connection.id())
        {
            st.abort_active_waiters();
        }
    }

    async fn wait_for_ack_over(
        &self,
        connection: &BulkConnection,
        id_hex: &str,
    ) -> Result<BulkAckFrame, ()> {
        let rx = {
            let mut st = self.lock_state();
            if st.ended.contains(&connection.id()) || st.cancelled.contains(id_hex) {
                return Err(());
            }
            let Some(active) = st.active.as_mut() else {
                return Err(());
            };
            if active.id_hex != id_hex || active.connection_id != connection.id() {
                return Err(());
            }
            if let Some(ack) = active.latest_ack.take() {
                return Ok(ack);
            }
            let (tx, rx) = oneshot::channel();
            active.waiters.push_back(tx);
            rx
        };
        #[cfg(feature = "net")]
        {
            match tokio::time::timeout(self.ack_timeout, rx).await {
                Ok(Ok(Ok(ack))) => Ok(ack),
                Ok(Ok(Err(()))) | Ok(Err(_)) | Err(_) => Err(()),
            }
        }
        #[cfg(not(feature = "net"))]
        {
            let _ = self.ack_timeout;
            match rx.await {
                Ok(Ok(ack)) => Ok(ack),
                Ok(Err(())) | Err(_) => Err(()),
            }
        }
    }

    async fn stream(
        &self,
        connection: &BulkConnection,
        transfer_id: TransferId,
        from_seq: u64,
        initial_window: u64,
    ) -> BulkSendOutcome {
        let id_hex = transfer_id_hex(&transfer_id);
        let mut seq = from_seq;
        let mut acked_count = from_seq;
        let mut window = initial_window;
        let mut bytes_in_flight: u64 = 0;
        let mut in_flight: VecDeque<InFlightChunk> = VecDeque::new();

        let apply_ack = |ack: &BulkAckFrame,
                         acked_count: &mut u64,
                         window: &mut u64,
                         bytes_in_flight: &mut u64,
                         in_flight: &mut VecDeque<InFlightChunk>| {
            *acked_count = (*acked_count).max(ack.ack_seq);
            *window = ack.window;
            while let Some(head) = in_flight.front() {
                if head.seq < *acked_count {
                    *bytes_in_flight = bytes_in_flight.saturating_sub(head.length);
                    in_flight.pop_front();
                } else {
                    break;
                }
            }
        };

        let Ok(mut chunk_stream) = self.source.open_from(from_seq).await else {
            return BulkSendOutcome {
                status: BulkSendStatus::Incomplete,
                acked_count,
                code: None,
            };
        };

        loop {
            if self.is_cancelled(&id_hex) {
                return BulkSendOutcome {
                    status: BulkSendStatus::Incomplete,
                    acked_count,
                    code: None,
                };
            }
            let chunk = match chunk_stream.next_chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(_) => {
                    return BulkSendOutcome {
                        status: BulkSendStatus::Incomplete,
                        acked_count,
                        code: None,
                    };
                }
            };
            if self.is_cancelled(&id_hex) {
                return BulkSendOutcome {
                    status: BulkSendStatus::Incomplete,
                    acked_count,
                    code: None,
                };
            }
            let chunk_len = chunk.len() as u64;
            while u128::from(bytes_in_flight) + u128::from(chunk_len) > u128::from(window) {
                let Ok(ack) = self.wait_for_ack_over(connection, &id_hex).await else {
                    return BulkSendOutcome {
                        status: BulkSendStatus::Incomplete,
                        acked_count,
                        code: None,
                    };
                };
                apply_ack(
                    &ack,
                    &mut acked_count,
                    &mut window,
                    &mut bytes_in_flight,
                    &mut in_flight,
                );
                if self.is_cancelled(&id_hex) {
                    return BulkSendOutcome {
                        status: BulkSendStatus::Incomplete,
                        acked_count,
                        code: None,
                    };
                }
            }
            let data_frame = Frame::BulkData(BulkDataFrame {
                transfer_id: transfer_id.to_vec(),
                seq,
                bytes: chunk,
            });
            if connection.send(data_frame).await.is_err() {
                return BulkSendOutcome {
                    status: BulkSendStatus::Incomplete,
                    acked_count,
                    code: None,
                };
            }
            in_flight.push_back(InFlightChunk {
                seq,
                length: chunk_len,
            });
            bytes_in_flight = bytes_in_flight.saturating_add(chunk_len);
            seq += 1;
        }

        if self.is_cancelled(&id_hex) {
            return BulkSendOutcome {
                status: BulkSendStatus::Incomplete,
                acked_count,
                code: None,
            };
        }

        let Ok(digest) = compute_source_digest(self.source.as_ref()).await else {
            return BulkSendOutcome {
                status: BulkSendStatus::Incomplete,
                acked_count,
                code: None,
            };
        };
        if self.is_cancelled(&id_hex) {
            return BulkSendOutcome {
                status: BulkSendStatus::Incomplete,
                acked_count,
                code: None,
            };
        }
        let end_frame = Frame::BulkEnd(BulkEndFrame {
            transfer_id: transfer_id.to_vec(),
            digest: digest.to_vec(),
        });
        if connection.send(end_frame).await.is_err() {
            return BulkSendOutcome {
                status: BulkSendStatus::Incomplete,
                acked_count,
                code: None,
            };
        }
        BulkSendOutcome {
            status: BulkSendStatus::Complete,
            acked_count: seq,
            code: None,
        }
    }

    async fn resume_stream(
        &self,
        connection: &BulkConnection,
        transfer_id: TransferId,
    ) -> BulkSendOutcome {
        let id_hex = transfer_id_hex(&transfer_id);
        let Ok(ack) = self.wait_for_ack_over(connection, &id_hex).await else {
            return BulkSendOutcome {
                status: BulkSendStatus::Incomplete,
                acked_count: 0,
                code: None,
            };
        };
        self.stream(connection, transfer_id, ack.ack_seq, ack.window)
            .await
    }

    /// Opens a fresh transfer over `manage_sender` and streams chunks over `connection` until exhausted or interrupted.
    ///
    /// # Errors
    ///
    /// Propagates transport errors from sending the `bulk.open` manage request.
    pub async fn open(
        &self,
        connection: &BulkConnection,
        manage_sender: &dyn ManageRequestSender,
        scope: CapabilityScope,
        options: BulkOpenOptions,
    ) -> Result<BulkSendOutcome, CoreError> {
        let transfer_id = options.transfer_id.unwrap_or_else(random_transfer_id);
        let id_hex = transfer_id_hex(&transfer_id);
        {
            let mut st = self.lock_state();
            st.abort_active_waiters();
            st.active = Some(ActiveTransfer {
                id_hex: id_hex.clone(),
                connection_id: connection.id(),
                target_device: options.target_device,
                latest_ack: None,
                waiters: VecDeque::new(),
            });
        }
        let command = build_bulk_open_command(
            &transfer_id,
            BulkOpenParams {
                total_size: options.total_size,
                content_type: options.content_type,
            },
        );
        let outcome = match manage_sender
            .send_manage_request(command, scope, options.token, options.timeout)
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => {
                let mut st = self.lock_state();
                if st.active.as_ref().is_some_and(|a| a.id_hex == id_hex) {
                    st.abort_active_waiters();
                    st.active = None;
                }
                return Err(error);
            }
        };
        match outcome {
            ManageOutcome::Ok(_) => Ok(self.resume_stream(connection, transfer_id).await),
            ManageOutcome::Error(err) => {
                let mut st = self.lock_state();
                if st.active.as_ref().is_some_and(|a| a.id_hex == id_hex) {
                    st.abort_active_waiters();
                    st.active = None;
                }
                Ok(BulkSendOutcome {
                    status: BulkSendStatus::Rejected,
                    acked_count: 0,
                    code: Some(err.code),
                })
            }
        }
    }

    /// Resumes an already-open transfer on a fresh `connection`, starting from the receiver's proactive `bulk-ack`.
    pub async fn continue_from(
        &self,
        connection: &BulkConnection,
        transfer_id: TransferId,
    ) -> BulkSendOutcome {
        let id_hex = transfer_id_hex(&transfer_id);
        {
            let mut st = self.lock_state();
            let same_conn = st
                .active
                .as_ref()
                .is_some_and(|a| a.id_hex == id_hex && a.connection_id == connection.id());
            if !same_conn {
                let target_device = st
                    .active
                    .as_ref()
                    .filter(|a| a.id_hex == id_hex)
                    .and_then(|a| a.target_device);
                st.abort_active_waiters();
                st.active = Some(ActiveTransfer {
                    id_hex,
                    connection_id: connection.id(),
                    target_device,
                    latest_ack: None,
                    waiters: VecDeque::new(),
                });
            }
        }
        self.resume_stream(connection, transfer_id).await
    }

    /// Validates an incoming `bulk.resume` command against the active transfer and `conformance/spec/bulk.md` obligation 2 (`requester_device` must match `bulk.open`'s `target_device` when one was specified). On success, binds `connection` to the active transfer and returns the `TransferId` for the caller to stream with [`BulkSender::continue_from`].
    #[must_use]
    pub fn handle_resume(
        &self,
        connection: &BulkConnection,
        requester_device: Option<DeviceId>,
        command: &ManageCommand,
    ) -> (ManageOutcome, Option<TransferId>) {
        let Some(parsed) = parse_bulk_resume(&command.params) else {
            return (
                ManageOutcome::Error(ManageError {
                    code: "malformed".to_owned(),
                    message: None,
                }),
                None,
            );
        };
        let id_hex = transfer_id_hex(&parsed.transfer_id);
        let mut st = self.lock_state();
        let Some(active) = st.active.as_ref() else {
            return (
                ManageOutcome::Error(ManageError {
                    code: "unknown_transfer".to_owned(),
                    message: None,
                }),
                None,
            );
        };
        if active.id_hex != id_hex {
            return (
                ManageOutcome::Error(ManageError {
                    code: "unknown_transfer".to_owned(),
                    message: None,
                }),
                None,
            );
        }
        if let Some(expected) = active.target_device {
            if requester_device != Some(expected) {
                return (
                    ManageOutcome::Error(ManageError {
                        code: "denied".to_owned(),
                        message: Some(
                            "requesting device does not match transfer target".to_owned(),
                        ),
                    }),
                    None,
                );
            }
        }
        let target_device = active.target_device;
        st.abort_active_waiters();
        st.active = Some(ActiveTransfer {
            id_hex,
            connection_id: connection.id(),
            target_device,
            latest_ack: None,
            waiters: VecDeque::new(),
        });
        (
            ManageOutcome::Ok(ManageOk::default()),
            Some(parsed.transfer_id),
        )
    }

    /// Marks the transfer named in `bulk.cancel` as cancelled and wakes any blocked `bulk-ack` wait.
    #[must_use]
    pub fn handle_cancel(&self, command: &ManageCommand) -> ManageOutcome {
        let Some(parsed) = parse_bulk_cancel(&command.params) else {
            return ManageOutcome::Error(ManageError {
                code: "malformed".to_owned(),
                message: None,
            });
        };
        let id_hex = transfer_id_hex(&parsed.transfer_id);
        let mut st = self.lock_state();
        st.cancelled.insert(id_hex.clone());
        if st.active.as_ref().is_some_and(|a| a.id_hex == id_hex) {
            st.abort_active_waiters();
        }
        ManageOutcome::Ok(ManageOk::default())
    }
}

/* ---------------------------------------------------------------------
Receiver
--------------------------------------------------------------------- */

/// Outcome reported when `bulk-end` arrives and its digest is verified against durable chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkReceiveResult {
    /// `true` iff every chunk up to `ack-seq` was durably held and matched `bulk-end.digest`.
    pub ok: bool,
    /// Number of durably persisted chunks held when `bulk-end` arrived.
    pub chunk_count: u64,
}

/// Callback invoked once `bulk-end` arrives and its SHA-256 digest is verified.
pub type BulkCompleteCallback = Arc<dyn Fn(BulkReceiveResult) + Send + Sync>;

/// Caller decision on an incoming `bulk.open` offer.
#[derive(Clone)]
pub enum BulkOfferDecision {
    Accept {
        window: u64,
        on_complete: Option<BulkCompleteCallback>,
    },
    Reject {
        reason: Option<String>,
    },
}

/// Offer presented to the receiver application when a valid `bulk.open` arrives.
pub struct BulkOfferEvent {
    pub transfer_id: TransferId,
    pub total_size: Option<u64>,
    pub content_type: Option<String>,
    pub opener_device: DeviceId,
    responder: oneshot::Sender<BulkOfferDecision>,
}

impl BulkOfferEvent {
    /// Delivers the caller's accept or reject decision back to [`BulkReceiver::handle_open`].
    pub fn decide(self, decision: BulkOfferDecision) {
        let _ = self.responder.send(decision);
    }
}

/// Outcome of [`BulkReceiver::request_resume`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BulkResumeOutcome {
    Ok,
    Rejected { code: String },
}

#[derive(Clone)]
struct ReceiverRegistration {
    opener_device: DeviceId,
    connection: BulkConnection,
    on_complete: Option<BulkCompleteCallback>,
    lock: Arc<AsyncMutex<()>>,
}

/// Durable, connection-independent bulk receiver coordinator over one [`KeyValueStorage`].
#[derive(Clone)]
pub struct BulkReceiver {
    storage: Arc<dyn KeyValueStorage>,
    registrations: Arc<Mutex<HashMap<String, ReceiverRegistration>>>,
}

impl BulkReceiver {
    /// Creates a receiver coordinator backed by `storage`.
    #[must_use]
    pub fn new(storage: Arc<dyn KeyValueStorage>) -> Self {
        Self {
            storage,
            registrations: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn lock_registrations(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, ReceiverRegistration>> {
        match self.registrations.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Handles one incoming frame (`bulk-data` or `bulk-end`), persisting each contiguous chunk and `ack-seq` before sending `bulk-ack` (`conformance/spec/bulk.md` obligation 1), and verifying the SHA-256 digest on `bulk-end` (`conformance/spec/bulk.md` obligation 3).
    ///
    /// # Errors
    ///
    /// Propagates storage faults and transport send errors.
    pub async fn on_frame(
        &self,
        connection: &BulkConnection,
        frame: &Frame,
    ) -> Result<(), CoreError> {
        let transfer_id_slice = match frame {
            Frame::BulkData(data) => data.transfer_id.as_slice(),
            Frame::BulkEnd(end) => end.transfer_id.as_slice(),
            _ => return Ok(()),
        };
        let Some(transfer_id) = transfer_id_from_slice(transfer_id_slice) else {
            return Ok(());
        };
        let id_hex = transfer_id_hex(&transfer_id);
        let reg = {
            let regs = self.lock_registrations();
            regs.get(&id_hex).cloned()
        };
        let Some(reg) = reg else {
            return Ok(());
        };
        if &reg.connection != connection {
            return Ok(());
        }
        let _guard = reg.lock.lock().await;
        // Re-check registration after acquiring per-transfer lock in case resume or cancel raced.
        let current_matches = {
            let regs = self.lock_registrations();
            regs.get(&id_hex)
                .is_some_and(|current| &current.connection == connection)
        };
        if !current_matches {
            return Ok(());
        }

        match frame {
            Frame::BulkData(data) => {
                let acked_count = read_ack_seq(self.storage.as_ref(), &transfer_id).await?;
                if data.seq != acked_count {
                    return Ok(());
                }
                self.storage
                    .set(&bulk_chunk_key(&transfer_id, data.seq), data.bytes.clone())
                    .await?;
                let new_acked_count = acked_count + 1;
                self.storage
                    .set(
                        &bulk_ack_seq_key(&transfer_id),
                        encode_uint(new_acked_count),
                    )
                    .await?;
                let window = read_uint(self.storage.as_ref(), &bulk_window_key(&transfer_id))
                    .await?
                    .unwrap_or(0);
                let ack_frame = Frame::BulkAck(BulkAckFrame {
                    transfer_id: transfer_id.to_vec(),
                    ack_seq: new_acked_count,
                    window,
                });
                connection.send(ack_frame).await
            }
            Frame::BulkEnd(end) => {
                let result =
                    verify_stored_transfer_digest(self.storage.as_ref(), &transfer_id, &end.digest)
                        .await?;
                if let Some(on_complete) = &reg.on_complete {
                    on_complete(result);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Handles an incoming `bulk.open` manage command for `opener_device` arriving on `connection`.
    ///
    /// # Errors
    ///
    /// Propagates storage faults and transport send errors when persisting and sending the initial `bulk-ack`.
    pub async fn handle_open(
        &self,
        opener_device: DeviceId,
        connection: &BulkConnection,
        command: &ManageCommand,
        on_offer: impl FnOnce(BulkOfferEvent),
    ) -> Result<ManageOutcome, CoreError> {
        let Some(parsed) = parse_bulk_open(&command.params) else {
            return Ok(ManageOutcome::Error(ManageError {
                code: "malformed".to_owned(),
                message: None,
            }));
        };
        let id_hex = transfer_id_hex(&parsed.transfer_id);
        if self
            .storage
            .get(&bulk_opener_key(&parsed.transfer_id))
            .await?
            .is_some()
        {
            return Ok(ManageOutcome::Error(ManageError {
                code: "already_exists".to_owned(),
                message: None,
            }));
        }
        let (tx, rx) = oneshot::channel();
        on_offer(BulkOfferEvent {
            transfer_id: parsed.transfer_id,
            total_size: parsed.total_size,
            content_type: parsed.content_type,
            opener_device,
            responder: tx,
        });
        let decision = match rx.await {
            Ok(decision) => decision,
            Err(_) => {
                return Ok(ManageOutcome::Error(ManageError {
                    code: "denied".to_owned(),
                    message: Some("offer dropped without decision".to_owned()),
                }));
            }
        };
        match decision {
            BulkOfferDecision::Reject { reason } => Ok(ManageOutcome::Error(ManageError {
                code: "denied".to_owned(),
                message: reason,
            })),
            BulkOfferDecision::Accept {
                window,
                on_complete,
            } => {
                self.storage
                    .set(
                        &bulk_opener_key(&parsed.transfer_id),
                        opener_device.0.to_vec(),
                    )
                    .await?;
                self.storage
                    .set(&bulk_ack_seq_key(&parsed.transfer_id), encode_uint(0))
                    .await?;
                self.storage
                    .set(&bulk_window_key(&parsed.transfer_id), encode_uint(window))
                    .await?;
                {
                    let mut regs = self.lock_registrations();
                    regs.insert(
                        id_hex,
                        ReceiverRegistration {
                            opener_device,
                            connection: connection.clone(),
                            on_complete,
                            lock: Arc::new(AsyncMutex::new(())),
                        },
                    );
                }
                let ack_frame = Frame::BulkAck(BulkAckFrame {
                    transfer_id: parsed.transfer_id.to_vec(),
                    ack_seq: 0,
                    window,
                });
                connection.send(ack_frame).await?;
                Ok(ManageOutcome::Ok(ManageOk::default()))
            }
        }
    }

    /// Actively sends `bulk.resume` on a fresh `connection` for a previously accepted transfer using the durably persisted `ack-seq`, re-associates `connection`, and sends the proactive `bulk-ack`.
    ///
    /// # Errors
    ///
    /// Propagates storage faults (including corrupt stored opener/counter values) and transport send errors.
    pub async fn request_resume(
        &self,
        connection: &BulkConnection,
        manage_sender: &dyn ManageRequestSender,
        transfer_id: TransferId,
        scope: CapabilityScope,
        token: Option<CoseSign1>,
        timeout: Option<Duration>,
    ) -> Result<BulkResumeOutcome, CoreError> {
        let id_hex = transfer_id_hex(&transfer_id);
        let existing = {
            let regs = self.lock_registrations();
            regs.get(&id_hex).cloned()
        };
        let opener_device = match &existing {
            Some(reg) => reg.opener_device,
            None => {
                let Some(raw_opener) = self.storage.get(&bulk_opener_key(&transfer_id)).await?
                else {
                    return Ok(BulkResumeOutcome::Rejected {
                        code: "unknown_transfer".to_owned(),
                    });
                };
                let bytes: [u8; 32] = raw_opener.try_into().map_err(|_| {
                    CoreError::Storage(format!(
                        "bulk opener at {} is not a 32-byte device-id",
                        bulk_opener_key(&transfer_id)
                    ))
                })?;
                DeviceId(bytes)
            }
        };
        let requested_from = read_ack_seq(self.storage.as_ref(), &transfer_id).await?;
        let command = build_bulk_resume_command(&transfer_id, requested_from);
        let outcome = manage_sender
            .send_manage_request(command, scope, token, timeout)
            .await?;
        if let ManageOutcome::Error(err) = outcome {
            return Ok(BulkResumeOutcome::Rejected { code: err.code });
        }
        let lock = existing
            .as_ref()
            .map_or_else(|| Arc::new(AsyncMutex::new(())), |r| Arc::clone(&r.lock));
        {
            let mut regs = self.lock_registrations();
            let on_complete = existing.and_then(|r| r.on_complete);
            regs.insert(
                id_hex,
                ReceiverRegistration {
                    opener_device,
                    connection: connection.clone(),
                    on_complete,
                    lock: Arc::clone(&lock),
                },
            );
        }
        // Read again, now that no frame of the earlier connection can add to it: one still being handled holds this lock, and any after it finds the transfer on the new connection. Frames of the earlier connection may have been handled while the sender was answering, and the sender streams from the count this ack gives, so an older count would have it send chunks that are ignored unanswered.
        let _guard = lock.lock().await;
        let acked_count = read_ack_seq(self.storage.as_ref(), &transfer_id).await?;
        let window = read_uint(self.storage.as_ref(), &bulk_window_key(&transfer_id))
            .await?
            .unwrap_or(0);
        let ack_frame = Frame::BulkAck(BulkAckFrame {
            transfer_id: transfer_id.to_vec(),
            ack_seq: acked_count,
            window,
        });
        connection.send(ack_frame).await?;
        Ok(BulkResumeOutcome::Ok)
    }

    /// Deregisters the transfer named in `bulk.cancel` so subsequent frames for it are ignored, leaving durably persisted chunks intact.
    #[must_use]
    pub fn handle_cancel(&self, command: &ManageCommand) -> ManageOutcome {
        let Some(parsed) = parse_bulk_cancel(&command.params) else {
            return ManageOutcome::Error(ManageError {
                code: "malformed".to_owned(),
                message: None,
            });
        };
        let id_hex = transfer_id_hex(&parsed.transfer_id);
        self.lock_registrations().remove(&id_hex);
        ManageOutcome::Ok(ManageOk::default())
    }
}

/// Resolves an authenticated opener device from relayed `from_device`, transport `peer_device_id`, or a hex-encoded fallback, returning `None` when none is available.
#[must_use]
pub fn resolve_peer_device(
    relayed_from: Option<DeviceId>,
    transport_peer: Option<DeviceId>,
    fallback: Option<DeviceId>,
) -> Option<DeviceId> {
    relayed_from.or(transport_peer).or(fallback)
}

/// Parses a lowercase 64-char hex device-id string into `DeviceId` (helper for callers configuring device identities).
#[must_use]
pub fn parse_device_id_hex(hex: &str) -> Option<DeviceId> {
    device_id_from_hex(hex)
}

/* ---------------------------------------------------------------------
Session integration (feature = "net")
--------------------------------------------------------------------- */

#[cfg(feature = "net")]
mod net_support {
    use std::sync::OnceLock;

    use super::*;
    use crate::domain::session::{BulkFrame, IncomingManageRequest, ManageRequestHandler, Session};

    /// [`BulkLink`] backed by a live [`Session`], sending bulk frames directly or through a relay pairing. Constructed before [`Session::accept`] so it can be bound into [`HandlerRegistry`] handlers, then wired via [`Self::attach`] once the session is returned.
    #[derive(Clone)]
    pub struct SessionBulkLink {
        session: Arc<OnceLock<Arc<Session>>>,
        target: Option<DeviceId>,
    }

    impl SessionBulkLink {
        /// Creates an unattached link that sends bulk frames directly once [`Self::attach`] is called.
        #[must_use]
        pub fn direct() -> Self {
            Self {
                session: Arc::new(OnceLock::new()),
                target: None,
            }
        }

        /// Creates an unattached link that sends bulk frames sealed to `target` over a relay pairing once [`Self::attach`] is called.
        #[must_use]
        pub fn relayed(target: DeviceId) -> Self {
            Self {
                session: Arc::new(OnceLock::new()),
                target: Some(target),
            }
        }

        /// Creates an already-attached link over `session`.
        #[must_use]
        pub fn with_session(session: Arc<Session>, target: Option<DeviceId>) -> Self {
            let link = match target {
                Some(t) => Self::relayed(t),
                None => Self::direct(),
            };
            link.attach(session);
            link
        }

        /// Attaches `session` to this link (idempotent after the first call).
        pub fn attach(&self, session: Arc<Session>) {
            let _ = self.session.set(session);
        }

        fn session(&self) -> Result<&Arc<Session>, CoreError> {
            self.session
                .get()
                .ok_or_else(|| CoreError::Transport("session bulk link is not attached".to_owned()))
        }
    }

    fn to_bulk_frame(frame: Frame) -> Result<BulkFrame, CoreError> {
        match frame {
            Frame::BulkData(f) => Ok(BulkFrame::Data(f)),
            Frame::BulkAck(f) => Ok(BulkFrame::Ack(f)),
            Frame::BulkEnd(f) => Ok(BulkFrame::End(f)),
            _ => Err(CoreError::Wire("expected a core/bulk frame".to_owned())),
        }
    }

    #[async_trait::async_trait]
    impl BulkLink for SessionBulkLink {
        async fn send(&self, frame: Frame) -> Result<(), CoreError> {
            let session = self.session()?;
            let bulk = to_bulk_frame(frame)?;
            match self.target {
                Some(target) => session.send_bulk_frame_via(target, bulk).await,
                None => session.send_bulk_frame(bulk).await,
            }
        }

        fn peer_device_id(&self) -> Option<DeviceId> {
            self.target
                .or_else(|| self.session.get().and_then(|s| s.peer_device_id()))
        }
    }

    /// [`ManageRequestSender`] routing manage requests through a relay pairing on a [`Session`].
    #[derive(Clone)]
    pub struct RelayedManageSender {
        session: Arc<Session>,
        target: DeviceId,
    }

    impl RelayedManageSender {
        /// Creates a relayed manage-request sender targeting `target` via `session`.
        #[must_use]
        pub fn new(session: Arc<Session>, target: DeviceId) -> Self {
            Self { session, target }
        }
    }

    #[async_trait::async_trait]
    impl ManageRequestSender for RelayedManageSender {
        async fn send_manage_request(
            &self,
            command: ManageCommand,
            scope: CapabilityScope,
            token: Option<CoseSign1>,
            timeout: Option<Duration>,
        ) -> Result<ManageOutcome, CoreError> {
            self.session
                .send_manage_request_via(self.target, command, scope, token, timeout)
                .await
        }
    }

    /// Callback invoked with each `BulkOfferEvent` arriving on a [`Session`].
    pub type BulkOfferHandler = Arc<dyn Fn(BulkOfferEvent) + Send + Sync>;

    /// Callback invoked with the settled outcome of a resumed send stream.
    pub type BulkResumedCallback = Arc<dyn Fn(BulkSendOutcome) + Send + Sync>;

    struct SenderReadHandler {
        sender: BulkSender,
        connection: BulkConnection,
        on_resumed: Option<BulkResumedCallback>,
    }

    #[async_trait::async_trait]
    impl ManageRequestHandler for SenderReadHandler {
        async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
            match request.command.params.command_verb() {
                "bulk.resume" => {
                    let requester = resolve_peer_device(
                        request.from_device,
                        self.connection.peer_device_id(),
                        None,
                    );
                    let (outcome, transfer_id) =
                        self.sender
                            .handle_resume(&self.connection, requester, &request.command);
                    if let Some(id) = transfer_id {
                        let sender = self.sender.clone();
                        let conn = self.connection.clone();
                        let on_resumed = self.on_resumed.clone();
                        tokio::spawn(async move {
                            let send_outcome = sender.continue_from(&conn, id).await;
                            if let Some(cb) = on_resumed {
                                cb(send_outcome);
                            }
                        });
                    }
                    outcome
                }
                "bulk.cancel" => self.sender.handle_cancel(&request.command),
                _ => ManageOutcome::Error(ManageError {
                    code: "malformed".to_owned(),
                    message: None,
                }),
            }
        }
    }

    struct SenderCancelHandler {
        sender: BulkSender,
    }

    #[async_trait::async_trait]
    impl ManageRequestHandler for SenderCancelHandler {
        async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
            self.sender.handle_cancel(&request.command)
        }
    }

    struct ReceiverWriteHandler {
        receiver: BulkReceiver,
        connection: BulkConnection,
        fallback_opener: Option<DeviceId>,
        on_offer: BulkOfferHandler,
    }

    #[async_trait::async_trait]
    impl ManageRequestHandler for ReceiverWriteHandler {
        async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
            match request.command.params.command_verb() {
                "bulk.open" => {
                    let Some(opener) = resolve_peer_device(
                        request.from_device,
                        self.connection.peer_device_id(),
                        self.fallback_opener,
                    ) else {
                        return ManageOutcome::Error(ManageError {
                            code: "unauthorized".to_owned(),
                            message: Some("unauthenticated bulk opener".to_owned()),
                        });
                    };
                    match self
                        .receiver
                        .handle_open(opener, &self.connection, &request.command, |event| {
                            (self.on_offer)(event);
                        })
                        .await
                    {
                        Ok(outcome) => outcome,
                        Err(error) => ManageOutcome::Error(ManageError {
                            code: "internal".to_owned(),
                            message: Some(error.to_string()),
                        }),
                    }
                }
                "bulk.cancel" => self.receiver.handle_cancel(&request.command),
                _ => ManageOutcome::Error(ManageError {
                    code: "malformed".to_owned(),
                    message: None,
                }),
            }
        }
    }

    struct ReceiverCancelHandler {
        receiver: BulkReceiver,
    }

    #[async_trait::async_trait]
    impl ManageRequestHandler for ReceiverCancelHandler {
        async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
            self.receiver.handle_cancel(&request.command)
        }
    }

    impl BulkSender {
        /// Builds a [`ManageRequestHandler`] for incoming `bulk:read` requests (`bulk.resume` and `bulk.cancel`) bound to `connection`.
        #[must_use]
        pub fn read_handler(
            &self,
            connection: BulkConnection,
            on_resumed: Option<BulkResumedCallback>,
        ) -> Arc<dyn ManageRequestHandler> {
            Arc::new(SenderReadHandler {
                sender: self.clone(),
                connection,
                on_resumed,
            })
        }

        /// Builds a [`ManageRequestHandler`] for incoming `bulk:write` `bulk.cancel` requests.
        #[must_use]
        pub fn cancel_handler(&self) -> Arc<dyn ManageRequestHandler> {
            Arc::new(SenderCancelHandler {
                sender: self.clone(),
            })
        }
    }

    impl BulkReceiver {
        /// Builds a [`ManageRequestHandler`] for incoming `bulk:write` requests (`bulk.open` and `bulk.cancel`) bound to `connection`.
        #[must_use]
        pub fn write_handler(
            &self,
            fallback_opener: Option<DeviceId>,
            connection: BulkConnection,
            on_offer: BulkOfferHandler,
        ) -> Arc<dyn ManageRequestHandler> {
            Arc::new(ReceiverWriteHandler {
                receiver: self.clone(),
                connection,
                fallback_opener,
                on_offer,
            })
        }

        /// Builds a [`ManageRequestHandler`] for incoming `bulk:read` `bulk.cancel` requests.
        #[must_use]
        pub fn cancel_handler(&self) -> Arc<dyn ManageRequestHandler> {
            Arc::new(ReceiverCancelHandler {
                receiver: self.clone(),
            })
        }
    }
}

#[cfg(feature = "net")]
pub use net_support::{
    BulkOfferHandler, BulkResumedCallback, RelayedManageSender, SessionBulkLink,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::MemoryStorage;
    use core::future::poll_fn;
    use core::pin::Pin;
    use futures_core::Stream;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::mpsc;

    const SENDER_DEVICE: DeviceId = DeviceId([0x11; 32]);
    const OTHER_DEVICE: DeviceId = DeviceId([0x22; 32]);
    const DEFAULT_WINDOW: u64 = 4096;

    fn test_scope() -> CapabilityScope {
        CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("/transfers".to_owned()),
        }
    }

    fn tid(fill: u8) -> TransferId {
        [fill; TRANSFER_ID_BYTE_LENGTH]
    }

    struct InMemConnection {
        tx: mpsc::UnboundedSender<Frame>,
        rx: Mutex<Option<mpsc::UnboundedReceiver<Frame>>>,
        peer: Option<DeviceId>,
    }

    impl InMemConnection {
        fn pair(
            sender_peer: Option<DeviceId>,
            receiver_peer: Option<DeviceId>,
        ) -> (
            Arc<Self>,
            Arc<Self>,
            mpsc::UnboundedSender<Frame>,
            mpsc::UnboundedSender<Frame>,
        ) {
            let (to_receiver_tx, to_receiver_rx) = mpsc::unbounded_channel();
            let (to_sender_tx, to_sender_rx) = mpsc::unbounded_channel();
            let sender = Arc::new(Self {
                tx: to_receiver_tx.clone(),
                rx: Mutex::new(Some(to_sender_rx)),
                peer: sender_peer,
            });
            let receiver = Arc::new(Self {
                tx: to_sender_tx.clone(),
                rx: Mutex::new(Some(to_receiver_rx)),
                peer: receiver_peer,
            });
            (sender, receiver, to_receiver_tx, to_sender_tx)
        }
    }

    struct ChannelStream(mpsc::UnboundedReceiver<Frame>);

    impl Stream for ChannelStream {
        type Item = Frame;

        fn poll_next(
            mut self: Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    #[async_trait::async_trait]
    impl Connection for InMemConnection {
        async fn send(&self, frame: Frame) -> Result<(), CoreError> {
            self.tx
                .send(frame)
                .map_err(|_| CoreError::Transport("connection closed".to_owned()))
        }

        fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
            let rx = self
                .rx
                .lock()
                .expect("rx lock")
                .take()
                .ok_or_else(|| CoreError::Transport("receive already taken".to_owned()))?;
            Ok(Box::pin(ChannelStream(rx)))
        }

        async fn close(&mut self) -> Result<(), CoreError> {
            Ok(())
        }

        fn peer_device_id(&self) -> Option<DeviceId> {
            self.peer
        }
    }

    async fn next_frame<S: Stream<Item = Frame> + ?Sized>(
        stream: &mut Pin<Box<S>>,
    ) -> Option<Frame> {
        poll_fn(|cx| stream.as_mut().poll_next(cx)).await
    }

    struct OpenDispatcher {
        receiver: BulkReceiver,
        opener_device: DeviceId,
        receiver_conn: BulkConnection,
        decision: Mutex<Option<BulkOfferDecision>>,
    }

    #[async_trait::async_trait]
    impl ManageRequestSender for OpenDispatcher {
        async fn send_manage_request(
            &self,
            command: ManageCommand,
            _scope: CapabilityScope,
            _token: Option<CoseSign1>,
            _timeout: Option<Duration>,
        ) -> Result<ManageOutcome, CoreError> {
            let decision = self
                .decision
                .lock()
                .expect("lock")
                .take()
                .expect("decision available");
            self.receiver
                .handle_open(self.opener_device, &self.receiver_conn, &command, |event| {
                    event.decide(decision);
                })
                .await
        }
    }

    struct ResumeDispatcher {
        sender: BulkSender,
        sender_conn: BulkConnection,
        requester_device: Option<DeviceId>,
    }

    #[async_trait::async_trait]
    impl ManageRequestSender for ResumeDispatcher {
        async fn send_manage_request(
            &self,
            command: ManageCommand,
            _scope: CapabilityScope,
            _token: Option<CoseSign1>,
            _timeout: Option<Duration>,
        ) -> Result<ManageOutcome, CoreError> {
            let (outcome, transfer_id) =
                self.sender
                    .handle_resume(&self.sender_conn, self.requester_device, &command);
            if let Some(id) = transfer_id {
                let sender = self.sender.clone();
                let conn = self.sender_conn.clone();
                tokio::spawn(async move {
                    let _ = sender.continue_from(&conn, id).await;
                });
            }
            Ok(outcome)
        }
    }

    /// Agrees to a resume, but only after the frames still queued from the connection that was cut have been handled.
    struct LateFrames {
        receiver: BulkReceiver,
        old_connection: BulkConnection,
        frames: Vec<Frame>,
    }

    #[async_trait::async_trait]
    impl ManageRequestSender for LateFrames {
        async fn send_manage_request(
            &self,
            _command: ManageCommand,
            _scope: CapabilityScope,
            _token: Option<CoseSign1>,
            _timeout: Option<Duration>,
        ) -> Result<ManageOutcome, CoreError> {
            for frame in &self.frames {
                self.receiver.on_frame(&self.old_connection, frame).await?;
            }
            Ok(ManageOutcome::Ok(ManageOk::default()))
        }
    }

    /// A sender streams from the count the resume's ack gives, and the receiver ignores any chunk that is not the next one, without an ack. An ack below what is held would so make it send chunks nobody answers, and a window's worth of those stops the transfer.
    #[tokio::test]
    async fn a_resume_acknowledges_chunks_that_arrived_while_it_was_being_agreed() {
        let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
        let receiver = BulkReceiver::new(Arc::clone(&storage));
        let transfer_id = tid(0x71);
        let opener = DeviceId([0x01; 32]);
        let (_old_peer, old, _, _) = InMemConnection::pair(None, None);
        let old = BulkConnection::new(old);
        let opened = receiver
            .handle_open(
                opener,
                &old,
                &build_bulk_open_command(&transfer_id, BulkOpenParams::default()),
                |offer| {
                    offer.decide(BulkOfferDecision::Accept {
                        window: DEFAULT_WINDOW,
                        on_complete: None,
                    });
                },
            )
            .await
            .expect("open");
        assert!(matches!(opened, ManageOutcome::Ok(_)));

        let frames = (0..3)
            .map(|seq| {
                Frame::BulkData(BulkDataFrame {
                    transfer_id: transfer_id.to_vec(),
                    seq,
                    bytes: vec![0x5a; 8],
                })
            })
            .collect();
        let (mut new_peer, new, _, _) = InMemConnection::pair(None, None);
        let resumed = receiver
            .request_resume(
                &BulkConnection::new(new),
                &LateFrames {
                    receiver: receiver.clone(),
                    old_connection: old,
                    frames,
                },
                transfer_id,
                test_scope(),
                None,
                None,
            )
            .await
            .expect("resume");
        assert_eq!(resumed, BulkResumeOutcome::Ok);

        let mut acks = Arc::get_mut(&mut new_peer)
            .expect("sole owner")
            .receive()
            .expect("receive");
        let Some(Frame::BulkAck(ack)) = next_frame(&mut acks).await else {
            panic!("the resume sent no ack");
        };
        assert_eq!(ack.ack_seq, 3);
    }

    struct FailingStorage {
        inner: MemoryStorage,
        fail_on_key: Mutex<Option<String>>,
        sets: AtomicUsize,
    }

    impl FailingStorage {
        fn new(fail_on_key: &str) -> Self {
            Self {
                inner: MemoryStorage::new(),
                fail_on_key: Mutex::new(Some(fail_on_key.to_owned())),
                sets: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl KeyValueStorage for FailingStorage {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
            self.inner.get(key).await
        }

        async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
            self.sets.fetch_add(1, Ordering::SeqCst);
            if self
                .fail_on_key
                .lock()
                .expect("lock")
                .as_deref()
                .is_some_and(|k| k == key)
            {
                return Err(CoreError::Storage(format!("injected failure on {key}")));
            }
            self.inner.set(key, value).await
        }

        async fn delete(&self, key: &str) -> Result<(), CoreError> {
            self.inner.delete(key).await
        }

        async fn keys(&self, prefix: &str) -> Result<Vec<String>, CoreError> {
            self.inner.keys(prefix).await
        }
    }

    #[test]
    fn command_builders_and_parsers_round_trip() {
        let id = tid(0xaa);
        let open_min = build_bulk_open_command(&id, BulkOpenParams::default());
        assert_eq!(open_min.verb.0, BULK_WRITE_CAPABILITY);
        assert_eq!(
            parse_bulk_open(&open_min.params),
            Some(ParsedBulkOpen {
                transfer_id: id,
                total_size: None,
                content_type: None,
            })
        );

        let open_full = build_bulk_open_command(
            &id,
            BulkOpenParams {
                total_size: Some(42),
                content_type: Some("application/octet-stream".to_owned()),
            },
        );
        assert_eq!(
            parse_bulk_open(&open_full.params),
            Some(ParsedBulkOpen {
                transfer_id: id,
                total_size: Some(42),
                content_type: Some("application/octet-stream".to_owned()),
            })
        );

        let resume = build_bulk_resume_command(&id, 3);
        assert_eq!(resume.verb.0, BULK_READ_CAPABILITY);
        assert_eq!(
            parse_bulk_resume(&resume.params),
            Some(ParsedBulkResume {
                transfer_id: id,
                ack_seq: 3,
            })
        );

        let cancel =
            build_bulk_cancel_command(&id, BULK_WRITE_CAPABILITY, Some("no longer needed"));
        assert_eq!(cancel.verb.0, BULK_WRITE_CAPABILITY);
        assert_eq!(
            parse_bulk_cancel(&cancel.params),
            Some(ParsedBulkCancel {
                transfer_id: id,
                reason: Some("no longer needed".to_owned()),
            })
        );
    }

    #[test]
    fn parsers_reject_malformed_and_preserve_open_tail() {
        let id = tid(0xbb);
        let mut with_extra = CanonicalMap::new();
        with_extra
            .insert("verb".to_owned(), CborValue::Text("bulk.open".to_owned()))
            .expect("insert");
        with_extra
            .insert("transfer-id".to_owned(), CborValue::Bytes(id.to_vec()))
            .expect("insert");
        with_extra
            .insert("custom-hint".to_owned(), CborValue::Bool(true))
            .expect("insert");
        assert!(parse_bulk_open(&ManageParams::Json(with_extra)).is_some());

        let mut bad_len = CanonicalMap::new();
        bad_len
            .insert("verb".to_owned(), CborValue::Text("bulk.open".to_owned()))
            .expect("insert");
        bad_len
            .insert("transfer-id".to_owned(), CborValue::Bytes(vec![1, 2, 3]))
            .expect("insert");
        assert!(parse_bulk_open(&ManageParams::Json(bad_len)).is_none());

        let mut bad_ack = CanonicalMap::new();
        bad_ack
            .insert("verb".to_owned(), CborValue::Text("bulk.resume".to_owned()))
            .expect("insert");
        bad_ack
            .insert("transfer-id".to_owned(), CborValue::Bytes(id.to_vec()))
            .expect("insert");
        bad_ack
            .insert("ack-seq".to_owned(), CborValue::Int(-1))
            .expect("insert");
        assert!(parse_bulk_resume(&ManageParams::Json(bad_ack)).is_none());
    }

    #[tokio::test]
    async fn slice_and_file_sources_yield_consistent_chunks_from_any_offset() {
        assert!(SliceBulkSource::new(b"abc".to_vec(), 0).is_err());
        let src = SliceBulkSource::new(b"abcdefg".to_vec(), 3).expect("slice source");
        let mut s0 = src.open_from(0).await.expect("open 0");
        let mut got0 = Vec::new();
        while let Some(c) = s0.next_chunk().await.expect("chunk") {
            got0.push(c);
        }
        assert_eq!(got0, vec![b"abc".to_vec(), b"def".to_vec(), b"g".to_vec()]);
        let mut s1 = src.open_from(1).await.expect("open 1");
        let mut got1 = Vec::new();
        while let Some(c) = s1.next_chunk().await.expect("chunk") {
            got1.push(c);
        }
        assert_eq!(got1, vec![b"def".to_vec(), b"g".to_vec()]);
        let mut s_past = src.open_from(10).await.expect("open past");
        assert_eq!(s_past.next_chunk().await.expect("eof"), None);

        #[cfg(not(target_arch = "wasm32"))]
        {
            assert!(FileBulkSource::new("/nonexistent", 0).is_err());
            let dir = std::env::temp_dir().join(format!(
                "wire-mesh-bulk-test-{}-{}",
                std::process::id(),
                random_transfer_id()[0]
            ));
            std::fs::create_dir_all(&dir).expect("mkdir");
            let file_path = dir.join("payload.bin");
            std::fs::write(&file_path, b"abcdefg").expect("write");
            let file_src = FileBulkSource::new(&file_path, 3).expect("file source");
            assert_eq!(file_src.total_size().expect("size"), 7);
            let mut fs0 = file_src.open_from(0).await.expect("open 0");
            let mut fgot0 = Vec::new();
            while let Some(c) = fs0.next_chunk().await.expect("chunk") {
                fgot0.push(c);
            }
            assert_eq!(fgot0, got0);
            let mut fs2 = file_src.open_from(2).await.expect("open 2");
            assert_eq!(fs2.next_chunk().await.expect("c2"), Some(b"g".to_vec()));
            assert_eq!(fs2.next_chunk().await.expect("eof"), None);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn transfers_multi_chunk_payload_and_persists_exact_storage_keys() {
        let chunks = vec![b"hello ".to_vec(), b"bulk ".to_vec(), b"world".to_vec()];
        let expected_bytes: Vec<u8> = chunks.iter().flatten().copied().collect();
        let transfer_id = tid(0x01);
        let id_hex = transfer_id_hex(&transfer_id);

        let (s_raw, r_raw, _to_r, _to_s) = InMemConnection::pair(None, None);
        let s_conn = BulkConnection::new(s_raw.clone());
        let r_conn = BulkConnection::new(r_raw.clone());
        let storage = Arc::new(MemoryStorage::new());
        let receiver = BulkReceiver::new(storage.clone());
        let sender = BulkSender::new(BulkSenderOptions::new(Arc::new(
            SliceBulkSource::from_chunks(chunks.clone()),
        )));

        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Mutex::new(Some(done_tx));
        let on_complete: BulkCompleteCallback = Arc::new(move |res| {
            if let Some(tx) = done_tx.lock().expect("lock").take() {
                let _ = tx.send(res);
            }
        });

        let mut s_stream = {
            let mut guard = s_raw.rx.lock().expect("lock");
            let rx = guard.take().expect("rx");
            Box::pin(ChannelStream(rx)) as Pin<Box<dyn Stream<Item = Frame> + Send>>
        };
        let mut r_stream = {
            let mut guard = r_raw.rx.lock().expect("lock");
            let rx = guard.take().expect("rx");
            Box::pin(ChannelStream(rx)) as Pin<Box<dyn Stream<Item = Frame> + Send>>
        };

        let sender_pump = sender.clone();
        let s_conn_pump = s_conn.clone();
        tokio::spawn(async move {
            while let Some(frame) = next_frame(&mut s_stream).await {
                sender_pump.on_frame(&s_conn_pump, &frame);
            }
            sender_pump.on_connection_end(&s_conn_pump);
        });

        let receiver_pump = receiver.clone();
        let r_conn_pump = r_conn.clone();
        tokio::spawn(async move {
            while let Some(frame) = next_frame(&mut r_stream).await {
                let _ = receiver_pump.on_frame(&r_conn_pump, &frame).await;
            }
        });

        let dispatcher = OpenDispatcher {
            receiver: receiver.clone(),
            opener_device: SENDER_DEVICE,
            receiver_conn: r_conn.clone(),
            decision: Mutex::new(Some(BulkOfferDecision::Accept {
                window: DEFAULT_WINDOW,
                on_complete: Some(on_complete),
            })),
        };

        let outcome = sender
            .open(
                &s_conn,
                &dispatcher,
                test_scope(),
                BulkOpenOptions {
                    transfer_id: Some(transfer_id),
                    ..BulkOpenOptions::default()
                },
            )
            .await
            .expect("open");

        assert_eq!(
            outcome,
            BulkSendOutcome {
                status: BulkSendStatus::Complete,
                acked_count: 3,
                code: None,
            }
        );
        let result = done_rx.await.expect("complete");
        assert_eq!(
            result,
            BulkReceiveResult {
                ok: true,
                chunk_count: 3,
            }
        );

        assert_eq!(
            storage
                .get(&format!("bulk/{id_hex}/opener"))
                .await
                .expect("opener"),
            Some(SENDER_DEVICE.0.to_vec())
        );
        assert_eq!(
            storage
                .get(&format!("bulk/{id_hex}/ack-seq"))
                .await
                .expect("ack-seq"),
            Some(b"3".to_vec())
        );
        assert_eq!(
            storage
                .get(&format!("bulk/{id_hex}/window"))
                .await
                .expect("window"),
            Some(b"4096".to_vec())
        );

        let stored_src = StoredTransferSource::new(storage.clone(), transfer_id);
        let mut st_stream = stored_src.open_from(0).await.expect("open stored");
        let mut reassembled = Vec::new();
        while let Some(c) = st_stream.next_chunk().await.expect("chunk") {
            reassembled.extend_from_slice(&c);
        }
        assert_eq!(reassembled, expected_bytes);
    }

    #[tokio::test]
    async fn receiver_rejects_offer_and_refuses_duplicate_open() {
        let transfer_id = tid(0x02);
        let (_s_raw, r_raw, _to_r, _to_s) = InMemConnection::pair(None, None);
        let r_conn = BulkConnection::new(r_raw);
        let storage = Arc::new(MemoryStorage::new());
        let receiver = BulkReceiver::new(storage);
        let cmd = build_bulk_open_command(&transfer_id, BulkOpenParams::default());

        let rejected = receiver
            .handle_open(SENDER_DEVICE, &r_conn, &cmd, |ev| {
                ev.decide(BulkOfferDecision::Reject {
                    reason: Some("no thanks".to_owned()),
                });
            })
            .await
            .expect("reject");
        assert_eq!(
            rejected,
            ManageOutcome::Error(ManageError {
                code: "denied".to_owned(),
                message: Some("no thanks".to_owned()),
            })
        );

        let accepted = receiver
            .handle_open(SENDER_DEVICE, &r_conn, &cmd, |ev| {
                ev.decide(BulkOfferDecision::Accept {
                    window: DEFAULT_WINDOW,
                    on_complete: None,
                });
            })
            .await
            .expect("accept");
        assert_eq!(accepted, ManageOutcome::Ok(ManageOk::default()));

        let dup = receiver
            .handle_open(SENDER_DEVICE, &r_conn, &cmd, |_ev| {
                panic!("on_offer must not fire on duplicate transfer-id");
            })
            .await
            .expect("dup");
        assert_eq!(
            dup,
            ManageOutcome::Error(ManageError {
                code: "already_exists".to_owned(),
                message: None,
            })
        );
    }

    #[tokio::test]
    async fn obligation_1_non_contiguous_chunk_is_dropped_and_failed_persist_sends_no_ack() {
        let transfer_id = tid(0x03);
        let (s_raw, r_raw, _to_r, _to_s) = InMemConnection::pair(None, None);
        let r_conn = BulkConnection::new(r_raw);
        let mut s_stream = {
            let mut guard = s_raw.rx.lock().expect("lock");
            Box::pin(ChannelStream(guard.take().expect("rx")))
        };

        // Out-of-order seq=1 before seq=0 must be dropped without writing or acking.
        let clean_storage = Arc::new(MemoryStorage::new());
        let clean_receiver = BulkReceiver::new(clean_storage.clone());
        let cmd = build_bulk_open_command(&transfer_id, BulkOpenParams::default());
        clean_receiver
            .handle_open(SENDER_DEVICE, &r_conn, &cmd, |ev| {
                ev.decide(BulkOfferDecision::Accept {
                    window: DEFAULT_WINDOW,
                    on_complete: None,
                });
            })
            .await
            .expect("open");
        assert!(matches!(
            next_frame(&mut s_stream).await,
            Some(Frame::BulkAck(ack)) if ack.ack_seq == 0
        ));

        clean_receiver
            .on_frame(
                &r_conn,
                &Frame::BulkData(BulkDataFrame {
                    transfer_id: transfer_id.to_vec(),
                    seq: 1,
                    bytes: b"bad".to_vec(),
                }),
            )
            .await
            .expect("drop non-contiguous");
        assert_eq!(
            clean_storage
                .get(&bulk_chunk_key(&transfer_id, 1))
                .await
                .expect("get"),
            None
        );
        assert_eq!(
            clean_storage
                .get(&bulk_ack_seq_key(&transfer_id))
                .await
                .expect("ack-seq"),
            Some(b"0".to_vec())
        );

        // Fail when persisting ack-seq after chunk 0 is written, ensuring no BulkAck is emitted.
        let failing_storage = Arc::new(FailingStorage::new(&bulk_ack_seq_key(&transfer_id)));
        *failing_storage.fail_on_key.lock().expect("lock") = None;
        let receiver = BulkReceiver::new(failing_storage.clone());
        receiver
            .handle_open(SENDER_DEVICE, &r_conn, &cmd, |ev| {
                ev.decide(BulkOfferDecision::Accept {
                    window: DEFAULT_WINDOW,
                    on_complete: None,
                });
            })
            .await
            .expect("open");
        assert!(matches!(
            next_frame(&mut s_stream).await,
            Some(Frame::BulkAck(ack)) if ack.ack_seq == 0
        ));
        *failing_storage.fail_on_key.lock().expect("lock") = Some(bulk_ack_seq_key(&transfer_id));
        assert!(receiver
            .on_frame(
                &r_conn,
                &Frame::BulkData(BulkDataFrame {
                    transfer_id: transfer_id.to_vec(),
                    seq: 0,
                    bytes: b"chunk0".to_vec(),
                }),
            )
            .await
            .is_err());
        tokio::task::yield_now().await;
        assert!(matches!(
            s_stream.0.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn obligation_3_sha256_mismatch_reports_corrupt_transfer() {
        let transfer_id = tid(0x04);
        let (_s_raw, r_raw, _to_r, _to_s) = InMemConnection::pair(None, None);
        let r_conn = BulkConnection::new(r_raw);
        let receiver = BulkReceiver::new(Arc::new(MemoryStorage::new()));
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Mutex::new(Some(done_tx));
        let on_complete: BulkCompleteCallback = Arc::new(move |res| {
            if let Some(tx) = done_tx.lock().expect("lock").take() {
                let _ = tx.send(res);
            }
        });

        receiver
            .handle_open(
                SENDER_DEVICE,
                &r_conn,
                &build_bulk_open_command(&transfer_id, BulkOpenParams::default()),
                |ev| {
                    ev.decide(BulkOfferDecision::Accept {
                        window: DEFAULT_WINDOW,
                        on_complete: Some(on_complete),
                    });
                },
            )
            .await
            .expect("open");

        receiver
            .on_frame(
                &r_conn,
                &Frame::BulkData(BulkDataFrame {
                    transfer_id: transfer_id.to_vec(),
                    seq: 0,
                    bytes: b"payload".to_vec(),
                }),
            )
            .await
            .expect("data");

        receiver
            .on_frame(
                &r_conn,
                &Frame::BulkEnd(BulkEndFrame {
                    transfer_id: transfer_id.to_vec(),
                    digest: vec![0xff; 32],
                }),
            )
            .await
            .expect("end");

        assert_eq!(
            done_rx.await.expect("result"),
            BulkReceiveResult {
                ok: false,
                chunk_count: 1,
            }
        );
    }

    #[tokio::test]
    async fn obligation_2_and_resumption_across_connection_interruption() {
        let chunks = vec![b"aaaa".to_vec(), b"bbbb".to_vec(), b"cccc".to_vec()];
        let expected_bytes: Vec<u8> = chunks.iter().flatten().copied().collect();
        let transfer_id = tid(0x05);
        let storage = Arc::new(MemoryStorage::new());
        let receiver = BulkReceiver::new(storage.clone());
        let sender = BulkSender::new(BulkSenderOptions::new(Arc::new(
            SliceBulkSource::from_chunks(chunks),
        )));

        let (s_raw1, r_raw1, _to_r1, _to_s1) = InMemConnection::pair(None, None);
        let s_conn1 = BulkConnection::new(s_raw1.clone());
        let r_conn1 = BulkConnection::new(r_raw1.clone());
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Mutex::new(Some(done_tx));
        let on_complete: BulkCompleteCallback = Arc::new(move |res| {
            if let Some(tx) = done_tx.lock().expect("lock").take() {
                let _ = tx.send(res);
            }
        });

        let mut s_stream1 = {
            let mut guard = s_raw1.rx.lock().expect("lock");
            Box::pin(ChannelStream(guard.take().expect("rx")))
        };
        let mut r_stream1 = {
            let mut guard = r_raw1.rx.lock().expect("lock");
            Box::pin(ChannelStream(guard.take().expect("rx")))
        };

        let sender_p1 = sender.clone();
        let s_conn1_p = s_conn1.clone();
        tokio::spawn(async move {
            while let Some(frame) = next_frame(&mut s_stream1).await {
                sender_p1.on_frame(&s_conn1_p, &frame);
            }
            sender_p1.on_connection_end(&s_conn1_p);
        });

        let receiver_p1 = receiver.clone();
        let r_conn1_p = r_conn1.clone();
        let sender_end_p1 = sender.clone();
        let s_conn1_end = s_conn1.clone();
        let (cut_tx, cut_rx) = oneshot::channel();
        let cut_tx = Mutex::new(Some(cut_tx));
        tokio::spawn(async move {
            while let Some(frame) = next_frame(&mut r_stream1).await {
                if matches!(&frame, Frame::BulkData(d) if d.seq == 1) {
                    sender_end_p1.on_connection_end(&s_conn1_end);
                    if let Some(tx) = cut_tx.lock().expect("lock").take() {
                        let _ = tx.send(());
                    }
                    break;
                }
                let _ = receiver_p1.on_frame(&r_conn1_p, &frame).await;
            }
        });

        let open_dispatcher = OpenDispatcher {
            receiver: receiver.clone(),
            opener_device: SENDER_DEVICE,
            receiver_conn: r_conn1.clone(),
            decision: Mutex::new(Some(BulkOfferDecision::Accept {
                window: 4,
                on_complete: Some(on_complete),
            })),
        };

        let first = sender
            .open(
                &s_conn1,
                &open_dispatcher,
                test_scope(),
                BulkOpenOptions {
                    transfer_id: Some(transfer_id),
                    target_device: Some(OTHER_DEVICE),
                    ..BulkOpenOptions::default()
                },
            )
            .await
            .expect("first open");
        assert_eq!(first.status, BulkSendStatus::Incomplete);
        assert_eq!(first.acked_count, 1);
        cut_rx.await.expect("cut happened");

        // Fresh connection 2: wrong peer device must be refused per conformance/spec/bulk.md obligation 2.
        let (s_raw2, r_raw2, _to_r2, _to_s2) = InMemConnection::pair(None, None);
        let s_conn2 = BulkConnection::new(s_raw2.clone());
        let r_conn2 = BulkConnection::new(r_raw2.clone());

        let wrong_resume = ResumeDispatcher {
            sender: sender.clone(),
            sender_conn: s_conn2.clone(),
            requester_device: Some(SENDER_DEVICE),
        };
        let wrong_res = receiver
            .request_resume(
                &r_conn2,
                &wrong_resume,
                transfer_id,
                test_scope(),
                None,
                None,
            )
            .await
            .expect("wrong resume");
        assert_eq!(
            wrong_res,
            BulkResumeOutcome::Rejected {
                code: "denied".to_owned(),
            }
        );

        let missing_res = receiver
            .request_resume(&r_conn2, &wrong_resume, tid(0x99), test_scope(), None, None)
            .await
            .expect("missing resume");
        assert_eq!(
            missing_res,
            BulkResumeOutcome::Rejected {
                code: "unknown_transfer".to_owned(),
            }
        );

        // Now resume with the matching target device.
        let mut s_stream2 = {
            let mut guard = s_raw2.rx.lock().expect("lock");
            Box::pin(ChannelStream(guard.take().expect("rx")))
        };
        let mut r_stream2 = {
            let mut guard = r_raw2.rx.lock().expect("lock");
            Box::pin(ChannelStream(guard.take().expect("rx")))
        };
        let sender_p2 = sender.clone();
        let s_conn2_p = s_conn2.clone();
        tokio::spawn(async move {
            while let Some(frame) = next_frame(&mut s_stream2).await {
                sender_p2.on_frame(&s_conn2_p, &frame);
            }
            sender_p2.on_connection_end(&s_conn2_p);
        });
        let receiver_p2 = receiver.clone();
        let r_conn2_p = r_conn2.clone();
        tokio::spawn(async move {
            while let Some(frame) = next_frame(&mut r_stream2).await {
                let _ = receiver_p2.on_frame(&r_conn2_p, &frame).await;
            }
        });

        let ok_resume = ResumeDispatcher {
            sender: sender.clone(),
            sender_conn: s_conn2.clone(),
            requester_device: Some(OTHER_DEVICE),
        };
        let ok_res = receiver
            .request_resume(&r_conn2, &ok_resume, transfer_id, test_scope(), None, None)
            .await
            .expect("ok resume");
        assert_eq!(ok_res, BulkResumeOutcome::Ok);

        assert_eq!(
            done_rx.await.expect("completed"),
            BulkReceiveResult {
                ok: true,
                chunk_count: 3,
            }
        );
        let stored_src = StoredTransferSource::new(storage, transfer_id);
        let mut stream = stored_src.open_from(0).await.expect("open stored");
        let mut reconstructed = Vec::new();
        while let Some(c) = stream.next_chunk().await.expect("chunk") {
            reconstructed.extend_from_slice(&c);
        }
        assert_eq!(reconstructed, expected_bytes);
    }

    #[tokio::test]
    async fn cancel_stops_sender_and_deregisters_receiver_while_preserving_persisted_chunks() {
        let transfer_id = tid(0x06);
        let (s_raw, r_raw, _to_r, _to_s) = InMemConnection::pair(None, None);
        let s_conn = BulkConnection::new(s_raw.clone());
        let r_conn = BulkConnection::new(r_raw.clone());
        let storage = Arc::new(MemoryStorage::new());
        let receiver = BulkReceiver::new(storage.clone());
        let sender = BulkSender::new(BulkSenderOptions::new(Arc::new(
            SliceBulkSource::from_chunks(vec![b"a".to_vec(), b"b".to_vec()]),
        )));

        let mut s_stream = {
            let mut guard = s_raw.rx.lock().expect("lock");
            Box::pin(ChannelStream(guard.take().expect("rx")))
        };
        let sender_p = sender.clone();
        let s_conn_p = s_conn.clone();
        tokio::spawn(async move {
            while let Some(frame) = next_frame(&mut s_stream).await {
                sender_p.on_frame(&s_conn_p, &frame);
            }
        });

        assert_eq!(
            sender.handle_cancel(&build_bulk_cancel_command(
                &transfer_id,
                BULK_WRITE_CAPABILITY,
                None
            )),
            ManageOutcome::Ok(ManageOk::default())
        );

        let open_dispatcher = OpenDispatcher {
            receiver: receiver.clone(),
            opener_device: SENDER_DEVICE,
            receiver_conn: r_conn.clone(),
            decision: Mutex::new(Some(BulkOfferDecision::Accept {
                window: DEFAULT_WINDOW,
                on_complete: None,
            })),
        };
        let outcome = sender
            .open(
                &s_conn,
                &open_dispatcher,
                test_scope(),
                BulkOpenOptions {
                    transfer_id: Some(transfer_id),
                    ..BulkOpenOptions::default()
                },
            )
            .await
            .expect("open");
        assert_eq!(
            outcome,
            BulkSendOutcome {
                status: BulkSendStatus::Incomplete,
                acked_count: 0,
                code: None,
            }
        );

        // Receiver accepts chunk 0, then gets bulk.cancel: chunk 0 stays in storage, chunk 1 is ignored.
        receiver
            .on_frame(
                &r_conn,
                &Frame::BulkData(BulkDataFrame {
                    transfer_id: transfer_id.to_vec(),
                    seq: 0,
                    bytes: b"persisted".to_vec(),
                }),
            )
            .await
            .expect("chunk 0");
        assert_eq!(
            receiver.handle_cancel(&build_bulk_cancel_command(
                &transfer_id,
                BULK_READ_CAPABILITY,
                Some("abort")
            )),
            ManageOutcome::Ok(ManageOk::default())
        );
        receiver
            .on_frame(
                &r_conn,
                &Frame::BulkData(BulkDataFrame {
                    transfer_id: transfer_id.to_vec(),
                    seq: 1,
                    bytes: b"ignored".to_vec(),
                }),
            )
            .await
            .expect("chunk 1 ignored");
        assert_eq!(
            storage
                .get(&bulk_chunk_key(&transfer_id, 0))
                .await
                .expect("get 0"),
            Some(b"persisted".to_vec())
        );
        assert_eq!(
            storage
                .get(&bulk_chunk_key(&transfer_id, 1))
                .await
                .expect("get 1"),
            None
        );
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn silent_receiver_hits_ack_timeout_and_settles_incomplete() {
        let transfer_id = tid(0x07);
        let (s_raw, r_raw, _to_r, _to_s) = InMemConnection::pair(None, None);
        let s_conn = BulkConnection::new(s_raw.clone());
        let r_conn = BulkConnection::new(r_raw);
        let receiver = BulkReceiver::new(Arc::new(MemoryStorage::new()));
        let sender = BulkSender::new(BulkSenderOptions {
            source: Arc::new(SliceBulkSource::from_chunks(vec![
                b"chunk larger than window".to_vec(),
            ])),
            ack_timeout: Duration::from_millis(40),
        });
        let mut s_stream = {
            let mut guard = s_raw.rx.lock().expect("lock");
            Box::pin(ChannelStream(guard.take().expect("rx")))
        };
        let sender_p = sender.clone();
        let s_conn_p = s_conn.clone();
        tokio::spawn(async move {
            while let Some(frame) = next_frame(&mut s_stream).await {
                sender_p.on_frame(&s_conn_p, &frame);
            }
        });
        let dispatcher = OpenDispatcher {
            receiver,
            opener_device: SENDER_DEVICE,
            receiver_conn: r_conn,
            decision: Mutex::new(Some(BulkOfferDecision::Accept {
                window: 1,
                on_complete: None,
            })),
        };
        let outcome = sender
            .open(
                &s_conn,
                &dispatcher,
                test_scope(),
                BulkOpenOptions {
                    transfer_id: Some(transfer_id),
                    ..BulkOpenOptions::default()
                },
            )
            .await
            .expect("open");
        assert_eq!(
            outcome,
            BulkSendOutcome {
                status: BulkSendStatus::Incomplete,
                acked_count: 0,
                code: None,
            }
        );
    }

    #[tokio::test]
    async fn empty_transfer_and_missing_chunk_detection_work_cleanly() {
        let transfer_id = tid(0x08);
        let storage = Arc::new(MemoryStorage::new());
        let empty_digest = sha256_chunks(std::iter::empty());
        let res = verify_stored_transfer_digest(storage.as_ref(), &transfer_id, &empty_digest)
            .await
            .expect("verify empty");
        assert_eq!(
            res,
            BulkReceiveResult {
                ok: true,
                chunk_count: 0,
            }
        );

        // Claim ack-seq=1 while chunk/0 is missing: must never report ok even against empty digest.
        storage
            .set(&bulk_ack_seq_key(&transfer_id), b"1".to_vec())
            .await
            .expect("set ack");
        let missing = verify_stored_transfer_digest(storage.as_ref(), &transfer_id, &empty_digest)
            .await
            .expect("verify missing");
        assert_eq!(
            missing,
            BulkReceiveResult {
                ok: false,
                chunk_count: 1,
            }
        );

        let stored = StoredTransferSource::new(storage, transfer_id);
        let mut s = stored.open_from(0).await.expect("open");
        assert!(matches!(s.next_chunk().await, Err(CoreError::Storage(_))));
    }

    #[cfg(feature = "net")]
    #[tokio::test]
    async fn live_session_over_tcp_transfers_bulk_end_to_end() {
        use crate::adapters::TcpTransport;
        use crate::domain::session::{BulkFrame, HandlerRegistry, Session, SessionEvent};
        use crate::ports::Transport;

        let tcp = TcpTransport::new();
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        let guard = tcp
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = acc_tx.send(conn);
                }),
            )
            .await
            .expect("listen");
        let dialled = tcp.connect(&guard.address()).await.expect("connect");
        let accepted = acc_rx.recv().await.expect("accept");

        let storage = Arc::new(MemoryStorage::new());
        let receiver = BulkReceiver::new(storage.clone());
        let r_link = Arc::new(SessionBulkLink::direct());
        let r_conn = BulkConnection::from_link(r_link.clone());
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let r_registry = HandlerRegistry::new().register(
            BULK_WRITE_CAPABILITY,
            receiver.write_handler(
                Some(SENDER_DEVICE),
                r_conn.clone(),
                Arc::new(move |ev| {
                    let done_tx = Arc::clone(&done_tx);
                    ev.decide(BulkOfferDecision::Accept {
                        window: DEFAULT_WINDOW,
                        on_complete: Some(Arc::new(move |res| {
                            if let Some(tx) = done_tx.lock().expect("lock").take() {
                                let _ = tx.send(res);
                            }
                        })),
                    });
                }),
            ),
        );
        let (r_sess, mut r_events) = Session::accept(
            accepted,
            ["core/management".to_owned(), "core/bulk".to_owned()],
            r_registry,
        )
        .await
        .expect("r sess");
        r_link.attach(Arc::new(r_sess));

        let payload = b"over-live-tcp-session-payload".to_vec();
        let sender = BulkSender::new(BulkSenderOptions::new(Arc::new(
            SliceBulkSource::new(payload.clone(), 8).expect("source"),
        )));
        let s_link = Arc::new(SessionBulkLink::direct());
        let s_conn = BulkConnection::from_link(s_link.clone());
        let s_registry = HandlerRegistry::new()
            .register(
                BULK_READ_CAPABILITY,
                sender.read_handler(s_conn.clone(), None),
            )
            .register(BULK_WRITE_CAPABILITY, sender.cancel_handler());
        let (s_sess, mut s_events) = Session::accept(
            dialled,
            ["core/management".to_owned(), "core/bulk".to_owned()],
            s_registry,
        )
        .await
        .expect("s sess");
        let s_sess = Arc::new(s_sess);
        s_link.attach(Arc::clone(&s_sess));

        let s_pump = sender.clone();
        let s_conn_p = s_conn.clone();
        tokio::spawn(async move {
            while let Some(ev) = s_events.recv().await {
                match ev {
                    SessionEvent::Bulk { frame, .. } => {
                        let wire = match frame {
                            BulkFrame::Data(f) => Frame::BulkData(f),
                            BulkFrame::Ack(f) => Frame::BulkAck(f),
                            BulkFrame::End(f) => Frame::BulkEnd(f),
                        };
                        s_pump.on_frame(&s_conn_p, &wire);
                    }
                    SessionEvent::Disconnected { .. } => {
                        s_pump.on_connection_end(&s_conn_p);
                        break;
                    }
                    _ => {}
                }
            }
        });

        let r_pump = receiver.clone();
        let r_conn_p = r_conn.clone();
        tokio::spawn(async move {
            while let Some(ev) = r_events.recv().await {
                if let SessionEvent::Bulk { frame, .. } = ev {
                    let wire = match frame {
                        BulkFrame::Data(f) => Frame::BulkData(f),
                        BulkFrame::Ack(f) => Frame::BulkAck(f),
                        BulkFrame::End(f) => Frame::BulkEnd(f),
                    };
                    let _ = r_pump.on_frame(&r_conn_p, &wire).await;
                }
            }
        });

        let transfer_id = tid(0x09);
        let outcome = sender
            .open(
                &s_conn,
                s_sess.as_ref(),
                test_scope(),
                BulkOpenOptions {
                    transfer_id: Some(transfer_id),
                    total_size: Some(payload.len() as u64),
                    content_type: Some("application/octet-stream".to_owned()),
                    ..BulkOpenOptions::default()
                },
            )
            .await
            .expect("open");
        assert_eq!(outcome.status, BulkSendStatus::Complete);
        assert_eq!(
            done_rx.await.expect("complete"),
            BulkReceiveResult {
                ok: true,
                chunk_count: 4,
            }
        );

        let stored = StoredTransferSource::new(storage, transfer_id);
        let mut st = stored.open_from(0).await.expect("open stored");
        let mut got = Vec::new();
        while let Some(c) = st.next_chunk().await.expect("chunk") {
            got.extend_from_slice(&c);
        }
        assert_eq!(got, payload);
        s_sess.close().await.expect("close");
    }
}
