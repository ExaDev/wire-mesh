#![forbid(unsafe_code)]
//! Authenticated multi-daemon cluster RPC, persistent quorum/WAL sync, and
//! Unix-socket (`fabricd.sock`) transport built over `wire-mesh-tokio`.
//!
//! Between hosts every connection is TLS 1.3 with each node's Ed25519 key certified at both ends. A node dials a peer by the key it registered for it, and serves a request only when the connection proved the key of the request's sender, so a signed envelope counts for nothing on any other connection. Every log entry is signed by its author, so one passed on by another node is as good as from the author itself. The Unix socket carries bare envelopes and is guarded by its file permissions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::adapters::listener::{accept_until_fatal, ListenerStatus};
use crate::adapters::{AuthenticatedStream, TlsIdentity, TlsTransport};
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinSet;
use tokio::time::timeout;
use wire_mesh_kernel::adapters::node_identity::derive_device_id_from_public_key;
use wire_mesh_kernel::ports::{CoreError, Stopped};
use wire_mesh_kernel::state::MAX_TERM_ADVANCE;
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::core_error;
use crate::patience::{read_body, write_frame, Limits, Probation, STRANGER_FRAME_LEN};
use crate::record_log::RecordLog;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// Safety limit on a single framed cluster RPC envelope (`16 MiB`).
pub const MAX_RPC_FRAME_LEN: usize = 16 * 1024 * 1024;

/// The longest key and value, together, of one quorum WAL entry.
pub const MAX_WAL_ENTRY_LEN: usize = 1024 * 1024;

/// Allows for the encoding of what a quorum WAL entry holds besides its key and value.
const ENTRY_OVERHEAD_LEN: usize = 256;

/// How much of the log one `QuorumWalSyncResp` carries, leaving room in its frame for what surrounds the entries.
const MAX_SYNC_PAGE_LEN: usize = MAX_RPC_FRAME_LEN / 2;

const ENTRY_SIGN_DOMAIN: &[u8] = b"wire-mesh/quorum-wal-entry/v1";
const RPC_SIGN_DOMAIN: &[u8] = b"wire-mesh/cluster-rpc/v1";

/// Typed operation discriminator carried inside each signed `ClusterRpcEnvelope`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(index_only)]
pub enum ClusterRpcOp {
    #[n(1)]
    HandshakeChallenge = 1,
    #[n(2)]
    HandshakeAuth = 2,
    #[n(3)]
    QuorumWalAppend = 3,
    #[n(4)]
    QuorumWalSyncReq = 4,
    #[n(5)]
    QuorumWalSyncResp = 5,
    #[n(6)]
    CasPutChunk = 6,
    #[n(7)]
    CasGetChunk = 7,
    #[n(8)]
    CasWalReplicate = 8,
    #[n(9)]
    RemoteExecReq = 9,
    #[n(10)]
    RemoteExecResp = 10,
    #[n(11)]
    PeerPing = 11,
    #[n(12)]
    PeerPong = 12,
    #[n(13)]
    Error = 13,
}

/// Ed25519-authenticated cluster RPC envelope encoded in canonical CBOR.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ClusterRpcEnvelope {
    #[n(1)]
    pub request_id: u64,
    #[n(2)]
    pub sender_host_id: HostId,
    #[n(3)]
    pub op: ClusterRpcOp,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub payload: Vec<u8>,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub signature: [u8; 64],
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ChallengeRequest {
    #[n(1)]
    pub client_host_id: HostId,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub client_nonce: [u8; 32],
    #[n(3)]
    pub client_boot_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ChallengeResponse {
    #[n(1)]
    pub server_host_id: HostId,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub server_nonce: [u8; 32],
    #[cbor(n(3), with = "minicbor::bytes")]
    pub client_nonce_echo: [u8; 32],
    #[n(4)]
    pub server_boot_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct AuthConfirm {
    #[n(1)]
    pub client_host_id: HostId,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub server_nonce_echo: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct QuorumWalEntry {
    #[n(1)]
    pub term: u64,
    #[n(2)]
    pub index: u64,
    #[n(3)]
    pub author_host_id: HostId,
    #[n(4)]
    pub key: String,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub value: Vec<u8>,
    #[n(6)]
    pub boot_ms: u64,
    /// The author's signature over everything above.
    #[cbor(n(7), with = "minicbor::bytes")]
    pub signature: [u8; 64],
}

impl QuorumWalEntry {
    /// An entry of `author_host_id`, whose key is `signing_key`.
    pub fn sign(
        signing_key: &SigningKey,
        author_host_id: HostId,
        (term, index): (u64, u64),
        key: String,
        value: Vec<u8>,
    ) -> Self {
        let mut entry = Self {
            term,
            index,
            author_host_id,
            key,
            value,
            boot_ms: BootTime::now().as_millis(),
            signature: [0; 64],
        };
        entry.signature = signing_key.sign(&entry.signing_digest()).to_bytes();
        entry
    }

    fn signing_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(ENTRY_SIGN_DOMAIN);
        h.update(&self.term.to_be_bytes());
        h.update(&self.index.to_be_bytes());
        h.update(&self.author_host_id.0);
        h.update(&(self.key.len() as u64).to_be_bytes());
        h.update(self.key.as_bytes());
        h.update(&(self.value.len() as u64).to_be_bytes());
        h.update(&self.value);
        h.update(&self.boot_ms.to_be_bytes());
        *h.finalize().as_bytes()
    }

    /// Fails unless the holder of `author_key` signed this entry and its key and value are no longer than [`MAX_WAL_ENTRY_LEN`].
    fn check(&self, author_key: &VerifyingKey) -> FabricResult<()> {
        if self.len() > MAX_WAL_ENTRY_LEN {
            return Err(FabricError::InvalidState(format!(
                "a quorum WAL entry of {} bytes exceeds {MAX_WAL_ENTRY_LEN}",
                self.len()
            )));
        }
        author_key
            .verify(
                &self.signing_digest(),
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|e| FabricError::Denied(format!("quorum WAL entry signature invalid: {e}")))
    }

    fn len(&self) -> usize {
        self.key.len() + self.value.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct WalSyncRequest {
    #[n(1)]
    pub from_index: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct WalSyncResponse {
    #[n(1)]
    pub term: u64,
    #[n(2)]
    pub commit_index: u64,
    #[n(3)]
    pub entries: Vec<QuorumWalEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
struct WalSnapshot {
    #[n(1)]
    term: u64,
    #[n(2)]
    commit_index: u64,
    #[n(3)]
    entries: Vec<QuorumWalEntry>,
}

impl WalSnapshot {
    fn next_index(&self) -> FabricResult<u64> {
        self.commit_index
            .checked_add(1)
            .ok_or_else(|| FabricError::InvalidState("the quorum WAL is full".into()))
    }

    /// Fails unless `entry` comes next in the log.
    fn check_next(&self, entry: &QuorumWalEntry) -> FabricResult<()> {
        let next = self.next_index()?;
        if entry.index != next {
            return Err(FabricError::InvalidState(format!(
                "quorum WAL entry {} does not follow the log, which needs {next}",
                entry.index
            )));
        }
        let advance = entry.term.checked_sub(self.term);
        if advance.is_none_or(|advance| advance > MAX_TERM_ADVANCE) {
            return Err(FabricError::InvalidState(format!(
                "quorum WAL entry of term {} does not follow term {}",
                entry.term, self.term
            )));
        }
        Ok(())
    }

    /// Adds `entry`, which [`Self::check_next`] has passed.
    fn push(&mut self, entry: QuorumWalEntry) {
        self.term = entry.term;
        self.commit_index = entry.index;
        self.entries.push(entry);
    }
}

/// Optional extension handler for domain-specific authenticated cluster RPC ops
/// (`CasPutChunk`, `CasGetChunk`, `CasWalReplicate`, `RemoteExecReq`, etc.).
#[async_trait]
pub trait ClusterRpcHandler: Send + Sync {
    async fn handle_rpc(&self, env: ClusterRpcEnvelope) -> FabricResult<(ClusterRpcOp, Vec<u8>)>;
}

fn envelope_signing_digest(
    request_id: u64,
    sender_host_id: &HostId,
    op: ClusterRpcOp,
    payload: &[u8],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(RPC_SIGN_DOMAIN);
    h.update(&request_id.to_be_bytes());
    h.update(&sender_host_id.0);
    h.update(&[op as u8]);
    let len_u64 = u64::try_from(payload.len()).unwrap_or(u64::MAX);
    h.update(&len_u64.to_be_bytes());
    h.update(payload);
    *h.finalize().as_bytes()
}

/// Sign an authenticated `ClusterRpcEnvelope` with the local node's Ed25519 key.
pub fn sign_envelope(
    signing_key: &SigningKey,
    sender_host_id: HostId,
    request_id: u64,
    op: ClusterRpcOp,
    payload: Vec<u8>,
) -> ClusterRpcEnvelope {
    let digest = envelope_signing_digest(request_id, &sender_host_id, op, &payload);
    let sig = signing_key.sign(&digest);
    ClusterRpcEnvelope {
        request_id,
        sender_host_id,
        op,
        payload,
        signature: sig.to_bytes(),
    }
}

/// Verify an incoming `ClusterRpcEnvelope` signature against a trusted peer verifying key.
pub fn verify_envelope(env: &ClusterRpcEnvelope, verifying_key: &VerifyingKey) -> FabricResult<()> {
    let digest = envelope_signing_digest(env.request_id, &env.sender_host_id, env.op, &env.payload);
    let sig = Signature::from_bytes(&env.signature);
    verifying_key
        .verify(&digest, &sig)
        .map_err(|e| FabricError::Denied(format!("cluster rpc signature invalid: {e}")))
}

/// Persistent quorum WAL, which an append adds one record to.
///
/// The entries are the records of `<state_dir>/quorum_wal.log`, each the CBOR of one. A state directory that also has a `quorum_wal.cbor`, the whole log up to some entry as one CBOR value, starts with what that holds; it is only read.
#[derive(Debug)]
pub struct PersistentQuorumWal {
    log: RecordLog,
    snapshot: WalSnapshot,
}

impl PersistentQuorumWal {
    /// Opens the log in `state_dir`, leaving out a last entry whose append was cut short. Fails when any other is damaged or does not follow the one before it.
    pub fn open(state_dir: impl AsRef<Path>) -> FabricResult<Self> {
        let state_dir = state_dir.as_ref();
        fs::create_dir_all(state_dir)
            .map_err(|e| FabricError::Transport(format!("create wal dir: {e}")))?;
        let start_path = state_dir.join("quorum_wal.cbor");
        let mut snapshot = if start_path.exists() {
            let bytes = fs::read(&start_path)
                .map_err(|e| FabricError::Transport(format!("read quorum wal: {e}")))?;
            minicbor::decode(&bytes)
                .map_err(|e| FabricError::InvalidState(format!("decode quorum wal: {e}")))?
        } else {
            WalSnapshot {
                term: 1,
                commit_index: 0,
                entries: Vec::new(),
            }
        };
        let (log, records) = RecordLog::open(
            &state_dir.join("quorum_wal.log"),
            MAX_WAL_ENTRY_LEN + ENTRY_OVERHEAD_LEN,
        )
        .map_err(|e| match e.kind() {
            ErrorKind::InvalidData => FabricError::InvalidState(format!("read quorum wal: {e}")),
            _ => FabricError::Transport(format!("open quorum wal: {e}")),
        })?;
        for record in records {
            let entry = minicbor::decode(&record)
                .map_err(|e| FabricError::InvalidState(format!("decode quorum wal entry: {e}")))?;
            snapshot.check_next(&entry)?;
            snapshot.push(entry);
        }
        Ok(Self { log, snapshot })
    }

    pub fn term(&self) -> u64 {
        self.snapshot.term
    }

    pub fn commit_index(&self) -> u64 {
        self.snapshot.commit_index
    }

    pub fn entries(&self) -> &[QuorumWalEntry] {
        &self.snapshot.entries
    }

    /// The entries from `from_index` on, as many as fit in one `QuorumWalSyncResp`.
    pub fn page_from(&self, from_index: u64) -> Vec<QuorumWalEntry> {
        let cost = |entry: &QuorumWalEntry| entry.len() + ENTRY_OVERHEAD_LEN;
        let mut left = MAX_SYNC_PAGE_LEN;
        self.snapshot
            .entries
            .iter()
            .filter(|e| e.index >= from_index)
            .take_while(|e| {
                let fits = cost(e) <= left;
                left = left.saturating_sub(cost(e));
                fits
            })
            .cloned()
            .collect()
    }

    /// Appends an entry of this node's own, whose key is `signing_key`.
    pub fn prepare_local_entry(
        &mut self,
        signing_key: &SigningKey,
        author_host_id: HostId,
        key: String,
        value: Vec<u8>,
    ) -> FabricResult<QuorumWalEntry> {
        let place = (self.snapshot.term, self.next_index()?);
        let entry = QuorumWalEntry::sign(signing_key, author_host_id, place, key, value);
        self.apply_entry(entry.clone(), &signing_key.verifying_key())?;
        Ok(entry)
    }

    fn next_index(&self) -> FabricResult<u64> {
        self.snapshot.next_index()
    }

    /// Appends `entry`, which must be signed by the holder of `author_key` and come next in the log, and returns whether it was not there already.
    pub fn apply_entry(
        &mut self,
        entry: QuorumWalEntry,
        author_key: &VerifyingKey,
    ) -> FabricResult<bool> {
        entry.check(author_key)?;
        if entry.index <= self.snapshot.commit_index {
            if self.snapshot.entries.contains(&entry) {
                return Ok(false);
            }
            return Err(FabricError::InvalidState(format!(
                "conflicting quorum WAL entry at index {}",
                entry.index
            )));
        }
        self.snapshot.check_next(&entry)?;
        let encoded = minicbor::to_vec(&entry)
            .map_err(|e| FabricError::InvalidState(format!("encode wal entry: {e}")))?;
        self.log
            .append(&encoded)
            .map_err(|e| FabricError::Transport(format!("append to quorum wal: {e}")))?;
        self.snapshot.push(entry);
        Ok(true)
    }
}

/// Write a single length-prefixed `ClusterRpcEnvelope` frame onto an async stream. Fails when the far end takes no byte of it for 30 seconds.
pub async fn write_rpc_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    env: &ClusterRpcEnvelope,
) -> FabricResult<()> {
    let encoded = minicbor::to_vec(env)
        .map_err(|e| FabricError::InvalidState(format!("encode rpc envelope: {e}")))?;
    if encoded.len() > MAX_RPC_FRAME_LEN {
        return Err(FabricError::InvalidState(format!(
            "rpc frame size {} exceeds {MAX_RPC_FRAME_LEN}",
            encoded.len()
        )));
    }
    let len_u32 = u32::try_from(encoded.len())
        .map_err(|_| FabricError::InvalidState("rpc length overflow".into()))?;
    write_frame(writer, &[&len_u32.to_be_bytes(), &encoded[..]].concat()).await
}

/// Read a single length-prefixed `ClusterRpcEnvelope` frame from an async stream. Waits as long as it takes for one to start, and fails when no byte of its body comes for 30 seconds.
pub async fn read_rpc_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> FabricResult<ClusterRpcEnvelope> {
    let body_len = read_rpc_len(reader).await?;
    read_rpc_body(reader, body_len, MAX_RPC_FRAME_LEN).await
}

/// Waits for a frame to start and returns the length its prefix states.
async fn read_rpc_len<R: AsyncReadExt + Unpin>(reader: &mut R) -> FabricResult<usize> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| FabricError::Transport(format!("read rpc len: {e}")))?;
    Ok(u32::from_be_bytes(len_buf) as usize)
}

/// Reads the rest of a frame whose prefix states `body_len`, refusing one longer than `limit`.
async fn read_rpc_body<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    body_len: usize,
    limit: usize,
) -> FabricResult<ClusterRpcEnvelope> {
    if body_len == 0 || body_len > limit {
        return Err(FabricError::InvalidState(format!(
            "invalid rpc frame length {body_len}"
        )));
    }
    let mut buf = Vec::new();
    read_body(reader, &mut buf, body_len).await?;
    minicbor::decode(&buf)
        .map_err(|e| FabricError::InvalidState(format!("decode rpc envelope: {e}")))
}

#[derive(Debug, Clone)]
struct PeerRecord {
    verifying_key: VerifyingKey,
    /// [`device_id_of`] its key.
    device: DeviceId,
    addr: SocketAddr,
}

/// The device-id a connection proves when its other end holds the private half of `key`. A `HostId` is whatever the caller registered the key under, so only the key says who a connection is.
fn device_id_of(key: &VerifyingKey) -> DeviceId {
    derive_device_id_from_public_key(key.as_bytes())
}

/// Where a request came from.
#[derive(Debug, Clone, Copy)]
enum Origin {
    /// A TLS connection whose other end proved this device-id.
    Peer(DeviceId),
    /// The local Unix socket, which only this user can open.
    #[cfg(unix)]
    LocalSocket,
}

/// Why a listener ended when its owner asked it to.
fn shut_down() -> CoreError {
    CoreError::Transport("the rpc node was shut down".to_owned())
}

/// Live authenticated multi-daemon cluster RPC node serving TCP + Unix `fabricd.sock`.
#[derive(Clone)]
pub struct ClusterRpcNode {
    local_host_id: HostId,
    signing_key: Arc<SigningKey>,
    verifying_key: VerifyingKey,
    tls: TlsTransport,
    peers: Arc<StdMutex<BTreeMap<HostId, PeerRecord>>>,
    authenticated_peers: Arc<AsyncMutex<BTreeSet<HostId>>>,
    pending_nonces: Arc<AsyncMutex<BTreeMap<HostId, [u8; 32]>>>,
    wal: Arc<AsyncMutex<PersistentQuorumWal>>,
    custom_handler: Option<Arc<dyn ClusterRpcHandler>>,
    req_seq: Arc<AtomicU64>,
    nonce_seq: Arc<AtomicU64>,
    tcp_addr: SocketAddr,
    unix_sock_path: Option<PathBuf>,
    shutdown_notify: Arc<Notify>,
    listening: ListenerStatus,
    limits: Limits,
}

impl std::fmt::Debug for ClusterRpcNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClusterRpcNode")
            .field("local_host_id", &self.local_host_id)
            .field("tcp_addr", &self.tcp_addr)
            .field("unix_sock_path", &self.unix_sock_path)
            .finish()
    }
}

impl ClusterRpcNode {
    /// Bind TCP listener and optional Unix domain socket (`fabricd.sock`) and spawn accept loops.
    /// Connections between nodes are mutual TLS under `signing_key`, so a peer that does not speak it is refused.
    pub async fn bind(
        state_dir: impl AsRef<Path>,
        signing_key: SigningKey,
        local_host_id: HostId,
        tcp_bind: SocketAddr,
        unix_sock_path: Option<PathBuf>,
        custom_handler: Option<Arc<dyn ClusterRpcHandler>>,
    ) -> FabricResult<Self> {
        let place = (tcp_bind, unix_sock_path);
        let limits = Limits::default();
        Self::bind_with(
            state_dir,
            signing_key,
            local_host_id,
            place,
            custom_handler,
            limits,
        )
        .await
    }

    pub(crate) async fn bind_with(
        state_dir: impl AsRef<Path>,
        signing_key: SigningKey,
        local_host_id: HostId,
        (tcp_bind, unix_sock_path): (SocketAddr, Option<PathBuf>),
        custom_handler: Option<Arc<dyn ClusterRpcHandler>>,
        limits: Limits,
    ) -> FabricResult<Self> {
        let identity =
            TlsIdentity::from_ed25519_secret(signing_key.as_bytes()).map_err(core_error)?;
        let tls = TlsTransport::new(identity);
        let acceptor = tls.authenticated_acceptor().map_err(core_error)?;
        let wal = PersistentQuorumWal::open(&state_dir)?;
        let tcp_listener = TcpListener::bind(tcp_bind)
            .await
            .map_err(|e| FabricError::Transport(format!("bind rpc tcp: {e}")))?;
        let tcp_addr = tcp_listener
            .local_addr()
            .map_err(|e| FabricError::Transport(format!("rpc tcp local_addr: {e}")))?;

        #[cfg(unix)]
        let unix_listener = if let Some(ref sock_path) = unix_sock_path {
            if let Some(parent) = sock_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| FabricError::Transport(format!("mkdir sock parent: {e}")))?;
            }
            if sock_path.exists() {
                let _ = fs::remove_file(sock_path);
            }
            let ul = UnixListener::bind(sock_path)
                .map_err(|e| FabricError::Transport(format!("bind unix rpc sock: {e}")))?;
            fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| FabricError::Transport(format!("chmod unix rpc sock: {e}")))?;
            Some(ul)
        } else {
            None
        };

        let verifying_key = signing_key.verifying_key();
        let node = Self {
            local_host_id,
            signing_key: Arc::new(signing_key),
            verifying_key,
            tls,
            peers: Arc::default(),
            authenticated_peers: Arc::new(AsyncMutex::new(BTreeSet::new())),
            pending_nonces: Arc::new(AsyncMutex::new(BTreeMap::new())),
            wal: Arc::new(AsyncMutex::new(wal)),
            custom_handler,
            req_seq: Arc::new(AtomicU64::new(1)),
            nonce_seq: Arc::new(AtomicU64::new(1)),
            tcp_addr,
            unix_sock_path,
            shutdown_notify: Arc::new(Notify::new()),
            listening: ListenerStatus::default(),
            limits,
        };

        // Spawn TCP accept loop.
        let tcp_node = node.clone();
        let shutdown = Arc::clone(&tcp_node.shutdown_notify).notified_owned();
        node.listening.spawn(async move {
            tokio::select! {
                () = shutdown => shut_down(),
                reason = accept_until_fatal("rpc tcp", || tcp_listener.accept(), move |(stream, _)| {
                    let handler_node = tcp_node.clone();
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = stream.set_nodelay(true);
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let origin = Origin::Peer(stream.peer_device_id());
                        let _ = handler_node.serve_stream(stream, origin).await;
                    });
                }) => reason,
            }
        });

        // Spawn Unix socket accept loop when configured.
        #[cfg(unix)]
        if let Some(ul) = unix_listener {
            let unix_node = node.clone();
            let shutdown = Arc::clone(&unix_node.shutdown_notify).notified_owned();
            node.listening.spawn(async move {
                tokio::select! {
                    () = shutdown => shut_down(),
                    reason = accept_until_fatal("rpc unix", || ul.accept(), move |(stream, _)| {
                        let handler_node = unix_node.clone();
                        tokio::spawn(async move {
                            let _ = handler_node.serve_stream(stream, Origin::LocalSocket).await;
                        });
                    }) => reason,
                }
            });
        }

        Ok(node)
    }

    /// Resolves with the reason once either listener has stopped, [`Self::shutdown`] included, and never while both are accepting.
    pub fn stopped(&self) -> Stopped {
        self.listening.stopped()
    }

    pub fn local_host_id(&self) -> HostId {
        self.local_host_id
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    pub fn unix_sock_path(&self) -> Option<&Path> {
        self.unix_sock_path.as_deref()
    }

    /// Trigger accept-loop shutdown and remove any Unix socket file.
    pub fn shutdown(&self) {
        self.shutdown_notify.notify_waiters();
        #[cfg(unix)]
        if let Some(ref p) = self.unix_sock_path {
            let _ = fs::remove_file(p);
        }
    }

    /// Register a trusted peer's Ed25519 verifying key and TCP address.
    pub async fn register_peer(&self, peer_id: HostId, vk: VerifyingKey, addr: SocketAddr) {
        self.peers().insert(
            peer_id,
            PeerRecord {
                verifying_key: vk,
                device: device_id_of(&vk),
                addr,
            },
        );
    }

    fn peers(&self) -> MutexGuard<'_, BTreeMap<HostId, PeerRecord>> {
        // No code panics while it holds this.
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn peer(&self, peer_id: HostId) -> FabricResult<PeerRecord> {
        self.peers()
            .get(&peer_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("peer {peer_id:?} unregistered")))
    }

    pub async fn authenticated_peers(&self) -> Vec<HostId> {
        self.authenticated_peers
            .lock()
            .await
            .iter()
            .copied()
            .collect()
    }

    pub async fn wal_commit_index(&self) -> u64 {
        self.wal.lock().await.commit_index()
    }

    pub async fn wal_entries(&self) -> Vec<QuorumWalEntry> {
        self.wal.lock().await.entries().to_vec()
    }

    fn next_nonce(&self) -> [u8; 32] {
        let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        let mut h = blake3::Hasher::new();
        h.update(b"wire-mesh/cluster-rpc-nonce/v1");
        h.update(&self.local_host_id.0);
        h.update(&seq.to_be_bytes());
        h.update(&BootTime::now().as_millis().to_be_bytes());
        *h.finalize().as_bytes()
    }

    pub fn sign(&self, op: ClusterRpcOp, payload: Vec<u8>) -> ClusterRpcEnvelope {
        let req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
        sign_envelope(&self.signing_key, self.local_host_id, req_id, op, payload)
    }

    fn lookup_verifying_key(&self, host: &HostId) -> FabricResult<VerifyingKey> {
        if *host == self.local_host_id {
            return Ok(self.verifying_key);
        }
        self.peers()
            .get(host)
            .map(|rec| rec.verifying_key)
            .ok_or_else(|| FabricError::Denied(format!("untrusted cluster host {host:?}")))
    }

    /// Whether this node has a reason to keep a connection from `origin`.
    fn knows(&self, origin: Origin) -> bool {
        match origin {
            Origin::Peer(proved) => self.peers().values().any(|peer| peer.device == proved),
            #[cfg(unix)]
            Origin::LocalSocket => true,
        }
    }

    /// Opens a connection to `peer` that only the holder of its registered key can answer.
    async fn connect(&self, peer: &PeerRecord) -> FabricResult<AuthenticatedStream> {
        let dial = self.tls.connect_authenticated(peer.addr, peer.device);
        timeout(self.limits.dial, dial)
            .await
            .map_err(|_| FabricError::Transport(format!("no answer from {} in time", peer.addr)))?
            .map_err(core_error)
    }

    /// Sends `peer` a request on `stream` and returns its answer, which must start within `limit` of the request being sent. However long either is, it may take as long as it keeps moving.
    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        peer: &PeerRecord,
        (op, payload): (ClusterRpcOp, Vec<u8>),
        limit: Duration,
    ) -> FabricResult<ClusterRpcEnvelope> {
        let request = self.sign(op, payload);
        write_rpc_frame(stream, &request).await?;
        let body_len = timeout(limit, read_rpc_len(stream))
            .await
            .map_err(|_| FabricError::Transport(format!("{op:?} was not answered in time")))??;
        let answer = read_rpc_body(stream, body_len, MAX_RPC_FRAME_LEN).await?;
        verify_envelope(&answer, &peer.verifying_key)?;
        if answer.op == ClusterRpcOp::Error {
            return Err(FabricError::Denied(
                String::from_utf8_lossy(&answer.payload).into_owned(),
            ));
        }
        Ok(answer)
    }

    /// Answers requests until the connection ends. One whose other end this node does not [know](Self::knows) may send only short ones, and is closed once its time is up.
    async fn serve_stream<S>(&self, mut stream: S, origin: Origin) -> FabricResult<()>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        let mut probation = Probation::new(self.limits.probation);
        let is_known = || self.knows(origin);
        loop {
            let reading = async {
                let body_len = read_rpc_len(&mut stream).await?;
                let limit = if is_known() {
                    MAX_RPC_FRAME_LEN
                } else {
                    STRANGER_FRAME_LEN
                };
                read_rpc_body(&mut stream, body_len, limit).await
            };
            let env = match probation.wait(reading, is_known).await {
                Ok(e) => e,
                Err(_) => return Ok(()),
            };
            let req_id = env.request_id;
            let resp = match self.dispatch_envelope(env, origin).await {
                Ok((op, payload)) => {
                    sign_envelope(&self.signing_key, self.local_host_id, req_id, op, payload)
                }
                Err(e) => sign_envelope(
                    &self.signing_key,
                    self.local_host_id,
                    req_id,
                    ClusterRpcOp::Error,
                    e.to_string().into_bytes(),
                ),
            };
            write_rpc_frame(&mut stream, &resp).await?;
        }
    }

    async fn dispatch_envelope(
        &self,
        env: ClusterRpcEnvelope,
        origin: Origin,
    ) -> FabricResult<(ClusterRpcOp, Vec<u8>)> {
        let vk = self.lookup_verifying_key(&env.sender_host_id)?;
        let is_sender = match origin {
            Origin::Peer(proved) => proved == device_id_of(&vk),
            #[cfg(unix)]
            Origin::LocalSocket => true,
        };
        if !is_sender {
            return Err(FabricError::Denied(
                "the connection did not authenticate the request's sender".into(),
            ));
        }
        verify_envelope(&env, &vk)?;

        match env.op {
            ClusterRpcOp::HandshakeChallenge => {
                let req: ChallengeRequest = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode challenge: {e}")))?;
                if req.client_host_id != env.sender_host_id {
                    return Err(FabricError::Denied(
                        "handshake client_host_id mismatch".into(),
                    ));
                }
                let server_nonce = self.next_nonce();
                self.pending_nonces
                    .lock()
                    .await
                    .insert(req.client_host_id, server_nonce);
                let resp = ChallengeResponse {
                    server_host_id: self.local_host_id,
                    server_nonce,
                    client_nonce_echo: req.client_nonce,
                    server_boot_ms: BootTime::now().as_millis(),
                };
                let bytes = minicbor::to_vec(&resp).map_err(|e| {
                    FabricError::InvalidState(format!("encode challenge resp: {e}"))
                })?;
                Ok((ClusterRpcOp::HandshakeChallenge, bytes))
            }
            ClusterRpcOp::HandshakeAuth => {
                let req: AuthConfirm = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode auth confirm: {e}")))?;
                if req.client_host_id != env.sender_host_id {
                    return Err(FabricError::Denied("auth client_host_id mismatch".into()));
                }
                let expected = self
                    .pending_nonces
                    .lock()
                    .await
                    .remove(&req.client_host_id)
                    .ok_or_else(|| FabricError::Denied("no pending handshake nonce".into()))?;
                if expected != req.server_nonce_echo {
                    return Err(FabricError::Denied("handshake nonce mismatch".into()));
                }
                self.authenticated_peers
                    .lock()
                    .await
                    .insert(req.client_host_id);
                Ok((ClusterRpcOp::HandshakeAuth, b"OK".to_vec()))
            }
            ClusterRpcOp::QuorumWalAppend => {
                let entry: QuorumWalEntry = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode wal entry: {e}")))?;
                if entry.author_host_id != env.sender_host_id {
                    return Err(FabricError::Denied(
                        "a host may append only its own quorum WAL entries".into(),
                    ));
                }
                // An entry can overtake the one before it, or follow one this node was down for.
                let behind = self.wal.lock().await.next_index()? < entry.index;
                if behind {
                    self.sync_wal_from_peer(env.sender_host_id).await?;
                }
                let mut wal = self.wal.lock().await;
                wal.apply_entry(entry, &vk)?;
                let idx_bytes = wal.commit_index().to_be_bytes().to_vec();
                Ok((ClusterRpcOp::QuorumWalAppend, idx_bytes))
            }
            ClusterRpcOp::QuorumWalSyncReq => {
                let req: WalSyncRequest = minicbor::decode(&env.payload)
                    .map_err(|e| FabricError::InvalidState(format!("decode wal sync req: {e}")))?;
                let wal = self.wal.lock().await;
                let resp = WalSyncResponse {
                    term: wal.term(),
                    commit_index: wal.commit_index(),
                    entries: wal.page_from(req.from_index),
                };
                let bytes = minicbor::to_vec(&resp)
                    .map_err(|e| FabricError::InvalidState(format!("encode wal sync resp: {e}")))?;
                Ok((ClusterRpcOp::QuorumWalSyncResp, bytes))
            }
            ClusterRpcOp::PeerPing => Ok((ClusterRpcOp::PeerPong, env.payload)),
            _ => {
                if let Some(ref handler) = self.custom_handler {
                    handler.handle_rpc(env).await
                } else {
                    Err(FabricError::Unsupported(format!(
                        "unhandled cluster rpc op {:?}",
                        env.op
                    )))
                }
            }
        }
    }

    /// Execute one verified request-response exchange over mutual TLS to `peer_id`, which has 30 seconds to start answering. [`Self::call_peer_within`] gives it another time.
    pub async fn call_peer(
        &self,
        peer_id: HostId,
        op: ClusterRpcOp,
        payload: Vec<u8>,
    ) -> FabricResult<ClusterRpcEnvelope> {
        self.call_peer_within(peer_id, op, payload, self.limits.call)
            .await
    }

    /// [`Self::call_peer`], giving the peer up to `limit` to start answering once it has the request, for a request that takes long to serve.
    pub async fn call_peer_within(
        &self,
        peer_id: HostId,
        op: ClusterRpcOp,
        payload: Vec<u8>,
        limit: Duration,
    ) -> FabricResult<ClusterRpcEnvelope> {
        let peer = self.peer(peer_id)?;
        let mut stream = self.connect(&peer).await?;
        self.exchange(&mut stream, &peer, (op, payload), limit)
            .await
    }

    /// Perform two-step mutual Ed25519 challenge-response handshake with `peer_id`.
    pub async fn authenticate_peer(&self, peer_id: HostId) -> FabricResult<()> {
        let peer = self.peer(peer_id)?;
        let mut stream = self.connect(&peer).await?;

        let client_nonce = self.next_nonce();
        let chal_req = ChallengeRequest {
            client_host_id: self.local_host_id,
            client_nonce,
            client_boot_ms: BootTime::now().as_millis(),
        };
        let chal_bytes = minicbor::to_vec(&chal_req)
            .map_err(|e| FabricError::InvalidState(format!("encode challenge: {e}")))?;
        let challenge = (ClusterRpcOp::HandshakeChallenge, chal_bytes);
        let answer = self
            .exchange(&mut stream, &peer, challenge, self.limits.call)
            .await?;
        let chal_resp: ChallengeResponse = minicbor::decode(&answer.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode challenge resp: {e}")))?;
        if chal_resp.server_host_id != peer_id || chal_resp.client_nonce_echo != client_nonce {
            return Err(FabricError::Denied("handshake challenge mismatch".into()));
        }

        let confirm = AuthConfirm {
            client_host_id: self.local_host_id,
            server_nonce_echo: chal_resp.server_nonce,
        };
        let confirm_bytes = minicbor::to_vec(&confirm)
            .map_err(|e| FabricError::InvalidState(format!("encode auth confirm: {e}")))?;
        let confirmation = (ClusterRpcOp::HandshakeAuth, confirm_bytes);
        self.exchange(&mut stream, &peer, confirmation, self.limits.call)
            .await?;
        self.authenticated_peers.lock().await.insert(peer_id);
        Ok(())
    }

    /// Append a quorum WAL entry locally and replicate it to every registered peer at once, returning after `(N/2)+1` acks. The peers that have not answered by then still receive it.
    pub async fn append_quorum_entry(
        &self,
        key: impl Into<String>,
        value: Vec<u8>,
    ) -> FabricResult<QuorumWalEntry> {
        let entry = self.wal.lock().await.prepare_local_entry(
            &self.signing_key,
            self.local_host_id,
            key.into(),
            value,
        )?;
        let encoded_entry = minicbor::to_vec(&entry)
            .map_err(|e| FabricError::InvalidState(format!("encode wal entry: {e}")))?;
        let peer_ids: Vec<HostId> = self.peers().keys().copied().collect();
        let total_nodes = peer_ids.len() + 1;
        let needed_acks = (total_nodes / 2) + 1;
        let mut acks = 1usize; // local durable write counts as 1
        let mut calls = JoinSet::new();
        for peer_id in peer_ids {
            let node = self.clone();
            let payload = encoded_entry.clone();
            calls.spawn(async move {
                node.call_peer(peer_id, ClusterRpcOp::QuorumWalAppend, payload)
                    .await
                    .is_ok()
            });
        }
        while acks < needed_acks {
            match calls.join_next().await {
                Some(Ok(true)) => acks += 1,
                Some(_) => {}
                None => {
                    return Err(FabricError::Denied(format!(
                        "quorum WAL append under-replicated: acks={acks} < majority={needed_acks}"
                    )));
                }
            }
        }
        calls.detach_all();
        Ok(entry)
    }

    /// Synchronize missing quorum WAL entries from `peer_id` into local persistent WAL, as far as the peer's log went when asked. Returns how many were added.
    pub async fn sync_wal_from_peer(&self, peer_id: HostId) -> FabricResult<usize> {
        let mut added = 0;
        let mut target = None;
        loop {
            let from_index = self.wal.lock().await.next_index()?;
            let req_bytes = minicbor::to_vec(WalSyncRequest { from_index })
                .map_err(|e| FabricError::InvalidState(format!("encode wal sync req: {e}")))?;
            let resp = self
                .call_peer(peer_id, ClusterRpcOp::QuorumWalSyncReq, req_bytes)
                .await?;
            let page: WalSyncResponse = minicbor::decode(&resp.payload)
                .map_err(|e| FabricError::InvalidState(format!("decode wal sync resp: {e}")))?;
            let target = *target.get_or_insert(page.commit_index);
            let mut wal = self.wal.lock().await;
            for entry in page.entries {
                let author_key = self.lookup_verifying_key(&entry.author_host_id)?;
                added += usize::from(wal.apply_entry(entry, &author_key)?);
            }
            // A page that adds nothing ends it too, whatever the peer says it has.
            if wal.commit_index() >= target || wal.commit_index() < from_index {
                return Ok(added);
            }
        }
    }
}

/// Send one signed `ClusterRpcEnvelope` over a local `fabricd.sock` Unix domain socket.
#[cfg(unix)]
pub async fn call_unix_socket(
    socket_path: &Path,
    env: &ClusterRpcEnvelope,
    expected_server_vk: &VerifyingKey,
) -> FabricResult<ClusterRpcEnvelope> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| FabricError::Transport(format!("connect unix socket: {e}")))?;
    write_rpc_frame(&mut stream, env).await?;
    let resp = read_rpc_frame(&mut stream).await?;
    verify_envelope(&resp, expected_server_vk)?;
    if resp.op == ClusterRpcOp::Error {
        return Err(FabricError::Denied(
            String::from_utf8_lossy(&resp.payload).into_owned(),
        ));
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTHOR: HostId = HostId([1; 32]);

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// An entry of [`AUTHOR`], whose key is `key(1)`.
    fn entry(term: u64, index: u64, value: Vec<u8>) -> QuorumWalEntry {
        QuorumWalEntry::sign(&key(1), AUTHOR, (term, index), "key".to_owned(), value)
    }

    struct TestNode {
        node: ClusterRpcNode,
        _state: tempfile::TempDir,
    }

    /// Nodes 1 to `count`, each with the host id and key of its number, that all know each other.
    async fn cluster(count: u8) -> Vec<TestNode> {
        let mut nodes = Vec::new();
        for seed in 1..=count {
            let state = tempfile::tempdir().unwrap();
            let bind = "127.0.0.1:0".parse().unwrap();
            let node = ClusterRpcNode::bind(
                state.path(),
                key(seed),
                HostId([seed; 32]),
                bind,
                None,
                None,
            )
            .await
            .unwrap();
            nodes.push(TestNode {
                node,
                _state: state,
            });
        }
        for one in &nodes {
            for other in &nodes {
                let other = &other.node;
                if other.local_host_id != one.node.local_host_id {
                    one.node
                        .register_peer(other.local_host_id, other.verifying_key, other.tcp_addr)
                        .await;
                }
            }
        }
        nodes
    }

    /// What `at` answers when the host of `sender` asks it to append `entry`.
    async fn append(
        at: &ClusterRpcNode,
        sender: u8,
        entry: &QuorumWalEntry,
    ) -> FabricResult<(ClusterRpcOp, Vec<u8>)> {
        let request = sign_envelope(
            &key(sender),
            HostId([sender; 32]),
            1,
            ClusterRpcOp::QuorumWalAppend,
            minicbor::to_vec(entry).unwrap(),
        );
        let origin = Origin::Peer(device_id_of(&key(sender).verifying_key()));
        at.dispatch_envelope(request, origin).await
    }

    #[test]
    fn the_log_takes_only_a_signed_entry_that_continues_it() {
        let state = tempfile::tempdir().unwrap();
        let mut wal = PersistentQuorumWal::open(state.path()).unwrap();
        let author_key = key(1).verifying_key();
        let mut altered = entry(1, 1, Vec::new());
        altered.value.push(1);
        for (what, refused) in [
            ("a gap", entry(1, 2, Vec::new())),
            ("the last index", entry(1, u64::MAX, Vec::new())),
            ("the last term", entry(u64::MAX, 1, Vec::new())),
            ("an earlier term", entry(0, 1, Vec::new())),
            ("a large value", entry(1, 1, vec![0; MAX_WAL_ENTRY_LEN])),
            ("an altered value", altered),
        ] {
            assert!(wal.apply_entry(refused, &author_key).is_err(), "{what}");
            assert_eq!((wal.term(), wal.commit_index()), (1, 0), "{what}");
        }
        let first = entry(1, 1, Vec::new());
        assert!(wal.apply_entry(first.clone(), &author_key).unwrap());
        assert!(!wal.apply_entry(first, &author_key).unwrap());
        assert!(wal.apply_entry(entry(1, 1, vec![1]), &author_key).is_err());
        assert!(wal
            .apply_entry(entry(2, 2, Vec::new()), &author_key)
            .unwrap());
        assert_eq!((wal.term(), wal.commit_index()), (2, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_has_a_time_to_start_and_may_then_be_slow() {
        let nodes = cluster(1).await;
        let node = &nodes[0].node;
        let peer = PeerRecord {
            verifying_key: key(2).verifying_key(),
            device: device_id_of(&key(2).verifying_key()),
            addr: node.tcp_addr,
        };
        let limit = node.limits.call;
        let host = HostId([2; 32]);
        let answer = sign_envelope(&key(2), host, 1, ClusterRpcOp::PeerPong, vec![7; 4_096]);
        let mut frame = Vec::new();
        write_rpc_frame(&mut frame, &answer).await.unwrap();

        for answers in [true, false] {
            let (mut near, mut far) = tokio::io::duplex(64 * 1024);
            let frame = frame.clone();
            let slow = async move {
                read_rpc_frame(&mut far).await.unwrap();
                if !answers {
                    return std::future::pending().await;
                }
                for part in frame.chunks(512) {
                    tokio::time::sleep(limit / 3).await;
                    far.write_all(part).await.unwrap();
                }
                // Held open until the answer has been read.
                std::future::pending::<()>().await;
            };
            let request = (ClusterRpcOp::PeerPing, Vec::new());
            let started = tokio::time::Instant::now();
            let answered = tokio::select! {
                answered = node.exchange(&mut near, &peer, request, limit) => answered,
                () = slow => unreachable!("it does not end"),
            };
            assert_eq!(answered.is_ok(), answers);
            assert_eq!(started.elapsed() > limit * 2, answers);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_ends_when_the_peer_stops_inside_a_frame() {
        let nodes = cluster(1).await;
        let node = &nodes[0].node;
        let peer = PeerRecord {
            verifying_key: key(2).verifying_key(),
            device: device_id_of(&key(2).verifying_key()),
            addr: node.tcp_addr,
        };
        let answer = sign_envelope(
            &key(2),
            HostId([2; 32]),
            1,
            ClusterRpcOp::PeerPong,
            vec![7; 4_096],
        );
        let mut frame = Vec::new();
        write_rpc_frame(&mut frame, &answer).await.unwrap();

        // One peer takes only the start of the request, and the other sends only the start of its answer.
        for reads in [false, true] {
            let (mut near, mut far) = tokio::io::duplex(1_024);
            if !reads {
                far.write_all(&frame[..512]).await.unwrap();
            }
            let stops = async {
                if reads {
                    read_rpc_frame(&mut far).await.unwrap();
                    far.write_all(&frame[..512]).await.unwrap();
                }
                std::future::pending::<()>().await;
            };
            let request = (ClusterRpcOp::PeerPing, vec![0; 4_096]);
            let ends = 2 * crate::patience::STALL_LIMIT;
            let error = tokio::select! {
                called = timeout(ends, node.exchange(&mut near, &peer, request, ends)) => {
                    called.expect("the call did not end").unwrap_err()
                }
                () = stops => unreachable!("it does not end"),
            };
            assert!(error.to_string().contains("the peer stopped"), "{error}");
        }
    }

    /// The bytes this thread has handed to write calls so far.
    #[cfg(target_os = "linux")]
    fn bytes_written() -> usize {
        let counts = fs::read_to_string("/proc/thread-self/io").unwrap();
        let count = counts.lines().find_map(|line| line.strip_prefix("wchar: "));
        count.unwrap().parse().unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_append_writes_the_entry_and_not_the_log_before_it() {
        // Leaves room for what marks an entry off from its neighbours.
        const FRAMING: usize = 64;
        let state = tempfile::tempdir().unwrap();
        let mut wal = PersistentQuorumWal::open(state.path()).unwrap();
        let author_key = key(1).verifying_key();
        for index in 1..=126 {
            let entry = entry(1, index, vec![7; 64]);
            let encoded = minicbor::to_vec(&entry).unwrap().len();
            let before = bytes_written();
            wal.apply_entry(entry, &author_key).unwrap();
            let written = bytes_written() - before;
            assert!(
                (encoded..=encoded + FRAMING).contains(&written),
                "entry {index} of {encoded} bytes took {written}"
            );
        }
    }

    #[test]
    fn an_entry_that_could_not_be_stored_is_not_in_the_log() {
        let state = tempfile::tempdir().unwrap();
        let mut wal = PersistentQuorumWal::open(state.path()).unwrap();
        let author_key = key(1).verifying_key();
        let other = tempfile::tempdir().unwrap();
        // It refuses every record.
        let (full, _) = RecordLog::open(&other.path().join("log"), 0).unwrap();
        let working = std::mem::replace(&mut wal.log, full);
        assert!(wal
            .apply_entry(entry(2, 1, Vec::new()), &author_key)
            .is_err());
        assert_eq!((wal.term(), wal.commit_index()), (1, 0));
        assert!(wal.entries().is_empty());

        wal.log = working;
        let stored = entry(1, 1, Vec::new());
        wal.apply_entry(stored.clone(), &author_key).unwrap();
        let reopened = PersistentQuorumWal::open(state.path()).unwrap();
        assert_eq!(reopened.entries(), [stored]);
    }

    #[test]
    fn the_longest_entry_can_be_stored() {
        let state = tempfile::tempdir().unwrap();
        let mut wal = PersistentQuorumWal::open(state.path()).unwrap();
        wal.snapshot.term = u64::MAX;
        wal.snapshot.commit_index = u64::MAX - 1;
        let mut longest = entry(u64::MAX, u64::MAX, vec![0; MAX_WAL_ENTRY_LEN - 3]);
        longest.author_host_id = HostId([u8::MAX; 32]);
        longest.boot_ms = u64::MAX;
        longest.signature = key(1).sign(&longest.signing_digest()).to_bytes();
        assert!(wal.apply_entry(longest, &key(1).verifying_key()).unwrap());
    }

    #[test]
    fn a_log_goes_on_from_one_stored_as_a_single_value() {
        let state = tempfile::tempdir().unwrap();
        let author_key = key(1).verifying_key();
        let entries = [
            entry(1, 1, vec![1]),
            entry(3, 2, vec![2]),
            entry(3, 3, vec![3]),
            entry(4, 4, vec![4]),
        ];
        let start = WalSnapshot {
            term: 3,
            commit_index: 2,
            entries: entries[..2].to_vec(),
        };
        let start_path = state.path().join("quorum_wal.cbor");
        fs::write(&start_path, minicbor::to_vec(&start).unwrap()).unwrap();
        for next in &entries[2..] {
            let mut wal = PersistentQuorumWal::open(state.path()).unwrap();
            assert!(wal.apply_entry(next.clone(), &author_key).unwrap());
        }
        let wal = PersistentQuorumWal::open(state.path()).unwrap();
        assert_eq!(wal.entries(), entries);
        assert_eq!((wal.term(), wal.commit_index()), (4, 4));

        // Without its start, the rest does not begin at the first entry.
        fs::remove_file(&start_path).unwrap();
        assert!(PersistentQuorumWal::open(state.path()).is_err());
    }

    #[tokio::test]
    async fn an_append_is_taken_only_from_the_entrys_author() {
        let nodes = cluster(3).await;
        let node = &nodes[2].node;
        let first = entry(1, 1, Vec::new());
        assert!(append(node, 2, &first).await.is_err());
        assert_eq!(node.wal_commit_index().await, 0);
        append(node, 1, &first).await.unwrap();
        assert_eq!(node.wal_commit_index().await, 1);
    }

    #[tokio::test]
    async fn a_node_that_missed_entries_fetches_them_when_the_next_one_comes() {
        let nodes = cluster(2).await;
        let (author, follower) = (&nodes[0].node, &nodes[1].node);
        let mut last = None;
        for number in 0..3 {
            let mut wal = author.wal.lock().await;
            let value = vec![number];
            last = Some(
                wal.prepare_local_entry(&key(1), AUTHOR, "key".to_owned(), value)
                    .unwrap(),
            );
        }
        append(follower, 1, &last.unwrap()).await.unwrap();
        assert_eq!(follower.wal_entries().await, author.wal_entries().await);

        // One the author does not have itself is still refused.
        assert!(append(follower, 1, &entry(1, 9, Vec::new())).await.is_err());
        assert_eq!(follower.wal_commit_index().await, 3);
    }

    #[tokio::test]
    async fn a_node_passes_on_only_what_the_authors_signed() {
        let nodes = cluster(3).await;
        let (relayer, reader) = (&nodes[1].node, &nodes[2].node);
        let mut altered = entry(1, 1, Vec::new());
        relayer.wal.lock().await.snapshot = WalSnapshot {
            term: 1,
            commit_index: 1,
            entries: vec![altered.clone()],
        };
        let relayed = reader.sync_wal_from_peer(HostId([2; 32])).await;
        assert_eq!(relayed.unwrap(), 1);

        altered.index = 2;
        relayer.wal.lock().await.snapshot = WalSnapshot {
            term: 1,
            commit_index: 2,
            entries: vec![altered],
        };
        assert!(reader.sync_wal_from_peer(HostId([2; 32])).await.is_err());
        assert_eq!(reader.wal_commit_index().await, 1);
    }

    #[tokio::test]
    async fn a_log_longer_than_a_frame_is_fetched_in_pages() {
        let nodes = cluster(2).await;
        let (author, reader) = (&nodes[0].node, &nodes[1].node);
        let value = vec![0; MAX_WAL_ENTRY_LEN - 3];
        let count = MAX_RPC_FRAME_LEN / MAX_WAL_ENTRY_LEN + 2;
        for index in 1..=count as u64 {
            let entry = entry(1, index, value.clone());
            let mut wal = author.wal.lock().await;
            wal.apply_entry(entry, &author.verifying_key).unwrap();
        }
        assert_eq!(reader.sync_wal_from_peer(AUTHOR).await.unwrap(), count);
        assert_eq!(reader.wal_entries().await, author.wal_entries().await);
    }
}
