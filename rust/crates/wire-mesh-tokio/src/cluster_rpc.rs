#![forbid(unsafe_code)]
//! Authenticated multi-daemon cluster RPC, persistent quorum/WAL sync, and
//! Unix-socket (`fabricd.sock`) transport built over `wire-mesh-tokio`.
//!
//! Between hosts every connection is TLS 1.3 with each node's Ed25519 key certified at both ends. A node dials a peer by the key it registered for it, and serves a request only when the connection proved the key of the request's sender, so a signed envelope counts for nothing on any other connection. The Unix socket carries bare envelopes and is guarded by its file permissions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fabric_schema::clock::BootTime;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use wire_mesh_core::adapters::listener::{accept_until_fatal, ListenerStatus};
use wire_mesh_core::adapters::node_identity::derive_device_id_from_public_key;
use wire_mesh_core::adapters::{AuthenticatedStream, TlsIdentity, TlsTransport};
use wire_mesh_core::ports::{CoreError, Stopped};
use wire_mesh_wire::identity::DeviceId;

use crate::core_error;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// Safety limit on a single framed cluster RPC envelope (`16 MiB`).
pub const MAX_RPC_FRAME_LEN: usize = 16 * 1024 * 1024;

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

fn sync_file_durable(file: &File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        match rustix::fs::fcntl_fullfsync(file).map_err(std::io::Error::from) {
            Ok(()) => Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::Unsupported
                    || e.kind() == std::io::ErrorKind::InvalidInput =>
            {
                file.sync_all()
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all()
    }
}

fn sync_dir_durable(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Persistent quorum WAL stored atomically as CBOR under `<state_dir>/quorum_wal.cbor`.
#[derive(Debug)]
pub struct PersistentQuorumWal {
    state_dir: PathBuf,
    snapshot: WalSnapshot,
}

impl PersistentQuorumWal {
    pub fn open(state_dir: impl AsRef<Path>) -> FabricResult<Self> {
        let state_dir = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(&state_dir)
            .map_err(|e| FabricError::Transport(format!("create wal dir: {e}")))?;
        let wal_path = state_dir.join("quorum_wal.cbor");
        let snapshot = if wal_path.exists() {
            let bytes = fs::read(&wal_path)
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
        Ok(Self {
            state_dir,
            snapshot,
        })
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

    pub fn entries_from(&self, from_index: u64) -> Vec<QuorumWalEntry> {
        self.snapshot
            .entries
            .iter()
            .filter(|e| e.index >= from_index)
            .cloned()
            .collect()
    }

    pub fn prepare_local_entry(
        &mut self,
        author_host_id: HostId,
        key: String,
        value: Vec<u8>,
    ) -> FabricResult<QuorumWalEntry> {
        let next_idx = self.snapshot.commit_index.saturating_add(1);
        let entry = QuorumWalEntry {
            term: self.snapshot.term,
            index: next_idx,
            author_host_id,
            key,
            value,
            boot_ms: BootTime::now().as_millis(),
        };
        self.snapshot.entries.push(entry.clone());
        self.snapshot.commit_index = next_idx;
        self.flush()?;
        Ok(entry)
    }

    pub fn apply_entry(&mut self, entry: QuorumWalEntry) -> FabricResult<()> {
        if let Some(existing) = self
            .snapshot
            .entries
            .iter()
            .find(|e| e.index == entry.index)
        {
            if existing.key != entry.key || existing.value != entry.value {
                return Err(FabricError::InvalidState(format!(
                    "conflicting quorum WAL entry at index {}",
                    entry.index
                )));
            }
            return Ok(());
        }
        if entry.term > self.snapshot.term {
            self.snapshot.term = entry.term;
        }
        if entry.index > self.snapshot.commit_index {
            self.snapshot.commit_index = entry.index;
        }
        self.snapshot.entries.push(entry);
        self.snapshot.entries.sort_by_key(|e| e.index);
        self.flush()
    }

    fn flush(&self) -> FabricResult<()> {
        let encoded = minicbor::to_vec(&self.snapshot)
            .map_err(|e| FabricError::InvalidState(format!("encode quorum wal: {e}")))?;
        let tmp = self.state_dir.join("quorum_wal.cbor.tmp");
        let dst = self.state_dir.join("quorum_wal.cbor");
        {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)
                .map_err(|e| FabricError::Transport(format!("open wal tmp: {e}")))?;
            file.write_all(&encoded)
                .and_then(|()| sync_file_durable(&file))
                .map_err(|e| FabricError::Transport(format!("sync wal tmp: {e}")))?;
        }
        fs::rename(&tmp, &dst)
            .map_err(|e| FabricError::Transport(format!("rename quorum wal: {e}")))?;
        sync_dir_durable(&self.state_dir)
            .map_err(|e| FabricError::Transport(format!("sync wal dir: {e}")))?;
        Ok(())
    }
}

/// Write a single length-prefixed `ClusterRpcEnvelope` frame onto an async stream.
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
    writer
        .write_all(&len_u32.to_be_bytes())
        .await
        .map_err(|e| FabricError::Transport(format!("write rpc len: {e}")))?;
    writer
        .write_all(&encoded)
        .await
        .map_err(|e| FabricError::Transport(format!("write rpc body: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| FabricError::Transport(format!("flush rpc frame: {e}")))
}

/// Read a single length-prefixed `ClusterRpcEnvelope` frame from an async stream.
pub async fn read_rpc_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> FabricResult<ClusterRpcEnvelope> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| FabricError::Transport(format!("read rpc len: {e}")))?;
    let body_len = u32::from_be_bytes(len_buf) as usize;
    if body_len == 0 || body_len > MAX_RPC_FRAME_LEN {
        return Err(FabricError::InvalidState(format!(
            "invalid rpc frame length {body_len}"
        )));
    }
    let mut buf = vec![0u8; body_len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| FabricError::Transport(format!("read rpc body: {e}")))?;
    minicbor::decode(&buf)
        .map_err(|e| FabricError::InvalidState(format!("decode rpc envelope: {e}")))
}

#[derive(Debug, Clone)]
struct PeerRecord {
    verifying_key: VerifyingKey,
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
    peers: Arc<AsyncMutex<BTreeMap<HostId, PeerRecord>>>,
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
            peers: Arc::new(AsyncMutex::new(BTreeMap::new())),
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
        let mut peers = self.peers.lock().await;
        peers.insert(
            peer_id,
            PeerRecord {
                verifying_key: vk,
                addr,
            },
        );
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

    async fn lookup_verifying_key(&self, sender: &HostId) -> FabricResult<VerifyingKey> {
        if *sender == self.local_host_id {
            return Ok(self.verifying_key);
        }
        self.peers
            .lock()
            .await
            .get(sender)
            .map(|rec| rec.verifying_key)
            .ok_or_else(|| FabricError::Denied(format!("untrusted cluster rpc sender {sender:?}")))
    }

    /// Opens a connection to `peer` that only the holder of its registered key can answer.
    async fn connect(&self, peer: &PeerRecord) -> FabricResult<AuthenticatedStream> {
        self.tls
            .connect_authenticated(peer.addr, device_id_of(&peer.verifying_key))
            .await
            .map_err(core_error)
    }

    async fn serve_stream<S>(&self, mut stream: S, origin: Origin) -> FabricResult<()>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        loop {
            let env = match read_rpc_frame(&mut stream).await {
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
        let vk = self.lookup_verifying_key(&env.sender_host_id).await?;
        if let Origin::Peer(proved) = origin {
            if proved != device_id_of(&vk) {
                return Err(FabricError::Denied(
                    "the connection did not authenticate the request's sender".into(),
                ));
            }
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
                let mut wal = self.wal.lock().await;
                wal.apply_entry(entry)?;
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
                    entries: wal.entries_from(req.from_index),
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

    /// Execute one verified request-response exchange over mutual TLS to `peer_id`.
    pub async fn call_peer(
        &self,
        peer_id: HostId,
        op: ClusterRpcOp,
        payload: Vec<u8>,
    ) -> FabricResult<ClusterRpcEnvelope> {
        let rec = self
            .peers
            .lock()
            .await
            .get(&peer_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("peer {:?} unregistered", peer_id)))?;
        let mut stream = self.connect(&rec).await?;
        let req = self.sign(op, payload);
        write_rpc_frame(&mut stream, &req).await?;
        let resp = read_rpc_frame(&mut stream).await?;
        verify_envelope(&resp, &rec.verifying_key)?;
        if resp.op == ClusterRpcOp::Error {
            return Err(FabricError::Denied(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            ));
        }
        Ok(resp)
    }

    /// Perform two-step mutual Ed25519 challenge-response handshake with `peer_id`.
    pub async fn authenticate_peer(&self, peer_id: HostId) -> FabricResult<()> {
        let rec = self
            .peers
            .lock()
            .await
            .get(&peer_id)
            .cloned()
            .ok_or_else(|| FabricError::NotFound(format!("peer {:?} unregistered", peer_id)))?;
        let mut stream = self.connect(&rec).await?;

        let client_nonce = self.next_nonce();
        let chal_req = ChallengeRequest {
            client_host_id: self.local_host_id,
            client_nonce,
            client_boot_ms: BootTime::now().as_millis(),
        };
        let chal_bytes = minicbor::to_vec(&chal_req)
            .map_err(|e| FabricError::InvalidState(format!("encode challenge: {e}")))?;
        let env1 = self.sign(ClusterRpcOp::HandshakeChallenge, chal_bytes);
        write_rpc_frame(&mut stream, &env1).await?;

        let env2 = read_rpc_frame(&mut stream).await?;
        verify_envelope(&env2, &rec.verifying_key)?;
        if env2.op == ClusterRpcOp::Error {
            return Err(FabricError::Denied(
                String::from_utf8_lossy(&env2.payload).into_owned(),
            ));
        }
        let chal_resp: ChallengeResponse = minicbor::decode(&env2.payload)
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
        let env3 = self.sign(ClusterRpcOp::HandshakeAuth, confirm_bytes);
        write_rpc_frame(&mut stream, &env3).await?;

        let env4 = read_rpc_frame(&mut stream).await?;
        verify_envelope(&env4, &rec.verifying_key)?;
        if env4.op == ClusterRpcOp::Error {
            return Err(FabricError::Denied(
                String::from_utf8_lossy(&env4.payload).into_owned(),
            ));
        }
        self.authenticated_peers.lock().await.insert(peer_id);
        Ok(())
    }

    /// Append a quorum WAL entry locally and replicate across registered peers until `(N/2)+1` acks.
    pub async fn append_quorum_entry(
        &self,
        key: impl Into<String>,
        value: Vec<u8>,
    ) -> FabricResult<QuorumWalEntry> {
        let entry = {
            let mut wal = self.wal.lock().await;
            wal.prepare_local_entry(self.local_host_id, key.into(), value)?
        };
        let encoded_entry = minicbor::to_vec(&entry)
            .map_err(|e| FabricError::InvalidState(format!("encode wal entry: {e}")))?;
        let peer_ids: Vec<HostId> = self.peers.lock().await.keys().copied().collect();
        let total_nodes = peer_ids.len() + 1;
        let needed_acks = (total_nodes / 2) + 1;
        let mut acks = 1usize; // local durable write counts as 1
        for pid in peer_ids {
            if self
                .call_peer(pid, ClusterRpcOp::QuorumWalAppend, encoded_entry.clone())
                .await
                .is_ok()
            {
                acks += 1;
            }
        }
        if acks < needed_acks {
            return Err(FabricError::Denied(format!(
                "quorum WAL append under-replicated: acks={acks} < majority={needed_acks}"
            )));
        }
        Ok(entry)
    }

    /// Synchronize missing quorum WAL entries from `peer_id` into local persistent WAL.
    pub async fn sync_wal_from_peer(&self, peer_id: HostId) -> FabricResult<usize> {
        let next_idx = self.wal.lock().await.commit_index().saturating_add(1);
        let req = WalSyncRequest {
            from_index: next_idx,
        };
        let req_bytes = minicbor::to_vec(&req)
            .map_err(|e| FabricError::InvalidState(format!("encode wal sync req: {e}")))?;
        let resp = self
            .call_peer(peer_id, ClusterRpcOp::QuorumWalSyncReq, req_bytes)
            .await?;
        let parsed: WalSyncResponse = minicbor::decode(&resp.payload)
            .map_err(|e| FabricError::InvalidState(format!("decode wal sync resp: {e}")))?;
        let mut wal = self.wal.lock().await;
        let count = parsed.entries.len();
        for entry in parsed.entries {
            wal.apply_entry(entry)?;
        }
        Ok(count)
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
