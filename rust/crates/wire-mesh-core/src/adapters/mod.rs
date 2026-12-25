//! Edge implementations, one per port. Adapters are composition choices: swapping the in-memory storage for a Durable-Object or filesystem adapter, or the TCP transport for TLS/WebRTC, changes nothing in the domain layer.

#[cfg(feature = "net")]
mod framing;
#[cfg(feature = "fs")]
pub mod fs_storage;
#[cfg(feature = "hole-punching")]
pub mod hole_punch;
#[cfg(feature = "lan-discovery")]
pub mod lan_discovery;
#[cfg(feature = "net")]
pub mod listener;
pub mod memory_storage;
pub mod monotonic_clock;
pub mod node_identity;
#[cfg(feature = "hole-punching")]
pub mod stun;
pub mod system_clock;
#[cfg(feature = "net")]
pub mod tcp_transport;
#[cfg(feature = "tls")]
pub mod tls_transport;
#[cfg(feature = "websocket")]
pub mod ws_transport;

#[cfg(feature = "fs")]
pub use fs_storage::FsStorage;
#[cfg(feature = "hole-punching")]
pub use hole_punch::{HolePunchConfig, HolePuncher};
#[cfg(feature = "lan-discovery")]
pub use lan_discovery::{
    LanDiscoveredPeer, LanDiscovery, LanDiscoveryConfig, DEFAULT_ANNOUNCE_INTERVAL,
    DEFAULT_MULTICAST_GROUP, DEFAULT_MULTICAST_PORT,
};
pub use memory_storage::MemoryStorage;
pub use monotonic_clock::MonotonicClock;
pub use node_identity::NodeIdentity;
#[cfg(feature = "hole-punching")]
pub use stun::StunResponder;
pub use system_clock::SystemClock;
#[cfg(feature = "net")]
pub use tcp_transport::TcpTransport;
#[cfg(feature = "tls")]
pub use tls_transport::{
    extract_spki_public_key_bytes, AuthenticatedAcceptor, AuthenticatedStream, ByteStream,
    PeerAead, TlsIdentity, TlsTransport,
};
#[cfg(feature = "websocket")]
pub use ws_transport::WsTransport;
