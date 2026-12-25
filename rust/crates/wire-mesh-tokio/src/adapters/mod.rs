//! Implementations of the ports over sockets and files. Which one a program uses is its own choice: the domain layer sees only the port. Those that need neither are in [`wire_mesh_kernel::adapters`].

pub mod channel_tls;
mod framing;
pub mod fs_storage;
#[cfg(feature = "hole-punching")]
pub mod hole_punch;
#[cfg(feature = "lan-discovery")]
pub mod lan_discovery;
pub mod listener;
#[cfg(feature = "quic")]
pub mod quic_transport;
#[cfg(feature = "hole-punching")]
pub mod stun;
pub mod tcp_transport;
pub mod tls_transport;
#[cfg(feature = "websocket")]
pub mod ws_transport;

pub use channel_tls::ChannelTls;
pub use fs_storage::FsStorage;
#[cfg(feature = "hole-punching")]
pub use hole_punch::{HolePunchConfig, HolePuncher};
#[cfg(feature = "lan-discovery")]
pub use lan_discovery::{
    LanDiscoveredPeer, LanDiscovery, LanDiscoveryConfig, DEFAULT_ANNOUNCE_INTERVAL,
    DEFAULT_MULTICAST_GROUP, DEFAULT_MULTICAST_PORT,
};
#[cfg(feature = "quic")]
pub use quic_transport::QuicTransport;
#[cfg(feature = "hole-punching")]
pub use stun::StunResponder;
pub use tcp_transport::TcpTransport;
pub use tls_transport::{
    extract_spki_public_key_bytes, AuthenticatedAcceptor, AuthenticatedStream, ByteStream,
    PeerAead, TlsIdentity, TlsTransport,
};
#[cfg(feature = "websocket")]
pub use ws_transport::WsTransport;
