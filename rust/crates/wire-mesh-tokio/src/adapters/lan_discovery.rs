//! UDP IPv4 multicast peer discovery on the local network segment (`conformance/spec/discovery.md`).
//!
//! Broadcasts signed self-adverts inside `gossip` CBOR frames over IPv4 multicast (`239.255.77.77` by default) and verifies every inbound `PeerAdvert` with [`verify_peer_advert`](wire_mesh_kernel::domain::peer_advert::verify_peer_advert) via [`GossipDirectory`], dropping malformed packets, invalid signatures, self-adverts, and stale replays.

use core::time::Duration;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::AbortHandle;
use wire_mesh_kernel::wire::introspection::TopologyPeers;
use wire_mesh_kernel::wire::transport::{GossipFrame, PeerAdvert};
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_kernel::wire::{decode_frame, encode_frame, Frame};

use wire_mesh_kernel::domain::gossip_directory::{
    AdvertOutcome, GossipDirectory, MAX_ADVERT_BYTES,
};
use wire_mesh_kernel::domain::self_advert::{build_self_advert, SelfAdvertError};
use wire_mesh_kernel::domain::topology::DirectoryEntry;
use wire_mesh_kernel::ports::{Clock, CoreError, Identity};

/// Default site-local IPv4 multicast group for wire-mesh LAN peer discovery.
pub const DEFAULT_MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);

/// Default UDP port shared by LAN discovery peers on the local segment.
pub const DEFAULT_MULTICAST_PORT: u16 = 47_777;

/// Default interval between periodic multicast announcements when enabled.
pub const DEFAULT_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(5);

const MAX_UDP_DATAGRAM_BYTES: usize = 65_535;
const DISCOVERY_EVENT_BUFFER: usize = 256;

/// Configuration for [`LanDiscovery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanDiscoveryConfig {
    /// IPv4 multicast group address to join and send announcements to.
    pub multicast_group: Ipv4Addr,
    /// UDP port to bind (`0` selects an ephemeral local port).
    pub port: u16,
    /// Local IPv4 interface address for joining multicast (`0.0.0.0` lets the OS choose).
    pub interface: Ipv4Addr,
    /// Local IPv4 bind address (`0.0.0.0` by default).
    pub bind_addr: Ipv4Addr,
    /// Destination UDP port for outbound announcements; defaults to the socket's bound port when `None`.
    pub target_port: Option<u16>,
    /// Enables `IP_MULTICAST_LOOP` so listeners on the same host receive announcements.
    pub multicast_loop: bool,
    /// IPv4 multicast TTL (`1` keeps packets on the local network segment).
    pub multicast_ttl: u32,
    /// Periodic background announcement interval; `None` disables automatic announcements.
    pub announce_interval: Option<Duration>,
    /// Reachable `host:port` addresses carried in self-adverts sent by [`LanDiscovery::announce`].
    pub addresses: Vec<String>,
    /// Validated gossip extensions included in self-adverts sent by [`LanDiscovery::announce`].
    pub extensions: Vec<(String, CborValue)>,
}

impl Default for LanDiscoveryConfig {
    fn default() -> Self {
        Self {
            multicast_group: DEFAULT_MULTICAST_GROUP,
            port: DEFAULT_MULTICAST_PORT,
            interface: Ipv4Addr::UNSPECIFIED,
            bind_addr: Ipv4Addr::UNSPECIFIED,
            target_port: None,
            multicast_loop: true,
            multicast_ttl: 1,
            announce_interval: Some(DEFAULT_ANNOUNCE_INTERVAL),
            addresses: Vec::new(),
            extensions: Vec::new(),
        }
    }
}

/// One verified, non-self peer advert received over LAN multicast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanDiscoveredPeer {
    pub advert: PeerAdvert,
    pub from: SocketAddr,
}

/// UDP IPv4 multicast announcer and verified listener for LAN peer discovery.
pub struct LanDiscovery {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
    target_addr: SocketAddrV4,
    identity: Arc<dyn Identity>,
    clock: Arc<dyn Clock>,
    addresses: Vec<String>,
    extensions: Vec<(String, CborValue)>,
    directory: Arc<AsyncMutex<GossipDirectory>>,
    closed: Arc<AtomicBool>,
    recv_abort: AbortHandle,
    announce_abort: Option<AbortHandle>,
}

impl Drop for LanDiscovery {
    fn drop(&mut self) {
        self.close();
    }
}

impl LanDiscovery {
    /// Binds a UDP socket, joins the configured IPv4 multicast group, and spawns the listener (and optional periodic announcer) tasks.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Transport`] when `multicast_group` is not a multicast address or socket binding/configuration fails.
    pub async fn bind(
        config: LanDiscoveryConfig,
        identity: Arc<dyn Identity>,
        clock: Arc<dyn Clock>,
    ) -> Result<(Self, mpsc::Receiver<LanDiscoveredPeer>), CoreError> {
        if !config.multicast_group.is_multicast() {
            return Err(CoreError::Transport(format!(
                "{} is not a multicast IPv4 address",
                config.multicast_group
            )));
        }

        let bind_socket_addr = SocketAddrV4::new(config.bind_addr, config.port);
        let raw_socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|error| CoreError::Transport(format!("udp socket create failed: {error}")))?;
        raw_socket
            .set_reuse_address(true)
            .map_err(|error| CoreError::Transport(format!("set_reuse_address failed: {error}")))?;
        // Every peer on a host listens on the same port. SO_REUSEADDR alone allows that on Linux; on Apple's BSD sockets a second bind to the wildcard address also needs SO_REUSEPORT, and a multicast datagram still reaches every socket.
        #[cfg(target_vendor = "apple")]
        raw_socket
            .set_reuse_port(true)
            .map_err(|error| CoreError::Transport(format!("set_reuse_port failed: {error}")))?;
        raw_socket
            .bind(&SockAddr::from(bind_socket_addr))
            .map_err(|error| {
                CoreError::Transport(format!("udp bind {bind_socket_addr} failed: {error}"))
            })?;
        if !config.interface.is_unspecified() {
            raw_socket
                .set_multicast_if_v4(&config.interface)
                .map_err(|error| {
                    CoreError::Transport(format!(
                        "set_multicast_if_v4({}) failed: {error}",
                        config.interface
                    ))
                })?;
        }
        raw_socket
            .join_multicast_v4(&config.multicast_group, &config.interface)
            .map_err(|error| {
                CoreError::Transport(format!(
                    "join_multicast_v4({}, {}) failed: {error}",
                    config.multicast_group, config.interface
                ))
            })?;
        raw_socket
            .set_multicast_loop_v4(config.multicast_loop)
            .map_err(|error| {
                CoreError::Transport(format!("set_multicast_loop_v4 failed: {error}"))
            })?;
        raw_socket
            .set_multicast_ttl_v4(config.multicast_ttl)
            .map_err(|error| {
                CoreError::Transport(format!("set_multicast_ttl_v4 failed: {error}"))
            })?;
        raw_socket
            .set_nonblocking(true)
            .map_err(|error| CoreError::Transport(format!("set_nonblocking failed: {error}")))?;
        let std_socket: std::net::UdpSocket = raw_socket.into();
        let socket = UdpSocket::from_std(std_socket).map_err(|error| {
            CoreError::Transport(format!("tokio UdpSocket::from_std failed: {error}"))
        })?;
        let local_addr = socket
            .local_addr()
            .map_err(|error| CoreError::Transport(format!("udp local_addr failed: {error}")))?;

        let target_port = config.target_port.unwrap_or_else(|| local_addr.port());
        let target_addr = SocketAddrV4::new(config.multicast_group, target_port);
        let socket = Arc::new(socket);
        let directory = Arc::new(AsyncMutex::new(GossipDirectory::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let (events_tx, events_rx) = mpsc::channel(DISCOVERY_EVENT_BUFFER);

        let recv_task = tokio::spawn(run_recv_loop(
            Arc::clone(&socket),
            Arc::clone(&identity),
            Arc::clone(&directory),
            events_tx,
            Arc::clone(&closed),
        ));

        let announce_abort = config.announce_interval.map(|interval| {
            let socket = Arc::clone(&socket);
            let identity = Arc::clone(&identity);
            let clock = Arc::clone(&clock);
            let addresses = config.addresses.clone();
            let extensions = config.extensions.clone();
            let closed = Arc::clone(&closed);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                while !closed.load(Ordering::Relaxed) {
                    ticker.tick().await;
                    if closed.load(Ordering::Relaxed) {
                        break;
                    }
                    let seconds = clock.now_unix_ms() / 1_000;
                    let Ok(advert) = build_self_advert(
                        &*identity,
                        &addresses,
                        seconds,
                        &extensions,
                        &TopologyPeers::default(),
                    )
                    .await
                    else {
                        continue;
                    };
                    let bytes = encode_frame(&Frame::Gossip(GossipFrame {
                        peers: vec![advert],
                    }));
                    if bytes.len() <= MAX_ADVERT_BYTES {
                        let _ = socket.send_to(&bytes, target_addr).await;
                    }
                }
            })
            .abort_handle()
        });

        Ok((
            Self {
                socket,
                local_addr,
                target_addr,
                identity,
                clock,
                addresses: config.addresses,
                extensions: config.extensions,
                directory,
                closed,
                recv_abort: recv_task.abort_handle(),
                announce_abort,
            },
            events_rx,
        ))
    }

    /// Local UDP socket address bound by this listener.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Multicast destination `(group, port)` used for outbound announcements.
    #[must_use]
    pub fn multicast_target(&self) -> SocketAddrV4 {
        self.target_addr
    }

    /// Snapshot of verified peer adverts heard over LAN multicast so far, in first-heard order.
    pub async fn directory(&self) -> Vec<DirectoryEntry> {
        self.directory.lock().await.entries().to_vec()
    }

    /// Builds, signs, and multicasts a fresh self-advert for this node.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Crypto`] when the advert cannot be built or signed, or [`CoreError::Transport`] when the multicast send fails.
    pub async fn announce(&self) -> Result<(), CoreError> {
        let seconds = self.clock.now_unix_ms() / 1_000;
        let advert = build_self_advert(
            &*self.identity,
            &self.addresses,
            seconds,
            &self.extensions,
            &TopologyPeers::default(),
        )
        .await
        .map_err(|error| match error {
            SelfAdvertError::Signing(core_err) => core_err,
            other => CoreError::Crypto(other.to_string()),
        })?;
        self.announce_advert(&advert).await
    }

    /// Multicasts a pre-built signed `PeerAdvert` wrapped in a canonical CBOR `gossip` frame.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Transport`] if the session is closed, the encoded frame exceeds [`MAX_ADVERT_BYTES`], or sending fails.
    pub async fn announce_advert(&self, advert: &PeerAdvert) -> Result<(), CoreError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(CoreError::Transport("lan discovery is closed".to_owned()));
        }
        let bytes = encode_frame(&Frame::Gossip(GossipFrame {
            peers: vec![advert.clone()],
        }));
        if bytes.len() > MAX_ADVERT_BYTES {
            return Err(CoreError::Transport(format!(
                "encoded advert is {} bytes, above {MAX_ADVERT_BYTES}-byte limit",
                bytes.len()
            )));
        }
        self.socket
            .send_to(&bytes, self.target_addr)
            .await
            .map_err(|error| CoreError::Transport(format!("multicast send failed: {error}")))?;
        Ok(())
    }

    /// Stops the listener and optional periodic announcer tasks.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        self.recv_abort.abort();
        if let Some(handle) = &self.announce_abort {
            handle.abort();
        }
    }
}

async fn run_recv_loop(
    socket: Arc<UdpSocket>,
    identity: Arc<dyn Identity>,
    directory: Arc<AsyncMutex<GossipDirectory>>,
    events_tx: mpsc::Sender<LanDiscoveredPeer>,
    closed: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let own_device = *identity.device_id();
    while !closed.load(Ordering::Relaxed) {
        let Ok((len, from)) = socket.recv_from(&mut buf).await else {
            break;
        };
        let Ok(Frame::Gossip(gossip)) = decode_frame(&buf[..len]) else {
            continue;
        };
        let non_self: Vec<PeerAdvert> = gossip
            .peers
            .into_iter()
            .filter(|advert| advert.device != own_device)
            .collect();
        if non_self.is_empty() {
            continue;
        }
        let outcomes = directory
            .lock()
            .await
            .apply(
                &*identity,
                &GossipFrame {
                    peers: non_self.clone(),
                },
            )
            .await;
        for (advert, outcome) in non_self.into_iter().zip(outcomes) {
            if matches!(outcome, AdvertOutcome::Admitted(_)) {
                let _ = events_tx.try_send(LanDiscoveredPeer { advert, from });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_kernel::adapters::NodeIdentity;
    use wire_mesh_kernel::wire::transport::PingFrame;

    struct FixedClock(u64);

    impl Clock for FixedClock {
        fn now_unix_ms(&self) -> u64 {
            self.0
        }
    }

    const TEST_NOW_MS: u64 = 1_800_000_000_000;

    fn config_for(
        port: u16,
        target_port: Option<u16>,
        addresses: Vec<String>,
    ) -> LanDiscoveryConfig {
        LanDiscoveryConfig {
            multicast_group: DEFAULT_MULTICAST_GROUP,
            port,
            interface: Ipv4Addr::LOCALHOST,
            bind_addr: Ipv4Addr::UNSPECIFIED,
            target_port,
            multicast_loop: true,
            multicast_ttl: 1,
            announce_interval: None,
            addresses,
            extensions: Vec::new(),
        }
    }

    #[tokio::test]
    async fn multicast_discovers_verified_peer_and_drops_self_and_invalid_adverts() {
        let listener_id = Arc::new(NodeIdentity::generate_ed25519());
        let peer_id = Arc::new(NodeIdentity::generate_ed25519());
        let clock: Arc<dyn Clock> = Arc::new(FixedClock(TEST_NOW_MS));

        let (listener, mut events) = LanDiscovery::bind(
            config_for(0, None, vec!["192.0.2.10:4000".to_owned()]),
            Arc::clone(&listener_id) as Arc<dyn Identity>,
            Arc::clone(&clock),
        )
        .await
        .expect("bind listener");
        let listen_port = listener.local_addr().port();

        let (announcer, _peer_events) = LanDiscovery::bind(
            config_for(0, Some(listen_port), vec!["192.0.2.20:4001".to_owned()]),
            Arc::clone(&peer_id) as Arc<dyn Identity>,
            Arc::clone(&clock),
        )
        .await
        .expect("bind announcer");

        // 1. Non-gossip CBOR frame is ignored without disturbing the listener.
        let raw_sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("socket");
        raw_sock
            .set_multicast_if_v4(&Ipv4Addr::LOCALHOST)
            .expect("multicast if");
        raw_sock
            .set_multicast_loop_v4(true)
            .expect("multicast loop");
        raw_sock
            .bind(&SockAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
            .expect("raw bind");
        raw_sock.set_nonblocking(true).expect("nonblocking");
        let raw_sender =
            UdpSocket::from_std(std::net::UdpSocket::from(raw_sock)).expect("tokio raw sender");
        let target = SocketAddrV4::new(DEFAULT_MULTICAST_GROUP, listen_port);
        raw_sender
            .send_to(&encode_frame(&Frame::Ping(PingFrame)), target)
            .await
            .expect("send ping");
        raw_sender
            .send_to(b"not-cbor", target)
            .await
            .expect("send garbage");

        // 2. Self-advert looped back over multicast is dropped.
        listener.announce().await.expect("self announce");

        // 3. Tampered peer advert is rejected by verify_peer_advert and dropped.
        let mut forged = build_self_advert(
            &*peer_id,
            &["192.0.2.99:9999".to_owned()],
            TEST_NOW_MS / 1_000,
            &[],
            &TopologyPeers::default(),
        )
        .await
        .expect("build forged");
        forged.signature[0] ^= 0xff;
        raw_sender
            .send_to(
                &encode_frame(&Frame::Gossip(GossipFrame {
                    peers: vec![forged],
                })),
                target,
            )
            .await
            .expect("send forged");

        // 4. Genuine peer advert arrives via IPv4 multicast and verifies cleanly.
        announcer.announce().await.expect("peer announce");

        let discovered = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("multicast discovery timed out")
            .expect("event channel open");
        assert_eq!(discovered.advert.device, *peer_id.device_id());
        assert_eq!(
            discovered.advert.addresses,
            vec!["192.0.2.20:4001".to_owned()]
        );

        let dir = listener.directory().await;
        assert_eq!(dir.len(), 1);
        assert_eq!(dir[0].device, *peer_id.device_id());

        // 5. Stale replay with an older snapshot_seconds is ignored.
        let older = build_self_advert(
            &*peer_id,
            &["192.0.2.21:4002".to_owned()],
            (TEST_NOW_MS / 1_000) - 10,
            &[],
            &TopologyPeers::default(),
        )
        .await
        .expect("build older");
        announcer.announce_advert(&older).await.expect("send older");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(events.try_recv().is_err(), "stale replay must not emit");
        assert_eq!(
            listener.directory().await[0].advert.addresses,
            vec!["192.0.2.20:4001".to_owned()]
        );

        listener.close();
        announcer.close();
    }

    #[tokio::test]
    async fn two_peers_on_one_host_share_the_port_and_hear_each_other() {
        let clock: Arc<dyn Clock> = Arc::new(FixedClock(TEST_NOW_MS));
        let bind = |port| {
            LanDiscovery::bind(
                config_for(port, None, vec!["192.0.2.10:4000".to_owned()]),
                Arc::new(NodeIdentity::generate_ed25519()),
                Arc::clone(&clock),
            )
        };
        let (first, mut heard_by_first) = bind(0).await.expect("bind first");
        let port = first.local_addr().port();
        let (second, mut heard_by_second) = bind(port).await.expect("bind second");

        first.announce().await.expect("first announces");
        second.announce().await.expect("second announces");
        for (heard, other) in [
            (&mut heard_by_first, &second),
            (&mut heard_by_second, &first),
        ] {
            let peer = tokio::time::timeout(Duration::from_secs(5), heard.recv())
                .await
                .expect("the other peer is heard")
                .expect("event channel open");
            assert_eq!(peer.advert.device, *other.identity.device_id());
        }
    }

    #[tokio::test]
    async fn rejects_non_multicast_address() {
        let id = Arc::new(NodeIdentity::generate_ed25519());
        let clock: Arc<dyn Clock> = Arc::new(FixedClock(TEST_NOW_MS));
        let mut cfg = config_for(0, None, vec![]);
        cfg.multicast_group = Ipv4Addr::LOCALHOST;
        let err = LanDiscovery::bind(cfg, id, clock).await.err();
        assert!(matches!(err, Some(CoreError::Transport(_))));
    }
}
