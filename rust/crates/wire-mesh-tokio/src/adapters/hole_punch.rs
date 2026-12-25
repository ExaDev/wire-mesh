//! Direct paths by UDP hole punching: the [`PathFinder`] for peers behind NATs.
//!
//! One socket does everything for one attempt, because a NAT's mapping belongs to the socket that made it: it asks STUN servers what address it is seen at, probes the addresses the peer named until a probe has gone each way, and then carries QUIC, which makes the path reliable and ordered and keeps the mapping alive.
//!
//! A probe carries a tag only the holders of both nonces can make, and the first thing each end sends over QUIC is another, bound to that connection's TLS secrets. The nonces travelled sealed, so neither a stranger that finds the socket nor someone on the way can take the peer's place. The QUIC certificates are made for the attempt and prove nothing.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_core::Stream;
use hkdf::Hkdf;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, EndpointConfig, IdleTimeout, TokioRuntime, TransportConfig, VarInt};
use sha2::Sha256;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;
use tokio::time::{interval, timeout, timeout_at, Instant, MissedTickBehavior};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::transport::{CandidateKind, WireCandidate};
use wire_mesh_kernel::wire::Frame;

use crate::adapters::framing::FramedConnection;
use crate::adapters::stun::{binding_request, mapped_address, TransactionId};
use crate::adapters::tls_transport::{TlsIdentity, TlsTransport, PEER_VERSIONS};
use crate::domain::direct_paths::MAX_CANDIDATES;
use wire_mesh_kernel::ports::{Connection, CoreError, PathAttempt, PathFinder, PunchTerms};

/// How long the STUN servers are given to answer, and how often each is asked meanwhile.
const STUN_WINDOW: Duration = Duration::from_secs(1);
const STUN_INTERVAL: Duration = Duration::from_millis(250);

/// How long both sides probe. They start within the time the relay takes to carry one frame of each other.
const PROBE_WINDOW: Duration = Duration::from_secs(5);
const PROBE_INTERVAL: Duration = Duration::from_millis(100);

/// How long the QUIC handshake and the proofs may take.
const CONNECT_WINDOW: Duration = Duration::from_secs(5);

/// The round trip QUIC assumes before it has measured one. The accepting side turns to QUIC on seeing the first packet and does not answer it, so the second, sent after three of these, is what connects.
const INITIAL_RTT: Duration = Duration::from_millis(100);

/// How often an idle path is used. RFC 4787 has a NAT keep a UDP mapping at least two minutes, and many keep it for 30 seconds only.
const KEEP_ALIVE: Duration = Duration::from_secs(5);

/// How long a path may deliver nothing before it is taken as gone.
const IDLE_LIMIT: Duration = Duration::from_secs(20);

const ALPN: &[u8] = b"wire-mesh-direct/1";

/// The name TLS needs and nothing checks.
const SERVER_NAME: &str = "wire-mesh.invalid";

/// The largest datagram read before QUIC takes the socket over.
const MAX_DATAGRAM: usize = 1500;

/// The first byte is one RFC 9443 gives neither to STUN nor to QUIC, so none of the three is taken for another on the one socket.
const PROBE_MAGIC: [u8; 4] = [0x05, b'w', b'm', b'p'];
const PROBE_ID_LEN: usize = 8;
const TAG_LEN: usize = 32;
const PROBE_LEN: usize = PROBE_MAGIC.len() + 1 + PROBE_ID_LEN + TAG_LEN;

type ProbeId = [u8; PROBE_ID_LEN];

/// What a tag is for, so none can stand for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// A probe that asks for an answer.
    Ping = 1,
    /// The answer, with the id of the probe it answers.
    Pong = 2,
    /// The proof sent over QUIC.
    Proof = 3,
}

fn transport_error(what: &str, error: impl std::fmt::Display) -> CoreError {
    CoreError::Transport(format!("{what}: {error}"))
}

/// Makes and checks the tags of one attempt.
struct Tagger {
    key: Hkdf<Sha256>,
    local: DeviceId,
    peer: DeviceId,
}

impl Tagger {
    fn new(terms: &PunchTerms) -> Self {
        let mut nonces = [
            (terms.local.0, terms.local_nonce),
            (terms.peer.0, terms.peer_nonce),
        ];
        nonces.sort_unstable();
        let secret = nonces.map(|(_, nonce)| nonce.to_be_bytes()).concat();
        Tagger {
            key: Hkdf::new(Some(b"wire-mesh/direct-path/v1"), &secret),
            local: terms.local,
            peer: terms.peer,
        }
    }

    fn tag(
        &self,
        purpose: Purpose,
        from: DeviceId,
        to: DeviceId,
        context: &[u8],
    ) -> Result<[u8; TAG_LEN], CoreError> {
        let mut tag = [0; TAG_LEN];
        self.key
            .expand_multi_info(&[&[purpose as u8], &from.0, &to.0, context], &mut tag)
            .map_err(|e| CoreError::Crypto(e.to_string()))?;
        Ok(tag)
    }

    fn ours(&self, purpose: Purpose, context: &[u8]) -> Result<[u8; TAG_LEN], CoreError> {
        self.tag(purpose, self.local, self.peer, context)
    }

    /// Whether `tag` is the one the peer makes. The comparison takes the same time wherever the two differ.
    fn is_theirs(&self, purpose: Purpose, context: &[u8], tag: &[u8]) -> bool {
        self.tag(purpose, self.peer, self.local, context)
            .is_ok_and(|expected| {
                expected.len() == tag.len()
                    && expected
                        .iter()
                        .zip(tag)
                        .fold(0, |differing, (a, b)| differing | (a ^ b))
                        == 0
            })
    }

    fn probe(&self, purpose: Purpose, id: &ProbeId) -> Result<Vec<u8>, CoreError> {
        let tag = self.ours(purpose, id)?;
        Ok([PROBE_MAGIC.as_slice(), &[purpose as u8], id, &tag].concat())
    }

    /// What `datagram` is, if it is a probe the peer made for this attempt.
    fn read(&self, datagram: &[u8]) -> Option<(Purpose, ProbeId)> {
        if datagram.len() != PROBE_LEN {
            return None;
        }
        let rest = datagram.strip_prefix(&PROBE_MAGIC)?;
        let (kind, rest) = rest.split_first()?;
        let purpose = [Purpose::Ping, Purpose::Pong]
            .into_iter()
            .find(|purpose| *purpose as u8 == *kind)?;
        let (id, tag) = rest.split_at_checked(PROBE_ID_LEN)?;
        let id: ProbeId = id.try_into().ok()?;
        self.is_theirs(purpose, &id, tag).then_some((purpose, id))
    }
}

/// Where paths are opened from and who says what this node's addresses look like from outside.
#[derive(Debug, Clone)]
pub struct HolePunchConfig {
    /// The local address each attempt's socket is bound to. The unspecified IPv6 address, the default, is every address of both families. A port other than 0 suits a router set to forward it, and allows one path at a time.
    pub bind: SocketAddr,
    /// STUN servers, as `host:port`. Each one asked learns this node's address. With none, a path opens only between peers that can reach each other's own addresses, such as two on one network. [`StunResponder`](crate::adapters::StunResponder) is one to run beside a relay.
    pub stun_servers: Vec<String>,
}

impl Default for HolePunchConfig {
    fn default() -> Self {
        HolePunchConfig {
            bind: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
            stun_servers: Vec::new(),
        }
    }
}

/// Opens direct paths by UDP hole punching.
#[derive(Debug, Clone, Default)]
pub struct HolePuncher {
    config: HolePunchConfig,
}

impl HolePuncher {
    /// A path finder working as `config` says.
    #[must_use]
    pub fn new(config: HolePunchConfig) -> Self {
        HolePuncher { config }
    }
}

fn bound(address: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if address.is_ipv6() {
        // Otherwise the platform decides whether IPv4 is included.
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    UdpSocket::from_std(socket.into())
}

fn open_socket(address: SocketAddr) -> Result<UdpSocket, CoreError> {
    let everywhere = address.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    bound(address)
        .or_else(|error| {
            // A host without IPv6 has no such address to bind.
            if everywhere {
                bound(SocketAddr::new(
                    Ipv4Addr::UNSPECIFIED.into(),
                    address.port(),
                ))
            } else {
                Err(error)
            }
        })
        .map_err(|e| transport_error("the UDP socket could not be bound", e))
}

/// The address of this host that packets to the wider network leave from, one per family it has a route for. Connecting a UDP socket picks the route and sends nothing. The targets are reserved for documentation.
fn outward_addresses() -> Vec<IpAddr> {
    [
        (
            IpAddr::from(Ipv4Addr::UNSPECIFIED),
            IpAddr::from(Ipv4Addr::new(192, 0, 2, 1)),
        ),
        (
            IpAddr::from(Ipv6Addr::UNSPECIFIED),
            IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ),
    ]
    .into_iter()
    .filter_map(|(any, target)| {
        let socket = std::net::UdpSocket::bind((any, 0)).ok()?;
        socket.connect((target, 9)).ok()?;
        Some(socket.local_addr().ok()?.ip())
    })
    .collect()
}

/// `address` as this socket must be given it: one bound to an IPv6 address takes IPv4 addresses mapped into IPv6.
fn for_socket(address: SocketAddr, ipv6: bool) -> SocketAddr {
    match address.ip() {
        IpAddr::V4(ip) if ipv6 => SocketAddr::new(ip.to_ipv6_mapped().into(), address.port()),
        _ => address,
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// Whether a peer's address may be sent probes: one host other than this one, unless this socket is on the loopback interface itself.
fn may_probe(address: SocketAddr, on_loopback: bool) -> bool {
    let ip = address.ip();
    address.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
        && ip.is_loopback() == on_loopback
}

/// The priority of RFC 8445, section 5.1.2.1, for the one component a path has.
fn priority(kind: CandidateKind, preference: u16) -> u64 {
    let of_kind: u64 = match kind {
        CandidateKind::Host => 126,
        CandidateKind::ServerReflexive => 100,
        CandidateKind::Relayed => 0,
    };
    (of_kind << 24) | (u64::from(preference) << 8) | 255
}

/// What each of `servers` says `socket`'s address is. One that does not answer in time is left out.
async fn reflexive_addresses(
    socket: &UdpSocket,
    servers: &[String],
    ipv6: bool,
) -> Vec<SocketAddr> {
    let deadline = Instant::now() + STUN_WINDOW;
    let mut asked: HashMap<SocketAddr, TransactionId> = HashMap::new();
    for server in servers {
        let Ok(Ok(resolved)) = timeout_at(deadline, tokio::net::lookup_host(server)).await else {
            continue;
        };
        let resolved: Vec<SocketAddr> = resolved.map(canonical).collect();
        // One address of each family, since each family has a mapping of its own.
        for wanted in [false, true] {
            if let Some(address) = resolved
                .iter()
                .find(|address| address.is_ipv6() == wanted && (ipv6 || !wanted))
            {
                asked.insert(*address, rand::random());
            }
        }
    }
    let mut found = Vec::new();
    let mut again = interval(STUN_INTERVAL);
    let mut buffer = [0; MAX_DATAGRAM];
    while !asked.is_empty() {
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => break,
            _ = again.tick() => {
                for (server, id) in &asked {
                    // A server of a family this host has no route for is not reached, and so not heard.
                    let _ = socket.send_to(&binding_request(id), for_socket(*server, ipv6)).await;
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let Ok((length, from)) = received else { continue };
                let from = canonical(from);
                let mapped = asked.get(&from).and_then(|id| mapped_address(&buffer[..length], id));
                if let Some(mapped) = mapped {
                    asked.remove(&from);
                    found.push(canonical(mapped));
                }
            }
        }
    }
    found
}

#[async_trait::async_trait]
impl PathFinder for HolePuncher {
    async fn begin(&self) -> Result<Box<dyn PathAttempt>, CoreError> {
        let socket = open_socket(self.config.bind)?;
        let local = socket
            .local_addr()
            .map_err(|e| transport_error("the UDP socket has no address", e))?;
        let own = if local.ip().is_unspecified() {
            outward_addresses()
        } else {
            vec![local.ip()]
        };
        let own = own
            .into_iter()
            .filter(|ip| local.is_ipv6() || ip.is_ipv4())
            .map(|ip| (CandidateKind::Host, SocketAddr::new(ip, local.port())));
        let seen = reflexive_addresses(&socket, &self.config.stun_servers, local.is_ipv6()).await;
        let seen = seen
            .into_iter()
            .map(|address| (CandidateKind::ServerReflexive, address));
        let mut candidates: Vec<WireCandidate> = Vec::new();
        for ((kind, address), preference) in own.chain(seen).zip((0..=u16::MAX).rev()) {
            let address = address.to_string();
            // Without a NAT the servers see the address the host has.
            if candidates.iter().all(|held| held.address != address) {
                candidates.push(WireCandidate {
                    address,
                    kind,
                    priority: priority(kind, preference),
                });
            }
        }
        candidates.truncate(MAX_CANDIDATES);
        Ok(Box::new(Punch {
            on_loopback: local.ip().is_loopback(),
            ipv6: local.is_ipv6(),
            socket: Some(socket),
            candidates,
        }))
    }
}

struct Punch {
    /// Taken when QUIC takes the socket over.
    socket: Option<UdpSocket>,
    ipv6: bool,
    on_loopback: bool,
    candidates: Vec<WireCandidate>,
}

/// The addresses of the peer that work.
enum Reached {
    /// The address an answer came back from, for the side that connects.
    Connect(SocketAddr),
    /// The addresses the peer's probes came from, for the side that accepts.
    Accept(Vec<SocketAddr>),
}

fn used_up() -> CoreError {
    CoreError::Transport("the attempt's socket is used up".to_owned())
}

impl Punch {
    /// Probes the peer's addresses until both directions of one work. The device with the lower id connects, on the first answer to a probe of its own. The other accepts, once QUIC arrives from an address a probe came from.
    async fn probe(&self, terms: &PunchTerms, tagger: &Tagger) -> Result<Reached, CoreError> {
        let socket = self.socket.as_ref().ok_or_else(used_up)?;
        let connects = terms.local.0 < terms.peer.0;
        let mut targets: HashMap<SocketAddr, ProbeId> = terms
            .peer_candidates
            .iter()
            .filter_map(|candidate| candidate.address.parse().ok())
            .map(canonical)
            .filter(|address| may_probe(*address, self.on_loopback))
            .take(MAX_CANDIDATES)
            .map(|address| (address, rand::random()))
            .collect();
        let mut heard: Vec<SocketAddr> = Vec::new();
        let deadline = tokio::time::sleep(PROBE_WINDOW);
        tokio::pin!(deadline);
        let mut again = interval(PROBE_INTERVAL);
        again.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut buffer = [0; MAX_DATAGRAM];
        loop {
            tokio::select! {
                () = &mut deadline => {
                    return Err(CoreError::Transport("no probe got through both ways".to_owned()));
                }
                _ = again.tick() => {
                    for (address, id) in &targets {
                        let ping = tagger.probe(Purpose::Ping, id)?;
                        // One address being out of reach says nothing about the others.
                        let _ = socket.send_to(&ping, for_socket(*address, self.ipv6)).await;
                    }
                }
                received = socket.recv_from(&mut buffer) => {
                    // An error reports an earlier probe that was turned away.
                    let Ok((length, from)) = received else { continue };
                    let datagram = &buffer[..length];
                    let source = canonical(from);
                    match tagger.read(datagram) {
                        Some((Purpose::Ping, id)) => {
                            let pong = tagger.probe(Purpose::Pong, &id)?;
                            let _ = socket.send_to(&pong, from).await;
                            if !heard.contains(&source) && heard.len() < MAX_CANDIDATES {
                                heard.push(source);
                            }
                            // The peer's NAT may show this side an address the peer could not know of.
                            if targets.len() < 2 * MAX_CANDIDATES {
                                targets.entry(source).or_insert_with(rand::random);
                            }
                        }
                        Some((Purpose::Pong, id))
                            if connects && targets.get(&source) == Some(&id) =>
                        {
                            return Ok(Reached::Connect(source));
                        }
                        // The two highest bits of the first byte are set in the packets that open a QUIC connection (RFC 9000, section 17.2).
                        None if !connects
                            && heard.contains(&source)
                            && datagram.first().is_some_and(|byte| byte >> 6 == 0b11) =>
                        {
                            return Ok(Reached::Accept(heard));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// Runs QUIC on the punched socket and has each end prove that it knows both nonces.
    async fn connect(
        &mut self,
        reached: Reached,
        tagger: &Tagger,
    ) -> Result<Box<dyn Connection>, CoreError> {
        let socket = self
            .socket
            .take()
            .ok_or_else(used_up)?
            .into_std()
            .map_err(|e| transport_error("the UDP socket could not be handed over", e))?;
        let tls = TlsTransport::new(TlsIdentity::generate_p256()).over_quic();
        let transport = Arc::new(quic_transport()?);
        let endpoint = |server| {
            Endpoint::new(
                EndpointConfig::default(),
                server,
                socket,
                Arc::new(TokioRuntime),
            )
            .map_err(|e| transport_error("QUIC could not start", e))
        };
        match reached {
            Reached::Connect(address) => {
                let mut config = tls.client_config(None, PEER_VERSIONS)?;
                config.alpn_protocols = vec![ALPN.to_vec()];
                let config = QuicClientConfig::try_from(config)
                    .map_err(|e| CoreError::Crypto(e.to_string()))?;
                let mut config = quinn::ClientConfig::new(Arc::new(config));
                config.transport_config(transport);
                let connection = endpoint(None)?
                    .connect_with(config, address, SERVER_NAME)
                    .map_err(|e| transport_error("QUIC could not connect", e))?
                    .await
                    .map_err(|e| transport_error("the QUIC handshake failed", e))?;
                let (send, receive) = connection
                    .open_bi()
                    .await
                    .map_err(|e| transport_error("the path closed", e))?;
                prove(connection, send, receive, tagger).await
            }
            Reached::Accept(heard) => {
                let mut config = tls.server_config(false, PEER_VERSIONS)?;
                config.alpn_protocols = vec![ALPN.to_vec()];
                let config = QuicServerConfig::try_from(config)
                    .map_err(|e| CoreError::Crypto(e.to_string()))?;
                let mut config = quinn::ServerConfig::with_crypto(Arc::new(config));
                config.transport_config(transport);
                let endpoint = endpoint(Some(config))?;
                loop {
                    let incoming = endpoint
                        .accept()
                        .await
                        .ok_or_else(|| CoreError::Transport("the path closed".to_owned()))?;
                    if !heard.contains(&canonical(incoming.remote_address())) {
                        incoming.ignore();
                        continue;
                    }
                    // A connection that is not the peer's ends here, and the peer's own may still come.
                    let Ok(connection) = incoming.await else {
                        continue;
                    };
                    let Ok((send, receive)) = connection.accept_bi().await else {
                        continue;
                    };
                    if let Ok(proved) = prove(connection, send, receive, tagger).await {
                        return Ok(proved);
                    }
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl PathAttempt for Punch {
    fn candidates(&self) -> Vec<WireCandidate> {
        self.candidates.clone()
    }

    async fn open(&mut self, terms: PunchTerms) -> Result<Box<dyn Connection>, CoreError> {
        let tagger = Tagger::new(&terms);
        let reached = self.probe(&terms, &tagger).await?;
        timeout(CONNECT_WINDOW, self.connect(reached, &tagger))
            .await
            .map_err(|_| CoreError::Transport("the QUIC handshake took too long".to_owned()))?
    }
}

fn quic_transport() -> Result<TransportConfig, CoreError> {
    let idle =
        IdleTimeout::try_from(IDLE_LIMIT).map_err(|e| CoreError::Transport(e.to_string()))?;
    let mut transport = TransportConfig::default();
    transport
        .initial_rtt(INITIAL_RTT)
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(Some(idle))
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        .max_concurrent_uni_streams(VarInt::from_u32(0));
    Ok(transport)
}

/// Exchanges the proofs, which open each direction of the stream, and hands the rest of the stream over to frames.
async fn prove(
    connection: quinn::Connection,
    mut send: quinn::SendStream,
    mut receive: quinn::RecvStream,
    tagger: &Tagger,
) -> Result<Box<dyn Connection>, CoreError> {
    let mut binding = [0; 32];
    connection
        .export_keying_material(&mut binding, ALPN, b"")
        .map_err(|_| CoreError::Crypto("the QUIC connection gave no key".to_owned()))?;
    send.write_all(&tagger.ours(Purpose::Proof, &binding)?)
        .await
        .map_err(|e| transport_error("the path closed", e))?;
    let mut theirs = [0; TAG_LEN];
    AsyncReadExt::read_exact(&mut receive, &mut theirs)
        .await
        .map_err(|e| transport_error("the path closed", e))?;
    if !tagger.is_theirs(Purpose::Proof, &binding, &theirs) {
        connection.close(VarInt::from_u32(1), b"no proof");
        return Err(CoreError::Crypto(
            "the far end of the path is not the peer".to_owned(),
        ));
    }
    Ok(Box::new(DirectConnection {
        frames: FramedConnection::from_split(receive, send, None, "direct"),
        connection,
    }))
}

/// Frames over a punched path. Dropping it closes the path at both ends.
struct DirectConnection {
    frames: FramedConnection,
    connection: quinn::Connection,
}

#[async_trait::async_trait]
impl Connection for DirectConnection {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        self.frames.send(frame).await
    }

    fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
        self.frames.receive()
    }

    async fn close(&mut self) -> Result<(), CoreError> {
        self.connection.close(VarInt::from_u32(0), b"closed");
        self.frames.close().await
    }
}

impl Drop for DirectConnection {
    fn drop(&mut self) {
        // The tasks that read and write the frames hold the connection open until it closes.
        self.connection.close(VarInt::from_u32(0), b"closed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::StunResponder;
    use wire_mesh_kernel::ports::ListenGuard;
    use wire_mesh_kernel::wire::secure_channel::SecureDataFrame;

    const LOW: DeviceId = DeviceId([1; 32]);
    const HIGH: DeviceId = DeviceId([2; 32]);

    fn on_loopback(stun_servers: Vec<String>) -> HolePuncher {
        HolePuncher::new(HolePunchConfig {
            bind: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0),
            stun_servers,
        })
    }

    fn terms(local: DeviceId, peer_candidates: Vec<WireCandidate>) -> PunchTerms {
        let (peer, local_nonce, peer_nonce) = if local == LOW {
            (HIGH, 10, 20)
        } else {
            (LOW, 20, 10)
        };
        PunchTerms {
            local,
            peer,
            local_nonce,
            peer_nonce,
            peer_candidates,
        }
    }

    fn data(counter: u64, length: usize) -> Frame {
        Frame::SecureData(SecureDataFrame {
            counter,
            ciphertext: vec![counter as u8; length],
        })
    }

    async fn next(frames: &mut Pin<Box<dyn Stream<Item = Frame> + Send>>) -> Option<Frame> {
        timeout(
            Duration::from_secs(10),
            std::future::poll_fn(|cx| frames.as_mut().poll_next(cx)),
        )
        .await
        .expect("nothing arrived in time")
    }

    async fn attempts() -> [Box<dyn PathAttempt>; 2] {
        let finder = on_loopback(Vec::new());
        [
            finder.begin().await.expect("a socket"),
            finder.begin().await.expect("a socket"),
        ]
    }

    #[tokio::test]
    async fn two_attempts_that_share_their_nonces_open_a_path_that_carries_frames_both_ways() {
        let [mut low, mut high] = attempts().await;
        let (to_low, to_high) = (low.candidates(), high.candidates());
        let (low, high) = tokio::join!(
            low.open(terms(LOW, to_high)),
            high.open(terms(HIGH, to_low))
        );
        let (mut low, mut high) = (low.expect("low"), high.expect("high"));
        let (mut at_low, mut at_high) =
            (low.receive().expect("low"), high.receive().expect("high"));
        for counter in 0..20 {
            low.send(data(counter, 100_000)).await.expect("sent");
            high.send(data(counter, 10)).await.expect("sent");
        }
        for counter in 0..20 {
            assert_eq!(next(&mut at_high).await, Some(data(counter, 100_000)));
            assert_eq!(next(&mut at_low).await, Some(data(counter, 10)));
        }
        drop(low);
        assert_eq!(next(&mut at_high).await, None);
    }

    #[tokio::test]
    async fn an_end_that_does_not_know_the_nonces_opens_nothing() {
        let [mut low, mut high] = attempts().await;
        let (to_low, to_high) = (low.candidates(), high.candidates());
        let stranger = PunchTerms {
            local_nonce: 21,
            ..terms(HIGH, to_low)
        };
        let (low, high) = tokio::join!(low.open(terms(LOW, to_high)), high.open(stranger));
        assert!(low.is_err() && high.is_err());
    }

    #[tokio::test]
    async fn an_attempt_can_be_tried_again_with_the_terms_of_a_peer_that_started_over() {
        let [mut low, mut high] = attempts().await;
        let (to_low, to_high) = (low.candidates(), high.candidates());
        let old = PunchTerms {
            peer_nonce: 19,
            ..terms(LOW, to_high.clone())
        };
        assert!(timeout(Duration::from_millis(200), low.open(old))
            .await
            .is_err());
        let (low, high) = tokio::join!(
            low.open(terms(LOW, to_high)),
            high.open(terms(HIGH, to_low))
        );
        assert!(low.is_ok() && high.is_ok());
    }

    #[test]
    fn a_probe_is_read_only_by_its_recipient_and_only_whole() {
        let (low, high) = (
            Tagger::new(&terms(LOW, Vec::new())),
            Tagger::new(&terms(HIGH, Vec::new())),
        );
        let id = [9; PROBE_ID_LEN];
        for purpose in [Purpose::Ping, Purpose::Pong] {
            let probe = low.probe(purpose, &id).expect("a probe");
            assert_eq!(high.read(&probe), Some((purpose, id)));
            // Sent back to where it came from.
            assert_eq!(low.read(&probe), None);
            for position in 0..probe.len() {
                let mut altered = probe.clone();
                altered[position] ^= 3;
                assert_eq!(high.read(&altered), None, "byte {position}");
                assert_eq!(high.read(&probe[..position]), None);
            }
        }
        let proof = low.ours(Purpose::Proof, &[1; 32]).expect("a proof");
        assert!(high.is_theirs(Purpose::Proof, &[1; 32], &proof));
        // Of another connection.
        assert!(!high.is_theirs(Purpose::Proof, &[2; 32], &proof));
    }

    #[tokio::test]
    async fn the_address_a_stun_server_sees_is_offered_unless_the_host_has_it_already() {
        let server = StunResponder::bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0))
            .await
            .expect("a responder");
        let attempt = on_loopback(vec![server.address()])
            .begin()
            .await
            .expect("a socket");
        let [only] = attempt.candidates().try_into().expect("one candidate");
        assert_eq!(only.kind, CandidateKind::Host);

        let socket = bound(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).expect("a socket");
        let seen = reflexive_addresses(&socket, &[server.address()], false).await;
        assert_eq!(seen, [socket.local_addr().expect("address")]);
    }

    #[tokio::test]
    async fn a_silent_stun_server_costs_its_window_and_nothing_more() {
        let silent = bound(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)).expect("a socket");
        let address = silent.local_addr().expect("address").to_string();
        let attempt = on_loopback(vec![address]).begin().await.expect("a socket");
        assert_eq!(attempt.candidates().len(), 1);
    }

    #[test]
    fn probes_go_only_to_addresses_that_can_be_one_other_host() {
        for (address, allowed) in [
            ("198.51.100.7:4000", true),
            ("10.0.0.7:4000", true),
            ("[2001:db8::7]:4000", true),
            ("198.51.100.7:0", false),
            ("0.0.0.0:4000", false),
            ("[::]:4000", false),
            ("224.0.0.1:4000", false),
            ("[ff02::1]:4000", false),
            ("255.255.255.255:4000", false),
            ("127.0.0.1:4000", false),
            ("[::1]:4000", false),
        ] {
            let address = address.parse().expect("address");
            assert_eq!(may_probe(address, false), allowed, "{address}");
        }
        assert!(may_probe("127.0.0.1:4000".parse().expect("address"), true));
    }
}
