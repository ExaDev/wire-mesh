//! Frames over QUIC between two peers that each prove their device: the handshake of [`TlsTransport`], over UDP.
//!
//! A connection has one stream, which the dialling end opens with [`OPENING`], because QUIC tells the far end of a stream only when something is sent on it, and either end may be the first with a frame. Frames are then as they are over TCP.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, IdleTimeout, RecvStream, SendStream, StoppedError, TransportConfig, VarInt};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWrite};
use tokio::task::AbortHandle;
use tokio::time::timeout;
use wire_mesh_kernel::ports::{
    Connection, CoreError, ListenGuard, OnConnection, Stopped, Transport,
};
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::adapters::framing::FramedConnection;
use crate::adapters::listener::ListenerStatus;
use crate::adapters::tcp_transport::parse_host_port;
use crate::adapters::tls_transport::{
    derive_peer_device_id, TlsIdentity, TlsTransport, PEER_VERSIONS,
};

const ALPN: &[u8] = b"wire-mesh/1";

/// The first byte of the stream, before the first frame of the dialling end.
const OPENING: u8 = 1;

/// The name TLS needs and nothing checks.
pub(super) const SERVER_NAME: &str = "wire-mesh.invalid";

/// How long a peer may take to connect and open the stream.
const HANDSHAKE_WINDOW: Duration = Duration::from_secs(10);

/// How often an idle connection is used. RFC 4787 has a NAT keep a UDP mapping at least two minutes, and many keep it for 30 seconds only.
const KEEP_ALIVE: Duration = Duration::from_secs(5);

/// How long a connection may deliver nothing before it is taken as gone.
const IDLE_LIMIT: Duration = Duration::from_secs(20);

pub(super) fn transport_error(what: &str, error: impl std::fmt::Display) -> CoreError {
    CoreError::Transport(format!("{what}: {error}"))
}

/// How every connection between peers behaves: one stream of frames, kept open while it is idle.
pub(super) fn one_stream() -> Result<TransportConfig, CoreError> {
    let idle =
        IdleTimeout::try_from(IDLE_LIMIT).map_err(|e| CoreError::Transport(e.to_string()))?;
    let mut transport = TransportConfig::default();
    transport
        .keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(Some(idle))
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        .max_concurrent_uni_streams(VarInt::from_u32(0));
    Ok(transport)
}

/// The configuration of a dialling end for the protocol `alpn`.
pub(super) fn dialling(
    tls: &TlsTransport,
    expected: Option<DeviceId>,
    alpn: &[u8],
    transport: TransportConfig,
) -> Result<quinn::ClientConfig, CoreError> {
    let mut config = tls.client_config(expected, PEER_VERSIONS)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    let config =
        QuicClientConfig::try_from(config).map_err(|e| CoreError::Crypto(e.to_string()))?;
    let mut config = quinn::ClientConfig::new(Arc::new(config));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// The configuration of an accepting end for the protocol `alpn`.
pub(super) fn accepting(
    tls: &TlsTransport,
    require_client_cert: bool,
    alpn: &[u8],
    transport: TransportConfig,
) -> Result<quinn::ServerConfig, CoreError> {
    let mut config = tls.server_config(require_client_cert, PEER_VERSIONS)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    let config =
        QuicServerConfig::try_from(config).map_err(|e| CoreError::Crypto(e.to_string()))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(config));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

type Acknowledged = Pin<Box<dyn Future<Output = Result<Option<VarInt>, StoppedError>> + Send>>;

/// The sending half of a connection's stream. Shutting it down closes the connection once the peer has everything that was written, since closing a QUIC connection discards what is still on its way.
struct Sending {
    stream: SendStream,
    connection: quinn::Connection,
    /// Set once the stream is finished.
    acknowledged: Option<Acknowledged>,
}

impl AsyncWrite for Sending {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.stream), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let acknowledged = this.acknowledged.get_or_insert_with(|| {
            // An error says that the stream has ended already.
            let _ = this.stream.finish();
            Box::pin(this.stream.stopped())
        });
        // It ends with an error when the connection does, at the latest once the peer has been silent for the idle limit.
        std::task::ready!(acknowledged.as_mut().poll(cx)).ok();
        this.connection.close(VarInt::from_u32(0), b"closed");
        Poll::Ready(Ok(()))
    }
}

/// Frames over a connection's one stream. The connection ends when either end closes or drops this.
pub(super) fn framed(
    connection: quinn::Connection,
    stream: SendStream,
    receive: RecvStream,
    peer: Option<DeviceId>,
    label: &'static str,
) -> FramedConnection {
    let sending = Sending {
        stream,
        connection,
        acknowledged: None,
    };
    FramedConnection::from_split(receive, sending, peer, label)
}

/// The device the far end proved it is.
fn proven_peer(connection: &quinn::Connection) -> Result<DeviceId, CoreError> {
    let certificates = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| CoreError::Crypto("the peer presented no certificate".to_owned()))?;
    let certificate = certificates
        .first()
        .ok_or_else(|| CoreError::Crypto("the peer presented no certificate".to_owned()))?;
    derive_peer_device_id(certificate.as_ref())
}

/// Carries frames over QUIC. Both ends always prove their device, and the key exchange is the one of [`TlsTransport`], so a peer without it is refused.
#[derive(Clone, Debug)]
pub struct QuicTransport {
    tls: TlsTransport,
    expected_peer: Option<DeviceId>,
}

impl QuicTransport {
    /// A transport that proves to every peer that it is `identity`.
    #[must_use]
    pub fn new(identity: TlsIdentity) -> Self {
        Self::over(TlsTransport::new(identity))
    }

    fn over(tls: TlsTransport) -> Self {
        QuicTransport {
            tls: tls.over_quic(),
            expected_peer: None,
        }
    }

    /// Dials only `peer`: a connection to any other device fails.
    #[must_use]
    pub fn with_expected_peer(mut self, peer: Option<DeviceId>) -> Self {
        self.expected_peer = peer;
        self
    }

    async fn dial(&self, address: SocketAddr) -> Result<FramedConnection, CoreError> {
        let config = dialling(&self.tls, self.expected_peer, ALPN, one_stream()?)?;
        let from = if address.is_ipv6() {
            SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
        } else {
            SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
        };
        let connection = Endpoint::client(from)
            .map_err(|e| transport_error("the UDP socket could not be bound", e))?
            .connect_with(config, address, SERVER_NAME)
            .map_err(|e| transport_error("QUIC could not connect", e))?
            .await
            .map_err(|e| transport_error("the QUIC handshake failed", e))?;
        let peer = proven_peer(&connection)?;
        let (mut send, receive) = connection
            .open_bi()
            .await
            .map_err(|e| transport_error("the connection closed", e))?;
        send.write_all(&[OPENING])
            .await
            .map_err(|e| transport_error("the connection closed", e))?;
        Ok(framed(connection, send, receive, Some(peer), "quic"))
    }
}

/// Completes an incoming connection.
async fn accept(incoming: quinn::Incoming) -> Result<FramedConnection, CoreError> {
    let connection = incoming
        .await
        .map_err(|e| transport_error("the QUIC handshake failed", e))?;
    let peer = proven_peer(&connection)?;
    let (send, mut receive) = connection
        .accept_bi()
        .await
        .map_err(|e| transport_error("the connection closed", e))?;
    let opening = receive
        .read_u8()
        .await
        .map_err(|e| transport_error("the connection closed", e))?;
    if opening != OPENING {
        return Err(CoreError::Transport(format!(
            "the stream opened with {opening}, not {OPENING}"
        )));
    }
    let from = connection.remote_address().ip();
    Ok(framed(connection, send, receive, Some(peer), "quic").accepted_from(from))
}

async fn within<T>(what: impl Future<Output = Result<T, CoreError>>) -> Result<T, CoreError> {
    timeout(HANDSHAKE_WINDOW, what)
        .await
        .map_err(|_| CoreError::Transport("the QUIC handshake took too long".to_owned()))?
}

#[async_trait::async_trait]
impl Transport for QuicTransport {
    /// Connects to `address`, a host and port with or without `quic://` before it.
    async fn connect(&self, address: &str) -> Result<Box<dyn Connection>, CoreError> {
        let connection = within(self.dial(parse_host_port(address, "quic://")?)).await?;
        Ok(Box::new(connection.dialled(address)))
    }

    async fn listen(
        &self,
        address: &str,
        on_connection: OnConnection,
    ) -> Result<Box<dyn ListenGuard>, CoreError> {
        let address = parse_host_port(address, "quic://")?;
        let config = accepting(&self.tls, true, ALPN, one_stream()?)?;
        let endpoint = Endpoint::server(config, address)
            .map_err(|e| transport_error(&format!("bind {address} failed"), e))?;
        let local = endpoint
            .local_addr()
            .map_err(|e| transport_error("the UDP socket has no address", e))?;
        let status = ListenerStatus::default();
        let listening = endpoint.clone();
        let abort = status.spawn(async move {
            while let Some(incoming) = listening.accept().await {
                let on_connection = Arc::clone(&on_connection);
                tokio::spawn(async move {
                    if let Ok(connection) = within(accept(incoming)).await {
                        on_connection(Box::new(connection));
                    }
                });
            }
            CoreError::Transport("quic listener stopped: its endpoint closed".to_owned())
        });
        Ok(Box::new(QuicListenGuard {
            local,
            endpoint,
            abort,
            status,
        }))
    }
}

/// Keeps a QUIC listener open. Connections it accepted stay open after it is dropped.
pub struct QuicListenGuard {
    local: SocketAddr,
    endpoint: Endpoint,
    abort: AbortHandle,
    status: ListenerStatus,
}

impl ListenGuard for QuicListenGuard {
    fn stopped(&self) -> Stopped {
        self.status.stopped()
    }

    fn address(&self) -> String {
        self.local.to_string()
    }
}

impl Drop for QuicListenGuard {
    fn drop(&mut self) {
        // The endpoint lives on while a connection does, and would keep the first packets of whoever dials it for nobody.
        self.endpoint.set_server_config(None);
        self.abort.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;
    use tokio_stream::StreamExt;
    use wire_mesh_kernel::ports::SourceTag;
    use wire_mesh_kernel::wire::transport::{PingFrame, PongFrame, SyncPunchFrame};
    use wire_mesh_kernel::wire::Frame;

    const ANYWHERE: &str = "127.0.0.1:0";
    const SOON: Duration = Duration::from_secs(5);

    fn quic() -> QuicTransport {
        QuicTransport::new(TlsIdentity::generate_p256())
    }

    fn device(of: &QuicTransport) -> DeviceId {
        of.tls.device_id().expect("a device id")
    }

    struct Listening {
        guard: Box<dyn ListenGuard>,
        accepted: mpsc::UnboundedReceiver<Box<dyn Connection>>,
    }

    async fn listen(transport: &QuicTransport) -> Listening {
        let (tell, accepted) = mpsc::unbounded_channel();
        let on_connection = Arc::new(move |connection| {
            let _ = tell.send(connection);
        });
        let guard = transport.listen(ANYWHERE, on_connection).await;
        Listening {
            guard: guard.expect("listen"),
            accepted,
        }
    }

    impl Listening {
        /// The next connection let in, if one comes soon.
        async fn next(&mut self) -> Option<Box<dyn Connection>> {
            timeout(SOON, self.accepted.recv()).await.ok().flatten()
        }
    }

    fn numbered(nonce: u64) -> Frame {
        Frame::SyncPunch(SyncPunchFrame {
            nonce,
            deadline_unix_ms: 0,
        })
    }

    #[tokio::test]
    async fn each_end_knows_the_device_at_the_other_and_either_may_speak_first() {
        let (client, server) = (quic(), quic());
        for server_first in [true, false] {
            let mut listening = listen(&server).await;
            let address = format!("quic://{}", listening.guard.address());
            let mut dialled = client.connect(&address).await.expect("connect");
            let mut accepted = listening.next().await.expect("accept");

            assert_eq!(dialled.peer_device_id(), Some(device(&server)));
            assert_eq!(accepted.peer_device_id(), Some(device(&client)));
            assert_eq!(dialled.dialled_address(), Some(address.as_str()));
            assert_eq!(dialled.source(), None);
            let loopback = SourceTag::of(Ipv4Addr::LOCALHOST.into());
            assert_eq!(accepted.source(), Some(loopback));

            let (first, second) = if server_first {
                (&mut accepted, &mut dialled)
            } else {
                (&mut dialled, &mut accepted)
            };
            first.send(Frame::Ping(PingFrame)).await.expect("send");
            let mut heard = second.receive().expect("frames");
            assert_eq!(heard.next().await, Some(Frame::Ping(PingFrame)));
            second.send(Frame::Pong(PongFrame)).await.expect("send");
            let mut heard = first.receive().expect("frames");
            assert_eq!(heard.next().await, Some(Frame::Pong(PongFrame)));
        }
    }

    #[tokio::test]
    async fn what_was_sent_before_closing_arrives() {
        const FRAMES: u64 = 2_000;
        let mut listening = listen(&quic()).await;
        let mut dialled = quic()
            .connect(&listening.guard.address())
            .await
            .expect("connect");
        let mut accepted = listening.next().await.expect("accept");
        let mut heard = accepted.receive().expect("frames");
        let reading = tokio::spawn(async move {
            let mut frames = Vec::new();
            while let Some(frame) = heard.next().await {
                frames.push(frame);
            }
            frames
        });
        for nonce in 0..FRAMES {
            dialled.send(numbered(nonce)).await.expect("send");
        }
        dialled.close().await.expect("close");
        // The far end is told that it ended, and only after the last frame.
        let frames = timeout(SOON, reading).await.expect("an end").expect("read");
        assert!(frames.into_iter().eq((0..FRAMES).map(numbered)));
        assert!(dialled.send(numbered(0)).await.is_err());
    }

    #[tokio::test]
    async fn a_peer_that_is_not_the_expected_one_is_refused() {
        let server = quic();
        let mut listening = listen(&server).await;
        let address = listening.guard.address();
        let expecting = |peer| quic().with_expected_peer(Some(peer));
        let right = expecting(device(&server));
        assert!(right.connect(&address).await.is_ok());
        assert!(listening.next().await.is_some());
        let wrong = expecting(device(&quic()));
        assert!(wrong.connect(&address).await.is_err());
    }

    #[tokio::test]
    async fn a_peer_that_proves_no_device_is_not_let_in() {
        let mut listening = listen(&quic()).await;
        let address = listening.guard.address().parse().expect("an address");
        let mut config = quic().tls.anonymous_client_config();
        config.alpn_protocols = vec![ALPN.to_vec()];
        let config = QuicClientConfig::try_from(config).expect("a QUIC configuration");
        let connecting = Endpoint::client(ANYWHERE.parse().expect("an address"))
            .expect("bind")
            .connect_with(
                quinn::ClientConfig::new(Arc::new(config)),
                address,
                SERVER_NAME,
            )
            .expect("dial");
        // The dialling end is done with the handshake before the other has refused it.
        if let Ok(connection) = connecting.await {
            let reason = timeout(SOON, connection.closed()).await.expect("refused");
            assert!(reason.to_string().contains("certificate"), "{reason}");
        }
        assert!(listening.accepted.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_peer_with_only_classical_key_exchange_is_refused_at_either_end() {
        let classical = || QuicTransport::over(TlsTransport::classical());
        for (client, server, meet) in [
            // They do reach each other, so a refusal below is for the key exchange.
            (classical(), classical(), true),
            (quic(), quic(), true),
            (classical(), quic(), false),
            (quic(), classical(), false),
        ] {
            let mut listening = listen(&server).await;
            let dialled = client.connect(&listening.guard.address()).await;
            assert_eq!(dialled.is_ok(), meet, "{:?}", dialled.err());
            if meet {
                assert!(listening.next().await.is_some());
            } else {
                assert!(listening.accepted.try_recv().is_err());
            }
        }
    }

    #[tokio::test]
    async fn a_dropped_listener_lets_nobody_in_and_keeps_who_it_let_in() {
        let mut listening = listen(&quic()).await;
        let address = listening.guard.address();
        let dialled = quic().connect(&address).await.expect("connect");
        let mut accepted = listening.next().await.expect("accept");
        let mut stopped = listening.guard.stopped();
        let running = Duration::from_millis(50);
        assert!(timeout(running, &mut stopped).await.is_err());

        drop(listening.guard);
        timeout(SOON, stopped).await.expect("told");
        assert!(quic().connect(&address).await.is_err());
        dialled.send(numbered(1)).await.expect("send");
        let mut heard = accepted.receive().expect("frames");
        assert_eq!(heard.next().await, Some(numbered(1)));
    }
}
