//! RFC 6455 WebSocket transport adapter (wire-mesh#388, wire-mesh#435):
//! carries one canonical CBOR `Frame` per binary WebSocket message, matching
//! the TypeScript `wire-mesh` node and the hosted hub (`ws://` and `wss://`).

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_core::Stream;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::timeout;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::{decode_frame, encode_frame, Frame};

use crate::adapters::framing::{CLOSE_LIMIT, MAX_FRAME_BYTES};
use crate::adapters::listener::{accept_until_fatal, ListenerStatus};
use crate::adapters::tcp_transport::parse_host_port;
use wire_mesh_kernel::ports::{
    Connection, CoreError, ListenGuard, OnConnection, SourceTag, Transport,
};

use crate::adapters::tls_transport::{
    peer_provider, PinningServerVerifier, TlsIdentity, PEER_VERSIONS,
};

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

const CLOSE_NORMAL: u16 = 1000;
const CLOSE_PROTOCOL_ERROR: u16 = 1002;
const CLOSE_MESSAGE_TOO_BIG: u16 = 1009;

/// Transport adapter carrying one CBOR `Frame` per binary WebSocket message.
///
/// `wss://` is TLS 1.3 with the `X25519MLKEM768` key exchange and no other, for a dial and a listener alike. Such a connection names the device at its far end only on a dial that [`Self::with_expected_server_peer`] pinned: the certificate of any other server says which host it is, or nothing, and a listener asks its clients for none.
#[derive(Clone, Default)]
pub struct WsTransport {
    tls_identity: Option<TlsIdentity>,
    expected_server_peer: Option<DeviceId>,
    danger_accept_invalid_certs: bool,
    /// Header lines a dial adds to its request, each with its line end.
    request_headers: String,
}

impl WsTransport {
    /// Creates a `ws://` and WebPKI-verified `wss://` WebSocket transport.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Configures a TLS certificate/key for serving `wss://` listeners.
    #[must_use]
    pub fn with_tls_identity(mut self, identity: TlsIdentity) -> Self {
        self.tls_identity = Some(identity);
        self
    }

    /// Pins outbound `wss://` connections to an expected server `DeviceId` verified from its certificate's SPKI instead of WebPKI roots.
    #[must_use]
    pub fn with_expected_server_peer(mut self, peer: Option<DeviceId>) -> Self {
        self.expected_server_peer = peer;
        self
    }

    /// Adds a header to the request that opens each outbound connection, for a proxy in front of the server that asks for one.
    ///
    /// # Errors
    ///
    /// When `name` is not a header name or `value` holds a character a header value may not. The error does not repeat `value`, which may be a secret.
    pub fn with_request_header(mut self, name: &str, value: &str) -> Result<Self, CoreError> {
        let is_name = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !is_name || !value.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return Err(CoreError::Transport(format!(
                "{name:?} or its value cannot be sent as a header"
            )));
        }
        self.request_headers
            .push_str(&format!("{name}: {value}\r\n"));
        Ok(self)
    }

    /// Controls whether unpinned outbound `wss://` connections accept a certificate from no authority, as long as the server proves its key and a device may have that key (default `false`; explicit opt-in for testing only).
    #[must_use]
    pub fn danger_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.danger_accept_invalid_certs = accept;
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedWsUrl {
    is_tls: bool,
    host_port: String,
    host_header: String,
    path: String,
}

fn parse_ws_url(address: &str) -> Result<ParsedWsUrl, CoreError> {
    let (is_tls, rest) = if let Some(r) = address.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = address.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = address.strip_prefix("ws://") {
        (false, r)
    } else if let Some(r) = address.strip_prefix("http://") {
        (false, r)
    } else {
        (false, address)
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest[idx..].starts_with('?') => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() {
        return Err(CoreError::Transport(format!(
            "missing host in ws URL {address:?}"
        )));
    }
    let has_port = if authority.starts_with('[') {
        authority.contains("]:")
    } else {
        authority.contains(':')
    };
    let host_port = if has_port {
        authority.to_owned()
    } else if is_tls {
        format!("{authority}:443")
    } else {
        format!("{authority}:80")
    };
    Ok(ParsedWsUrl {
        is_tls,
        host_header: authority.to_owned(),
        host_port,
        path,
    })
}

#[async_trait::async_trait]
impl Transport for WsTransport {
    async fn connect(&self, address: &str) -> Result<Box<dyn Connection>, CoreError> {
        let parsed = parse_ws_url(address)?;
        let tcp = TcpStream::connect(&parsed.host_port).await.map_err(|e| {
            CoreError::Transport(format!("ws connect to {} failed: {e}", parsed.host_port))
        })?;

        if parsed.is_tls {
            let tls_stream = connect_tls_for_ws(
                tcp,
                &parsed.host_header,
                self.expected_server_peer,
                self.danger_accept_invalid_certs,
            )
            .await?;
            let (mut reader, mut writer) = tokio::io::split(tls_stream);
            client_handshake(
                &mut reader,
                &mut writer,
                &parsed.host_header,
                &parsed.path,
                &self.request_headers,
            )
            .await?;
            return Ok(Box::new(
                WsConnection::from_split(reader, writer, true, self.expected_server_peer)
                    .dialled(address),
            ));
        }

        let (mut reader, mut writer) = tcp.into_split();
        client_handshake(
            &mut reader,
            &mut writer,
            &parsed.host_header,
            &parsed.path,
            &self.request_headers,
        )
        .await?;
        Ok(Box::new(
            WsConnection::from_split(reader, writer, true, None).dialled(address),
        ))
    }

    async fn listen(
        &self,
        address: &str,
        on_connection: OnConnection,
    ) -> Result<Box<dyn ListenGuard>, CoreError> {
        let trimmed = address
            .trim_start_matches("wss://")
            .trim_start_matches("ws://");
        let addr = parse_host_port(trimmed, "")?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| CoreError::Transport(format!("ws bind {addr} failed: {e}")))?;
        let local = listener
            .local_addr()
            .map_err(|e| CoreError::Transport(format!("local_addr failed: {e}")))?;

        let tls_acceptor = match &self.tls_identity {
            Some(id) => Some(build_ws_tls_acceptor(id)?),
            None => None,
        };

        let status = ListenerStatus::default();
        let task = status.spawn(async move {
            accept_until_fatal(
                "ws",
                || listener.accept(),
                move |(stream, peer)| {
                    let on_connection = Arc::clone(&on_connection);
                    let tls_acceptor = tls_acceptor.clone();
                    tokio::spawn(async move {
                        if let Some(acceptor) = tls_acceptor {
                            let Ok(tls_stream) = acceptor.accept(stream).await else {
                                return;
                            };
                            let (mut reader, mut writer) = tokio::io::split(tls_stream);
                            if server_handshake(&mut reader, &mut writer).await.is_err() {
                                return;
                            }
                            on_connection(Box::new(
                                WsConnection::from_split(reader, writer, false, None)
                                    .accepted_from(peer.ip()),
                            ));
                            return;
                        }
                        let (mut reader, mut writer) = stream.into_split();
                        if server_handshake(&mut reader, &mut writer).await.is_err() {
                            return;
                        }
                        on_connection(Box::new(
                            WsConnection::from_split(reader, writer, false, None)
                                .accepted_from(peer.ip()),
                        ));
                    });
                },
            )
            .await
        });

        Ok(Box::new(WsListenGuard {
            local,
            abort: task,
            status,
        }))
    }
}

pub struct WsListenGuard {
    local: SocketAddr,
    abort: AbortHandle,
    status: ListenerStatus,
}

impl ListenGuard for WsListenGuard {
    fn stopped(&self) -> wire_mesh_kernel::ports::Stopped {
        self.status.stopped()
    }

    fn address(&self) -> String {
        self.local.to_string()
    }
}

impl Drop for WsListenGuard {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

/// Runs TLS over `tcp` as the client. With `expected_peer` it completes only when the server is that device.
async fn connect_tls_for_ws(
    tcp: TcpStream,
    host_header: &str,
    expected_peer: Option<DeviceId>,
    danger_accept_invalid_certs: bool,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, CoreError> {
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::TlsConnector;

    let provider = peer_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(PEER_VERSIONS)
        .map_err(|e| CoreError::Crypto(format!("wss tls config failed: {e}")))?;
    let config = if expected_peer.is_some() || danger_accept_invalid_certs {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinningServerVerifier {
                expected_peer,
                provider,
            }))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    let host_only = if let Some(rest) = host_header.strip_prefix('[') {
        rest.split(']').next().unwrap_or(host_header)
    } else {
        host_header.split(':').next().unwrap_or(host_header)
    };
    let server_name = if expected_peer.is_some() || danger_accept_invalid_certs {
        ServerName::try_from(host_only.to_owned())
            .or_else(|_| ServerName::try_from("wire-mesh.invalid"))
    } else {
        ServerName::try_from(host_only.to_owned())
    }
    .map_err(|e| CoreError::Transport(format!("invalid server name: {e}")))?;
    TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(|e| CoreError::Transport(format!("wss TLS handshake failed: {e}")))
}

fn build_ws_tls_acceptor(identity: &TlsIdentity) -> Result<tokio_rustls::TlsAcceptor, CoreError> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::ServerConfig;

    let mut config = ServerConfig::builder_with_provider(peer_provider())
        .with_protocol_versions(PEER_VERSIONS)
        .map_err(|e| CoreError::Crypto(format!("wss server config failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(identity.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_pkcs8_der.clone())),
        )
        .map_err(|e| CoreError::Crypto(format!("invalid wss TLS identity: {e}")))?;
    // No connection rests on the keys of the one before it, as on the other transports.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

async fn read_http_headers<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String, CoreError> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < MAX_HTTP_HEADER_BYTES {
        let n = reader
            .read(&mut byte)
            .await
            .map_err(|e| CoreError::Transport(format!("ws HTTP handshake read failed: {e}")))?;
        if n == 0 {
            return Err(CoreError::Transport(
                "peer closed connection during ws handshake".to_owned(),
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return String::from_utf8(buf).map_err(|_| {
                CoreError::Transport("ws HTTP handshake is not valid UTF-8".to_owned())
            });
        }
    }
    Err(CoreError::Transport("ws HTTP headers too large".to_owned()))
}

async fn client_handshake<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    host_header: &str,
    path: &str,
    request_headers: &str,
) -> Result<(), CoreError> {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let ws_key = encode_base64(&nonce);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n{request_headers}\r\n"
    );
    writer
        .write_all(req.as_bytes())
        .await
        .map_err(|e| CoreError::Transport(format!("ws handshake write failed: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| CoreError::Transport(format!("ws handshake flush failed: {e}")))?;

    let resp = read_http_headers(reader).await?;
    let mut lines = resp.lines();
    let status = lines.next().unwrap_or("");
    if !status.starts_with("HTTP/1.1 101") {
        return Err(CoreError::Transport(format!(
            "ws handshake expected HTTP 101, got {status:?}"
        )));
    }
    let expected_accept = compute_ws_accept(&ws_key);
    let mut matched_accept = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("sec-websocket-accept")
                && val.trim() == expected_accept
            {
                matched_accept = true;
            }
        }
    }
    if !matched_accept {
        return Err(CoreError::Transport(
            "ws handshake missing or invalid Sec-WebSocket-Accept".to_owned(),
        ));
    }
    Ok(())
}

async fn server_handshake<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
) -> Result<(), CoreError> {
    let req = read_http_headers(reader).await?;
    let mut lines = req.lines();
    let request_line = lines.next().unwrap_or("");
    if !request_line.starts_with("GET ") {
        return Err(CoreError::Transport(
            "expected GET upgrade request".to_owned(),
        ));
    }
    let mut ws_key: Option<String> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(val.trim().to_owned());
            }
        }
    }
    let Some(key) = ws_key else {
        let _ = writer
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Err(CoreError::Transport(
            "missing Sec-WebSocket-Key header".to_owned(),
        ));
    };
    let accept = compute_ws_accept(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    writer
        .write_all(resp.as_bytes())
        .await
        .map_err(|e| CoreError::Transport(format!("ws server handshake write failed: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| CoreError::Transport(format!("ws server handshake flush failed: {e}")))?;
    Ok(())
}

struct OutboundWsFrame {
    opcode: u8,
    payload: Vec<u8>,
}

/// What moves a connection's bytes.
struct Tasks {
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
    /// Has the reader deliver nothing more, and only read on until the peer has ended its side.
    closing: oneshot::Sender<()>,
}

struct WsConnection {
    inbound: Option<mpsc::Receiver<Frame>>,
    outbound: Option<mpsc::Sender<OutboundWsFrame>>,
    closed: Arc<AtomicBool>,
    /// `None` once the connection is closed.
    tasks: Option<Tasks>,
    peer_device_id: Option<DeviceId>,
    dialled_address: Option<String>,
    source: Option<SourceTag>,
}

impl WsConnection {
    /// Says that this connection was made to `address`.
    fn dialled(mut self, address: &str) -> Self {
        self.dialled_address = Some(address.to_owned());
        self
    }

    /// Says that this connection was accepted from `address`.
    fn accepted_from(mut self, address: IpAddr) -> Self {
        self.source = Some(SourceTag::of(address));
        self
    }

    fn from_split<R, W>(
        mut reader: R,
        mut writer: W,
        is_client: bool,
        peer_device_id: Option<DeviceId>,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (inbound_tx, inbound_rx) = mpsc::channel::<Frame>(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<OutboundWsFrame>(64);
        let (control_tx, mut control_rx) = mpsc::channel::<OutboundWsFrame>(16);
        let closed = Arc::new(AtomicBool::new(false));

        let writer_task = tokio::spawn(async move {
            loop {
                let item = tokio::select! {
                    ctrl = control_rx.recv() => match ctrl {
                        Some(frame) => Some(frame),
                        None => outbound_rx.recv().await,
                    },
                    data = outbound_rx.recv() => data,
                };
                let Some(ws_frame) = item else {
                    break;
                };
                let encoded = encode_ws_frame(ws_frame.opcode, &ws_frame.payload, is_client);
                if writer.write_all(&encoded).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
                if ws_frame.opcode == OP_CLOSE {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });

        let (closing_tx, mut closing_rx) = oneshot::channel::<()>();
        let reader_task = tokio::spawn(async move {
            // Whether it ended because nobody takes the frames any more.
            let deliver = async {
                let mut fragmented: Option<Vec<u8>> = None;
                loop {
                    let Ok((fin, opcode, payload)) = read_ws_frame(&mut reader, is_client).await
                    else {
                        break false;
                    };
                    match opcode {
                        OP_CLOSE => {
                            let code_bytes = if payload.len() >= 2 {
                                payload[..2].to_vec()
                            } else {
                                CLOSE_NORMAL.to_be_bytes().to_vec()
                            };
                            let _ = control_tx
                                .send(OutboundWsFrame {
                                    opcode: OP_CLOSE,
                                    payload: code_bytes,
                                })
                                .await;
                            break false;
                        }
                        OP_PING => {
                            let _ = control_tx
                                .send(OutboundWsFrame {
                                    opcode: OP_PONG,
                                    payload,
                                })
                                .await;
                        }
                        OP_PONG => {}
                        OP_TEXT => {
                            let _ = control_tx
                                .send(OutboundWsFrame {
                                    opcode: OP_CLOSE,
                                    payload: CLOSE_PROTOCOL_ERROR.to_be_bytes().to_vec(),
                                })
                                .await;
                            break false;
                        }
                        OP_BINARY => {
                            if fragmented.is_some() {
                                let _ = control_tx
                                    .send(OutboundWsFrame {
                                        opcode: OP_CLOSE,
                                        payload: CLOSE_PROTOCOL_ERROR.to_be_bytes().to_vec(),
                                    })
                                    .await;
                                break false;
                            }
                            if fin {
                                if let Ok(frame) = decode_frame(&payload) {
                                    if inbound_tx.send(frame).await.is_err() {
                                        break true;
                                    }
                                }
                            } else {
                                fragmented = Some(payload);
                            }
                        }
                        OP_CONT => {
                            let Some(acc) = fragmented.as_mut() else {
                                let _ = control_tx
                                    .send(OutboundWsFrame {
                                        opcode: OP_CLOSE,
                                        payload: CLOSE_PROTOCOL_ERROR.to_be_bytes().to_vec(),
                                    })
                                    .await;
                                break false;
                            };
                            if acc.len().saturating_add(payload.len()) > MAX_FRAME_BYTES {
                                let _ = control_tx
                                    .send(OutboundWsFrame {
                                        opcode: OP_CLOSE,
                                        payload: CLOSE_MESSAGE_TOO_BIG.to_be_bytes().to_vec(),
                                    })
                                    .await;
                                break false;
                            }
                            acc.extend_from_slice(&payload);
                            if fin {
                                let full = fragmented.take().unwrap_or_default();
                                if let Ok(frame) = decode_frame(&full) {
                                    if inbound_tx.send(frame).await.is_err() {
                                        break true;
                                    }
                                }
                            }
                        }
                        _ => {
                            let _ = control_tx
                                .send(OutboundWsFrame {
                                    opcode: OP_CLOSE,
                                    payload: CLOSE_PROTOCOL_ERROR.to_be_bytes().to_vec(),
                                })
                                .await;
                            break false;
                        }
                    }
                }
            };
            let drains = {
                let mut deliver = std::pin::pin!(deliver);
                tokio::select! {
                    biased;
                    closed = &mut closing_rx => match closed {
                        Ok(()) => true,
                        Err(_) => {
                            deliver.await;
                            false
                        }
                    },
                    unheard = &mut deliver => unheard && closing_rx.await.is_ok(),
                }
            };
            if !drains {
                return;
            }
            drop(inbound_tx);
            // The system resets a connection that is dropped with input unread, and what it has not sent yet is lost, the close frame too.
            let mut unread = [0; 4096];
            let _ = timeout(CLOSE_LIMIT, async {
                while matches!(reader.read(&mut unread).await, Ok(read) if read > 0) {}
            })
            .await;
        });

        WsConnection {
            inbound: Some(inbound_rx),
            outbound: Some(outbound_tx),
            closed,
            tasks: Some(Tasks {
                reader: reader_task,
                writer: writer_task,
                closing: closing_tx,
            }),
            peer_device_id,
            dialled_address: None,
            source: None,
        }
    }
}

#[async_trait::async_trait]
impl Connection for WsConnection {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(CoreError::Transport("connection is closed".to_owned()));
        }
        let outbound = self
            .outbound
            .as_ref()
            .ok_or_else(|| CoreError::Transport("connection is closed".to_owned()))?;
        let bytes = encode_frame(&frame);
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(CoreError::Transport(format!(
                "encoded frame is {} bytes, above the {}-byte send cap",
                bytes.len(),
                MAX_FRAME_BYTES
            )));
        }
        outbound
            .send(OutboundWsFrame {
                opcode: OP_BINARY,
                payload: bytes,
            })
            .await
            .map_err(|_| CoreError::Transport("ws connection writer is gone".to_owned()))
    }

    fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
        match self.inbound.take() {
            Some(rx) => Ok(Box::pin(OwnedRecvStream { rx })),
            None => Err(CoreError::Transport(
                "the inbound frame stream was already taken by an earlier receive()".to_owned(),
            )),
        }
    }

    async fn close(&mut self) -> Result<(), CoreError> {
        if self.closed.swap(true, Ordering::Relaxed) {
            return Ok(());
        }
        let Some(tasks) = self.tasks.take() else {
            return Ok(());
        };
        let outbound = self.outbound.take();
        let _ = tasks.closing.send(());
        // The caller may end the runtime next, and the task with it.
        let _ = timeout(CLOSE_LIMIT, async move {
            if let Some(outbound) = outbound {
                let _ = outbound
                    .send(OutboundWsFrame {
                        opcode: OP_CLOSE,
                        payload: CLOSE_NORMAL.to_be_bytes().to_vec(),
                    })
                    .await;
            }
            let _ = tasks.writer.await;
            let _ = tasks.reader.await;
        })
        .await;
        Ok(())
    }

    fn peer_device_id(&self) -> Option<DeviceId> {
        self.peer_device_id
    }

    fn dialled_address(&self) -> Option<&str> {
        self.dialled_address.as_deref()
    }

    fn source(&self) -> Option<SourceTag> {
        self.source
    }
}

struct OwnedRecvStream {
    rx: mpsc::Receiver<Frame>,
}

impl Stream for OwnedRecvStream {
    type Item = Frame;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Frame>> {
        let this = self.get_mut();
        let mut fut = std::pin::pin!(this.rx.recv());
        fut.as_mut().poll(cx)
    }
}

fn encode_ws_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if mask { 0x80 } else { 0x00 };
    if payload.len() < 126 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask {
        let mut key = [0u8; 4];
        OsRng.fill_bytes(&mut key);
        out.extend_from_slice(&key);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ key[i % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

async fn read_ws_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    expect_server_side_unmasked: bool,
) -> Result<(bool, u8, Vec<u8>), CoreError> {
    let mut hdr = [0u8; 2];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| CoreError::Transport(format!("ws frame read failed: {e}")))?;
    let fin = (hdr[0] & 0x80) != 0;
    let rsv = hdr[0] & 0x70;
    if rsv != 0 {
        return Err(CoreError::Transport(
            "ws frame carried unsupported RSV bits".to_owned(),
        ));
    }
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    // RFC 6455 §5.1: client->server frames MUST be masked; server->client MUST NOT be masked.
    if expect_server_side_unmasked && masked {
        return Err(CoreError::Transport(
            "server sent masked ws frame".to_owned(),
        ));
    }
    if !expect_server_side_unmasked && !masked {
        return Err(CoreError::Transport(
            "client sent unmasked ws frame".to_owned(),
        ));
    }
    let len_code = hdr[1] & 0x7f;
    let len: usize = if len_code < 126 {
        usize::from(len_code)
    } else if len_code == 126 {
        let mut ext = [0u8; 2];
        reader
            .read_exact(&mut ext)
            .await
            .map_err(|e| CoreError::Transport(format!("ws ext16 read failed: {e}")))?;
        usize::from(u16::from_be_bytes(ext))
    } else {
        let mut ext = [0u8; 8];
        reader
            .read_exact(&mut ext)
            .await
            .map_err(|e| CoreError::Transport(format!("ws ext64 read failed: {e}")))?;
        let raw = u64::from_be_bytes(ext);
        usize::try_from(raw)
            .map_err(|_| CoreError::Transport("ws frame length overflow".to_owned()))?
    };
    if len > MAX_FRAME_BYTES {
        return Err(CoreError::Transport("ws frame exceeds size cap".to_owned()));
    }
    let mask_key = if masked {
        let mut k = [0u8; 4];
        reader
            .read_exact(&mut k)
            .await
            .map_err(|e| CoreError::Transport(format!("ws mask read failed: {e}")))?;
        Some(k)
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|e| CoreError::Transport(format!("ws payload read failed: {e}")))?;
    if let Some(k) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= k[i % 4];
        }
    }
    Ok((fin, opcode, payload))
}

fn compute_ws_accept(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.as_bytes());
    input.extend_from_slice(WS_GUID);
    let digest = sha1_digest(&input);
    encode_base64(&digest)
}

/// Minimal RFC 3174 SHA-1 used exclusively for RFC 6455's `Sec-WebSocket-Accept`
/// handshake header (never for cryptographic security).
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for chunk in blocks {
        let mut w = [0u32; 80];
        for (i, word) in w[..16].iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdcu32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[usize::from(b0 >> 2)] as char);
        out.push(TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        out.push(if chunk.len() > 1 {
            TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[usize::from(b2 & 0x3f)] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::tls_transport::{
        client_presenting, small_order_server, ClientAuth, TlsTransport,
    };
    use crate::domain::{HandlerRegistry, Session, SessionEvent};
    use rustls::pki_types::ServerName;
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use tokio_stream::StreamExt;
    use wire_mesh_kernel::wire::transport::{PingFrame, PongFrame};

    #[test]
    fn parse_ws_url_handles_schemes_default_ports_and_paths() {
        assert_eq!(
            parse_ws_url("https://mesh.exadev.io").expect("https"),
            ParsedWsUrl {
                is_tls: true,
                host_port: "mesh.exadev.io:443".to_owned(),
                host_header: "mesh.exadev.io".to_owned(),
                path: "/".to_owned(),
            }
        );
        assert_eq!(
            parse_ws_url("http://mesh.exadev.io/").expect("http"),
            ParsedWsUrl {
                is_tls: false,
                host_port: "mesh.exadev.io:80".to_owned(),
                host_header: "mesh.exadev.io".to_owned(),
                path: "/".to_owned(),
            }
        );
        assert_eq!(
            parse_ws_url("wss://mesh.exadev.io/").expect("wss slash"),
            ParsedWsUrl {
                is_tls: true,
                host_port: "mesh.exadev.io:443".to_owned(),
                host_header: "mesh.exadev.io".to_owned(),
                path: "/".to_owned(),
            }
        );
        assert_eq!(
            parse_ws_url("wss://mesh.exadev.io").expect("wss no slash"),
            parse_ws_url("wss://mesh.exadev.io/").expect("wss slash")
        );
        assert_eq!(
            parse_ws_url("ws://127.0.0.1:8787/relay").expect("ws explicit port"),
            ParsedWsUrl {
                is_tls: false,
                host_port: "127.0.0.1:8787".to_owned(),
                host_header: "127.0.0.1:8787".to_owned(),
                path: "/relay".to_owned(),
            }
        );
    }

    #[test]
    fn rfc6455_accept_matches_spec_example() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn a_dial_sends_the_headers_it_was_given_and_no_other() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = format!("ws://{}", listener.local_addr().expect("address"));
        let with_header = WsTransport::new()
            .with_request_header("X-Pass", "a b")
            .expect("a header");
        for (transport, expected) in [(with_header, 1), (WsTransport::new(), 0)] {
            let (dialled, request) = tokio::join!(transport.connect(&address), async {
                let (mut stream, _) = listener.accept().await.expect("accept");
                read_http_headers(&mut stream).await.expect("request")
            });
            assert!(dialled.is_err(), "nobody answered");
            assert_eq!(
                request
                    .lines()
                    .filter(|line| *line == "X-Pass: a b")
                    .count(),
                expected,
                "{request}"
            );
        }
    }

    #[test]
    fn a_header_that_would_change_the_request_is_refused_without_repeating_it() {
        for (name, value) in [
            ("X-Pass", "a\r\nHost: other"),
            ("X Pass", "hidden"),
            ("", "hidden"),
        ] {
            let Err(error) = WsTransport::new().with_request_header(name, value) else {
                panic!("{name:?} with {value:?} was taken");
            };
            assert!(!error.to_string().contains(value), "{error}");
        }
    }

    #[tokio::test]
    async fn ws_transport_round_trips_frames_and_sessions() {
        let transport = WsTransport::new();
        let (tx, mut rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard = transport
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = tx.send(conn);
                }),
            )
            .await
            .expect("listen");

        let client_conn = transport
            .connect(&format!("ws://{}", guard.address()))
            .await
            .expect("connect");
        let server_conn = rx.recv().await.expect("accepted");

        let (sa, mut ea) = Session::accept(
            client_conn,
            ["core/management".to_owned()],
            HandlerRegistry::new(),
        )
        .await
        .expect("sa");
        let (sb, mut eb) = Session::accept(
            server_conn,
            ["core/management".to_owned()],
            HandlerRegistry::new(),
        )
        .await
        .expect("sb");

        assert!(matches!(
            ea.recv().await,
            Some(SessionEvent::HandshakeNegotiated { .. })
        ));
        assert!(matches!(
            eb.recv().await,
            Some(SessionEvent::HandshakeNegotiated { .. })
        ));
        sa.close().await.expect("close a");
        sb.close().await.expect("close b");
    }

    #[tokio::test]
    async fn ws_transport_reassembles_fragmented_binary_messages() {
        let server_transport = WsTransport::new();
        let (tx, mut rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard = server_transport
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = tx.send(conn);
                }),
            )
            .await
            .expect("listen");

        let addr: SocketAddr = guard.address().parse().expect("addr");
        let stream = TcpStream::connect(addr).await.expect("tcp");
        let (mut reader, mut writer) = stream.into_split();
        client_handshake(&mut reader, &mut writer, &addr.to_string(), "/", "")
            .await
            .expect("handshake");

        let mut server_conn = rx.recv().await.expect("accepted");
        let mut server_frames = server_conn.receive().expect("receive");

        let raw_cbor = encode_frame(&Frame::Ping(PingFrame));
        let mid = raw_cbor.len() / 2;
        // Send fragmented binary message: first fragment FIN=0 OP_BINARY, second FIN=1 OP_CONT.
        let mut f1 = encode_ws_frame(OP_BINARY, &raw_cbor[..mid], true);
        f1[0] &= 0x7f; // clear FIN bit on first fragment
        let f2 = encode_ws_frame(OP_CONT, &raw_cbor[mid..], true);
        writer.write_all(&f1).await.expect("w1");
        writer.write_all(&f2).await.expect("w2");
        writer.flush().await.expect("flush");

        assert_eq!(server_frames.next().await, Some(Frame::Ping(PingFrame)));
    }

    #[tokio::test]
    async fn wss_transport_round_trips_frames_over_tls() {
        let server_id = TlsIdentity::generate_p256();
        let expected_server = server_id.device_id().expect("server id");
        let server = WsTransport::new().with_tls_identity(server_id);
        let client = WsTransport::new().with_expected_server_peer(Some(expected_server));

        let (tx, mut rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard = server
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = tx.send(conn);
                }),
            )
            .await
            .expect("listen");

        let client_conn = client
            .connect(&format!("wss://{}", guard.address()))
            .await
            .expect("connect");
        assert_eq!(client_conn.peer_device_id(), Some(expected_server));
        let mut server_conn = rx.recv().await.expect("accepted");
        let mut server_frames = server_conn.receive().expect("receive");

        client_conn
            .send(Frame::Ping(PingFrame))
            .await
            .expect("send");
        assert_eq!(server_frames.next().await, Some(Frame::Ping(PingFrame)));
    }

    #[tokio::test]
    async fn wss_transport_rejects_unpinned_self_signed_cert() {
        let server_id = TlsIdentity::generate_p256();
        let server = WsTransport::new().with_tls_identity(server_id);
        let client = WsTransport::new();

        let (tx, _rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard = server
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = tx.send(conn);
                }),
            )
            .await
            .expect("listen");

        let err = match client.connect(&format!("wss://{}", guard.address())).await {
            Ok(_) => panic!("expected self-signed cert to fail WebPKI verification"),
            Err(err) => err,
        };
        assert!(
            matches!(err, CoreError::Transport(_)),
            "unexpected error variant: {err:?}"
        );
    }

    #[tokio::test]
    async fn wss_transport_allows_self_signed_cert_with_danger_accept_invalid_certs() {
        let server = WsTransport::new().with_tls_identity(TlsIdentity::generate_p256());
        let client = WsTransport::new().danger_accept_invalid_certs(true);

        let (tx, mut rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard = server
            .listen(
                "127.0.0.1:0",
                Arc::new(move |conn| {
                    let _ = tx.send(conn);
                }),
            )
            .await
            .expect("listen");

        let client_conn = client
            .connect(&format!("wss://{}", guard.address()))
            .await
            .expect("connect");
        // Whoever answers chooses that certificate, so it says nothing about who that is.
        assert_eq!(client_conn.peer_device_id(), None);
        let mut server_conn = rx.recv().await.expect("accepted");
        let mut server_frames = server_conn.receive().expect("receive");

        client_conn
            .send(Frame::Ping(PingFrame))
            .await
            .expect("send");
        assert_eq!(server_frames.next().await, Some(Frame::Ping(PingFrame)));
    }

    /// Serves one `wss://` connection with `config`. Returns the address to dial and how the TLS handshake ended.
    async fn serve_once(config: rustls::ServerConfig) -> (String, JoinHandle<std::io::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = format!("wss://{}", listener.local_addr().expect("address"));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let serving = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("accept");
            let (mut reader, mut writer) = tokio::io::split(acceptor.accept(socket).await?);
            server_handshake(&mut reader, &mut writer)
                .await
                .expect("WebSocket handshake");
            Ok(())
        });
        (address, serving)
    }

    fn agreed_on_no_key_exchange(handshake: &std::io::Result<()>) -> bool {
        let Err(error) = handshake else { return false };
        let error = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<rustls::Error>());
        error
            == Some(&rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoKxGroupsInCommon,
            ))
    }

    #[tokio::test]
    async fn no_wss_dial_reaches_a_server_with_only_classical_key_exchange() {
        for (server, classical) in [
            (TlsTransport::new(TlsIdentity::generate_p256()), false),
            (TlsTransport::classical(), true),
        ] {
            let device = server.device_id().expect("device");
            let mut outcomes = Vec::new();
            for dial in [
                // It sees the certificate, and refuses it, only once the two agree on a key exchange.
                WsTransport::new(),
                WsTransport::new().danger_accept_invalid_certs(true),
                WsTransport::new().with_expected_server_peer(Some(device)),
            ] {
                let config = server.server_config(ClientAuth::Optional).expect("server");
                let (address, serving) = serve_once(config).await;
                let connected = dial.connect(&address).await.is_ok();
                let handshake = serving.await.expect("server");
                outcomes.push((agreed_on_no_key_exchange(&handshake), connected));
            }
            let expected = if classical {
                [(true, false); 3]
            } else {
                [(false, false), (false, true), (false, true)]
            };
            assert_eq!(outcomes, expected, "to a classical server: {classical}");
        }
    }

    #[tokio::test]
    async fn a_wss_listener_refuses_a_client_with_only_classical_key_exchange() {
        let guard = WsTransport::new()
            .with_tls_identity(TlsIdentity::generate_p256())
            .listen("127.0.0.1:0", Arc::new(|_| {}))
            .await
            .expect("listen");
        for (client, refused) in [
            (TlsTransport::new(TlsIdentity::generate_p256()), false),
            (TlsTransport::classical(), true),
        ] {
            let config = client.client_config(None).expect("client");
            let socket = TcpStream::connect(guard.address()).await.expect("dial");
            let connected = TlsConnector::from(Arc::new(config))
                .connect(
                    ServerName::try_from("wire-mesh.invalid").expect("name"),
                    socket,
                )
                .await;
            assert_eq!(connected.is_err(), refused);
        }
    }

    #[tokio::test]
    async fn a_wss_listener_takes_no_client_for_the_device_of_a_certificate() {
        let (tx, mut rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard = WsTransport::new()
            .with_tls_identity(TlsIdentity::generate_p256())
            .listen(
                "127.0.0.1:0",
                Arc::new(move |connection| {
                    let _ = tx.send(connection);
                }),
            )
            .await
            .expect("listen");
        let (client, other) = (TlsIdentity::generate_p256(), TlsIdentity::generate_p256());
        for shown in [&client, &other] {
            let connector = TlsConnector::from(Arc::new(client_presenting(shown, &client)));
            let socket = TcpStream::connect(guard.address()).await.expect("dial");
            let name = ServerName::try_from("wire-mesh.invalid").expect("name");
            let stream = connector.connect(name, socket).await.expect("connect");
            let (mut reader, mut writer) = tokio::io::split(stream);
            client_handshake(&mut reader, &mut writer, "wire-mesh.invalid", "/", "")
                .await
                .expect("WebSocket handshake");
            let accepted = rx.recv().await.expect("listening");
            assert_eq!(accepted.peer_device_id(), None);
        }
    }

    #[tokio::test]
    async fn a_wss_dial_refuses_a_key_that_anyone_can_sign_with() {
        for pinned in [true, false] {
            let (config, device) = small_order_server();
            let (address, _serving) = serve_once(config).await;
            let dial = if pinned {
                WsTransport::new().with_expected_server_peer(Some(device))
            } else {
                WsTransport::new().danger_accept_invalid_certs(true)
            };
            let Err(refused) = dial.connect(&address).await else {
                panic!("connected with pinned: {pinned}");
            };
            let refused = refused.to_string();
            assert!(refused.contains("small-order"), "{refused}");
        }
    }

    #[tokio::test]
    async fn no_connection_to_a_wss_listener_resumes_an_earlier_one() {
        let guard = WsTransport::new()
            .with_tls_identity(TlsIdentity::generate_p256())
            .listen("127.0.0.1:0", Arc::new(|_| {}))
            .await
            .expect("listen");
        let mut config = TlsTransport::new(TlsIdentity::generate_p256())
            .client_config(None)
            .expect("client");
        config.resumption = rustls::client::Resumption::in_memory_sessions(8);
        let connector = TlsConnector::from(Arc::new(config));
        for _ in 0..2 {
            let socket = TcpStream::connect(guard.address()).await.expect("dial");
            let name = ServerName::try_from("wire-mesh.invalid").expect("name");
            let stream = connector.connect(name, socket).await.expect("connect");
            assert_eq!(
                stream.get_ref().1.handshake_kind(),
                Some(rustls::HandshakeKind::Full)
            );
            // Reading the answer also takes in any ticket, which a server sends ahead of its first data.
            let (mut reader, mut writer) = tokio::io::split(stream);
            client_handshake(&mut reader, &mut writer, "wire-mesh.invalid", "/", "")
                .await
                .expect("WebSocket handshake");
        }
    }

    #[tokio::test]
    #[ignore = "requires internet access to mesh.exadev.io"]
    async fn live_wss_mesh_exadev_io_ping_pong() {
        let transport = WsTransport::new();
        let mut conn = transport
            .connect("wss://mesh.exadev.io/")
            .await
            .expect("connect to wss://mesh.exadev.io/");
        let mut frames = conn.receive().expect("receive");
        conn.send(Frame::Ping(PingFrame)).await.expect("send ping");
        // The hub first asks which device this is, and may tell of others.
        let ponged = async {
            while let Some(frame) = frames.next().await {
                if frame == Frame::Pong(PongFrame) {
                    return;
                }
            }
            panic!("wss://mesh.exadev.io/ closed the connection");
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), ponged)
            .await
            .expect("timed out waiting for Pong from wss://mesh.exadev.io/");
        conn.close().await.expect("close");
    }

    #[tokio::test]
    async fn the_guard_reports_its_listener_stopped_only_once_it_is() {
        let guard = WsTransport::new()
            .listen("127.0.0.1:0", std::sync::Arc::new(|_| {}))
            .await
            .expect("listen");
        let mut stopped = guard.stopped();
        let running = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(running, &mut stopped).await.is_err());
        drop(guard);
        tokio::time::timeout(std::time::Duration::from_secs(10), stopped)
            .await
            .expect("told");
    }

    /// As a program does whose last act is to close its connection.
    #[tokio::test]
    async fn a_close_is_said_though_the_runtime_ends_with_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = format!("ws://{}", listener.local_addr().expect("address"));
        let program = tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            runtime.block_on(async {
                let mut client = WsTransport::new().connect(&address).await.expect("connect");
                client.send(Frame::Ping(PingFrame)).await.expect("send");
                client.close().await.expect("close");
            });
        });
        let (stream, _) = listener.accept().await.expect("accept");
        let (mut reader, mut writer) = stream.into_split();
        server_handshake(&mut reader, &mut writer)
            .await
            .expect("handshake");
        let ping = encode_frame(&Frame::Ping(PingFrame));
        for expected in [
            (true, OP_BINARY, ping),
            (true, OP_CLOSE, CLOSE_NORMAL.to_be_bytes().to_vec()),
        ] {
            let frame = read_ws_frame(&mut reader, false).await.expect("a frame");
            assert_eq!(frame, expected);
        }
        drop((reader, writer));
        program.await.expect("program");
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_takes_nothing_holds_up_a_close_only_so_long() {
        let (near, _far) = tokio::io::duplex(1);
        let (reader, writer) = tokio::io::split(near);
        let mut connection = WsConnection::from_split(reader, writer, true, None);
        let started = tokio::time::Instant::now();
        connection.close().await.expect("close");
        assert!((CLOSE_LIMIT..2 * CLOSE_LIMIT).contains(&started.elapsed()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_close_reads_on_until_the_peer_has_ended_its_side() {
        let (near, mut far) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(near);
        let mut connection = WsConnection::from_split(reader, writer, true, None);
        let mut frames = connection.receive().expect("receive");
        let started = tokio::time::Instant::now();
        let peer = async {
            let (_, opcode, _) = read_ws_frame(&mut far, false).await.expect("a frame");
            assert_eq!(opcode, OP_CLOSE);
            let ping = encode_ws_frame(OP_BINARY, &encode_frame(&Frame::Ping(PingFrame)), false);
            for _ in 0..100 {
                far.write_all(&ping).await.expect("still read");
            }
            drop(far);
        };
        let (closed, ()) = tokio::join!(connection.close(), peer);
        closed.expect("close");
        assert!(started.elapsed() < CLOSE_LIMIT);
        assert_eq!(frames.next().await, None);
    }

    /// As a session does, which stops taking frames before it closes the connection.
    #[tokio::test(start_paused = true)]
    async fn a_close_reads_on_though_the_frames_were_dropped_before() {
        let (near, mut far) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(near);
        let mut connection = WsConnection::from_split(reader, writer, true, None);
        drop(connection.receive().expect("receive"));
        let ping = encode_ws_frame(OP_BINARY, &encode_frame(&Frame::Ping(PingFrame)), false);
        far.write_all(&ping).await.expect("write");
        // Long enough for the frame to have found nobody.
        tokio::time::sleep(CLOSE_LIMIT / 2).await;
        let started = tokio::time::Instant::now();
        let peer = async {
            let (_, opcode, _) = read_ws_frame(&mut far, false).await.expect("a frame");
            assert_eq!(opcode, OP_CLOSE);
            for _ in 0..100 {
                far.write_all(&ping).await.expect("still read");
            }
            drop(far);
        };
        let (closed, ()) = tokio::join!(connection.close(), peer);
        closed.expect("close");
        assert!(started.elapsed() < CLOSE_LIMIT);
    }
}
