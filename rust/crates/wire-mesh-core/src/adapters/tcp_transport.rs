//! The Tokio TCP transport adapter. Frames travel with a 4-byte
//! big-endian length prefix, matching the TypeScript adapter's framing
//! shape; TLS is a separate adapter behind the same port.
//!
//! The receive-side frame cap is this adapter's own policy, not part of
//! the wire contract (`handshake.cddl` explicitly leaves any domain-count
//! or size cap to implementations).

use std::net::SocketAddr;
use std::str::FromStr;

use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;

use crate::adapters::framing::FramedConnection;
pub use crate::adapters::framing::MAX_FRAME_BYTES;
use crate::ports::{Connection, CoreError, ListenGuard, OnConnection, Transport};

/// How many consecutive `accept()` failures a listener tolerates before
/// stopping, and how long it pauses between them (bounded backoff instead
/// of a hot spin on persistent errors such as EMFILE).
const ACCEPT_ERROR_LIMIT: u32 = 32;
const ACCEPT_ERROR_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpTransport;

impl TcpTransport {
    pub fn new() -> Self {
        Self
    }
}

pub(crate) fn parse_host_port(address: &str, prefix: &str) -> Result<SocketAddr, CoreError> {
    let trimmed = address.trim_start_matches(prefix);
    SocketAddr::from_str(trimmed)
        .or_else(|_| {
            use std::net::ToSocketAddrs;
            trimmed
                .to_socket_addrs()
                .ok()
                .and_then(|mut addrs| addrs.next())
                .ok_or(())
        })
        .map_err(|_| CoreError::Transport(format!("invalid address {address:?}")))
}

#[async_trait::async_trait]
impl Transport for TcpTransport {
    async fn connect(&self, address: &str) -> Result<Box<dyn Connection>, CoreError> {
        let addr = parse_host_port(address, "tcp://")?;
        let stream = TcpStream::connect(addr)
            .await
            .map_err(|e| CoreError::Transport(format!("connect to {addr} failed: {e}")))?;
        let (read_half, write_half) = stream.into_split();
        Ok(Box::new(FramedConnection::from_split(
            read_half, write_half, None, "tcp",
        )))
    }

    async fn listen(
        &self,
        address: &str,
        on_connection: OnConnection,
    ) -> Result<Box<dyn ListenGuard>, CoreError> {
        let addr = parse_host_port(address, "tcp://")?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| CoreError::Transport(format!("bind {addr} failed: {e}")))?;
        let local = listener
            .local_addr()
            .map_err(|e| CoreError::Transport(format!("local_addr failed: {e}")))?;
        let task = tokio::spawn(async move {
            let mut consecutive_errors = 0u32;
            loop {
                let (stream, _peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    // A persistent accept failure (e.g. EMFILE under fd
                    // exhaustion) would otherwise hot-spin, so back off
                    // briefly and give up after a sustained run of them —
                    // fail-closed rather than burning a core forever.
                    Err(e) => {
                        consecutive_errors += 1;
                        if consecutive_errors >= ACCEPT_ERROR_LIMIT {
                            eprintln!("tcp accept failed {consecutive_errors} times in a row ({e}); listener stopping");
                            return;
                        }
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                consecutive_errors = 0;
                let (read_half, write_half) = stream.into_split();
                on_connection(Box::new(FramedConnection::from_split(
                    read_half, write_half, None, "tcp",
                )));
            }
        });
        Ok(Box::new(TcpListenGuard {
            local,
            abort: task.abort_handle(),
        }))
    }
}

pub struct TcpListenGuard {
    local: SocketAddr,
    abort: AbortHandle,
}

impl TcpListenGuard {
    /// The address actually bound (useful when listening on port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

impl ListenGuard for TcpListenGuard {
    fn address(&self) -> String {
        self.local.to_string()
    }
}

impl Drop for TcpListenGuard {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::negotiate;
    use tokio::sync::mpsc;
    use tokio_stream::StreamExt;
    use wire_mesh_wire::frame::Frame;
    use wire_mesh_wire::handshake::{DomainId, HandshakeFrame, ProtocolVersion};

    #[tokio::test]
    async fn frames_round_trip_in_order_over_tcp() {
        let transport = TcpTransport::new();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel::<Box<dyn Connection>>();
        let guard = transport
            .listen(
                "127.0.0.1:0",
                std::sync::Arc::new(move |conn| {
                    let _ = accepted_tx.send(conn);
                }),
            )
            .await
            .expect("listen");
        let bound = guard
            .address()
            .parse::<SocketAddr>()
            .expect("tcp reports a parseable host:port address");
        let port = bound.port();

        let mut client = transport
            .connect(&format!("127.0.0.1:{port}"))
            .await
            .expect("connect");
        let mut server = accepted_rx.recv().await.expect("accepted connection");

        // The protocol's own opening move: handshake both ways, negotiate the intersection.
        let client_handshake = HandshakeFrame {
            version: ProtocolVersion(1),
            domains: vec![
                DomainId("core/management".to_owned()),
                DomainId("core/exec".to_owned()),
            ],
            params: None,
        };
        let server_handshake = HandshakeFrame {
            version: ProtocolVersion(1),
            domains: vec![
                DomainId("core/exec".to_owned()),
                DomainId("core/data".to_owned()),
            ],
            params: None,
        };
        client
            .send(Frame::Handshake(client_handshake.clone()))
            .await
            .expect("send handshake");
        server
            .send(Frame::Handshake(server_handshake.clone()))
            .await
            .expect("send handshake");

        let mut client_frames = client.receive().expect("take client stream");
        let mut server_frames = server.receive().expect("take server stream");
        let from_server = match client_frames.next().await.expect("frame") {
            Frame::Handshake(h) => h,
            other => panic!("expected handshake, got {:?}", other.kind()),
        };
        let from_client = match server_frames.next().await.expect("frame") {
            Frame::Handshake(h) => h,
            other => panic!("expected handshake, got {:?}", other.kind()),
        };
        let client_side = negotiate(&client_handshake, &from_server).expect("negotiate");
        let server_side = negotiate(&from_client, &server_handshake).expect("negotiate");
        assert_eq!(client_side.version, 1);
        assert_eq!(client_side.shared_domains, vec!["core/exec".to_owned()]);
        assert_eq!(
            client_side, server_side,
            "both sides reach the same negotiated set"
        );

        // Arrival order is preserved across several frames.
        for seq in 0..3u64 {
            client
                .send(Frame::SyncPunch(
                    wire_mesh_wire::transport::SyncPunchFrame {
                        nonce: seq,
                        deadline_unix_ms: 0,
                    },
                ))
                .await
                .expect("send");
        }
        for expected in 0..3u64 {
            match server_frames.next().await.expect("frame") {
                Frame::SyncPunch(p) => assert_eq!(p.nonce, expected),
                other => panic!("expected sync-punch, got {:?}", other.kind()),
            }
        }

        // Close ends the receive stream.
        client.close().await.expect("close");
        assert!(
            client_frames.next().await.is_none(),
            "receive stream ends after close"
        );
    }
}
