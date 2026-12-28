//! Shared 4-byte big-endian length-prefixed CBOR framing used by both the
//! TCP and mutual-TLS transport adapters.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_core::Stream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::timeout;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::{decode_frame, encode_frame, Frame};

use crate::domain::relay_channels::{CHANNEL_OVERHEAD_BYTES, MAX_CHANNEL_FRAME_BYTES};
use wire_mesh_kernel::ports::{Connection, CoreError, SourceTag};

/// Receive-side and send-side frame-size cap: 16 MiB. The wire contract sets no
/// bound; a deployment wanting a different cap swaps adapters or layers its
/// own policy.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

// The longest frame a channel seals still fits in one of these once sealed.
const _: () = assert!(MAX_CHANNEL_FRAME_BYTES + CHANNEL_OVERHEAD_BYTES <= MAX_FRAME_BYTES);

/// How long closing a connection waits for its writer to hand over what was queued: to the kernel, or over QUIC until the peer has acknowledged it. After that the writer goes on by itself, for as long as the runtime does. A WebSocket's close also waits this long at most, in all, for the peer to end its side.
pub(crate) const CLOSE_LIMIT: Duration = Duration::from_secs(2);

/// A live full-duplex framed connection over any split async byte stream.
pub(crate) struct FramedConnection {
    inbound: Option<mpsc::Receiver<Frame>>,
    outbound: Option<mpsc::Sender<Vec<u8>>>,
    closed: Arc<AtomicBool>,
    reader_abort: AbortHandle,
    /// The task that sends, until the connection is closed.
    writer: Option<JoinHandle<()>>,
    peer_device_id: Option<DeviceId>,
    dialled_address: Option<String>,
    source: Option<SourceTag>,
}

impl FramedConnection {
    /// Says that this connection was made to `address`.
    pub(crate) fn dialled(mut self, address: &str) -> Self {
        self.dialled_address = Some(address.to_owned());
        self
    }

    /// Says that this connection was accepted from `address`.
    pub(crate) fn accepted_from(mut self, address: IpAddr) -> Self {
        self.source = Some(SourceTag::of(address));
        self
    }

    pub(crate) fn from_split<R, W>(
        mut reader: R,
        mut writer: W,
        peer_device_id: Option<DeviceId>,
        label: &'static str,
    ) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (inbound_tx, inbound_rx) = mpsc::channel::<Frame>(64);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let closed = Arc::new(AtomicBool::new(false));

        let writer_task = tokio::spawn(async move {
            while let Some(frame_bytes) = outbound_rx.recv().await {
                let prefix = (frame_bytes.len() as u32).to_be_bytes();
                if writer.write_all(&prefix).await.is_err()
                    || writer.write_all(&frame_bytes).await.is_err()
                    || writer.flush().await.is_err()
                {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });

        let reader_closed = Arc::clone(&closed);
        let reader_task = tokio::spawn(async move {
            loop {
                let mut prefix = [0u8; 4];
                if reader.read_exact(&mut prefix).await.is_err() {
                    break;
                }
                let len = u32::from_be_bytes(prefix) as usize;
                if len > MAX_FRAME_BYTES {
                    break;
                }
                let mut buf = vec![0u8; len];
                if reader.read_exact(&mut buf).await.is_err() {
                    break;
                }
                let frame = match decode_frame(&buf) {
                    Ok(frame) => frame,
                    Err(error) => {
                        eprintln!(
                            "{label} connection dropped after undecodable frame body: {error}"
                        );
                        break;
                    }
                };
                if inbound_tx.send(frame).await.is_err() {
                    break;
                }
                if reader_closed.load(Ordering::Relaxed) {
                    break;
                }
            }
        });

        FramedConnection {
            inbound: Some(inbound_rx),
            outbound: Some(outbound_tx),
            closed,
            reader_abort: reader_task.abort_handle(),
            writer: Some(writer_task),
            peer_device_id,
            dialled_address: None,
            source: None,
        }
    }
}

#[async_trait::async_trait]
impl Connection for FramedConnection {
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
            .send(bytes)
            .await
            .map_err(|_| CoreError::Transport("connection writer is gone".to_owned()))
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
        self.outbound = None;
        self.reader_abort.abort();
        // The caller may end the runtime next, and the task with it.
        if let Some(writer) = self.writer.take() {
            let _ = timeout(CLOSE_LIMIT, writer).await;
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::Instant;
    use wire_mesh_kernel::wire::transport::PingFrame;

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_takes_nothing_holds_up_a_close_only_so_long() {
        let (near, _far) = tokio::io::duplex(1);
        let (reader, writer) = tokio::io::split(near);
        let mut connection = FramedConnection::from_split(reader, writer, None, "test");
        connection.send(Frame::Ping(PingFrame)).await.expect("send");
        let started = Instant::now();
        connection.close().await.expect("close");
        assert!((CLOSE_LIMIT..2 * CLOSE_LIMIT).contains(&started.elapsed()));
    }
}
