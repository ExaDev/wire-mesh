//! One connection used from both directions at once: a task reads it while others write.

use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::task::{Context, Poll};

use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use wire_mesh_core::adapters::AuthenticatedStream;
use wire_mesh_kernel::frame::FramePayload;

use crate::write_kernel_frame;

/// How many frames wait for a connection to take them. Each may be as long as a frame can be, so this is the least that lets one be written while the next is made ready.
const OUTBOX_FRAMES: usize = 1;

/// One connection shared by the task that reads it and those that write it, which each hold it only for the length of one poll.
#[derive(Debug, Clone)]
pub(crate) struct Shared {
    stream: Arc<StdMutex<AuthenticatedStream>>,
    received: Arc<AtomicU64>,
}

impl Shared {
    pub(crate) fn new(stream: AuthenticatedStream) -> Self {
        Self {
            stream: Arc::new(StdMutex::new(stream)),
            received: Arc::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, AuthenticatedStream> {
        // A panic inside a poll leaves no state of ours to distrust: the connection fails by itself if it is broken.
        self.stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many bytes have been read from it.
    pub(crate) fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }

    /// The key only this connection's two ends can derive from `label` and `context`.
    pub(crate) fn export_key(&self, label: &[u8], context: &[u8]) -> FabricResult<[u8; 32]> {
        self.lock()
            .export_key(label, context)
            .map_err(crate::core_error)
    }
}

impl AsyncRead for Shared {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut *self.lock()).poll_read(cx, buf);
        let read = buf.filled().len() - before;
        self.received.fetch_add(read as u64, Ordering::Relaxed);
        polled
    }
}

impl AsyncWrite for Shared {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.lock()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_shutdown(cx)
    }
}

/// Where any task puts a frame for one connection. Whole frames are written in the order they were put here, and a caller that stops waiting leaves none half written.
#[derive(Debug, Clone)]
pub(crate) struct Outbox(mpsc::Sender<FramePayload>);

impl Outbox {
    /// Starts writing to `connection`. The task ends once every outbox for the connection is gone and what they held is written, or with the error of the first frame that could not be.
    pub(crate) fn open(mut connection: Shared) -> (Self, JoinHandle<FabricResult<()>>) {
        let (outbox, mut frames) = mpsc::channel(OUTBOX_FRAMES);
        let writer = tokio::spawn(async move {
            while let Some(frame) = frames.recv().await {
                write_kernel_frame(&mut connection, &frame).await?;
            }
            Ok(())
        });
        (Self(outbox), writer)
    }

    /// Waits for room and leaves `frame` to be written. Fails once the connection has.
    pub(crate) async fn send(&self, frame: FramePayload) -> FabricResult<()> {
        self.0
            .send(frame)
            .await
            .map_err(|_| FabricError::Transport("the connection has ended".into()))
    }
}
