//! A connection this host dialled. A task of its own reads it from the moment it opens, so a close by the peer is seen when it happens and no answer is left unread for a later request to take.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::task::{Context, Poll};

use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult, TransportEvent};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio::task::AbortHandle;
use wire_mesh_core::adapters::AuthenticatedStream;
use wire_mesh_kernel::frame::FramePayload;

use crate::{read_kernel_frame, write_kernel_frame, Inbox};

/// One connection shared by the task that reads it and the callers that write it, which each hold it only for the length of one poll.
#[derive(Debug, Clone)]
struct Shared(Arc<StdMutex<AuthenticatedStream>>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, AuthenticatedStream> {
        // A panic inside a poll leaves no state of ours to distrust: the connection fails by itself if it is broken.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl AsyncRead for Shared {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.lock()).poll_read(cx, buf)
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

#[derive(Debug, Default)]
struct State {
    /// Who is waiting for each `PING` to be answered.
    pings: BTreeMap<u64, oneshot::Sender<()>>,
    /// Why the connection ended, once it has.
    ended: Option<String>,
}

fn state(state: &StdMutex<State>) -> MutexGuard<'_, State> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Records why the connection ended, which wakes everyone waiting on it for an answer. The first reason stands.
fn end(shared: &StdMutex<State>, reason: String) {
    let mut state = state(shared);
    state.ended.get_or_insert(reason);
    state.pings.clear();
}

#[derive(Debug)]
pub(crate) struct Lane {
    connection: Shared,
    /// Held while a frame is written, so two callers' frames do not interleave.
    writing: AsyncMutex<()>,
    state: Arc<StdMutex<State>>,
    reader: AbortHandle,
}

impl Drop for Lane {
    fn drop(&mut self) {
        // The reader holds the connection too, which closes only once both have let go.
        self.reader.abort();
    }
}

impl Lane {
    /// Takes over `connection` to `peer`, delivering to `inbox` the stream data the peer sends on it.
    pub(crate) fn new(connection: AuthenticatedStream, peer: HostId, inbox: Inbox) -> Self {
        let connection = Shared(Arc::new(StdMutex::new(connection)));
        let shared = Arc::new(StdMutex::new(State::default()));
        let mut inbound = connection.clone();
        let reading = Arc::clone(&shared);
        let reader = tokio::spawn(async move {
            let reason = loop {
                match read_kernel_frame(&mut inbound).await {
                    Ok(FramePayload::Pong { nonce, .. }) => {
                        if let Some(waiting) = state(&reading).pings.remove(&nonce) {
                            // The caller may have given up waiting.
                            let _ = waiting.send(());
                        }
                    }
                    Ok(FramePayload::StreamData {
                        stream_id,
                        seq,
                        payload,
                        ..
                    }) => {
                        if !inbox.stream_is_with(&stream_id, peer) {
                            break "the peer sent data for a stream that is not its own".to_owned();
                        }
                        inbox.push(TransportEvent::StreamData {
                            stream_id,
                            seq,
                            payload,
                        });
                    }
                    Ok(FramePayload::Close { reason, .. }) => break reason,
                    Ok(_) => {}
                    Err(error) => break error.to_string(),
                }
            };
            end(&reading, reason);
        })
        .abort_handle();
        Self {
            connection,
            writing: AsyncMutex::new(()),
            state: shared,
            reader,
        }
    }

    /// Whether the connection has ended, so that nothing more can be sent on it.
    pub(crate) fn has_ended(&self) -> bool {
        state(&self.state).ended.is_some()
    }

    /// The key only this connection's two ends can derive from `label` and `context`.
    pub(crate) fn export_key(&self, label: &[u8], context: &[u8]) -> FabricResult<[u8; 32]> {
        self.connection
            .lock()
            .export_key(label, context)
            .map_err(crate::core_error)
    }

    pub(crate) async fn write(&self, frame: &FramePayload) -> FabricResult<()> {
        let _writing = self.writing.lock().await;
        let written = write_kernel_frame(&mut self.connection.clone(), frame).await;
        if let Err(error) = &written {
            end(&self.state, error.to_string());
        }
        written
    }

    /// Returns once the peer has acted on every frame written before this call, and everything it sent in answer has been delivered: it takes frames in order, so it answers a `PING` after them. Fails with the peer's reason when the connection ends first.
    pub(crate) async fn settle(&self) -> FabricResult<()> {
        let nonce = rand::random();
        let (answered, answer) = oneshot::channel();
        {
            let mut state = state(&self.state);
            if state.ended.is_none() {
                state.pings.insert(nonce, answered);
            }
        }
        // A failed write ends the connection, which the wait below reports with the reason.
        let _ = self.write(&FramePayload::Ping { nonce, sent_ms: 0 }).await;
        answer
            .await
            .map_err(|_| FabricError::Denied(state(&self.state).ended.clone().unwrap_or_default()))
    }
}
