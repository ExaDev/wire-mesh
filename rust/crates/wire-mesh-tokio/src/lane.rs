//! A connection this host dialled. A task of its own reads it from the moment it opens, so a close by the peer is seen when it happens and no answer is left unread for a later request to take.

use std::collections::BTreeMap;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};
use tokio::task::AbortHandle;
use tokio::time::{timeout, timeout_at, Instant};
use wire_mesh_core::adapters::AuthenticatedStream;
use wire_mesh_kernel::frame::{FramePayload, Greeting};

use crate::{read_kernel_frame, write_kernel_frame, Inbox};

/// The longest [`Lane::settle`] waits, however steadily the peer sends.
const SETTLE_LIMIT: Duration = Duration::from_secs(600);

/// One connection shared by the task that reads it and the callers that write it, which each hold it only for the length of one poll.
#[derive(Debug, Clone)]
struct Shared {
    stream: Arc<StdMutex<AuthenticatedStream>>,
    /// How many bytes have been read from it.
    received: Arc<AtomicU64>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, AuthenticatedStream> {
        // A panic inside a poll leaves no state of ours to distrust: the connection fails by itself if it is broken.
        self.stream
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

/// Reads the `HELLO` that `peer` must send before anything else.
async fn greeting(stream: &mut Shared, peer: HostId) -> FabricResult<Greeting> {
    match read_kernel_frame(stream).await? {
        FramePayload::Hello {
            version,
            capabilities_bits,
            node_id,
            ..
        } if node_id == peer.0 => Greeting::from_peer(version, capabilities_bits)
            .map_err(|error| FabricError::Denied(error.to_string())),
        FramePayload::Close { reason, .. } => Err(FabricError::Denied(reason)),
        _ => Err(FabricError::Denied(
            "the peer did not announce itself first".into(),
        )),
    }
}

/// Ends the connection if it is dropped before the frame is written, since nothing can follow part of a frame.
struct Writing<'a> {
    state: &'a StdMutex<State>,
    written: bool,
}

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        if !self.written {
            end(self.state, "a frame was cut short".to_owned());
        }
    }
}

#[derive(Debug)]
pub(crate) struct Lane {
    connection: Shared,
    /// Held while a frame is written, so two callers' frames do not interleave.
    writing: AsyncMutex<()>,
    state: Arc<StdMutex<State>>,
    reader: AbortHandle,
    /// What the peer announced, once it has. The reader drops the other half when the connection ends.
    greeting: watch::Receiver<Option<Greeting>>,
    /// How long [`Lane::settle`] lets the peer send nothing.
    silence: Duration,
}

impl Drop for Lane {
    fn drop(&mut self) {
        // The reader holds the connection too, which closes only once both have let go.
        self.reader.abort();
    }
}

impl Lane {
    /// Takes over `connection` to `peer`, giving `inbox` what the peer sends on it about its streams.
    pub(crate) fn new(
        connection: AuthenticatedStream,
        peer: HostId,
        inbox: Inbox,
        silence: Duration,
    ) -> Self {
        let connection = Shared {
            stream: Arc::new(StdMutex::new(connection)),
            received: Arc::default(),
        };
        let shared = Arc::new(StdMutex::new(State::default()));
        let mut inbound = connection.clone();
        let reading = Arc::clone(&shared);
        let (announced, announcement) = watch::channel(None);
        let reader = tokio::spawn(async move {
            match greeting(&mut inbound, peer).await {
                Ok(greeting) => {
                    announced.send_replace(Some(greeting));
                }
                Err(error) => return end(&reading, error.to_string()),
            }
            let reason = loop {
                match read_kernel_frame(&mut inbound).await {
                    Ok(FramePayload::Pong { nonce, .. }) => {
                        if let Some(waiting) = state(&reading).pings.remove(&nonce) {
                            // The caller may have given up waiting.
                            let _ = waiting.send(());
                        }
                    }
                    Ok(
                        frame @ (FramePayload::StreamData { .. }
                        | FramePayload::StreamCredit { .. }
                        | FramePayload::StreamClose { .. }),
                    ) => {
                        if let Err(refusal) = inbox.take(peer, frame).await {
                            break refusal.to_string();
                        }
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
            greeting: announcement,
            silence,
        }
    }

    /// Whether the connection has ended, so that nothing more can be sent on it.
    pub(crate) fn has_ended(&self) -> bool {
        state(&self.state).ended.is_some()
    }

    /// What the peer announced in its `HELLO`. Waits for that, and fails when the connection ends first; one whose peer has sent none after `limit` ends.
    pub(crate) async fn greeting(&self, limit: Duration) -> FabricResult<Greeting> {
        let mut announcement = self.greeting.clone();
        let announced = timeout(limit, announcement.wait_for(Option::is_some)).await;
        if announced.is_err() {
            end(&self.state, "the peer did not announce itself".to_owned());
        }
        announced
            .ok()
            .and_then(Result::ok)
            .and_then(|greeting| *greeting)
            .ok_or_else(|| self.refusal())
    }

    /// Why the connection ended, as the error of a caller that was waiting on it.
    fn refusal(&self) -> FabricError {
        FabricError::Denied(state(&self.state).ended.clone().unwrap_or_default())
    }

    /// The key only this connection's two ends can derive from `label` and `context`.
    pub(crate) fn export_key(&self, label: &[u8], context: &[u8]) -> FabricResult<[u8; 32]> {
        self.connection
            .lock()
            .export_key(label, context)
            .map_err(crate::core_error)
    }

    pub(crate) async fn write(&self, frame: &FramePayload) -> FabricResult<()> {
        let _turn = self.writing.lock().await;
        let mut writing = Writing {
            state: &self.state,
            written: false,
        };
        let written = write_kernel_frame(&mut self.connection.clone(), frame).await;
        match &written {
            Ok(()) => writing.written = true,
            Err(error) => end(&self.state, error.to_string()),
        }
        written
    }

    /// Returns once the peer has acted on every frame written before this call, and everything it sent in answer has been delivered: it takes frames in order, so it answers a `PING` after them. Fails with the peer's reason when the connection ends first, and ends it when the peer sends nothing for the time allowed or has not answered within [`SETTLE_LIMIT`].
    pub(crate) async fn settle(&self) -> FabricResult<()> {
        let nonce = rand::random();
        let (answered, answer) = oneshot::channel();
        {
            let mut state = state(&self.state);
            if state.ended.is_none() {
                state.pings.insert(nonce, answered);
            }
        }
        let mut asked = pin!(async {
            // A failed write ends the connection, which drops the other half of `answer`.
            let _ = self.write(&FramePayload::Ping { nonce, sent_ms: 0 }).await;
            answer.await
        });
        let ends = Instant::now() + SETTLE_LIMIT;
        let received = || self.connection.received.load(Ordering::Relaxed);
        let mut before = received();
        loop {
            let check = ends.min(Instant::now() + self.silence);
            match timeout_at(check, asked.as_mut()).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(_)) => break,
                Err(_) if received() == before || check == ends => {
                    end(&self.state, "the peer stopped answering".to_owned());
                    break;
                }
                Err(_) => before = received(),
            }
        }
        Err(self.refusal())
    }
}
