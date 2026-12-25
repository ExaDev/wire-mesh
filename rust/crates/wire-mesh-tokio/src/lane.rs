//! A connection this host opens streams on. A task reads it from the moment it opens, so a close by the peer is seen when it happens and no answer is left unread for a later request to take.

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;

use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};
use tokio::task::AbortHandle;
use tokio::time::{timeout, timeout_at, Instant};
use wire_mesh_core::adapters::AuthenticatedStream;
use wire_mesh_kernel::frame::{FramePayload, Greeting, RelaySubFrame};

use crate::connection::Shared;
use crate::{read_kernel_frame, write_kernel_frame, Inbox};

/// The longest [`Lane::settle`] waits, however steadily the peer sends.
const SETTLE_LIMIT: Duration = Duration::from_secs(600);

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

/// Where the task that reads a connection leaves what callers wait for. Dropping it ends the connection.
#[derive(Debug)]
pub(crate) struct Reading {
    state: Arc<StdMutex<State>>,
    announced: watch::Sender<Option<Greeting>>,
}

impl Reading {
    /// Notes what the peer announced in its `HELLO`.
    pub(crate) fn greeted(&self, greeting: Greeting) {
        self.announced.send_replace(Some(greeting));
    }

    /// Notes that the peer answered the `PING` with `nonce`.
    pub(crate) fn answered(&self, nonce: u64) {
        if let Some(waiting) = state(&self.state).pings.remove(&nonce) {
            // The caller may have given up waiting.
            let _ = waiting.send(());
        }
    }

    /// Notes why the connection ended. The first reason stands.
    pub(crate) fn end(&self, reason: String) {
        end(&self.state, reason);
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.end("the connection is no longer read".to_owned());
    }
}

/// Reads the `HELLO` that `peer` must send before anything else. Fails too when it does not accept the encryption the connection runs on.
async fn greeting(stream: &mut Shared, peer: HostId) -> FabricResult<Greeting> {
    match read_kernel_frame(stream).await? {
        FramePayload::Hello {
            version,
            cipher_suites,
            capabilities_bits,
            node_id,
            ..
        } if node_id == peer.0 => {
            let greeting = Greeting::from_peer(version, cipher_suites, capabilities_bits)
                .map_err(|error| FabricError::Denied(error.to_string()))?;
            stream.check_cipher(&greeting)?;
            Ok(greeting)
        }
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
    /// The task that reads the connection, when it is the lane's own.
    reader: Option<AbortHandle>,
    /// What the peer announced, once it has. The reader drops the other half when the connection ends.
    greeting: watch::Receiver<Option<Greeting>>,
    /// How long [`Lane::settle`] lets the peer send nothing.
    silence: Duration,
}

impl Drop for Lane {
    fn drop(&mut self) {
        // The reader holds the connection too, which closes only once both have let go.
        if let Some(reader) = &self.reader {
            reader.abort();
        }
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
        let (mut lane, mut inbound, reading) = Self::read_elsewhere(connection, silence);
        let reader = tokio::spawn(async move {
            match greeting(&mut inbound, peer).await {
                Ok(greeting) => reading.greeted(greeting),
                Err(error) => return reading.end(error.to_string()),
            }
            let reason = loop {
                match read_kernel_frame(&mut inbound).await {
                    Ok(FramePayload::Pong { nonce, .. }) => reading.answered(nonce),
                    Ok(
                        frame @ (FramePayload::StreamData { .. }
                        | FramePayload::StreamCredit { .. }
                        | FramePayload::StreamClose { .. }),
                    ) => {
                        if let Err(refusal) = inbox.take(peer, frame).await {
                            break refusal.to_string();
                        }
                    }
                    Ok(FramePayload::Relay(RelaySubFrame::Inbound {
                        from_peer,
                        circuit_id,
                        ciphertext,
                    })) => {
                        let from = HostId(from_peer);
                        inbox
                            .circuits
                            .take(peer, from, circuit_id, ciphertext)
                            .await;
                    }
                    Ok(FramePayload::Close { reason, .. }) => break reason,
                    Ok(_) => {}
                    Err(error) => break error.to_string(),
                }
            };
            reading.end(reason);
        });
        lane.reader = Some(reader.abort_handle());
        lane
    }

    /// Takes over `connection`, which the caller reads. It must say through the [`Reading`] what callers of the lane wait for.
    pub(crate) fn read_elsewhere(
        connection: AuthenticatedStream,
        silence: Duration,
    ) -> (Self, Shared, Reading) {
        let connection = Shared::new(connection);
        let state = Arc::new(StdMutex::new(State::default()));
        let (announced, greeting) = watch::channel(None);
        let lane = Self {
            connection: connection.clone(),
            writing: AsyncMutex::new(()),
            state: Arc::clone(&state),
            reader: None,
            greeting,
            silence,
        };
        (lane, connection, Reading { state, announced })
    }

    /// Returns once the peer has stopped answering. It is asked each time that long has passed.
    pub(crate) async fn until_silent(&self) {
        loop {
            tokio::time::sleep(self.silence).await;
            if self.settle().await.is_err() {
                return;
            }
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
            .and_then(|greeting| greeting.clone())
            .ok_or_else(|| self.refusal())
    }

    /// Why the connection ended, as the error of a caller that was waiting on it.
    fn refusal(&self) -> FabricError {
        FabricError::Denied(state(&self.state).ended.clone().unwrap_or_default())
    }

    /// The key only this connection's two ends can derive from `label` and `context`.
    pub(crate) fn export_key(&self, label: &[u8], context: &[u8]) -> FabricResult<[u8; 32]> {
        self.connection.export_key(label, context)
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
        let received = || self.connection.received();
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
