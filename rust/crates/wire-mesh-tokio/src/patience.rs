//! How long a peer may keep this host waiting, and how much it may make this host hold meanwhile.

use std::future::Future;
use std::pin::pin;
use std::time::Duration;

use fabric_traits::{FabricError, FabricResult};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{timeout, timeout_at, Instant};

/// How long a peer may go without sending a byte of a frame it has started, or taking one of a frame sent to it.
pub(crate) const STALL_LIMIT: Duration = Duration::from_secs(30);

/// The most room made for a body before any of it has come. After that there is never more than as much again as has arrived.
const FIRST_READ: usize = 64 * 1024;

/// The longest frame taken from a peer that is not [known](Probation::wait). A stream is opened with one, so it has to hold a capability token.
pub(crate) const STRANGER_FRAME_LEN: usize = 64 * 1024;

/// The limits a test shortens.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    /// How long opening a connection may take, a wait for another caller's attempt included.
    pub(crate) dial: Duration,
    /// How long a peer has to become known.
    pub(crate) probation: Duration,
    /// How long a peer may send nothing while it owes an answer.
    pub(crate) silence: Duration,
    /// How long a cluster peer may take to answer a request.
    pub(crate) call: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            dial: Duration::from_secs(10),
            probation: Duration::from_secs(30),
            silence: STALL_LIMIT,
            call: Duration::from_secs(30),
        }
    }
}

/// Appends the next `len` bytes of `stream` to `into`, making room for them as they arrive.
pub(crate) async fn read_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    into: &mut Vec<u8>,
    len: usize,
) -> FabricResult<()> {
    let end = into.len() + len;
    let mut body = stream.take(len as u64);
    while into.len() < end {
        if into.len() == into.capacity() {
            into.reserve(FIRST_READ.min(end - into.len()));
        }
        let read = timeout(STALL_LIMIT, body.read_buf(into))
            .await
            .map_err(|_| FabricError::Transport("the peer stopped inside a frame".into()))?
            .map_err(|e| FabricError::Transport(format!("frame body read: {e}")))?;
        if read == 0 {
            return Err(FabricError::Transport(
                "the connection ended inside a frame".into(),
            ));
        }
    }
    Ok(())
}

/// Writes `bytes` and flushes them, for as long as the peer keeps taking them.
pub(crate) async fn write_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    mut bytes: &[u8],
) -> FabricResult<()> {
    let stalled = |_| FabricError::Transport("the peer stopped taking a frame".into());
    let failed = |e| FabricError::Transport(format!("frame write: {e}"));
    while !bytes.is_empty() {
        let written = timeout(STALL_LIMIT, stream.write(bytes))
            .await
            .map_err(stalled)?
            .map_err(failed)?;
        if written == 0 {
            return Err(failed(std::io::ErrorKind::WriteZero.into()));
        }
        bytes = &bytes[written..];
    }
    timeout(STALL_LIMIT, stream.flush())
        .await
        .map_err(stalled)?
        .map_err(failed)
}

/// The time a connected peer has to become one this host has a reason to keep.
pub(crate) struct Probation {
    limit: Duration,
    ends: Instant,
}

impl Probation {
    pub(crate) fn new(limit: Duration) -> Self {
        Self {
            limit,
            ends: Instant::now() + limit,
        }
    }

    /// Waits for `reading`: without limit while the peer is `known`, and otherwise until its time runs out, however many frames it has sent in it. A peer that stops being known starts again.
    pub(crate) async fn wait<T>(
        &mut self,
        reading: impl Future<Output = FabricResult<T>>,
        known: impl Fn() -> bool,
    ) -> FabricResult<T> {
        let mut reading = pin!(reading);
        loop {
            if known() {
                self.ends = Instant::now() + self.limit;
            }
            match timeout_at(self.ends, reading.as_mut()).await {
                Ok(read) => return read,
                Err(_) if known() => {}
                Err(_) => {
                    return Err(FabricError::Denied(
                        "nothing was opened in the time allowed".into(),
                    ))
                }
            }
        }
    }
}
