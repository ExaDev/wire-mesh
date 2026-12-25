//! The accept loop every listening adapter runs, and how its owner learns that it has stopped.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::AbortHandle;

use wire_mesh_kernel::ports::{CoreError, Stopped};

/// The wait after the first failed `accept` of a run. It doubles with each further failure.
const FIRST_BACKOFF: Duration = Duration::from_millis(10);
/// The longest wait between attempts, and so the longest a listener stays deaf after the cause of its failures has passed.
const MAX_BACKOFF: Duration = Duration::from_secs(1);

/// Whether `error` says the listening socket itself is unusable. Every other error, running out of file descriptors or memory among them, can pass, so the set is closed and anything unlisted is retried.
fn is_fatal(error: &io::Error) -> bool {
    #[cfg(unix)]
    const FATAL: [i32; 3] = [libc::EBADF, libc::EINVAL, libc::ENOTSOCK];
    // WSAEBADF, WSAEINVAL and WSAENOTSOCK.
    #[cfg(windows)]
    const FATAL: [i32; 3] = [10009, 10022, 10038];
    error
        .raw_os_error()
        .is_some_and(|code| FATAL.contains(&code))
}

/// Whether `error` concerns only the connection that was waiting, so the next one can be accepted at once.
fn is_per_connection(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

/// Hands every connection `accept` yields to `on_accept`, retrying with a capped backoff for as long as the errors are ones that can pass. Returns only when the listening socket is unusable, with the reason. `label` names the listener in that reason and in the log.
pub async fn accept_until_fatal<T, F>(
    label: &str,
    mut accept: impl FnMut() -> F,
    mut on_accept: impl FnMut(T),
) -> CoreError
where
    F: Future<Output = io::Result<T>>,
{
    let mut backoff = None;
    loop {
        match accept().await {
            Ok(accepted) => {
                if backoff.take().is_some() {
                    eprintln!("{label} listener is accepting again");
                }
                on_accept(accepted);
            }
            Err(error) if is_fatal(&error) => {
                return CoreError::Transport(format!("{label} listener stopped: {error}"));
            }
            Err(error) if is_per_connection(&error) => tokio::task::yield_now().await,
            Err(error) => {
                let wait = match backoff {
                    None => {
                        eprintln!("{label} accept failed, retrying: {error}");
                        FIRST_BACKOFF
                    }
                    Some(previous) => MAX_BACKOFF.min(previous * 2),
                };
                backoff = Some(wait);
                tokio::time::sleep(wait).await;
            }
        }
    }
}

/// Whether a set of listeners is still running. Clones share it, and the first reason reported is the one kept.
#[derive(Debug, Clone)]
pub struct ListenerStatus(Arc<watch::Sender<Option<CoreError>>>);

impl Default for ListenerStatus {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(None)))
    }
}

/// Reports a listener task that ends without giving a reason, because it panicked or was aborted.
struct Report(ListenerStatus);

impl Drop for Report {
    fn drop(&mut self) {
        self.0.report(CoreError::Transport(
            "the listener task ended unexpectedly or was aborted".to_owned(),
        ));
    }
}

impl ListenerStatus {
    fn report(&self, reason: CoreError) {
        self.0.send_if_modified(|current| {
            let first = current.is_none();
            if first {
                *current = Some(reason);
            }
            first
        });
    }

    /// Runs `listening` as a task and records why it ended, whether it returned a reason, panicked or was aborted through the returned handle. Must be called inside a Tokio runtime.
    pub fn spawn(
        &self,
        listening: impl Future<Output = CoreError> + Send + 'static,
    ) -> AbortHandle {
        let report = Report(self.clone());
        tokio::spawn(async move {
            let reason = listening.await;
            eprintln!("{reason}");
            report.0.report(reason);
        })
        .abort_handle()
    }

    /// Resolves with the reason once a listener has stopped, and never while all are running.
    pub fn stopped(&self) -> Stopped {
        let mut changes = self.0.subscribe();
        Box::pin(async move {
            let ended = changes
                .wait_for(Option::is_some)
                .await
                .ok()
                .and_then(|reason| reason.clone());
            ended.unwrap_or_else(|| CoreError::Transport("the listener was discarded".to_owned()))
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::collections::VecDeque;

    use tokio::time::Instant;

    use super::*;

    fn os_error(code: i32) -> io::Error {
        io::Error::from_raw_os_error(code)
    }

    /// Plays `script` as successive `accept` results, then reports the socket unusable.
    async fn run(script: Vec<io::Result<u32>>) -> (Vec<(u32, Duration)>, CoreError) {
        let mut script = VecDeque::from(script);
        let start = Instant::now();
        let mut served = Vec::new();
        let reason = accept_until_fatal(
            "test",
            || {
                let next = script
                    .pop_front()
                    .unwrap_or_else(|| Err(os_error(libc::EBADF)));
                async move { next }
            },
            |connection| served.push((connection, start.elapsed())),
        )
        .await;
        (served, reason)
    }

    #[tokio::test(start_paused = true)]
    async fn errors_that_pass_do_not_stop_the_listener() {
        let mut script: Vec<_> = (0..500).map(|_| Err(os_error(libc::EMFILE))).collect();
        script.push(Ok(1));
        let (served, _) = run(script).await;
        assert_eq!(served.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_backoff_is_capped_and_resets_after_a_success() {
        let failures = 20;
        let mut script: Vec<_> = (0..failures).map(|_| Err(os_error(libc::ENFILE))).collect();
        script.extend([Ok(1), Err(os_error(libc::ENFILE)), Ok(2)]);
        let (served, _) = run(script).await;
        let [(_, first), (_, second)] = served[..] else {
            panic!("served {served:?}");
        };
        assert!(first <= MAX_BACKOFF * failures);
        assert_eq!(second - first, FIRST_BACKOFF);
    }

    #[tokio::test(start_paused = true)]
    async fn an_aborted_connection_is_retried_without_waiting() {
        let (served, _) = run(vec![Err(io::ErrorKind::ConnectionAborted.into()), Ok(1)]).await;
        assert_eq!(served, [(1, Duration::ZERO)]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unusable_socket_stops_the_listener() {
        for code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
            let (served, reason) = run(vec![Err(os_error(code)), Ok(1)]).await;
            assert!(served.is_empty());
            assert!(reason.to_string().contains("test listener stopped"));
        }
    }

    #[tokio::test]
    async fn the_owner_is_told_why_a_listener_stopped() {
        let status = ListenerStatus::default();
        status.spawn(async { CoreError::Transport("gone".to_owned()) });
        assert_eq!(
            status.stopped().await,
            CoreError::Transport("gone".to_owned())
        );
    }

    #[tokio::test]
    async fn the_owner_is_told_when_a_listener_task_panics() {
        let status = ListenerStatus::default();
        status.spawn(async { panic!("callback") });
        assert!(status.stopped().await.to_string().contains("unexpectedly"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_running_listener_is_not_reported_stopped() {
        let status = ListenerStatus::default();
        status.spawn(std::future::pending());
        let waited = tokio::time::timeout(Duration::from_secs(60), status.stopped()).await;
        assert!(waited.is_err());
    }
}
