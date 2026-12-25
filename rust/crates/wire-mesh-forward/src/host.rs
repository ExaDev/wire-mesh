//! The side that has the service.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageError, ManageOk, ManageOutcome};
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_tokio::domain::session::{IncomingManageRequest, ManageRequestHandler};
use wire_mesh_tokio::domain::stream::DEFAULT_STREAM_WINDOW;

use crate::carry::{join, End};
use crate::request::is_command;
use crate::service::Service;

/// How long a target may take to open a connection.
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// A connection to a service. It is closed when it is dropped.
pub trait ServiceConnection: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> ServiceConnection for T {}

/// One connection a peer asks for.
#[derive(Debug, Clone)]
pub struct ForwardRequest {
    /// The device that asks, which its connection or its secure channel authenticated.
    pub caller: DeviceId,
    /// What it asks for.
    pub service: Service,
    /// What it shows to be let in, unchecked.
    pub token: Option<CoseSign1>,
}

/// Why a forward is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardRefusal {
    /// The request is not one for a service.
    Malformed,
    /// The caller may not have this service, or there is none. The two are not told apart, so a caller learns nothing about services it may not have.
    NotAuthorised,
    /// The service did not answer.
    Unreachable,
    /// The caller, or all callers together, hold as many forwards as they may.
    TooMany,
}

impl ForwardRefusal {
    /// The `manage-error` code that names this refusal.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ForwardRefusal::Malformed => "malformed",
            ForwardRefusal::NotAuthorised => "not_authorised",
            ForwardRefusal::Unreachable => "unreachable",
            ForwardRefusal::TooMany => "too_many",
        }
    }
}

/// Decides who may have which service, and opens the connection.
#[async_trait::async_trait]
pub trait ForwardTarget: Send + Sync {
    /// Opens the connection `request` asks for. The check comes first: nothing is looked up or connected to for a caller that may not have the service.
    ///
    /// # Errors
    ///
    /// The [`ForwardRefusal`] the caller is told.
    async fn open(
        &self,
        request: ForwardRequest,
    ) -> Result<Box<dyn ServiceConnection>, ForwardRefusal>;
}

/// How many forwards may be open at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardLimits {
    /// By one caller, over all of its sessions.
    pub per_caller: usize,
    /// By all callers together.
    pub total: usize,
}

impl Default for ForwardLimits {
    /// 32 for each caller and 256 in all. With the default stream window that bounds what is held for a service that has stopped reading to 8 MiB for one caller and 64 MiB in all.
    fn default() -> Self {
        Self {
            per_caller: 32,
            total: 256,
        }
    }
}

/// The forwards one application serves, over every session its handlers are given to.
pub struct ForwardHost {
    target: Arc<dyn ForwardTarget>,
    limits: ForwardLimits,
    /// How many forwards each caller holds. A caller with none has no entry.
    open: Mutex<HashMap<DeviceId, usize>>,
}

impl ForwardHost {
    /// Serves what `target` opens, within `limits`.
    #[must_use]
    pub fn new(target: Arc<dyn ForwardTarget>, limits: ForwardLimits) -> Arc<Self> {
        Arc::new(Self {
            target,
            limits,
            open: Mutex::default(),
        })
    }

    /// The handler for one session, to be registered under [`FORWARD_CONNECT_CAPABILITY`](crate::FORWARD_CONNECT_CAPABILITY). `peer` is the device a direct connection authenticated, or `None` on a session with a relay, whose own requests are then refused.
    #[must_use]
    pub fn handler(self: &Arc<Self>, peer: Option<DeviceId>) -> Arc<ForwardHandler> {
        Arc::new(ForwardHandler {
            host: Arc::clone(self),
            peer,
        })
    }

    /// How many forwards `caller` holds now, over all of its sessions. An application that has two sessions with a peer can wait for this to reach zero before it closes one of them.
    #[must_use]
    pub fn held_by(&self, caller: &DeviceId) -> usize {
        self.counts().get(caller).copied().unwrap_or(0)
    }

    fn counts(&self) -> MutexGuard<'_, HashMap<DeviceId, usize>> {
        // Every change is one entry's, so a panic elsewhere has not torn it.
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn hold(self: &Arc<Self>, caller: DeviceId) -> Option<Held> {
        let mut open = self.counts();
        if open.values().sum::<usize>() >= self.limits.total {
            return None;
        }
        let count = open.get(&caller).copied().unwrap_or(0);
        if count >= self.limits.per_caller {
            return None;
        }
        open.insert(caller, count + 1);
        Some(Held {
            host: Arc::clone(self),
            caller,
        })
    }

    async fn serve(
        self: &Arc<Self>,
        peer: Option<DeviceId>,
        request: IncomingManageRequest,
    ) -> Result<ManageOk, ForwardRefusal> {
        // A relayed request names the device its secure channel authenticated. One with no device came from the relay itself.
        let caller = request
            .from_device
            .or(peer)
            .ok_or(ForwardRefusal::NotAuthorised)?;
        if !is_command(&request.command) {
            return Err(ForwardRefusal::Malformed);
        }
        let service = Service::from_scope(&request.scope).map_err(|_| ForwardRefusal::Malformed)?;
        let held = self.hold(caller).ok_or(ForwardRefusal::TooMany)?;
        let opening = self.target.open(ForwardRequest {
            caller,
            service,
            token: request.token,
        });
        let connection = tokio::time::timeout(OPEN_TIMEOUT, opening)
            .await
            .map_err(|_| ForwardRefusal::Unreachable)??;
        let stream = request
            .streams
            .open(DEFAULT_STREAM_WINDOW)
            .map_err(|_| ForwardRefusal::Unreachable)?;
        let session = CborValue::UInt(stream.session().0);
        tokio::spawn(async move {
            let _held = held;
            // Either end breaking the connection is ordinary, and the other end learns of it from the stream.
            let _ = join(stream, connection, End::Owner).await;
        });
        Ok(ManageOk {
            extra: [("session".to_owned(), session)].into_iter().collect(),
        })
    }
}

/// One forward, counted while this lives.
struct Held {
    host: Arc<ForwardHost>,
    caller: DeviceId,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut open = self.host.counts();
        if let Some(count) = open.get_mut(&self.caller) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.caller);
            }
        }
    }
}

/// Answers one session's requests for forwards. [`ForwardHost::handler`] makes it.
pub struct ForwardHandler {
    host: Arc<ForwardHost>,
    peer: Option<DeviceId>,
}

#[async_trait::async_trait]
impl ManageRequestHandler for ForwardHandler {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        match self.host.serve(self.peer, request).await {
            Ok(ok) => ManageOutcome::Ok(ok),
            Err(refusal) => ManageOutcome::Error(ManageError {
                code: refusal.code().to_owned(),
                message: None,
            }),
        }
    }
}
