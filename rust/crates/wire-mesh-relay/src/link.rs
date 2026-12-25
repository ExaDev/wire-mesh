//! The sending half of one device's connection, as the hub holds it.

use std::pin::Pin;
use std::time::Duration;

use futures_core::Stream;
use tokio::sync::{watch, RwLock};
use wire_mesh_kernel::ports::{Connection, CoreError};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::Frame;

/// A connection the hub sends through, whose owner can close it while the hub still holds it.
///
/// The hub sends to a device from the task that serves another one, so a device that stops reading would hold up everyone who sends to it. A send that is not taken within the time given marks the device as stalled, and the task that serves it ends its connection.
pub(crate) struct Link {
    connection: RwLock<Box<dyn Connection>>,
    peer: DeviceId,
    send_timeout: Duration,
    stalled: watch::Sender<bool>,
}

impl Link {
    pub(crate) fn new(
        connection: Box<dyn Connection>,
        peer: DeviceId,
        send_timeout: Duration,
    ) -> Self {
        Self {
            connection: RwLock::new(connection),
            peer,
            send_timeout,
            stalled: watch::Sender::new(false),
        }
    }

    /// Resolves once a send was not taken in time.
    pub(crate) async fn stalled(&self) {
        // The sender is part of `self`, so the wait cannot fail while it is borrowed.
        let _ = self.stalled.subscribe().wait_for(|stalled| *stalled).await;
    }

    /// Closes the connection. What was already sent is still delivered.
    pub(crate) async fn shut(&self) {
        // Closing a connection that has already ended is not an error worth reporting.
        let _ = self.connection.write().await.close().await;
    }
}

#[async_trait::async_trait]
impl Connection for Link {
    async fn send(&self, frame: Frame) -> Result<(), CoreError> {
        if *self.stalled.borrow() {
            return Err(CoreError::Transport(
                "the device stopped reading".to_owned(),
            ));
        }
        let sending = async { self.connection.read().await.send(frame).await };
        match tokio::time::timeout(self.send_timeout, sending).await {
            Ok(sent) => sent,
            Err(_) => {
                self.stalled.send_replace(true);
                Err(CoreError::Transport(
                    "the device stopped reading".to_owned(),
                ))
            }
        }
    }

    fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError> {
        Err(CoreError::Transport(
            "the relay reads this connection itself".to_owned(),
        ))
    }

    async fn close(&mut self) -> Result<(), CoreError> {
        self.connection.get_mut().close().await
    }

    fn peer_device_id(&self) -> Option<DeviceId> {
        Some(self.peer)
    }
}
