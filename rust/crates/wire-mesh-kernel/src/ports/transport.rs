//! The transport port: connect, listen, and per-connection frame
//! send/receive. Signatures carry serialisable frame values only — no
//! socket, TLS, or WebSocket primitives — so a plain TCP adapter, a TLS
//! adapter, a Durable-Object WebSocket adapter, and a WebRTC DataChannel
//! adapter are all interchangeable composition choices.

use core::pin::Pin;

use crate::wire::identity::DeviceId;
use crate::wire::Frame;
use futures_core::Stream;

use crate::ports::{CoreError, SourceTag};

/// A live connection to one peer.
///
/// The inbound frame stream is taken once, up front, and owned by the
/// consumer — a connection delivers its frames to exactly one consumer, in
/// arrival order until close. Making the stream owned (rather than
/// borrowing the connection) keeps the connection full-duplex: frames can
/// be sent while the receive stream is being driven, without borrow
/// contention between the two halves.
#[async_trait::async_trait]
pub trait Connection: Send + Sync {
    /// Send one frame. Resolves when the frame is handed to the transport.
    async fn send(&self, frame: Frame) -> Result<(), CoreError>;

    /// Take the inbound frame stream. One-shot: the stream ends (yields
    /// `None`) when the peer closes or the connection is closed locally;
    /// a second call errors rather than silently handing over an empty
    /// stream.
    fn receive(&mut self) -> Result<Pin<Box<dyn Stream<Item = Frame> + Send>>, CoreError>;

    /// Close the connection. Subsequent sends fail; the receive stream
    /// ends. It waits a bounded time for the frames already sent to leave, so
    /// `Ok` does not say that they arrived.
    async fn close(&mut self) -> Result<(), CoreError>;

    /// Authenticated device-id of the remote peer when the transport adapter
    /// verifies peer certificates (such as mutual TLS), or `None` when the
    /// transport does not authenticate peers.
    fn peer_device_id(&self) -> Option<DeviceId> {
        None
    }

    /// The address this connection was made to, or `None` for one that was accepted and for a transport that does not say. A device names the hub at this address when it proves itself to it, so it must be what was really dialled. A connection that wraps another passes this on.
    fn dialled_address(&self) -> Option<&str> {
        None
    }

    /// Where an accepted connection comes from, or `None` for one that was dialled and for a transport that does not say. A hub shares some of its limits between the connections of one source. A connection that wraps another passes this on.
    fn source(&self) -> Option<SourceTag> {
        None
    }
}

/// Callback invoked with each accepted inbound connection.
pub type OnConnection = std::sync::Arc<dyn Fn(Box<dyn Connection>) + Send + Sync>;

/// Why a listener stopped, once it has.
pub type Stopped = Pin<Box<dyn core::future::Future<Output = CoreError> + Send>>;

/// Keeps a listener alive; dropping it stops listening.
pub trait ListenGuard: Send {
    /// The address actually listening on, in the adapter's own address
    /// syntax — mirroring the TypeScript port's `Listener.address: string`.
    /// A caller may listen on port 0 and needs the OS-assigned address
    /// handed back; socket-shaped accessors stay on the adapter's own
    /// guard type, not on this provider-neutral port.
    fn address(&self) -> String;

    /// Resolves with the reason once this listener no longer accepts connections, and never while it does. A listener retries errors that can pass, so a resolved future means its owner must listen again or give up. The future is independent of the guard and also resolves after the guard is dropped.
    fn stopped(&self) -> Stopped;
}

/// The transport port.
#[async_trait::async_trait]
pub trait Transport: Send + Sync {
    /// Connect to a peer at `address` (adapter-defined address syntax).
    async fn connect(&self, address: &str) -> Result<Box<dyn Connection>, CoreError>;

    /// Listen for inbound connections at `address`, invoking `on_connection`
    /// with each one. The returned guard keeps the listener alive; dropping
    /// it stops listening. An address of port 0 binds an OS-assigned port,
    /// queryable on the adapter's guard type.
    async fn listen(
        &self,
        address: &str,
        on_connection: OnConnection,
    ) -> Result<Box<dyn ListenGuard>, CoreError>;
}
