//! The port that opens a direct path to a peer which so far is reached only through a relay. The domain decides whom to connect to, carries the signalling and seals what the path will carry; an adapter owns the sockets and the way through a NAT.

use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::transport::WireCandidate;

use crate::ports::{Connection, CoreError};

/// What both ends know once each has the other's `candidates` and `sync-punch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PunchTerms {
    /// This side's device.
    pub local: DeviceId,
    /// The device at the far end.
    pub peer: DeviceId,
    /// The nonce this side sent.
    pub local_nonce: u64,
    /// The nonce the peer sent. The two nonces are secret to the two devices, since both travelled sealed.
    pub peer_nonce: u64,
    /// The addresses the peer said it might be reached at.
    pub peer_candidates: Vec<WireCandidate>,
}

/// Starts attempts at a direct path.
#[async_trait::async_trait]
pub trait PathFinder: Send + Sync {
    /// Opens what one attempt needs and finds the addresses this side might be reached at through it.
    async fn begin(&self) -> Result<Box<dyn PathAttempt>, CoreError>;
}

/// One attempt at a direct path to one peer.
#[async_trait::async_trait]
pub trait PathAttempt: Send {
    /// The addresses to send the peer.
    fn candidates(&self) -> Vec<WireCandidate>;

    /// Opens the path, in a time the adapter bounds. The peer does the same at about the same time. The connection returned delivers frames reliably and in order, and its far end has shown that it knows both nonces. Dropping the future abandons the call, after which another with other terms may be made; it fails if the abandoned one had already used up what the attempt held.
    async fn open(&mut self, terms: PunchTerms) -> Result<Box<dyn Connection>, CoreError>;
}
