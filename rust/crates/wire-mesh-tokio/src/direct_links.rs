//! The connections overwire measures direct links with: the host transport's own, since only its handshake proves which machine is at an address.

use std::net::SocketAddr;

use async_trait::async_trait;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use overwire::{DirectLinkProbe, ProbeSession};

use crate::lane::Lane;
use crate::TokioMeshTransport;

/// A probe has a connection to itself, so nothing queued for the peer delays an answer and the lanes to it stay as they are.
#[async_trait]
impl DirectLinkProbe for TokioMeshTransport {
    async fn open(&self, peer: HostId, addr: &str) -> FabricResult<Box<dyn ProbeSession>> {
        let addr: SocketAddr = addr
            .parse()
            .map_err(|e| FabricError::Transport(format!("{addr} is no address: {e}")))?;
        let lane = self.dial(peer, addr).await?;
        // The greeting comes before any answer, so the first round trip would otherwise include it.
        lane.greeting(self.limits.dial).await?;
        Ok(Box::new(Probed(lane)))
    }
}

struct Probed(Lane);

#[async_trait]
impl ProbeSession for Probed {
    async fn round_trip(&mut self) -> FabricResult<()> {
        self.0.settle().await
    }
}
