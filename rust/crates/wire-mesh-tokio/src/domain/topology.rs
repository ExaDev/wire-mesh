//! Answers `topology.get` on a session.

use wire_mesh_kernel::domain::topology::TopologySource;
use wire_mesh_kernel::wire::introspection::TopologyGetOk;
use wire_mesh_kernel::wire::management::{ManageError, ManageOutcome, ManageParams};
use wire_mesh_kernel::wire::Extra;

use crate::domain::session::{IncomingManageRequest, ManageRequestHandler};

/// Answers an incoming `topology.get` from a [`TopologySource`], ungated: the request's scope and token are not read, as the spec states the verb needs no grant (topology is not a secret, and the same list is already carried in the `topology/peers` extension of an advert). Registering this handler therefore tells any connected peer, authenticated or not, the set of devices the node is connected to or relays for, as it stands when the request arrives; an embedder that does not want that does not register it, and bounding how often a peer may ask is the embedder's. Register it under [`TOPOLOGY_GET_CAPABILITY`](wire_mesh_kernel::domain::topology::TOPOLOGY_GET_CAPABILITY) in a `HandlerRegistry`. A request whose params are not `topology.get` is answered `manage-error { code: "malformed" }`, since reaching this handler at all means the caller believed it was one.
pub struct TopologyGetHandler<S: TopologySource> {
    source: S,
}

impl<S: TopologySource> TopologyGetHandler<S> {
    #[must_use]
    pub fn new(source: S) -> Self {
        TopologyGetHandler { source }
    }
}

#[async_trait::async_trait]
impl<S: TopologySource> ManageRequestHandler for TopologyGetHandler<S> {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        if !matches!(request.command.params, ManageParams::TopologyGet(_)) {
            return ManageOutcome::Error(ManageError {
                code: "malformed".to_owned(),
                message: None,
            });
        }
        ManageOutcome::Ok(
            TopologyGetOk {
                peers: self.source.topology_peers(),
                extra: Extra::new(),
            }
            .into_ok(),
        )
    }
}
