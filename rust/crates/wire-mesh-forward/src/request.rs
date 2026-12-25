//! The command that asks for a forward (`conformance/spec/forward.md`).

use std::time::Duration;

use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageCommand, ManageParams};
use wire_mesh_kernel::wire::tokens::{CapabilityVerb, CoseSign1};
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_tokio::domain::session::{OpenStreamError, Session};
use wire_mesh_tokio::domain::stream::{ByteStream, StreamError, DEFAULT_STREAM_WINDOW};

use crate::service::Service;

/// The capability a forward needs, and the verb its command is sent under. Register a [`ForwardHandler`](crate::ForwardHandler) under it.
pub const FORWARD_CONNECT_CAPABILITY: &str = "forward:connect";

/// The command inside the request's parameters.
const COMMAND: &str = "forward.open";

/// The channel of the connection's bytes, in both directions.
pub(crate) const CHANNEL: &str = "data";

/// How long to wait for the answer. A request that times out through a relay ends every stream with that peer, so this is well over the time [`ForwardHost`](crate::ForwardHost) takes to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) fn command() -> ManageCommand {
    ManageCommand {
        verb: CapabilityVerb(FORWARD_CONNECT_CAPABILITY.to_owned()),
        params: ManageParams::Json(
            [("verb".to_owned(), CborValue::Text(COMMAND.to_owned()))]
                .into_iter()
                .collect(),
        ),
    }
}

pub(crate) fn is_command(command: &ManageCommand) -> bool {
    matches!(command.params, ManageParams::Json(_)) && command.params.command_verb() == COMMAND
}

/// The way to the peer that has the service.
#[derive(Clone, Copy)]
pub struct ForwardVia<'a> {
    /// The session with that peer, or with a relay both are on.
    pub session: &'a Session,
    /// The peer, when the session is with a relay.
    pub through_relay_to: Option<DeviceId>,
}

/// Asks the peer at the end of `via` for a connection to `service`. `token` is what lets this device have it, when the peer asks for one. The stream is then joined to a connection with [`carry`](crate::carry()).
///
/// # Errors
///
/// [`OpenStreamError`]. A refusal carries one of the codes of `forward.md`.
pub async fn open_forward(
    via: ForwardVia<'_>,
    service: &Service,
    token: Option<CoseSign1>,
) -> Result<ByteStream, OpenStreamError> {
    let scope = service.scope().map_err(|_| {
        OpenStreamError::Stream(StreamError::Refused("the scope does not name one service"))
    })?;
    let (timeout, window) = (Some(ANSWER_TIMEOUT), DEFAULT_STREAM_WINDOW);
    let (_, stream) = match via.through_relay_to {
        None => {
            via.session
                .open_stream(command(), scope, token, timeout, window)
                .await?
        }
        Some(peer) => {
            via.session
                .open_stream_via(peer, command(), scope, token, timeout, window)
                .await?
        }
    };
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_kernel::domain::bytes_from_hex;
    use wire_mesh_kernel::wire::{decode_frame, Frame};

    #[test]
    fn the_command_is_the_one_the_vector_holds() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../../conformance/frames.v1.json"))
                .expect("json");
        let wire = vectors["vectors"]
            .as_array()
            .expect("vectors")
            .iter()
            .find(|vector| vector["name"] == "manage_request_v1_forward_open")
            .and_then(|vector| vector["wire_hex"].as_str())
            .and_then(bytes_from_hex)
            .expect("the vector");
        let Frame::ManageRequest(request) = decode_frame(&wire).expect("frame") else {
            panic!("not a manage-request");
        };
        assert_eq!(request.command, command());
        assert!(is_command(&request.command));
        assert_eq!(
            Service::from_scope(&request.scope),
            Ok(Service::Tcp {
                host: "localhost".to_owned(),
                port: 8080
            })
        );
    }
}
