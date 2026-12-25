//! Peer grants: one member's signed word that another may connect.

use wire_mesh_kernel::domain::mint::{mint_capability_token, MintCapabilityToken, MintError};
use wire_mesh_kernel::domain::RevocationCheck;
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};

use crate::credential::{verify_direct, CredentialRefusal};

/// The capability a peer grant carries (`conformance/spec/registry/core-capabilities.md`).
pub const PEER_CONNECT_CAPABILITY: &str = "peer:connect";

const SCOPE_KIND: &str = "peer";

/// Lets the devices of the member `peer` connect to those of the member whose key is `member`, until `expires` (milliseconds since the Unix epoch). `group` names the group the invitation was for.
///
/// `token_id` is what a revocation names, so a renewed grant keeps the id of the one it follows.
///
/// # Errors
///
/// [`MintError`], as when `expires` is not in the future.
pub async fn mint_peer_grant(
    member: &dyn Identity,
    clock: &dyn Clock,
    token_id: Vec<u8>,
    peer: DeviceId,
    group: Option<String>,
    expires: u64,
) -> Result<CoseSign1, MintError> {
    mint_capability_token(MintCapabilityToken {
        identity: member,
        clock,
        token_id,
        bearer: peer,
        capability: CapabilityVerb(PEER_CONNECT_CAPABILITY.to_owned()),
        scope: CapabilityScope {
            kind: SCOPE_KIND.to_owned(),
            path: group,
        },
        expires,
        not_before: None,
        delegations_remaining: Some(0),
        parent: None,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
}

/// What a valid grant says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedPeer {
    /// The group the invitation it came from was for.
    pub group: Option<String>,
    /// When it ends, in milliseconds since the Unix epoch.
    pub expires: u64,
}

/// Checks that `grant` lets the member `peer` connect to the member `granter` now. `peer` must be what a valid device certificate of the connected device says.
///
/// `identity` lends its signature check and nothing of its own.
///
/// # Errors
///
/// [`CredentialRefusal`], naming the first check that failed.
pub async fn verify_peer_grant(
    identity: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    grant: &CoseSign1,
    granter: DeviceId,
    peer: DeviceId,
) -> Result<GrantedPeer, CredentialRefusal> {
    let claims = verify_direct(
        identity,
        clock,
        revocations,
        grant,
        peer,
        PEER_CONNECT_CAPABILITY,
        SCOPE_KIND,
    )
    .await?;
    if claims.issuer != granter {
        return Err(CredentialRefusal::WrongIssuer);
    }
    Ok(GrantedPeer {
        group: claims.scope.path,
        expires: claims.expires,
    })
}
