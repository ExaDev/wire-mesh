//! From a redeemed invitation to a request that admins answer.

use wire_mesh_core::domain::RevocationCheck;
use wire_mesh_core::ports::{Clock, Identity};
use wire_mesh_invite::{verify_peer_grant, CredentialRefusal};
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::tokens::CoseSign1;

use crate::group::Group;

/// Someone who was invited into the group and is not a member until enough admins admit them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MembershipRequest {
    /// Who would become a member.
    pub member: DeviceId,
    /// The member or admin who invited them.
    pub inviter: DeviceId,
}

/// Why a grant is no request to join the group, or does not hold in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestRefusal {
    /// The grant does not hold.
    Grant(CredentialRefusal),
    /// The grant cannot be read.
    Malformed(String),
    /// The invitation it came from was for no group, or for another one.
    OtherGroup,
    /// Its inviter is neither a member of the group nor an admin.
    Inviter,
    /// Its bearer was removed from the group.
    Removed,
}

impl std::fmt::Display for RequestRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestRefusal::Grant(refusal) => write!(f, "the invitation's grant: {refusal}"),
            RequestRefusal::Malformed(why) => write!(f, "the grant cannot be read: {why}"),
            RequestRefusal::OtherGroup => f.write_str("the invitation was not for this group"),
            RequestRefusal::Inviter => {
                f.write_str("the inviter is neither a member of the group nor an admin")
            }
            RequestRefusal::Removed => f.write_str("its bearer was removed from the group"),
        }
    }
}

impl std::error::Error for RequestRefusal {}

/// Reads the peer grant that redeeming an invitation gave as a request to join `group`. The invitation must have named the group by the text of its [`GroupId`](crate::GroupId). The grant proves who was invited and by whom, so any admin can be shown it.
///
/// `verifier` lends its signature check and nothing of its own.
///
/// # Errors
///
/// [`RequestRefusal`].
pub async fn read_membership_request(
    verifier: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    group: &Group,
    grant: &CoseSign1,
) -> Result<MembershipRequest, RequestRefusal> {
    let claims = grant
        .decode_claims()
        .map_err(|error| RequestRefusal::Malformed(error.to_string()))?;
    let (inviter, member) = (claims.issuer, claims.bearer);
    let granted = verify_peer_grant(verifier, clock, revocations, grant, inviter, member)
        .await
        .map_err(RequestRefusal::Grant)?;
    if granted.group != Some(group.id().to_string()) {
        return Err(RequestRefusal::OtherGroup);
    }
    if !group.terms().admins.contains_key(&inviter) && !group.is_member(&inviter) {
        return Err(RequestRefusal::Inviter);
    }
    Ok(MembershipRequest { member, inviter })
}

/// Checks a peer grant that an invitation into `group` gave, as [`verify_peer_grant`] does, and that nobody's removal has ended it: `granter` has to be a member or an admin still, and `peer` not removed. An invitee whom no admin has answered yet was never removed, so the grant lets them connect and ask.
///
/// It lets the peer connect and no more. Work between the two takes a [`Gate`](crate::Gate).
///
/// Returns when the grant ends, in milliseconds since the Unix epoch.
///
/// # Errors
///
/// [`RequestRefusal`].
pub async fn verify_group_grant(
    verifier: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    group: &Group,
    grant: &CoseSign1,
    granter: DeviceId,
    peer: DeviceId,
) -> Result<u64, RequestRefusal> {
    let granted = verify_peer_grant(verifier, clock, revocations, grant, granter, peer)
        .await
        .map_err(RequestRefusal::Grant)?;
    if granted.group != Some(group.id().to_string()) {
        return Err(RequestRefusal::OtherGroup);
    }
    if !group.terms().admins.contains_key(&granter) && !group.is_member(&granter) {
        return Err(RequestRefusal::Inviter);
    }
    if !group.is_member(&peer) && !group.removals_of(&peer).is_empty() {
        return Err(RequestRefusal::Removed);
    }
    Ok(granted.expires)
}
