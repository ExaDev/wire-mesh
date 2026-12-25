//! From a redeemed invitation to a request that admins answer.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock};

use wire_mesh_invite::{verify_peer_grant, CredentialRefusal, Removals};
use wire_mesh_kernel::domain::RevocationCheck;
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::CoseSign1;

use crate::freshness::{Freshness, Standing};
use crate::group::Group;
use crate::record::RecordHash;
use crate::store::GroupStore;

/// Someone who was invited into the group and is not a member until enough admins admit them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipRequest {
    /// Who would become a member.
    pub member: DeviceId,
    /// The member or admin who invited them.
    pub inviter: DeviceId,
    /// The removals of `member` that count. Show them to the admin, who admits someone removed only by confirming each to [`Admin::admit`](crate::Admin::admit).
    pub removals: BTreeSet<RecordHash>,
}

/// A peer grant that holds in a group, and how far the group's records can be relied on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedGroupGrant {
    /// When the grant ends, in milliseconds since the Unix epoch.
    pub expires: u64,
    /// Whether the records it was judged by are known to be current. While they are not, the peer may have been removed since, and the connection is for passing on the group's records alone.
    pub standing: Standing,
}

/// The groups this device keeps, for an [`InvitationBook`](wire_mesh_invite::InvitationBook) to ask whom they have removed. An invitation names a group by the text of its [`GroupId`](crate::GroupId).
///
/// A group that is not here has removed nobody, so give each to [`KeptGroups::keep`] when the device starts to keep it.
#[derive(Default)]
pub struct KeptGroups(RwLock<BTreeMap<String, Arc<GroupStore>>>);

impl KeptGroups {
    /// Answers for the group in `store` from now on.
    pub fn keep(&self, store: Arc<GroupStore>) {
        let mut groups = self.0.write().unwrap_or_else(PoisonError::into_inner);
        groups.insert(store.id().to_string(), store);
    }
}

#[async_trait::async_trait]
impl Removals for KeptGroups {
    async fn is_removed(&self, group: &str, member: DeviceId) -> bool {
        let store = {
            let groups = self.0.read().unwrap_or_else(PoisonError::into_inner);
            groups.get(group).cloned()
        };
        match store {
            Some(store) => store.group().await.is_removed(&member),
            None => false,
        }
    }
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
    let removals = group.removals_of(&member);
    Ok(MembershipRequest {
        member,
        inviter,
        removals,
    })
}

/// Checks a peer grant that an invitation into `group` gave, as [`verify_peer_grant`] does, and that nobody's removal has ended it: `granter` has to be a member or an admin still, and `peer` not removed. An invitee whom no admin has answered yet was never removed, so the grant lets them connect and ask.
///
/// It lets the peer connect and no more. Work between the two takes a [`Gate`](crate::Gate). A lapsed statement is no refusal, because a connection is how a host gets the next one, but the result says so.
///
/// # Errors
///
/// [`RequestRefusal`].
pub async fn verify_group_grant(
    verifier: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    freshness: &Freshness,
    grant: &CoseSign1,
    granter: DeviceId,
    peer: DeviceId,
) -> Result<VerifiedGroupGrant, RequestRefusal> {
    let (group, standing) = freshness.standing_group().await;
    let granted = verify_peer_grant(verifier, clock, revocations, grant, granter, peer)
        .await
        .map_err(RequestRefusal::Grant)?;
    if granted.group != Some(group.id().to_string()) {
        return Err(RequestRefusal::OtherGroup);
    }
    if !group.terms().admins.contains_key(&granter) && !group.is_member(&granter) {
        return Err(RequestRefusal::Inviter);
    }
    if group.is_removed(&peer) {
        return Err(RequestRefusal::Removed);
    }
    Ok(VerifiedGroupGrant {
        expires: granted.expires,
        standing,
    })
}
