//! The one question to ask before work, data or a key passes between members, in either direction.

use std::sync::Arc;

#[cfg(feature = "invitations")]
use wire_mesh_invite::{verify_device_certificate, CredentialRefusal};
use wire_mesh_kernel::domain::{
    verify_capability_token, RevocationCheck, TokenRejection, TokenVerdict,
};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CoseSign1, TokenClaims};

use crate::freshness::{Freshness, Standing};
use crate::group::Group;

/// Why nothing passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateRefusal {
    /// This device holds no statement that the group's records are current.
    NoStatement,
    /// The last one ended.
    StatementExpired {
        /// When, in milliseconds since the Unix epoch.
        at: u64,
    },
    /// The peer is no member of the group.
    NotAMember,
    /// The peer's device certificate does not hold.
    #[cfg(feature = "invitations")]
    Certificate(CredentialRefusal),
    /// The token does not hold.
    Token(TokenRejection),
    /// Someone who passed the token on is no member any more, which voids what they passed on.
    DelegatorRemoved(DeviceId),
}

impl std::fmt::Display for GateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GateRefusal::NoStatement => {
                f.write_str("the group's records are not known to be current")
            }
            GateRefusal::StatementExpired { at } => {
                write!(
                    f,
                    "the group's records were last known to be current until {at}"
                )
            }
            GateRefusal::NotAMember => f.write_str("the peer is no member of the group"),
            #[cfg(feature = "invitations")]
            GateRefusal::Certificate(refusal) => write!(f, "the peer's certificate: {refusal}"),
            GateRefusal::Token(rejection) => write!(f, "{rejection}"),
            GateRefusal::DelegatorRemoved(_) => {
                f.write_str("the token was passed on by someone who is no member")
            }
        }
    }
}

impl std::error::Error for GateRefusal {}

/// Whom something may pass to or from, and for how long that holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cleared {
    /// The member.
    pub member: DeviceId,
    /// When it has to be asked again, in milliseconds since the Unix epoch. A removal ends it sooner, so it is asked for each new piece of work and each renewal.
    pub until: u64,
}

/// A token that was passed on between members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegated {
    /// What the token says.
    pub claims: TokenClaims,
    /// Who gave the first of the chain. Whether that is someone with the right to give it is for the caller to say.
    pub root: DeviceId,
    /// As in [`Cleared`].
    pub until: u64,
}

/// Answers for one group whether a peer may work here, and equally whether this device may send the peer work, data or a key.
///
/// It opens for a member while a current statement says that the records which make them one are the last. Work that rests on several groups asks the gate of each. What a member may then do is the host's own rule.
pub struct Gate {
    freshness: Arc<Freshness>,
    revocations: Arc<dyn RevocationCheck>,
}

impl Gate {
    /// The gate of the group that `freshness` keeps. `revocations` ends device certificates and tokens.
    #[must_use]
    pub fn new(freshness: Arc<Freshness>, revocations: Arc<dyn RevocationCheck>) -> Self {
        Gate {
            freshness,
            revocations,
        }
    }

    /// The group while it is known to be current, and until when.
    async fn current(&self) -> Result<(Group, u64), GateRefusal> {
        match self.freshness.standing_group().await {
            (group, Standing::Current { until }) => Ok((group, until)),
            (_, Standing::Lapsed { at }) => Err(GateRefusal::StatementExpired { at }),
            (_, Standing::Unstated) => Err(GateRefusal::NoStatement),
        }
    }

    /// Whether `member` is one, by records known to be current.
    ///
    /// # Errors
    ///
    /// [`GateRefusal`].
    pub async fn member(&self, member: DeviceId) -> Result<Cleared, GateRefusal> {
        let (group, until) = self.current().await?;
        if group.is_member(&member) {
            Ok(Cleared { member, until })
        } else {
            Err(GateRefusal::NotAMember)
        }
    }

    /// Whether `device`, which its connection authenticated, is a member's by `certificate`.
    ///
    /// # Errors
    ///
    /// [`GateRefusal`].
    #[cfg(feature = "invitations")]
    pub async fn device(
        &self,
        device: DeviceId,
        certificate: &CoseSign1,
    ) -> Result<Cleared, GateRefusal> {
        let certified = verify_device_certificate(
            self.freshness.store().verifier(),
            self.freshness.clock(),
            &*self.revocations,
            certificate,
            device,
        )
        .await
        .map_err(GateRefusal::Certificate)?;
        let cleared = self.member(certified.member).await?;
        Ok(Cleared {
            until: cleared.until.min(certified.expires),
            ..cleared
        })
    }

    /// Reads `token`, borne by the member `bearer` on the strength of this group. It holds while the bearer and everyone who passed it on are members, so removing one of them voids what they passed on. What an owner grants outside any group does not come through here.
    ///
    /// # Errors
    ///
    /// [`GateRefusal`].
    pub async fn delegation(
        &self,
        token: &CoseSign1,
        bearer: DeviceId,
    ) -> Result<Delegated, GateRefusal> {
        let (group, until) = self.current().await?;
        let verdict = verify_capability_token(
            self.freshness.store().verifier(),
            self.freshness.clock(),
            &*self.revocations,
            token,
            Some(bearer),
        )
        .await;
        let (claims, effective_expires, root) = match verdict {
            TokenVerdict::Valid {
                claims,
                effective_expires,
                root_issuer,
                ..
            } => (*claims, effective_expires, root_issuer),
            TokenVerdict::Invalid(rejection) => return Err(GateRefusal::Token(rejection)),
        };
        let members = group.members();
        if !members.contains(&bearer) {
            return Err(GateRefusal::NotAMember);
        }
        let malformed = |error: String| GateRefusal::Token(TokenRejection::Malformed(error));
        let mut link = claims.clone();
        // The issuer of every link but the first bore the one before it and passed it on.
        while let Some(before) = link.parent.as_ref().or(link.authorised_by.as_ref()) {
            if !members.contains(&link.issuer) {
                return Err(GateRefusal::DelegatorRemoved(link.issuer));
            }
            link = CoseSign1::decode_bytes(before)
                .map_err(|error| malformed(error.to_string()))?
                .decode_claims()
                .map_err(|error| malformed(error.to_string()))?;
        }
        Ok(Delegated {
            claims,
            root,
            until: until.min(effective_expires),
        })
    }
}
