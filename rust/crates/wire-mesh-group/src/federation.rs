//! Whether what somebody shows lets them do something here, when it rests on a group's grant (`conformance/spec/grants.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[cfg(feature = "invitations")]
use wire_mesh_invite::{verify_device_certificate, CredentialRefusal};
use wire_mesh_kernel::domain::tokens::MAX_CHAIN_DEPTH;
use wire_mesh_kernel::domain::{
    verify_link, widening, Limits, RevocationCheck, TokenRejection, Widening,
};
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
#[cfg(feature = "invitations")]
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb};

use crate::freshness::{Freshness, Standing};
use crate::gate::GateRefusal;
use crate::grant::{widened, Credential};
use crate::group::Group;
use crate::record::{GrantHash, GroupId, RecordError};

/// Something that may be done, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Right {
    /// What.
    pub capability: CapabilityVerb,
    /// Where. As a rule, or as a grant's ceiling, it stands for everything within it.
    pub scope: CapabilityScope,
}

impl Right {
    /// Whether whoever may do this may do `other`.
    fn covers(&self, other: &Right) -> bool {
        self.capability == other.capability && other.scope.is_within(&self.scope)
    }
}

/// Whose word a credential goes back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// A group's, by M of its admins.
    Group(GroupId),
    /// One member's, such as the owner of the host.
    Member(DeviceId),
}

/// The host owner's own rules, which are the last word. Nothing a peer sends changes them, and by default they allow nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    /// What may be done here on the word of each. The owner is listed like anyone else.
    pub honours: BTreeMap<Source, Vec<Right>>,
    /// Members and devices that get nothing here, whoever grants it. Through a blocked member nobody else gets anything either.
    pub blocked: BTreeSet<DeviceId>,
}

/// Why a credential lets its holder do nothing here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantRefusal {
    /// Part of it cannot be read.
    Malformed(RecordError),
    /// A token in it does not hold: it is expired, revoked by its issuer or badly signed.
    Token(TokenRejection),
    /// It rests on this group, which is not kept here.
    UnknownGroup(GroupId),
    /// It rests on this group, whose records are not known to be current here.
    NotCurrent {
        /// The group.
        group: GroupId,
        /// [`GateRefusal::NoStatement`] or [`GateRefusal::StatementExpired`].
        refusal: GateRefusal,
    },
    /// Neither who holds it, or passed it on, nor a group kept here that they could belong to is who it was given to.
    NotTheBearer(DeviceId),
    /// It was given to a group, and who holds it or passed it on is no member of that group now.
    NotAMember {
        /// The group.
        group: GroupId,
        /// Who.
        member: DeviceId,
    },
    /// The group's admin chain does not name the grant: M admins never signed for it, or have withdrawn it.
    NotInForce {
        /// The group.
        group: GroupId,
        /// The grant.
        grant: GrantHash,
    },
    /// The grant has ended.
    Expired {
        /// When, in milliseconds since the Unix epoch.
        at: u64,
    },
    /// Someone passed on more than they had.
    Widened(Widening),
    /// It was passed on too many times to follow.
    TooLong,
    /// It grants something else.
    OtherCapability,
    /// What is asked for is outside the scope it grants.
    AboveTheCeiling,
    /// The host's owner does not allow it on the word of whom it goes back to.
    NotAllowed(Source),
    /// The host's owner has blocked who holds it or passed it on.
    Blocked(DeviceId),
    /// The device certificate of whoever shows it does not hold.
    #[cfg(feature = "invitations")]
    Certificate(CredentialRefusal),
}

impl GrantRefusal {
    /// The refusal as a short name, for a `manage-error` or a log. The conformance vectors use these.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            GrantRefusal::Malformed(_) => "malformed",
            GrantRefusal::Token(_) => "token",
            GrantRefusal::UnknownGroup(_) => "unknown-group",
            GrantRefusal::NotCurrent { .. } => "not-current",
            GrantRefusal::NotTheBearer(_) => "not-the-bearer",
            GrantRefusal::NotAMember { .. } => "not-a-member",
            GrantRefusal::NotInForce { .. } => "not-in-force",
            GrantRefusal::Expired { .. } => "expired",
            GrantRefusal::Widened(Widening::Capability) => "another-capability",
            GrantRefusal::Widened(Widening::Scope) => "wider-scope",
            GrantRefusal::Widened(Widening::Expiry) => "later-expiry",
            GrantRefusal::Widened(Widening::Depth) => "too-deep",
            GrantRefusal::TooLong => "too-long",
            GrantRefusal::OtherCapability => "other-capability",
            GrantRefusal::AboveTheCeiling => "above-the-ceiling",
            GrantRefusal::NotAllowed(_) => "not-allowed",
            GrantRefusal::Blocked(_) => "blocked",
            #[cfg(feature = "invitations")]
            GrantRefusal::Certificate(_) => "certificate",
        }
    }
}

impl std::fmt::Display for GrantRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GrantRefusal::Malformed(error) => write!(f, "the grant cannot be read: {error}"),
            GrantRefusal::Token(rejection) => write!(f, "{rejection}"),
            GrantRefusal::UnknownGroup(group) => write!(f, "the group {group} is not kept here"),
            GrantRefusal::NotCurrent { group, refusal } => write!(f, "group {group}: {refusal}"),
            GrantRefusal::NotTheBearer(_) => f.write_str("it was granted to someone else"),
            GrantRefusal::NotAMember { group, .. } => write!(
                f,
                "it was granted to the group {group}, and who holds it or passed it on is no member"
            ),
            GrantRefusal::NotInForce { group, .. } => {
                write!(f, "the grant is not in force in the group {group}")
            }
            GrantRefusal::Expired { at } => write!(f, "the grant ended at {at}"),
            GrantRefusal::Widened(widening) => f.write_str(widened(*widening)),
            GrantRefusal::TooLong => f.write_str("it was passed on too many times"),
            GrantRefusal::OtherCapability => f.write_str("it grants something else"),
            GrantRefusal::AboveTheCeiling => {
                f.write_str("what is asked for is outside the scope it grants")
            }
            GrantRefusal::NotAllowed(_) => f.write_str("the host's owner does not allow it"),
            GrantRefusal::Blocked(_) => {
                f.write_str("the host's owner has blocked who holds it or passed it on")
            }
            #[cfg(feature = "invitations")]
            GrantRefusal::Certificate(refusal) => write!(f, "the peer's certificate: {refusal}"),
        }
    }
}

impl std::error::Error for GrantRefusal {}

impl From<RecordError> for GrantRefusal {
    fn from(error: RecordError) -> Self {
        GrantRefusal::Malformed(error)
    }
}

/// What a credential comes to that holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    /// Who may do it.
    pub member: DeviceId,
    /// Whose word it goes back to.
    pub source: Source,
    /// The groups' grants it rests on, the first given last. What everyone does under one of them can be counted together.
    pub grants: Vec<GrantHash>,
    /// The members who granted it or passed it on, the first of them last.
    pub passed_on_by: Vec<DeviceId>,
    /// The groups it rests on. When one of them has no current statement any more, what it allowed stops after the host's grace.
    pub groups: BTreeSet<GroupId>,
    /// When it has to be asked again, in milliseconds since the Unix epoch. A removal or a withdrawal ends it sooner, so it is asked for each new piece of work and each renewal.
    pub until: u64,
}

/// By what the groups are judged that a credential rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    /// By records that a statement says are current, and for their members only.
    Statements,
    /// By the records held, and for all whom these name. Only to pass on the records themselves.
    #[cfg(feature = "invitations")]
    Records,
}

/// A group as one question sees it, however often the credential comes back to it.
struct Seen {
    group: Group,
    /// Who may act for it.
    bearers: BTreeSet<DeviceId>,
}

/// One link of a credential, once it holds by itself.
struct Link {
    bearer: DeviceId,
    right: Right,
    expires: u64,
    /// When it stops holding, which a token can set before its expiry.
    ends: u64,
    delegations_remaining: Option<u64>,
    source: Source,
    parent: Option<Vec<u8>>,
}

impl Link {
    fn limits(&self) -> Limits<'_> {
        Limits {
            capability: &self.right.capability,
            scope: &self.right.scope,
            expires: self.expires,
            delegations_remaining: self.delegations_remaining,
        }
    }
}

/// The groups a host keeps, its own and those that its own deal with, and what it needs to judge what they grant.
///
/// The sending side has the same duty: before a requester sends work, data or a key to a host it reaches through a group, it asks that group's [`Gate`](crate::Gate).
pub struct Federation {
    groups: BTreeMap<GroupId, Arc<Freshness>>,
    verifier: Arc<dyn Identity>,
    clock: Arc<dyn Clock>,
    revocations: Arc<dyn RevocationCheck>,
}

impl Federation {
    /// Judges by the records of `groups`. `verifier` lends its signature check and nothing of its own. `revocations` ends device certificates and tokens.
    #[must_use]
    pub fn new(
        groups: impl IntoIterator<Item = Arc<Freshness>>,
        verifier: Arc<dyn Identity>,
        clock: Arc<dyn Clock>,
        revocations: Arc<dyn RevocationCheck>,
    ) -> Self {
        Federation {
            groups: groups
                .into_iter()
                .map(|freshness| (freshness.store().id(), freshness))
                .collect(),
            verifier,
            clock,
            revocations,
        }
    }

    /// Whether `member` may do `wanted` here by `credential`: every link of it holds and goes no further than the one before, whoever passed it on had it to pass on, each group it rests on has a current statement here, and the owner's `rules` allow it on the word of whom it goes back to.
    ///
    /// # Errors
    ///
    /// [`GrantRefusal`].
    pub async fn check(
        &self,
        credential: &Credential,
        member: DeviceId,
        wanted: &Right,
        rules: &Rules,
    ) -> Result<Granted, GrantRefusal> {
        let granted = self
            .follow(credential, member, wanted, By::Statements)
            .await?;
        if let Some(blocked) = std::iter::once(&member)
            .chain(&granted.passed_on_by)
            .find(|one| rules.blocked.contains(one))
        {
            return Err(GrantRefusal::Blocked(*blocked));
        }
        let honours = rules.honours.get(&granted.source);
        if !honours
            .into_iter()
            .flatten()
            .any(|right| right.covers(wanted))
        {
            return Err(GrantRefusal::NotAllowed(granted.source));
        }
        Ok(granted)
    }

    /// The same for the member whose `device` this is by `certificate`. Its connection authenticated the device.
    ///
    /// # Errors
    ///
    /// [`GrantRefusal`].
    #[cfg(feature = "invitations")]
    pub async fn check_device(
        &self,
        credential: &Credential,
        device: DeviceId,
        certificate: &CoseSign1,
        wanted: &Right,
        rules: &Rules,
    ) -> Result<Granted, GrantRefusal> {
        let certified = verify_device_certificate(
            &*self.verifier,
            &*self.clock,
            &*self.revocations,
            certificate,
            device,
        )
        .await
        .map_err(GrantRefusal::Certificate)?;
        if rules.blocked.contains(&device) {
            return Err(GrantRefusal::Blocked(device));
        }
        let granted = self
            .check(credential, certified.member, wanted, rules)
            .await?;
        Ok(Granted {
            until: granted.until.min(certified.expires),
            ..granted
        })
    }

    /// Whether `credential` lets `bearer` see the records of `group`, which granted it. This takes no current statement, because a device that has none gets one this way.
    #[cfg(feature = "invitations")]
    pub(crate) async fn shows_records(
        &self,
        credential: &Credential,
        bearer: DeviceId,
        group: GroupId,
        records: &Right,
    ) -> bool {
        self.follow(credential, bearer, records, By::Records)
            .await
            .is_ok_and(|granted| granted.source == Source::Group(group))
    }

    async fn see(&self, id: GroupId, by: By) -> Result<(Seen, u64), GrantRefusal> {
        let freshness = self.groups.get(&id).ok_or(GrantRefusal::UnknownGroup(id))?;
        match by {
            By::Statements => {
                let refused = |refusal| GrantRefusal::NotCurrent { group: id, refusal };
                let (group, standing) = freshness.standing_group().await;
                let until = match standing {
                    Standing::Current { until } => until,
                    Standing::Lapsed { at } => {
                        return Err(refused(GateRefusal::StatementExpired { at }))
                    }
                    Standing::Unstated => return Err(refused(GateRefusal::NoStatement)),
                };
                let bearers = group.members();
                Ok((Seen { group, bearers }, until))
            }
            #[cfg(feature = "invitations")]
            By::Records => {
                let (group, bearers) = freshness.named().await;
                Ok((Seen { group, bearers }, u64::MAX))
            }
        }
    }

    /// Follows `credential` from `holder` back to whoever gave the first of it, for `wanted`.
    async fn follow(
        &self,
        credential: &Credential,
        holder: DeviceId,
        wanted: &Right,
        by: By,
    ) -> Result<Granted, GrantRefusal> {
        let mut granted = Granted {
            member: holder,
            source: Source::Member(holder),
            grants: Vec::new(),
            passed_on_by: Vec::new(),
            groups: BTreeSet::new(),
            until: u64::MAX,
        };
        let mut seen: BTreeMap<GroupId, Seen> = BTreeMap::new();
        let mut at = credential.clone();
        let mut below: Option<Link> = None;
        for _ in 0..MAX_CHAIN_DEPTH {
            let link = self.link(&at).await?;
            // Who has to have borne this link: whoever shows it, or passed it on.
            let holder = match below.as_ref().map(|below| below.source) {
                None => holder,
                Some(Source::Member(member)) => member,
                Some(Source::Group(group)) => DeviceId(group.0),
            };
            let borne_by = (link.bearer != holder).then_some(GroupId(link.bearer.0));
            if borne_by.is_some_and(|group| !self.groups.contains_key(&group)) {
                return Err(GrantRefusal::NotTheBearer(holder));
            }
            let made_by = match link.source {
                Source::Group(group) => Some(group),
                Source::Member(_) => None,
            };
            for group in borne_by.into_iter().chain(made_by) {
                if let std::collections::btree_map::Entry::Vacant(entry) = seen.entry(group) {
                    let (view, until) = self.see(group, by).await?;
                    entry.insert(view);
                    granted.groups.insert(group);
                    granted.until = granted.until.min(until);
                }
            }
            if let Some(group) = borne_by {
                if !seen[&group].bearers.contains(&holder) {
                    return Err(GrantRefusal::NotAMember {
                        group,
                        member: holder,
                    });
                }
            }
            match &at {
                Credential::Grant(grant) => {
                    let hash = grant.hash();
                    if !seen[&grant.group].group.grants().contains(&hash) {
                        return Err(GrantRefusal::NotInForce {
                            group: grant.group,
                            grant: hash,
                        });
                    }
                    if grant.expires <= self.clock.now_unix_ms() {
                        return Err(GrantRefusal::Expired { at: grant.expires });
                    }
                    granted.grants.push(hash);
                }
                Credential::Token(_) => {
                    if let Source::Member(issuer) = link.source {
                        granted.passed_on_by.push(issuer);
                    }
                }
            }
            match &below {
                Some(below) => {
                    if let Some(widened) = widening(below.limits(), link.limits()) {
                        return Err(GrantRefusal::Widened(widened));
                    }
                }
                None if link.right.capability != wanted.capability => {
                    return Err(GrantRefusal::OtherCapability)
                }
                None if !link.right.covers(wanted) => return Err(GrantRefusal::AboveTheCeiling),
                None => {}
            }
            granted.until = granted.until.min(link.ends);
            granted.source = link.source;
            match &link.parent {
                None => return Ok(granted),
                Some(parent) => at = Credential::decode(parent)?,
            }
            below = Some(link);
        }
        Err(GrantRefusal::TooLong)
    }

    /// Reads one link, and checks a token as far as it can be without the others.
    async fn link(&self, at: &Credential) -> Result<Link, GrantRefusal> {
        Ok(match at {
            Credential::Grant(grant) => Link {
                bearer: grant.bearer,
                right: Right {
                    capability: grant.capability.clone(),
                    scope: grant.scope.clone(),
                },
                expires: grant.expires,
                ends: grant.expires,
                delegations_remaining: Some(grant.delegations_remaining),
                source: Source::Group(grant.group),
                parent: grant.parent.clone(),
            },
            Credential::Token(token) => {
                let claims = verify_link(&*self.verifier, &*self.clock, &*self.revocations, token)
                    .await
                    .map_err(GrantRefusal::Token)?;
                if claims.authorised_by.is_some() {
                    return Err(GrantRefusal::Token(TokenRejection::AuthorisationInvalid(
                        "a token under a group's grant is passed on, and not minted by authority",
                    )));
                }
                Link {
                    bearer: claims.bearer,
                    right: Right {
                        capability: claims.capability,
                        scope: claims.scope,
                    },
                    expires: claims.expires,
                    ends: claims.expires.min(claims.valid_until.unwrap_or(u64::MAX)),
                    delegations_remaining: claims.delegations_remaining,
                    source: Source::Member(claims.issuer),
                    parent: claims.parent,
                }
            }
        })
    }
}
