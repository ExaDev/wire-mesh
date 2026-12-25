//! Signing as an admin, without ever contradicting what was signed before.

use std::collections::BTreeSet;
use std::sync::Arc;

use wire_mesh_kernel::ports::{CoreError, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::grant::{GrantError, GroupGrant};
use crate::group::Refusal;
use crate::record::{Action, AdminClaims, Claims, EntryClaims, GrantHash, Record, RecordHash};
use crate::store::{GroupStore, StoreError};

/// Why an admin signs nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    /// The key is not an admin's now.
    NotAnAdmin,
    /// The admin signed this other record with the same number. Two records of one number are a conflict, so what was signed is settled.
    AlreadySigned(RecordHash),
    /// The group has two conflicting records, so nobody is admitted and it has to be founded again.
    InConflict,
    /// The proposal names this entry as the last that counts of an admin's log, or as one that new freshness signers start from, and no such entry is held.
    UnknownEntry(RecordHash),
    /// The proposal makes this grant, and the admin was not shown what it grants.
    UnknownGrant(GrantHash),
    /// The grant shown is another group's, or goes further than what it passes on.
    BadGrant(GrantError),
    /// This admin's own log is forked: something else signs with the key. The other admins have to remove it.
    OwnLogForked,
    /// Whoever is to be admitted was removed by these too, which the admin was not shown.
    Removed(BTreeSet<RecordHash>),
    /// The record could not be taken or stored.
    Store(StoreError),
}

impl std::fmt::Display for AdminError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdminError::NotAnAdmin => f.write_str("the key is not an admin's"),
            AdminError::AlreadySigned(_) => {
                f.write_str("another record with that number is already signed")
            }
            AdminError::InConflict => {
                f.write_str("the group has two conflicting records and has to be founded again")
            }
            AdminError::UnknownEntry(hash) => {
                write!(f, "{hash} is no entry held of the log it is named for")
            }
            AdminError::UnknownGrant(hash) => {
                write!(f, "what the grant {hash} grants was not shown")
            }
            AdminError::BadGrant(error) => write!(f, "the grant cannot be made: {error}"),
            AdminError::OwnLogForked => f.write_str("something else signs with this admin's key"),
            AdminError::Removed(_) => f.write_str(
                "they were removed from the group, and the admin has not confirmed that",
            ),
            AdminError::Store(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for AdminError {}

impl From<StoreError> for AdminError {
    fn from(error: StoreError) -> Self {
        AdminError::Store(error)
    }
}

impl From<CoreError> for AdminError {
    fn from(error: CoreError) -> Self {
        AdminError::Store(StoreError::Core(error))
    }
}

impl From<Refusal> for AdminError {
    fn from(refusal: Refusal) -> Self {
        AdminError::Store(StoreError::Refused(refusal))
    }
}

/// One admin of a group, on the one device that signs with their key.
///
/// What was signed is kept in the group's store, so an admin key must not sign on two devices, nor from a store put back from an old copy: either signs a second entry with a number already used, and looks like a thief.
pub struct Admin {
    key: Arc<dyn Identity>,
    store: Arc<GroupStore>,
}

impl Admin {
    /// The admin whose key is `key`, signing for the group in `store`.
    #[must_use]
    pub fn new(key: Arc<dyn Identity>, store: Arc<GroupStore>) -> Self {
        Admin { key, store }
    }

    /// The admin's id.
    #[must_use]
    pub fn id(&self) -> DeviceId {
        *self.key.device_id()
    }

    /// Signs `proposal`, which the admins who will sign have agreed on exactly. The result carries this admin's signature only: [`Record::merge`] gathers them, and it is a record once enough have signed.
    ///
    /// # Errors
    ///
    /// [`AdminError`]. Signing the same proposal again is none. A proposal that makes a grant is for [`Admin::sign_granting`].
    pub async fn sign(&self, proposal: &AdminClaims) -> Result<Record, AdminError> {
        self.sign_granting(proposal, &[]).await
    }

    /// Signs `proposal` as [`Admin::sign`] does, where it makes grants. A proposal names a grant by its hash alone, so `grants` holds every one that the record before does not name, for the admin to have read.
    ///
    /// # Errors
    ///
    /// [`AdminError`].
    pub async fn sign_granting(
        &self,
        proposal: &AdminClaims,
        grants: &[GroupGrant],
    ) -> Result<Record, AdminError> {
        let _one = self.store.sign_one_at_a_time().await;
        let group = self.store.group().await;
        if group.conflict().is_some() {
            return Err(AdminError::InConflict);
        }
        if !group.terms().admins.contains_key(&self.id()) {
            return Err(AdminError::NotAnAdmin);
        }
        group.effect_of(proposal)?;
        for (admin, last) in &proposal.removed {
            if let Some(last) = last {
                if !group.holds_entry_of(admin, last) {
                    return Err(AdminError::UnknownEntry(*last));
                }
            }
        }
        for start in proposal.forced_start.iter().flatten() {
            if group.entry_number(start).is_none() {
                return Err(AdminError::UnknownEntry(*start));
            }
        }
        for made in proposal.terms.grants.difference(&group.terms().grants) {
            let grant = grants
                .iter()
                .find(|grant| grant.hash() == *made)
                .ok_or(AdminError::UnknownGrant(*made))?;
            if grant.group != group.id() {
                return Err(AdminError::BadGrant(GrantError::OtherGroup));
            }
            grant.check().map_err(AdminError::BadGrant)?;
        }
        let record = Record::sign(&*self.key, Claims::Admin(proposal.clone())).await?;
        // A proposal that no host could read is refused before it is remembered as this number's.
        Record::decode(&record.encode()).map_err(StoreError::Record)?;
        let hash = record.hash();
        let number = proposal.number();
        match self.store.signed(&self.id(), number).await? {
            Some(signed) if signed != hash => return Err(AdminError::AlreadySigned(signed)),
            Some(_) => {}
            // Kept before the signature leaves this function, so no crash lets a second record be signed.
            None => {
                self.store
                    .remember_signing(&self.id(), number, &hash)
                    .await?;
            }
        }
        Ok(record)
    }

    /// Admits `member` as far as this admin goes. They are a member once as many admins have as the group's terms say.
    ///
    /// `confirmed` holds the removals of `member` that the admin was shown and means to undo, from [`MembershipRequest::removals`](crate::MembershipRequest::removals) or [`Group::removals_of`](crate::Group::removals_of). It is empty for someone who was never removed.
    ///
    /// # Errors
    ///
    /// [`AdminError`], which is [`AdminError::Removed`] when a removal that counts is not among those.
    pub async fn admit(
        &self,
        member: DeviceId,
        confirmed: &BTreeSet<RecordHash>,
    ) -> Result<Record, AdminError> {
        self.append(member, Some(confirmed)).await
    }

    /// Removes `member`, whoever admitted them and however many admins it takes to admit.
    ///
    /// # Errors
    ///
    /// [`AdminError`].
    pub async fn remove(&self, member: DeviceId) -> Result<Record, AdminError> {
        self.append(member, None).await
    }

    /// Adds an entry to this admin's log. It is stored here before it is returned.
    async fn append(
        &self,
        member: DeviceId,
        admits: Option<&BTreeSet<RecordHash>>,
    ) -> Result<Record, AdminError> {
        let _one = self.store.sign_one_at_a_time().await;
        let group = self.store.group().await;
        let id = self.id();
        if admits.is_some() && group.conflict().is_some() {
            return Err(AdminError::InConflict);
        }
        if !group.terms().admins.contains_key(&id) {
            return Err(AdminError::NotAnAdmin);
        }
        if group.forks().iter().any(|fork| fork.admin == id) {
            return Err(AdminError::OwnLogForked);
        }
        let action = match admits {
            None => Action::Remove,
            Some(confirmed) => {
                let removals = group.removals_of(&member);
                let unconfirmed = &removals - confirmed;
                if !unconfirmed.is_empty() {
                    return Err(AdminError::Removed(unconfirmed));
                }
                Action::Admit { removals }
            }
        };
        let previous = group.last_entry(&id);
        let record = Record::sign(
            &*self.key,
            Claims::Entry(EntryClaims {
                group: group.id(),
                admin: id,
                number: previous
                    .and_then(|hash| group.entry_number(&hash))
                    .map_or(0, |number| number + 1),
                previous,
                member,
                action,
            }),
        )
        .await?;
        self.store.accept(&record.encode()).await?;
        Ok(record)
    }
}
