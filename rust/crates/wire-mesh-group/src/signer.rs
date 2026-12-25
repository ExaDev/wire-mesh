//! Signing as one of a group's freshness signers, without ever leaving out what was promised.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use wire_mesh_kernel::domain::device_id_to_hex;
use wire_mesh_kernel::ports::{CoreError, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::freshness::{
    heads_bytes, heads_from, Completion, Freshness, FreshnessError, Service, SignerRefusal,
    MAX_BRANCHES,
};
use crate::group::{Group, Heads};
use crate::record::RecordHash;
use crate::signer_record::{
    AcknowledgementClaims, SignerClaims, SignerRecord, StatementClaims, StopClaims,
};
use crate::store::StoreError;

/// How long before the present a proposed statement is issued, so that signers whose clocks are behind by less can sign it at once.
const ISSUE_MARGIN: Duration = Duration::from_secs(60);

/// Why a signer signs nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerError {
    /// The key is not that of a signer in office.
    NotInOffice,
    /// This signer has stopped, because others replace the signers.
    Stopped,
    /// No change of the signers is waiting for this one to stop.
    NothingToStopFor,
    /// The statement leaves out these records, which this signer signed or acknowledged, or which it was given to start from, and the chain the statement names does not void them.
    Lacks(BTreeSet<RecordHash>),
    /// These records of the admin chain are rivals of what this signer signed or acknowledged. Signing for both would let two hosts settle on different ones.
    Rival(BTreeSet<RecordHash>),
    /// The log of this admin has more branches than a signer acknowledges, and the entry is on none of those this one did. The other admins have to remove the admin.
    TooManyBranches(DeviceId),
    /// The statement's issue time has not come by this signer's clock.
    NotYetIssued,
    /// The statement lasts longer than the freshness window.
    LongerThanTheWindow,
    /// It is nothing a host would take either.
    Refused(SignerRefusal),
    /// Signing or storage failed.
    Store(StoreError),
}

impl std::fmt::Display for SignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignerError::NotInOffice => {
                f.write_str("the key is not a freshness signer's in office")
            }
            SignerError::Stopped => f.write_str("this signer has stopped for those who replace it"),
            SignerError::NothingToStopFor => f.write_str("no change of the signers is waiting"),
            SignerError::Lacks(records) => write!(
                f,
                "the statement leaves out {} records that this signer promised to name",
                records.len()
            ),
            SignerError::Rival(_) => {
                f.write_str("this signer has promised to name a rival of a record that this names")
            }
            SignerError::TooManyBranches(_) => {
                f.write_str("the entry's log has more branches than a signer acknowledges")
            }
            SignerError::NotYetIssued => f.write_str("the statement is issued in the future"),
            SignerError::LongerThanTheWindow => {
                f.write_str("the statement lasts longer than the freshness window")
            }
            SignerError::Refused(refusal) => write!(f, "{refusal}"),
            SignerError::Store(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SignerError {}

impl From<SignerRefusal> for SignerError {
    fn from(refusal: SignerRefusal) -> Self {
        SignerError::Refused(refusal)
    }
}

impl From<StoreError> for SignerError {
    fn from(error: StoreError) -> Self {
        SignerError::Store(error)
    }
}

impl From<CoreError> for SignerError {
    fn from(error: CoreError) -> Self {
        SignerError::Store(StoreError::Core(error))
    }
}

impl From<FreshnessError> for SignerError {
    fn from(error: FreshnessError) -> Self {
        match error {
            FreshnessError::Record(error) => StoreError::Record(error).into(),
            FreshnessError::Refused(refusal) => refusal.into(),
            FreshnessError::Store(error) => error.into(),
        }
    }
}

/// The last records of `group` as a signer names them that has `promised` these. Of two rivals it names the one it promised, and both only when it promised both or neither.
///
/// Of a log with more than [`MAX_BRANCHES`] it names what it promised and what is `spoken_for`, and nothing else: whatever it named besides, the other signers could not know that it is bound to it, and they would no longer sign the same.
fn last_heads(group: &Group, promised: &Heads, spoken_for: &BTreeSet<RecordHash>) -> Heads {
    let mut group = group.clone();
    group.settle(group.unrivalled(&promised.chain));
    let mut heads = group.heads();
    let bound = group.last_of(promised.entries.iter().chain(spoken_for));
    for admin in crowded(&group) {
        heads
            .entries
            .retain(|entry| group.admin_of(entry) != Some(admin));
        heads
            .entries
            .extend(bound.get(&admin).into_iter().flatten());
    }
    heads
}

/// The admins whose logs have more branches that count than a signer acknowledges.
fn crowded(group: &Group) -> Vec<DeviceId> {
    let branches = group.last_of(group.heads().entries.iter());
    let crowded = branches
        .into_iter()
        .filter(|(_, ends)| ends.len() > MAX_BRANCHES);
    crowded.map(|(admin, _)| admin).collect()
}

/// One freshness signer of a group, on the one device that signs with its key.
///
/// What it promised is kept in the group's store, so a signer's key must not sign on two devices, nor from a store put back from an old copy: either forgets a promise, and is then a dishonest signer.
pub struct Signer {
    key: Arc<dyn Identity>,
    freshness: Arc<Freshness>,
    window: Duration,
}

impl Signer {
    /// The signer whose key is `key`. `window` is the longest a statement may last, which the group's signers agree on: a host that is cut off goes without a completed removal for no longer.
    #[must_use]
    pub fn new(key: Arc<dyn Identity>, freshness: Arc<Freshness>, window: Duration) -> Self {
        Signer {
            key,
            freshness,
            window,
        }
    }

    fn id(&self) -> DeviceId {
        *self.key.device_id()
    }

    fn window_ms(&self) -> u64 {
        u64::try_from(self.window.as_millis()).unwrap_or(u64::MAX)
    }

    fn floor_key(&self) -> String {
        let (group, signer) = (self.freshness.store().id(), device_id_to_hex(&self.id()));
        format!("groups/{group}/signer/{signer}/promised")
    }

    fn stop_key(&self, term: &RecordHash) -> String {
        let (group, signer) = (self.freshness.store().id(), device_id_to_hex(&self.id()));
        format!("groups/{group}/signer/{signer}/stop/{term}")
    }

    async fn stopped(&self, term: &RecordHash) -> Result<Option<SignerRecord>, StoreError> {
        let key = self.stop_key(term);
        let Some(stored) = self.freshness.store().storage().get(&key).await? else {
            return Ok(None);
        };
        SignerRecord::decode(&stored)
            .map(Some)
            .map_err(|error| StoreError::Corrupt(format!("{key}: {error}")))
    }

    /// The last records this signer signed or acknowledged, of those that it is still bound to name.
    async fn promised(&self, group: &Group) -> Result<Heads, StoreError> {
        let key = self.floor_key();
        match self.freshness.store().storage().get(&key).await? {
            None => Ok(Heads::default()),
            Some(stored) => heads_from(&stored)
                .map(|heads| heads.still_binding(group))
                .map_err(|error| StoreError::Corrupt(format!("{key}: {error}"))),
        }
    }

    async fn last_heads(&self, group: &Group, promised: &Heads) -> Heads {
        last_heads(group, promised, &self.freshness.spoken_for().await)
    }

    async fn promise(&self, promised: &Heads) -> Result<(), StoreError> {
        let (key, value) = (self.floor_key(), heads_bytes(promised));
        Ok(self.freshness.store().storage().set(&key, value).await?)
    }

    /// The group and the signers, once this one is among those in office.
    async fn in_office(&self) -> Result<(Group, Service), SignerError> {
        let (group, service) = self.freshness.view().await;
        if !service.current.signers.contains(&self.id()) {
            return Err(SignerError::NotInOffice);
        }
        Ok((group, service))
    }

    /// The same, once it has not stopped and holds all it was given to start from.
    async fn serving(&self) -> Result<(Group, Service), SignerError> {
        let (group, service) = self.in_office().await?;
        if self.stopped(&service.current.record).await?.is_some() {
            return Err(SignerError::Stopped);
        }
        group
            .reach(&service.current.start)
            .map_err(SignerRefusal::from)?;
        Ok((group, service))
    }

    /// A statement for the signers to sign, that the records held here are the last. All of them sign this one: gather their signatures with [`SignerRecord::merge`].
    ///
    /// # Errors
    ///
    /// [`SignerError`].
    pub async fn propose(&self) -> Result<StatementClaims, SignerError> {
        let (group, service) = self.serving().await?;
        let margin = ISSUE_MARGIN.min(self.window / 2);
        let margin = u64::try_from(margin.as_millis()).unwrap_or(u64::MAX);
        let issued = self.freshness.clock().now_unix_ms().saturating_sub(margin);
        Ok(StatementClaims {
            group: group.id(),
            term: service.current.record,
            heads: self.last_heads(&group, &self.promised(&group).await?).await,
            issued,
            expires: issued.saturating_add(self.window_ms()),
        })
    }

    /// Signs `claims`, whoever proposed it. From then on this signer signs nothing that leaves out what it names.
    ///
    /// # Errors
    ///
    /// [`SignerError`].
    pub async fn sign(&self, claims: &StatementClaims) -> Result<SignerRecord, SignerError> {
        let _one = self.freshness.store().sign_one_at_a_time().await;
        let (group, service) = self.serving().await?;
        if claims.group != group.id() {
            return Err(SignerRefusal::OtherGroup.into());
        }
        if claims.term != service.current.record {
            return Err(SignerRefusal::NotInOffice { term: claims.term }.into());
        }
        if claims.issued > self.freshness.clock().now_unix_ms() {
            return Err(SignerError::NotYetIssued);
        }
        if claims.expires.saturating_sub(claims.issued) > self.window_ms() {
            return Err(SignerError::LongerThanTheWindow);
        }
        let reach = group.reach(&claims.heads).map_err(SignerRefusal::from)?;
        let mut promised = self.promised(&group).await?;
        let mut needed = promised.clone();
        needed.extend(&service.current.start);
        needed.chain.insert(claims.term);
        let lacks = needed.beyond(&reach);
        if !lacks.is_empty() {
            return Err(SignerError::Lacks(lacks));
        }
        let rivals = group.at_odds(&claims.heads.chain, &promised.chain);
        if !rivals.is_empty() {
            return Err(SignerError::Rival(rivals));
        }
        let record = SignerRecord::sign(&*self.key, claims.clone()).await?;
        // A statement that no host could read is refused before it is promised.
        SignerRecord::decode(&record.encode()).map_err(StoreError::Record)?;
        // Kept before the signature leaves this function, so no crash lets a later statement leave it out.
        promised.advance(&claims.heads, &reach);
        self.promise(&promised).await?;
        Ok(record)
    }

    /// Acknowledges `record`, a removal or anything else that must not be forgotten: from then on this signer signs nothing that leaves it out.
    ///
    /// # Errors
    ///
    /// [`SignerError`], as when the record is not held or this signer has stopped.
    pub async fn acknowledge(&self, record: RecordHash) -> Result<SignerRecord, SignerError> {
        let _one = self.freshness.store().sign_one_at_a_time().await;
        let (group, service) = self.serving().await?;
        if group.record(&record).is_none() {
            return Err(SignerRefusal::Missing(BTreeSet::from([record])).into());
        }
        let mut promised = self.promised(&group).await?;
        let of_the_chain = group.admin_claims(&record).is_some();
        if of_the_chain {
            let rivals = group.at_odds(&BTreeSet::from([record]), &promised.chain);
            if !rivals.is_empty() {
                return Err(SignerError::Rival(rivals));
            }
        } else if let Some(admin) = group.admin_of(&record) {
            let mut acknowledged = self.freshness.acknowledged_by(&self.id()).await;
            acknowledged.insert(record);
            let last = group.last_of(acknowledged.iter());
            if crowded(&group).contains(&admin)
                && !group.entries_to(promised.entries.iter()).contains(&record)
                && last[&admin].len() > MAX_BRANCHES
            {
                return Err(SignerError::TooManyBranches(admin));
            }
        }
        let acknowledged = SignerRecord::sign(
            &*self.key,
            AcknowledgementClaims {
                group: group.id(),
                term: service.current.record,
                record,
            },
        )
        .await?;
        if of_the_chain {
            promised.chain.insert(record);
        } else {
            promised.entries.insert(record);
        }
        self.promise(&promised).await?;
        self.freshness.accept(&acknowledged.encode()).await?;
        Ok(acknowledged)
    }

    /// Does what waits for this signer: it stops for a change of the signers, or acknowledges the removals that are not complete, and the records that withdraw a grant. A key that is no signer's in office, or has stopped, has nothing to do.
    ///
    /// # Errors
    ///
    /// [`SignerError`], as when a record is not held that the signers have to start from.
    pub async fn attend(&self) -> Result<(), SignerError> {
        let (group, service) = match self.serving().await {
            Err(SignerError::NotInOffice | SignerError::Stopped) => return Ok(()),
            serving => serving?,
        };
        if service.change.is_some() {
            return self.stop().await.map(|_| ());
        }
        // It may have promised them by a statement that too few signed, of which the others know nothing.
        let spoken_for = self.freshness.spoken_for().await;
        let known = group.entries_to(spoken_for.iter());
        let promised = self.promised(&group).await?;
        let promised = group.last_of(promised.entries.iter());
        for admin in crowded(&group) {
            for entry in promised.get(&admin).into_iter().flatten() {
                if !known.contains(entry) {
                    self.acknowledge(*entry).await?;
                }
            }
        }
        let incomplete = self.freshness.incomplete_removals().await;
        for removal in &incomplete {
            // Acknowledging the last of a log is enough for those before it.
            let last = incomplete
                .iter()
                .all(|other| other == removal || !group.follows(other, removal));
            let done = matches!(
                self.freshness.completion(removal).await,
                Some(Completion::Incomplete { acknowledged, .. }) if acknowledged.contains(&self.id())
            );
            if last && !done {
                match self.acknowledge(*removal).await {
                    // It stays incomplete until the other admins remove whose log it is in.
                    Ok(_) | Err(SignerError::TooManyBranches(_)) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(())
    }

    /// Stops for the change of the signers that is waiting, and reports the last records held here for the new ones to start from. After this the signer signs and acknowledges nothing more until it is appointed again. Asking again gives the same.
    ///
    /// # Errors
    ///
    /// [`SignerError`].
    pub async fn stop(&self) -> Result<SignerRecord, SignerError> {
        let _one = self.freshness.store().sign_one_at_a_time().await;
        let (group, service) = self.in_office().await?;
        let term = service.current.record;
        if let Some(stop) = self.stopped(&term).await? {
            return Ok(stop);
        }
        group
            .reach(&service.current.start)
            .map_err(SignerRefusal::from)?;
        let replacement = service.change.ok_or(SignerError::NothingToStopFor)?;
        let mut heads = self.promised(&group).await?;
        let held = self.last_heads(&group, &heads).await;
        let reach = group.reach(&held).map_err(SignerRefusal::from)?;
        heads.advance(&held, &reach);
        // The change takes effect only once 2f+1 stop for it, which settles it, so what it voids never counts again.
        let mut changed = group.clone();
        changed.settle(replacement);
        let heads = heads.still_binding(&changed);
        let stop = SignerRecord::sign(
            &*self.key,
            SignerClaims::Stop(StopClaims {
                group: group.id(),
                term,
                replacement,
                heads,
            }),
        )
        .await?;
        SignerRecord::decode(&stop.encode()).map_err(StoreError::Record)?;
        let storage = self.freshness.store().storage();
        storage.set(&self.stop_key(&term), stop.encode()).await?;
        self.freshness.accept(&stop.encode()).await?;
        Ok(stop)
    }
}
