//! The records a host holds of one group, and what follows from them.

use std::collections::{BTreeMap, BTreeSet};

use wire_mesh_kernel::ports::Identity;
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};

use crate::record::{
    signing_input, Action, AdminClaims, Claims, EntryClaims, GrantHash, GroupId, Place, Record,
    RecordHash, Terms,
};

/// Why a host does not take a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// It belongs to another group.
    OtherGroup,
    /// It follows this record, which is not held. Once it is, the record can be offered again.
    Missing(RecordHash),
    /// Fewer admins signed it than it takes. It may become a record once more have.
    TooFewSignatures {
        /// How many admins' signatures verified.
        valid: usize,
        /// How many it takes.
        needed: usize,
    },
    /// No admin of the group that any held record names has this key. The admin chain may not be held in full.
    NotAnAdmin(DeviceId),
    /// The admin whose entry it claims to be did not sign it.
    BadSignature,
    /// It contradicts the record it follows.
    Invalid(String),
    /// It is a rival of a record of the admin chain that is settled, or follows one. Enough admins signed it, and it changes nothing.
    Settled {
        /// The admins who signed both, which no honest admin does. Empty when it follows a rival.
        double_signers: BTreeSet<DeviceId>,
    },
    /// The settled removal of its admin voids it, so it never counts.
    Void,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::OtherGroup => f.write_str("the record belongs to another group"),
            Refusal::Missing(hash) => write!(f, "the record follows {hash}, which is not held"),
            Refusal::TooFewSignatures { valid, needed } => {
                write!(f, "{valid} admins signed the record and it takes {needed}")
            }
            Refusal::NotAnAdmin(id) => write!(
                f,
                "{} is no admin of the group",
                wire_mesh_kernel::domain::device_id_to_hex(id)
            ),
            Refusal::BadSignature => f.write_str("the entry's signature does not verify"),
            Refusal::Void => f.write_str("the removal of its admin voids the entry"),
            Refusal::Settled { .. } => f.write_str("another record is settled in its place"),
            Refusal::Invalid(why) => write!(f, "the record cannot follow the one before it: {why}"),
        }
    }
}

impl std::error::Error for Refusal {}

/// What became of a record that was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// It was not held before.
    New,
    /// It was held, and now carries signatures it lacked.
    MoreSignatures,
    /// It was held as it is.
    Known,
}

/// Two or more records of the admin chain that follow the same one, each with the signatures it takes, of which the freshness signers have settled none. Unless they do, the group has to be founded again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// The number they share.
    pub number: u64,
    /// The records.
    pub records: BTreeSet<RecordHash>,
    /// The admins who signed more than one of them, which no honest admin does.
    pub double_signers: BTreeSet<DeviceId>,
}

/// An admin's log with two entries at one number: the admin cheated, or another holds the key. Every entry still counts until the other admins remove this one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fork {
    /// Whose log it is.
    pub admin: DeviceId,
    /// The first number with more than one entry.
    pub number: u64,
    /// The entries at that number.
    pub entries: BTreeSet<RecordHash>,
}

/// Whose membership a record would change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MembershipChange {
    /// Members who would not be any more. Before raising the member threshold, the admins admit these again.
    pub lapsing: BTreeSet<DeviceId>,
    /// Those who would be members and are not now, as when a removal is voided with the log it is in. The other admins first remove again whichever of these they want to keep out.
    pub joining: BTreeSet<DeviceId>,
}

/// The last records that a host or a freshness statement goes by, which stand for every record before them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Heads {
    /// The last record of the admin chain, or each of the last ones when two conflict.
    pub chain: BTreeSet<RecordHash>,
    /// The last entry on every branch of every admin's log, and of a removed admin's the last that counts.
    pub entries: BTreeSet<RecordHash>,
}

impl Heads {
    /// Every record named.
    pub(crate) fn all(&self) -> impl Iterator<Item = &RecordHash> {
        self.chain.iter().chain(&self.entries)
    }

    pub(crate) fn extend(&mut self, other: &Heads) {
        self.chain.extend(&other.chain);
        self.entries.extend(&other.entries);
    }

    /// Those of `self` that `reach` does not cover.
    pub(crate) fn beyond(&self, reach: &Reach<'_>) -> BTreeSet<RecordHash> {
        self.all()
            .filter(|hash| !reach.covers(hash))
            .copied()
            .collect()
    }

    /// Without what a settled record has done away with, which nobody is bound to name any more: the rivals `group` therefore no longer holds, and the entries that never count again.
    pub(crate) fn still_binding(mut self, group: &Group) -> Heads {
        let void = group.void_for_good();
        self.chain.retain(|hash| group.record(hash).is_some());
        self.entries
            .retain(|hash| group.record(hash).is_some() && !void.contains(hash));
        self
    }

    /// Puts `newer`, which `reach` follows back, in place of what it covers. What it only voids stays: a conflict can take back the record that voided it.
    pub(crate) fn advance(&mut self, newer: &Heads, reach: &Reach<'_>) {
        self.chain.retain(|hash| !reach.holds(hash));
        self.entries.retain(|hash| !reach.holds(hash));
        self.extend(newer);
    }
}

/// Everything that some [`Heads`] lead back to, in a group that holds it all.
pub(crate) struct Reach<'a> {
    group: &'a Group,
    records: BTreeSet<RecordHash>,
    /// The last record of the chain that the heads name no rival of, nor of any before it.
    last: RecordHash,
    /// Who the chain of the heads says is an admin no more.
    former: &'a BTreeMap<DeviceId, Option<RecordHash>>,
}

impl Reach<'_> {
    /// The last record of the chain that the heads name no rival of, nor of any before it.
    pub(crate) fn last(&self) -> RecordHash {
        self.last
    }

    /// Whether the heads lead back to `hash`.
    pub(crate) fn holds(&self, hash: &RecordHash) -> bool {
        self.records.contains(hash)
    }

    /// Whether the heads lead back to `hash`, or the chain they name voids it.
    pub(crate) fn covers(&self, hash: &RecordHash) -> bool {
        self.holds(hash)
            // What still counts of a removed admin's log is among the records already.
            || self
                .group
                .entries
                .get(hash)
                .is_some_and(|entry| self.former.contains_key(&entry.claims.admin))
    }
}

/// Why heads cannot be followed back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unreached {
    /// These are not held.
    Missing(BTreeSet<RecordHash>),
    /// It names an entry as a record of the chain, or the other way round.
    Misplaced,
}

/// A record of the admin chain with what holds after it.
#[derive(Debug, Clone)]
struct Link {
    record: Record,
    claims: AdminClaims,
    /// Every admin removed so far, with the last entry of their log that counts.
    former: BTreeMap<DeviceId, Option<RecordHash>>,
}

#[derive(Debug, Clone)]
struct Entry {
    record: Record,
    claims: EntryClaims,
}

/// The records a host holds of one group.
///
/// What it answers is worked out from the records and from which of the admin chain is settled, so hosts that hold and have settled the same agree whatever order it came in. The one exception is [`Group::members`] after a [`Conflict`], which no record dates.
#[derive(Debug, Clone)]
pub struct Group {
    id: GroupId,
    chain: BTreeMap<RecordHash, Link>,
    /// The records that follow each record.
    next: BTreeMap<RecordHash, BTreeSet<RecordHash>>,
    entries: BTreeMap<RecordHash, Entry>,
    /// The last record of the admin chain that is settled. No held record is a rival of it or of one before it.
    settled: RecordHash,
    /// Those who signed a rival of a settled record as well as that record, as far as this has seen since it was opened.
    double_signers: BTreeSet<DeviceId>,
    /// By freshness signer, what a stop of theirs names that was not held when it came. The stop counts once it is.
    awaited: BTreeMap<DeviceId, BTreeSet<RecordHash>>,
    /// While there is a conflict: the members there were when it was found, without those since removed.
    kept: Option<BTreeSet<DeviceId>>,
}

/// The signatures on `record` that one of `signers` made, and that verify.
async fn valid_signatures(
    verifier: &dyn Identity,
    record: &Record,
    signers: &BTreeMap<DeviceId, IdentityKey>,
) -> BTreeMap<DeviceId, Vec<u8>> {
    let input = signing_input(record.payload());
    let mut valid = BTreeMap::new();
    for (signer, signature) in record.signatures() {
        let Some(key) = signers.get(signer) else {
            continue;
        };
        // A key that cannot be used proves nothing, as a signature that does not verify.
        if matches!(verifier.verify(key, &input, signature).await, Ok(true)) {
            valid.insert(*signer, signature.clone());
        }
    }
    valid
}

/// `record` with the signatures by `terms`' admins that verify, once there are enough of them.
async fn agreed(
    verifier: &dyn Identity,
    mut record: Record,
    terms: &Terms,
) -> Result<Record, Refusal> {
    let valid = valid_signatures(verifier, &record, &terms.admins).await;
    if valid.len() < terms.admin_threshold {
        return Err(Refusal::TooFewSignatures {
            valid: valid.len(),
            needed: terms.admin_threshold,
        });
    }
    record.set_signatures(valid);
    Ok(record)
}

/// What holds of former admins once `claims` follows `parent`.
fn former_after(
    parent: &Link,
    claims: &AdminClaims,
) -> Result<BTreeMap<DeviceId, Option<RecordHash>>, Refusal> {
    let invalid = |why: &str| Err(Refusal::Invalid(why.to_owned()));
    let Place::Following { number, .. } = claims.place else {
        return invalid("it founds a group");
    };
    if number != parent.claims.number() + 1 {
        return invalid("its number is not the next one");
    }
    let dropped: BTreeSet<&DeviceId> = parent
        .claims
        .terms
        .admins
        .keys()
        .filter(|id| !claims.terms.admins.contains_key(id))
        .collect();
    if !dropped.into_iter().eq(claims.removed.keys()) {
        return invalid("those it removes are not the admins it leaves out");
    }
    if claims.forced_start.is_some()
        && claims.terms.freshness_signers == parent.claims.terms.freshness_signers
    {
        return invalid("it forces a change of the freshness signers and changes none");
    }
    let mut former = parent.former.clone();
    former.extend(claims.removed.iter().map(|(admin, last)| (*admin, *last)));
    if claims.terms.admins.keys().any(|id| former.contains_key(id)) {
        return invalid("a removed admin's key cannot be an admin again");
    }
    Ok(former)
}

impl Group {
    /// The group that `founding` founds, whose id the caller has from someone they trust.
    ///
    /// # Errors
    ///
    /// [`Refusal`], as when `founding` is another group's or too few of its admins signed it.
    pub async fn found(
        verifier: &dyn Identity,
        id: GroupId,
        founding: Record,
    ) -> Result<Self, Refusal> {
        if founding.group() != id {
            return Err(Refusal::OtherGroup);
        }
        let Claims::Admin(
            claims @ AdminClaims {
                place: Place::Founding { .. },
                ..
            },
        ) = founding.claims().clone()
        else {
            return Err(Refusal::Invalid("it does not found a group".to_owned()));
        };
        if !claims.removed.is_empty() || claims.forced_start.is_some() {
            return Err(Refusal::Invalid(
                "it removes admins or replaces signers of no record".to_owned(),
            ));
        }
        let record = agreed(verifier, founding, &claims.terms).await?;
        Ok(Group {
            id,
            chain: BTreeMap::from([(
                record.hash(),
                Link {
                    record,
                    claims,
                    former: BTreeMap::new(),
                },
            )]),
            next: BTreeMap::new(),
            entries: BTreeMap::new(),
            settled: RecordHash(id.0),
            double_signers: BTreeSet::new(),
            awaited: BTreeMap::new(),
            kept: None,
        })
    }

    /// Takes `record` if it proves itself, whoever passed it on. `verifier` lends its signature check and nothing of its own.
    ///
    /// # Errors
    ///
    /// [`Refusal`], which leaves the group as it was.
    pub async fn accept(
        &mut self,
        verifier: &dyn Identity,
        record: Record,
    ) -> Result<Accepted, Refusal> {
        let head = self.head();
        let accepted = self.insert(verifier, record).await?;
        // Only for a record that proved itself, because who is a member takes every entry to say and anybody can send records that are refused.
        if accepted != Accepted::Known {
            self.kept = self.conflict().map(|_| {
                let before = match &self.kept {
                    Some(kept) => kept.clone(),
                    None => self.members_after(&self.chain[&head]),
                };
                &before & &self.members_after(self.current())
            });
        }
        Ok(accepted)
    }

    /// Puts back the members that a stored group in conflict had.
    pub(crate) fn restore_kept(&mut self, kept: BTreeSet<DeviceId>) {
        self.kept = Some(kept);
    }

    pub(crate) fn kept(&self) -> Option<&BTreeSet<DeviceId>> {
        self.kept.as_ref()
    }

    /// Takes `record` without settling who is kept in a conflict.
    pub(crate) async fn insert(
        &mut self,
        verifier: &dyn Identity,
        record: Record,
    ) -> Result<Accepted, Refusal> {
        if record.group() != self.id {
            return Err(Refusal::OtherGroup);
        }
        match record.claims().clone() {
            Claims::Admin(claims) => self.insert_link(verifier, record, claims).await,
            Claims::Entry(claims) => self.insert_entry(verifier, record, claims).await,
        }
    }

    async fn insert_link(
        &mut self,
        verifier: &dyn Identity,
        record: Record,
        claims: AdminClaims,
    ) -> Result<Accepted, Refusal> {
        let hash = record.hash();
        let Place::Following { previous, .. } = claims.place else {
            // Its hash is the group's id, so it is the founding record already held.
            return self.add_signatures(verifier, record, &claims.terms).await;
        };
        let Some(parent) = self.chain.get(&previous) else {
            return Err(Refusal::Missing(previous));
        };
        let signers = parent.claims.terms.clone();
        if self.chain.contains_key(&hash) {
            return self.add_signatures(verifier, record, &signers).await;
        }
        let former = former_after(parent, &claims)?;
        let record = agreed(verifier, record, &signers).await?;
        if !self.line_to(previous).contains(&self.settled) {
            let double_signers =
                self.signers_of_both(&self.line_to(self.settled), previous, &record);
            self.double_signers.extend(&double_signers);
            return Err(Refusal::Settled { double_signers });
        }
        self.next.entry(previous).or_default().insert(hash);
        self.chain.insert(
            hash,
            Link {
                record,
                claims,
                former,
            },
        );
        Ok(Accepted::New)
    }

    /// Who signed `rival`, which follows `previous`, and also the record of `line` that follows it.
    fn signers_of_both(
        &self,
        line: &BTreeSet<RecordHash>,
        previous: RecordHash,
        rival: &Record,
    ) -> BTreeSet<DeviceId> {
        let beside = self.next.get(&previous).into_iter().flatten();
        beside
            .filter(|hash| line.contains(hash) && **hash != rival.hash())
            .flat_map(|hash| self.chain[hash].record.signers())
            .filter(|signer| rival.signatures().contains_key(signer))
            .copied()
            .collect()
    }

    /// Settles `record`, for which enough of the freshness signers in office have signed, and every record before it. Their rivals go, with all that follows those and the logs of admins that nothing else names. Returns what went, each before what it follows or needs to be read, or `None` when nothing changes: `record` is settled already, is not held or does not follow what is.
    pub(crate) fn settle(&mut self, record: RecordHash) -> Option<Vec<RecordHash>> {
        if record == self.settled || !self.chain.contains_key(&record) {
            return None;
        }
        let line = self.line_to(record);
        if !line.contains(&self.settled) {
            return None;
        }
        let mut gone: Vec<RecordHash> = self
            .chain
            .keys()
            .filter(|hash| !line.contains(hash) && !self.line_to(**hash).contains(&record))
            .copied()
            .collect();
        gone.sort_by_key(|hash| std::cmp::Reverse(self.chain[hash].claims.number()));
        for rival in &gone {
            let link = &self.chain[rival];
            if let Place::Following { previous, .. } = link.claims.place {
                let both = self.signers_of_both(&line, previous, &link.record);
                self.double_signers.extend(both);
            }
        }
        self.chain.retain(|hash, _| !gone.contains(hash));
        self.next.retain(|hash, following| {
            following.retain(|hash| !gone.contains(hash));
            !gone.contains(hash) && !following.is_empty()
        });
        let admins: BTreeSet<DeviceId> = self
            .chain
            .values()
            .flat_map(|link| link.claims.terms.admins.keys().copied())
            .collect();
        let (kept, orphaned): (BTreeMap<_, _>, BTreeMap<_, _>) = std::mem::take(&mut self.entries)
            .into_iter()
            .partition(|(_, entry)| admins.contains(&entry.claims.admin));
        self.entries = kept;
        self.settled = record;
        if self.conflict().is_none() {
            self.kept = None;
        }
        let mut entries: Vec<(RecordHash, Entry)> = orphaned.into_iter().collect();
        entries.sort_by_key(|(_, entry)| std::cmp::Reverse(entry.claims.number));
        Some(
            entries
                .into_iter()
                .map(|(hash, _)| hash)
                .chain(gone)
                .collect(),
        )
    }

    /// The last record of the admin chain that is settled: enough freshness signers in office signed for it, or for one after it, so no rival of it or of one before it is followed. The founding record is settled from the start.
    #[must_use]
    pub fn settled(&self) -> RecordHash {
        self.settled
    }

    /// The admins who signed a settled record and also a rival of it, as far as this has seen since it was opened: they cheated, or another holds the key. A [`Conflict`] names those of rivals of which none is settled.
    #[must_use]
    pub fn double_signers(&self) -> &BTreeSet<DeviceId> {
        &self.double_signers
    }

    /// The last record of the admin chain up to which `heads`, all of them held, lead back to no two rivals.
    pub(crate) fn unrivalled(&self, heads: &BTreeSet<RecordHash>) -> RecordHash {
        let named = self.lines_to(heads);
        let mut last = RecordHash(self.id.0);
        loop {
            let following = self.next.get(&last).into_iter().flatten();
            let mut following = following.filter(|hash| named.contains(hash));
            match (following.next(), following.next()) {
                (Some(only), None) => last = *only,
                _ => return last,
            }
        }
    }

    /// Each record of the admin chain that `named` leads back to and that is at odds with what `promised` leads back to: it has a rival there. Two rivals that both lead back to are at odds with neither. All are held.
    pub(crate) fn at_odds(
        &self,
        named: &BTreeSet<RecordHash>,
        promised: &BTreeSet<RecordHash>,
    ) -> BTreeSet<RecordHash> {
        let (named, promised) = (self.lines_to(named), self.lines_to(promised));
        let rivalled = |hash: &RecordHash| {
            let Place::Following { previous, .. } = self.chain[hash].claims.place else {
                return false;
            };
            self.next[&previous].iter().any(|beside| {
                beside != hash
                    && promised.contains(beside)
                    && !(named.contains(beside) && promised.contains(hash))
            })
        };
        named
            .iter()
            .filter(|hash| rivalled(hash))
            .copied()
            .collect()
    }

    /// Adds to a held record of the admin chain the signatures of `signed` it lacks, which can name more of those who signed two rivals.
    async fn add_signatures(
        &mut self,
        verifier: &dyn Identity,
        signed: Record,
        signers: &Terms,
    ) -> Result<Accepted, Refusal> {
        let Some(link) = self.chain.get_mut(&signed.hash()) else {
            unreachable!("the caller found it");
        };
        let mut signatures = link.record.signatures().clone();
        let held = signatures.len();
        let lacking: BTreeMap<DeviceId, IdentityKey> = signers
            .admins
            .iter()
            .filter(|(id, _)| !signatures.contains_key(id))
            .map(|(id, key)| (*id, key.clone()))
            .collect();
        signatures.extend(valid_signatures(verifier, &signed, &lacking).await);
        if signatures.len() == held {
            return Ok(Accepted::Known);
        }
        link.record.set_signatures(signatures);
        Ok(Accepted::MoreSignatures)
    }

    async fn insert_entry(
        &mut self,
        verifier: &dyn Identity,
        mut record: Record,
        claims: EntryClaims,
    ) -> Result<Accepted, Refusal> {
        let hash = record.hash();
        if self.entries.contains_key(&hash) {
            return Ok(Accepted::Known);
        }
        let key = self
            .chain
            .values()
            .find_map(|link| link.claims.terms.admins.get(&claims.admin))
            .ok_or(Refusal::NotAnAdmin(claims.admin))?;
        let signers = BTreeMap::from([(claims.admin, key.clone())]);
        if self.voids_new_entries_of(&claims.admin) && !self.awaits_an_entry() {
            return Err(Refusal::Void);
        }
        if let Some(previous) = claims.previous {
            let previous = self
                .entries
                .get(&previous)
                .ok_or(Refusal::Missing(previous))?;
            if previous.claims.admin != claims.admin || previous.claims.number + 1 != claims.number
            {
                return Err(Refusal::Invalid(
                    "it is not the next entry of its admin's log".to_owned(),
                ));
            }
        }
        let valid = valid_signatures(verifier, &record, &signers).await;
        if valid.is_empty() {
            return Err(Refusal::BadSignature);
        }
        record.set_signatures(valid);
        self.entries.insert(hash, Entry { record, claims });
        Ok(Accepted::New)
    }

    /// Whether the settled removal of `admin` voids every entry of their log that is not held yet. Not while the last that counts is missing, because those before it are then still to come.
    fn voids_new_entries_of(&self, admin: &DeviceId) -> bool {
        match self.chain[&self.settled].former.get(admin) {
            None => false,
            Some(None) => true,
            Some(Some(last)) => self.entries.contains_key(last),
        }
    }

    /// Whether something that new freshness signers start from is not held. It can be a void entry, and nothing says which ones lead to it.
    fn awaits_an_entry(&self) -> bool {
        let forced = self
            .chain
            .values()
            .filter_map(|link| link.claims.forced_start.as_ref());
        forced
            .chain(self.awaited.values())
            .flatten()
            .any(|hash| self.record(hash).is_none())
    }

    /// Notes that a stop of `signers` names `missing`. Says whether that is news, which it is once for each signer: an honest one stops once.
    pub(crate) fn await_entries(
        &mut self,
        signers: impl Iterator<Item = DeviceId>,
        missing: &BTreeSet<RecordHash>,
    ) -> bool {
        let mut news = false;
        for signer in signers {
            self.awaited.entry(signer).or_insert_with(|| {
                news = true;
                missing.clone()
            });
        }
        news
    }

    /// Forgets what [`Group::await_entries`] noted, once no stop is waited for.
    pub(crate) fn await_nothing(&mut self) {
        self.awaited.clear();
    }

    /// Those of `entries` that no other of them follows, by whose log they are in. Those not held are left out.
    pub(crate) fn last_of<'a>(
        &self,
        entries: impl Iterator<Item = &'a RecordHash>,
    ) -> BTreeMap<DeviceId, BTreeSet<RecordHash>> {
        let entries: BTreeSet<&RecordHash> = entries.collect();
        let before = entries.iter().filter_map(|hash| self.entries.get(hash));
        let before: BTreeSet<RecordHash> =
            before.filter_map(|entry| entry.claims.previous).collect();
        let covered = self.entries_to(before.iter());
        let mut last: BTreeMap<DeviceId, BTreeSet<RecordHash>> = BTreeMap::new();
        for hash in entries {
            if let (Some(admin), false) = (self.admin_of(hash), covered.contains(hash)) {
                last.entry(admin).or_default().insert(*hash);
            }
        }
        last
    }

    /// The held entries that the settled removal of their admin voids, which therefore never count again.
    pub(crate) fn void_for_good(&self) -> BTreeSet<RecordHash> {
        let former = &self.chain[&self.settled].former;
        let counted = self.entries_to(former.values().flatten());
        let void = self.entries.iter().filter(|(hash, entry)| {
            self.voids_new_entries_of(&entry.claims.admin) && !counted.contains(hash)
        });
        void.map(|(hash, _)| *hash).collect()
    }

    /// Those of `heads` that are held entries, and every entry before them.
    pub(crate) fn entries_to<'a>(
        &self,
        heads: impl Iterator<Item = &'a RecordHash>,
    ) -> BTreeSet<RecordHash> {
        let mut all = BTreeSet::new();
        for head in heads {
            let mut at = Some(*head);
            while let Some((hash, entry)) =
                at.and_then(|hash| Some((hash, self.entries.get(&hash)?)))
            {
                at = if all.insert(hash) {
                    entry.claims.previous
                } else {
                    None
                };
            }
        }
        all
    }

    /// Whose log the held entry `hash` is in.
    pub(crate) fn admin_of(&self, hash: &RecordHash) -> Option<DeviceId> {
        self.entries.get(hash).map(|entry| entry.claims.admin)
    }

    /// The group's id.
    #[must_use]
    pub fn id(&self) -> GroupId {
        self.id
    }

    /// The last record of the admin chain that has no rival, and the rivals that follow it if any do.
    fn position(&self) -> (&Link, Option<&BTreeSet<RecordHash>>) {
        let mut hash = self.settled;
        loop {
            let following = self.next.get(&hash);
            match following.and_then(|records| records.first().map(|first| (records, first))) {
                Some((records, first)) if records.len() == 1 => hash = *first,
                Some((records, _)) => return (&self.chain[&hash], Some(records)),
                None => return (&self.chain[&hash], None),
            }
        }
    }

    fn current(&self) -> &Link {
        self.position().0
    }

    /// The record of the admin chain that holds: the last one with no rival.
    #[must_use]
    pub fn head(&self) -> RecordHash {
        self.current().record.hash()
    }

    /// What the record that holds says.
    #[must_use]
    pub fn terms(&self) -> &Terms {
        &self.current().claims.terms
    }

    /// The conflict that ends the group unless the freshness signers settle one of its records, if there is one.
    #[must_use]
    pub fn conflict(&self) -> Option<Conflict> {
        let (last, rivals) = self.position();
        let rivals = rivals?;
        let mut signed: BTreeMap<DeviceId, usize> = BTreeMap::new();
        for rival in rivals {
            for signer in self.chain[rival].record.signers() {
                *signed.entry(*signer).or_default() += 1;
            }
        }
        Some(Conflict {
            number: last.claims.number() + 1,
            records: rivals.clone(),
            double_signers: signed
                .into_iter()
                .filter(|(_, records)| *records > 1)
                .map(|(signer, _)| signer)
                .collect(),
        })
    }

    /// Each present admin whose log has two entries at one number. The other admins remove such an admin, or found the group again where there are only two.
    #[must_use]
    pub fn forks(&self) -> Vec<Fork> {
        self.terms()
            .admins
            .keys()
            .filter_map(|admin| {
                let mut numbers: BTreeMap<u64, BTreeSet<RecordHash>> = BTreeMap::new();
                for (hash, entry) in self.log(admin) {
                    numbers.entry(entry.claims.number).or_default().insert(hash);
                }
                numbers
                    .into_iter()
                    .find(|(_, entries)| entries.len() > 1)
                    .map(|(number, entries)| Fork {
                        admin: *admin,
                        number,
                        entries,
                    })
            })
            .collect()
    }

    /// Every entry held of `admin`'s log, on all of its branches.
    fn log<'a>(&'a self, admin: &'a DeviceId) -> impl Iterator<Item = (RecordHash, &'a Entry)> {
        self.entries
            .iter()
            .filter(move |(_, entry)| entry.claims.admin == *admin)
            .map(|(hash, entry)| (*hash, entry))
    }

    /// The last entry of `admin`'s log, for a record that removes them and trusts all they signed. `None` when the log is empty or forked: then the admins have to judge which branch is honest.
    #[must_use]
    pub fn last_entry(&self, admin: &DeviceId) -> Option<RecordHash> {
        let last = self
            .log(admin)
            .max_by_key(|(_, entry)| entry.claims.number)
            .map(|(hash, _)| hash)?;
        (self.chain_to(last).len() == self.log(admin).count()).then_some(last)
    }

    /// Whether `entry` is held and in `admin`'s log.
    pub(crate) fn holds_entry_of(&self, admin: &DeviceId, entry: &RecordHash) -> bool {
        self.entries
            .get(entry)
            .is_some_and(|held| held.claims.admin == *admin)
    }

    pub(crate) fn entry_number(&self, entry: &RecordHash) -> Option<u64> {
        self.entries.get(entry).map(|held| held.claims.number)
    }

    /// `last`, which is held, and every entry before it.
    fn chain_to(&self, last: RecordHash) -> BTreeSet<RecordHash> {
        let mut chain = BTreeSet::new();
        let mut at = Some(last);
        while let Some(hash) = at {
            chain.insert(hash);
            at = self.entries[&hash].claims.previous;
        }
        chain
    }

    /// `last`, which is a held record of the admin chain, and every record before it.
    fn line_to(&self, last: RecordHash) -> BTreeSet<RecordHash> {
        let mut line = BTreeSet::new();
        let mut at = Some(last);
        while let Some(hash) = at {
            line.insert(hash);
            at = match self.chain[&hash].claims.place {
                Place::Founding { .. } => None,
                Place::Following { previous, .. } => Some(previous),
            };
        }
        line
    }

    /// `heads`, which are held records of the admin chain, and every record before them.
    fn lines_to(&self, heads: &BTreeSet<RecordHash>) -> BTreeSet<RecordHash> {
        heads.iter().flat_map(|hash| self.line_to(*hash)).collect()
    }

    /// The records of the admin chain from the founding one to the one that holds.
    pub(crate) fn line(&self) -> Vec<(RecordHash, &AdminClaims)> {
        let mut line: Vec<_> = self
            .line_to(self.head())
            .into_iter()
            .map(|hash| (hash, &self.chain[&hash].claims))
            .collect();
        line.sort_by_key(|(_, claims)| claims.number());
        line
    }

    /// What the record `hash` of the admin chain says, if it is held.
    pub(crate) fn admin_claims(&self, hash: &RecordHash) -> Option<&AdminClaims> {
        self.chain.get(hash).map(|link| &link.claims)
    }

    /// Whether `later` is `earlier` or follows it. Both are held.
    pub(crate) fn follows(&self, later: &RecordHash, earlier: &RecordHash) -> bool {
        if self.chain.contains_key(later) {
            self.line_to(*later).contains(earlier)
        } else {
            self.chain_to(*later).contains(earlier)
        }
    }

    /// The last records held, for a freshness statement to name.
    #[must_use]
    pub fn heads(&self) -> Heads {
        let former = &self.current().former;
        let followed: BTreeSet<RecordHash> = self
            .entries
            .values()
            .filter_map(|entry| entry.claims.previous)
            .collect();
        Heads {
            chain: self
                .chain
                .keys()
                .filter(|hash| !self.next.contains_key(hash))
                .copied()
                .collect(),
            entries: self
                .entries
                .iter()
                .filter(|(hash, entry)| {
                    !followed.contains(hash) && !former.contains_key(&entry.claims.admin)
                })
                .map(|(hash, _)| *hash)
                .chain(former.values().flatten().copied())
                .collect(),
        }
    }

    /// Follows `heads` back, by the chain they name and not the one held here, which may be longer.
    pub(crate) fn reach(&self, heads: &Heads) -> Result<Reach<'_>, Unreached> {
        if heads
            .chain
            .iter()
            .any(|hash| self.entries.contains_key(hash))
            || heads
                .entries
                .iter()
                .any(|hash| self.chain.contains_key(hash))
        {
            return Err(Unreached::Misplaced);
        }
        let missing: BTreeSet<RecordHash> = heads
            .all()
            .filter(|hash| self.record(hash).is_none())
            .copied()
            .collect();
        if !missing.is_empty() {
            return Err(Unreached::Missing(missing));
        }
        let mut records = self.lines_to(&heads.chain);
        let unrivalled = self.unrivalled(&heads.chain);
        let at = &self.chain[&unrivalled];
        // The chain names these, so the heads need not.
        let last: BTreeSet<RecordHash> = at.former.values().flatten().copied().collect();
        let missing: BTreeSet<RecordHash> = last
            .iter()
            .filter(|hash| !self.entries.contains_key(hash))
            .copied()
            .collect();
        if !missing.is_empty() {
            return Err(Unreached::Missing(missing));
        }
        for hash in heads.entries.iter().chain(&last) {
            records.extend(self.chain_to(*hash));
        }
        Ok(Reach {
            group: self,
            records,
            last: unrivalled,
            former: &at.former,
        })
    }

    /// The grants in force in the group's name. After a [`Conflict`] a grant that any of the rivals leaves out, or a record after one, is not: it may be withdrawn, and the group makes no more records to say so.
    #[must_use]
    pub fn grants(&self) -> BTreeSet<GrantHash> {
        let mut grants = self.terms().grants.clone();
        if self.position().1.is_some() {
            let head = self.head();
            for (hash, link) in &self.chain {
                if self.follows(hash, &head) {
                    grants.retain(|grant| link.claims.terms.grants.contains(grant));
                }
            }
        }
        grants
    }

    /// The entries that remove a member and count, and the records that remove an admin or withdraw a grant.
    pub(crate) fn removals(&self) -> BTreeSet<RecordHash> {
        let of_members = self
            .counting(self.current())
            .into_iter()
            .filter(|(_, entry)| entry.action == Action::Remove)
            .map(|(hash, _)| hash);
        let line = self.line();
        let of_the_chain = line
            .iter()
            .zip(line.iter().skip(1))
            .filter(|((_, before), (_, after))| {
                !after.removed.is_empty() || !before.terms.grants.is_subset(&after.terms.grants)
            })
            .map(|(_, (hash, _))| *hash);
        of_members.chain(of_the_chain).collect()
    }

    /// Whether `hash` is an entry that is held and does not count.
    pub(crate) fn is_void(&self, hash: &RecordHash) -> bool {
        self.entries.contains_key(hash)
            && !self
                .counting(self.current())
                .iter()
                .any(|(counted, _)| counted == hash)
    }

    /// The entries that count once the record of `link` holds.
    fn counting(&self, link: &Link) -> Vec<(RecordHash, &EntryClaims)> {
        // `None` for the log of an admin removed at an entry that is not held.
        let traced: BTreeMap<DeviceId, Option<BTreeSet<RecordHash>>> = link
            .former
            .iter()
            .map(|(admin, last)| {
                let counted = match last {
                    None => Some(BTreeSet::new()),
                    Some(last) if self.entries.contains_key(last) => Some(self.chain_to(*last)),
                    Some(_) => None,
                };
                (*admin, counted)
            })
            .collect();
        self.entries
            .iter()
            .filter(|(hash, entry)| match traced.get(&entry.claims.admin) {
                None => link.claims.terms.admins.contains_key(&entry.claims.admin),
                Some(Some(counted)) => counted.contains(hash),
                // Which entries are void cannot be told, so what could admit somebody waits and what keeps them out does not.
                Some(None) => entry.claims.action == Action::Remove,
            })
            .map(|(hash, entry)| (*hash, &entry.claims))
            .collect()
    }

    /// The members once the record of `link` holds: each has admissions by K admins that each name every counting removal of them.
    fn members_after(&self, link: &Link) -> BTreeSet<DeviceId> {
        let mut removals: BTreeMap<DeviceId, BTreeSet<RecordHash>> = BTreeMap::new();
        let mut admissions = Vec::new();
        for (hash, entry) in self.counting(link) {
            match &entry.action {
                Action::Remove => {
                    removals.entry(entry.member).or_default().insert(hash);
                }
                Action::Admit { removals } => admissions.push((entry, removals)),
            }
        }
        let mut admitted: BTreeMap<DeviceId, BTreeSet<DeviceId>> = BTreeMap::new();
        for (entry, named) in admissions {
            if removals
                .get(&entry.member)
                .is_none_or(|removals| removals.is_subset(named))
            {
                admitted
                    .entry(entry.member)
                    .or_default()
                    .insert(entry.admin);
            }
        }
        admitted
            .into_iter()
            .filter(|(_, admins)| admins.len() >= link.claims.terms.member_threshold)
            .map(|(member, _)| member)
            .collect()
    }

    /// The members. An admin is one only if admitted like anyone else.
    ///
    /// After a [`Conflict`] nobody new is one: they are those there were when this host learned of it, without those since removed.
    #[must_use]
    pub fn members(&self) -> BTreeSet<DeviceId> {
        let members = self.members_after(self.current());
        match &self.kept {
            Some(kept) => &members & kept,
            None => members,
        }
    }

    /// Whether `member` is one of [`Group::members`].
    #[must_use]
    pub fn is_member(&self, member: &DeviceId) -> bool {
        self.members().contains(member)
    }

    /// Whether `member` was removed and is not a member again. Someone invited whom nobody has admitted yet was not removed.
    #[must_use]
    pub fn is_removed(&self, member: &DeviceId) -> bool {
        !self.removals_of(member).is_empty() && !self.is_member(member)
    }

    /// The removals of `member` that count, which an admission has to name to count itself.
    #[must_use]
    pub fn removals_of(&self, member: &DeviceId) -> BTreeSet<RecordHash> {
        self.counting(self.current())
            .into_iter()
            .filter(|(_, entry)| entry.member == *member && entry.action == Action::Remove)
            .map(|(hash, _)| hash)
            .collect()
    }

    /// The entries this host has to ask for: each is named as the last that counts of a removed admin's log. Until it is held, that log's removals count and its admissions do not.
    #[must_use]
    pub fn missing(&self) -> BTreeSet<RecordHash> {
        self.current()
            .former
            .values()
            .flatten()
            .filter(|last| !self.entries.contains_key(last))
            .copied()
            .collect()
    }

    /// The record that would put `terms` in force after the one that holds. `removed` gives, for each admin that `terms` leaves out, the last entry of their log that still counts.
    #[must_use]
    pub fn propose(
        &self,
        terms: Terms,
        removed: BTreeMap<DeviceId, Option<RecordHash>>,
    ) -> AdminClaims {
        let current = self.current();
        AdminClaims {
            place: Place::Following {
                group: self.id,
                number: current.claims.number() + 1,
                previous: current.record.hash(),
            },
            terms,
            removed,
            forced_start: None,
        }
    }

    /// Whose membership `proposal` would change, by the records held now.
    ///
    /// # Errors
    ///
    /// [`Refusal`] when `proposal` cannot follow the record that holds.
    pub fn effect_of(&self, proposal: &AdminClaims) -> Result<MembershipChange, Refusal> {
        let current = self.current();
        match proposal.place {
            Place::Following {
                group, previous, ..
            } if group == self.id && previous == current.record.hash() => {}
            _ => {
                return Err(Refusal::Invalid(
                    "it does not follow the record that holds".to_owned(),
                ))
            }
        }
        let after = self.members_after(&Link {
            record: current.record.clone(),
            claims: proposal.clone(),
            former: former_after(current, proposal)?,
        });
        let now = self.members();
        Ok(MembershipChange {
            lapsing: &now - &after,
            joining: &after - &now,
        })
    }

    /// The held record that `hash` names.
    #[must_use]
    pub fn record(&self, hash: &RecordHash) -> Option<&Record> {
        self.chain
            .get(hash)
            .map(|link| &link.record)
            .or_else(|| self.entries.get(hash).map(|entry| &entry.record))
    }

    /// Every record held, each after the one it follows, so that another host can take them in this order, all in one step with [`GroupStore::accept_all`](crate::GroupStore::accept_all) or some at a time. The entries of an admin come right after the record of the chain that first names them. So a record that voids a removal comes after the entry by which a remaining admin made it again, and nobody is a member in between.
    #[must_use]
    pub fn records(&self) -> Vec<&Record> {
        let mut chain: Vec<&Link> = self.chain.values().collect();
        chain.sort_by_key(|link| link.claims.number());
        let mut entries: Vec<&Entry> = self.entries.values().collect();
        entries.sort_by_key(|entry| entry.claims.number);
        let mut logs: BTreeMap<DeviceId, Vec<&Record>> = BTreeMap::new();
        for entry in entries {
            let log = logs.entry(entry.claims.admin).or_default();
            log.push(&entry.record);
        }
        let mut records = Vec::new();
        for link in chain {
            records.push(&link.record);
            for admin in link.claims.terms.admins.keys() {
                records.extend(logs.remove(admin).into_iter().flatten());
            }
        }
        records
    }

    /// The record that `hash`, which is held, names as the one before it.
    #[cfg(feature = "invitations")]
    fn previous(&self, hash: &RecordHash) -> Option<RecordHash> {
        match self.chain.get(hash).map(|link| &link.claims.place) {
            Some(Place::Following { previous, .. }) => Some(*previous),
            Some(Place::Founding { .. }) => None,
            None => self.entries.get(hash)?.claims.previous,
        }
    }

    /// Names that tell another device what is held, leaving out `but`: the records that no other held one follows, and some before each, ever further apart. A device that lacks the last ones finds the latest it shares among the others, or one at most as far again before it.
    #[cfg(feature = "invitations")]
    pub(crate) fn landmarks(&self, but: &BTreeSet<RecordHash>) -> BTreeSet<RecordHash> {
        let followed: BTreeSet<RecordHash> = self
            .entries
            .iter()
            .filter(|(hash, _)| !but.contains(hash))
            .filter_map(|(_, entry)| entry.claims.previous)
            .collect();
        let chain = self
            .chain
            .keys()
            .filter(|hash| !self.next.contains_key(hash));
        let entries = self
            .entries
            .keys()
            .filter(|hash| !followed.contains(hash) && !but.contains(hash));
        let mut landmarks = BTreeSet::new();
        for last in chain.chain(entries) {
            let (mut at, mut apart) = (Some(*last), 1);
            while let Some(hash) = at {
                landmarks.insert(hash);
                for _ in 0..apart {
                    at = at.and_then(|hash| self.previous(&hash));
                }
                apart *= 2;
            }
        }
        landmarks
    }

    /// Those of `named` that are held, and every record they follow.
    #[cfg(feature = "invitations")]
    pub(crate) fn before(&self, named: &BTreeSet<RecordHash>) -> BTreeSet<RecordHash> {
        let mut before = BTreeSet::new();
        for hash in named {
            let mut at = self.record(hash).map(|_| *hash);
            while let Some(hash) = at {
                at = if before.insert(hash) {
                    self.previous(&hash)
                } else {
                    None
                };
            }
        }
        before
    }
}
