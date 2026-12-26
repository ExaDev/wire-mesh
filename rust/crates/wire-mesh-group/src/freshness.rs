//! Whether the records a host holds are current, and whether a removal can still be left out of what others are told.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tokio::sync::Mutex;
use wire_mesh_kernel::ports::Clock;
use wire_mesh_kernel::wire::fields::{bytes, map, Fields};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::value::CborValue;

use crate::group::{Accepted, Group, Heads, Unreached};
use crate::record::{hashes, record_hashes, AdminClaims, GroupId, RecordError, RecordHash};
use crate::signer_record::{SignerClaims, SignerRecord, StatementClaims, StopClaims};
use crate::store::{GroupStore, StoreError};

/// Why a host does not take what signers signed. It changes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerRefusal {
    /// It belongs to another group.
    OtherGroup,
    /// It names these records, which are not held. Once they are, it can be offered again.
    Missing(BTreeSet<RecordHash>),
    /// Too few signers of the record it names as their appointment signed it.
    TooFewSignatures {
        /// How many signers' signatures verified.
        valid: usize,
        /// How many it takes.
        needed: usize,
    },
    /// The signers that this record appointed are not in office: they were replaced, or those before them have not stopped as far as this host knows.
    NotInOffice {
        /// The record.
        term: RecordHash,
    },
    /// The statement has ended.
    Expired {
        /// When, in milliseconds since the Unix epoch.
        at: u64,
    },
    /// The statement leaves out these records, which are settled or an accepted one named, and the chain it names does not void them.
    Behind(BTreeSet<RecordHash>),
    /// The statement names a rival of a settled record.
    Rival,
    /// It contradicts what is held.
    Invalid(String),
}

impl std::fmt::Display for SignerRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignerRefusal::OtherGroup => f.write_str("it belongs to another group"),
            SignerRefusal::Missing(records) => {
                write!(f, "it names {} records that are not held", records.len())
            }
            SignerRefusal::TooFewSignatures { valid, needed } => {
                write!(f, "{valid} signers signed it and it takes {needed}")
            }
            SignerRefusal::NotInOffice { term } => {
                write!(f, "the signers appointed by {term} are not in office")
            }
            SignerRefusal::Expired { at } => write!(f, "the statement ended at {at}"),
            SignerRefusal::Behind(records) => write!(
                f,
                "the statement leaves out {} records that an earlier one named",
                records.len()
            ),
            SignerRefusal::Rival => {
                f.write_str("the statement names a rival of a record that is settled")
            }
            SignerRefusal::Invalid(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for SignerRefusal {}

impl From<Unreached> for SignerRefusal {
    fn from(unreached: Unreached) -> Self {
        match unreached {
            Unreached::Missing(records) => SignerRefusal::Missing(records),
            Unreached::Misplaced => {
                SignerRefusal::Invalid("it names an entry for a record of the chain".to_owned())
            }
        }
    }
}

/// Why something from signers could not be taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreshnessError {
    /// The bytes are nothing that signers sign.
    Record(RecordError),
    /// It is not to be taken.
    Refused(SignerRefusal),
    /// Storage failed.
    Store(StoreError),
}

impl std::fmt::Display for FreshnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FreshnessError::Record(error) => write!(f, "{error}"),
            FreshnessError::Refused(refusal) => write!(f, "{refusal}"),
            FreshnessError::Store(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for FreshnessError {}

impl From<SignerRefusal> for FreshnessError {
    fn from(refusal: SignerRefusal) -> Self {
        FreshnessError::Refused(refusal)
    }
}

impl From<StoreError> for FreshnessError {
    fn from(error: StoreError) -> Self {
        FreshnessError::Store(error)
    }
}

/// Whether the records held are known to be current. Only then does the group's membership let anybody work here or be sent anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// They are, by a statement that ends at this time. After it a host takes no new work, and once its own grace has passed as well it stops the group's running jobs.
    Current {
        /// In milliseconds since the Unix epoch.
        until: u64,
    },
    /// The last statement ended at this time.
    Lapsed {
        /// In milliseconds since the Unix epoch.
        at: u64,
    },
    /// No statement was accepted, or none since the admins replaced the signers by force.
    Unstated,
}

/// How far a record has got towards being in every later statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completion {
    /// No later statement can leave it out, so a host cut off from it stops within the freshness window.
    Complete,
    /// A statement can still leave it out, so nothing bounds how long a cut-off host goes without it.
    Incomplete {
        /// The signers in office who have acknowledged it.
        acknowledged: BTreeSet<DeviceId>,
        /// How many it takes.
        needed: usize,
    },
    /// The record that removed its admin voided it.
    Void,
}

/// Who signs statements now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Office {
    /// The record that appointed them.
    pub term: RecordHash,
    /// The signers.
    pub signers: BTreeSet<DeviceId>,
    /// Whether they took over from what the signers before them had completed. If not, the admins forced the change, and a host cut off from it can go by the old signers for longer than the freshness window.
    pub holds_window: bool,
    /// A change that waits for these to stop.
    pub change: Option<PendingChange>,
}

/// A change of the signers that has not taken effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingChange {
    /// The record that appoints the new ones.
    pub record: RecordHash,
    /// The signers who have stopped for it.
    pub stopped: BTreeSet<DeviceId>,
    /// How many have to.
    pub needed: usize,
}

/// 2f+1 of 3f+1 signers. Two such sets share more than f signers, so an honest one while no more than f are dishonest.
fn quorum(signers: &BTreeSet<DeviceId>) -> usize {
    2 * (signers.len().saturating_sub(1) / 3) + 1
}

/// Signers who are or were in office.
#[derive(Debug, Clone)]
pub(crate) struct Term {
    pub(crate) record: RecordHash,
    pub(crate) signers: BTreeSet<DeviceId>,
    forced: bool,
    /// What these started from.
    pub(crate) start: Heads,
}

/// Everyone who has been in office by the records and stops held, the present signers last.
#[derive(Debug, Clone)]
pub(crate) struct Service {
    earlier: Vec<Term>,
    pub(crate) current: Term,
    pub(crate) change: Option<RecordHash>,
}

/// What signers signed that is kept, by its hash: acknowledgements and stops.
type Vouched = BTreeMap<RecordHash, SignerRecord>;

/// The most branches of one admin's log that a signer acknowledges. An honest log has one, and more only once its key is in other hands. Without a bound, statements could become too long to sign.
pub(crate) const MAX_BRANCHES: usize = 8;

/// The records that `signer` acknowledged in `term`.
fn acknowledged_by(vouched: &Vouched, term: RecordHash, signer: &DeviceId) -> BTreeSet<RecordHash> {
    let theirs = vouched
        .values()
        .filter(|record| record.signers().any(|one| one == signer));
    let acknowledged = theirs.filter_map(|record| match record.claims() {
        SignerClaims::Acknowledgement(claims) if claims.term == term => Some(claims.record),
        _ => None,
    });
    acknowledged.collect()
}

/// What each signer of `term` said on stopping. One who said two things is dishonest.
fn stops_in(vouched: &Vouched, term: RecordHash) -> BTreeMap<DeviceId, Vec<&StopClaims>> {
    let mut said: BTreeMap<DeviceId, Vec<&StopClaims>> = BTreeMap::new();
    for record in vouched.values() {
        if let SignerClaims::Stop(claims) = record.claims() {
            if claims.term == term {
                for signer in record.signers() {
                    said.entry(*signer).or_default().push(claims);
                }
            }
        }
    }
    said
}

/// The signers of `term` who stopped for `replacement`, and what they reported. One who said two things signs nothing honestly any more, so they count as stopped for whatever waits, and what they report does not count. Only stops whose records are held are kept.
fn stops(
    vouched: &Vouched,
    term: RecordHash,
    replacement: RecordHash,
) -> (BTreeSet<DeviceId>, Heads) {
    let (mut stopped, mut reported) = (BTreeSet::new(), Heads::default());
    for (signer, said) in stops_in(vouched, term) {
        match said[..] {
            [claims] if claims.replacement == replacement => {
                stopped.insert(signer);
                reported.extend(&claims.heads);
            }
            [_] => {}
            _ => {
                stopped.insert(signer);
            }
        }
    }
    (stopped, reported)
}

/// Whether `one` acknowledges a record that is or follows the one `other` acknowledges, for every signer of `other`.
fn says_as_much(group: &Group, one: &SignerRecord, other: &SignerRecord) -> bool {
    let (SignerClaims::Acknowledgement(later), SignerClaims::Acknowledgement(earlier)) =
        (one.claims(), other.claims())
    else {
        return false;
    };
    let signers: BTreeSet<&DeviceId> = one.signers().collect();
    later.term == earlier.term
        && other.signers().all(|signer| signers.contains(signer))
        && group.follows(&later.record, &earlier.record)
}

/// Whether a kept acknowledgement of a later record already says all that `record` does.
fn says_less(group: &Group, record: &SignerRecord, vouched: &Vouched) -> bool {
    vouched
        .iter()
        .any(|(held, other)| *held != record.hash() && says_as_much(group, other, record))
}

impl Service {
    fn of(group: &Group, vouched: &Vouched) -> Self {
        let mut line = group.line().into_iter();
        let Some((founding, claims)) = line.next() else {
            unreachable!("a group has a founding record");
        };
        let mut appointed = &claims.terms.freshness_signers;
        let mut service = Service {
            earlier: Vec::new(),
            current: Term {
                record: founding,
                signers: appointed.clone(),
                forced: false,
                start: Heads::default(),
            },
            change: None,
        };
        for (record, claims) in line {
            let signers = &claims.terms.freshness_signers;
            if signers == appointed {
                continue;
            }
            appointed = signers;
            let start = if let Some(entries) = &claims.forced_start {
                Heads {
                    chain: BTreeSet::from([record]),
                    entries: entries.clone(),
                }
            } else if service.change.is_some() {
                // Changes take effect in turn: the signers of the one before have to be in office to stop.
                continue;
            } else {
                let (stopped, reported) = stops(vouched, service.current.record, record);
                if stopped.len() < quorum(&service.current.signers) {
                    service.change = Some(record);
                    continue;
                }
                reported
            };
            let before = std::mem::replace(
                &mut service.current,
                Term {
                    record,
                    signers: signers.clone(),
                    forced: claims.forced_start.is_some(),
                    start,
                },
            );
            service.earlier.push(before);
            service.change = None;
        }
        service
    }

    /// Whether the admins replaced the signers of `term` by force, so that what those stated counts no more.
    fn supersedes(&self, term: RecordHash) -> bool {
        for served in std::iter::once(&self.current).chain(self.earlier.iter().rev()) {
            if served.record == term {
                return false;
            }
            if served.forced {
                return true;
            }
        }
        false
    }

    fn completion(&self, group: &Group, vouched: &Vouched, record: &RecordHash) -> Completion {
        let acknowledged = |term: &Term| -> BTreeSet<DeviceId> {
            vouched
                .values()
                .filter(|kept| match kept.claims() {
                    SignerClaims::Acknowledgement(claims) => {
                        claims.term == term.record && group.follows(&claims.record, record)
                    }
                    _ => false,
                })
                .flat_map(SignerRecord::signers)
                .copied()
                .collect()
        };
        for term in std::iter::once(&self.current).chain(self.earlier.iter().rev()) {
            if acknowledged(term).len() >= quorum(&term.signers) {
                return Completion::Complete;
            }
            // Signers put in office by force know only what the admins gave them.
            if term.forced
                && !group
                    .reach(&term.start)
                    .is_ok_and(|reach| reach.covers(record))
            {
                break;
            }
        }
        Completion::Incomplete {
            acknowledged: acknowledged(&self.current),
            needed: quorum(&self.current.signers),
        }
    }
}

/// The last record of the admin chain that 2f+1 signers in office have promised to name, by acknowledgements and stops together. None of them signs for a rival of it, so no 2f+1 ever do while no more than f are dishonest.
fn promised_by_quorum(group: &Group, vouched: &Vouched) -> Option<RecordHash> {
    let current = Service::of(group, vouched).current;
    let mut said: Vec<(RecordHash, &SignerRecord)> = Vec::new();
    for record in vouched.values() {
        match record.claims() {
            SignerClaims::Acknowledgement(claims)
                if claims.term == current.record
                    && group.admin_claims(&claims.record).is_some() =>
            {
                said.push((claims.record, record));
            }
            SignerClaims::Stop(claims) if claims.term == current.record => {
                said.push((claims.replacement, record));
            }
            _ => {}
        }
    }
    let agreed = said.iter().map(|(record, _)| *record).filter(|record| {
        let signers: BTreeSet<&DeviceId> = said
            .iter()
            .filter(|(later, _)| group.follows(later, record))
            .flat_map(|(_, one)| one.signers())
            .collect();
        signers.len() >= quorum(&current.signers)
    });
    // Signers in office by a change in turn are there because 2f+1 of those before them stopped for it.
    let appointed = (!current.forced).then_some(current.record);
    agreed
        .chain(appointed)
        .filter(|record| group.follows(record, &group.settled()))
        .max_by_key(|record| group.admin_claims(record).map(AdminClaims::number))
}

#[derive(Debug, Clone)]
struct Stated {
    /// The accepted statement that lasts longest.
    statement: SignerRecord,
    /// The last records that any accepted statement named.
    seen: Heads,
}

impl Stated {
    fn claims(&self) -> &StatementClaims {
        let SignerClaims::Statement(claims) = self.statement.claims() else {
            unreachable!("only a statement is kept as one");
        };
        claims
    }
}

#[derive(Debug, Clone, Default)]
struct State {
    vouched: Vouched,
    stated: Option<Stated>,
}

/// What the freshness signers of a group have said to this host, kept in the group's part of storage.
///
/// One at a time may use a [`GroupStore`]'s part.
pub struct Freshness {
    store: Arc<GroupStore>,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

fn vouched_prefix(id: &GroupId) -> String {
    format!("groups/{id}/vouched/")
}

fn stated_key(id: &GroupId) -> String {
    format!("groups/{id}/stated")
}

/// Heads as storage keeps them.
pub(crate) fn heads_bytes(heads: &Heads) -> Vec<u8> {
    to_vec(&heads_value(heads))
}

fn heads_value(heads: &Heads) -> CborValue {
    map([
        ("chain", Some(hashes(heads.chain.iter().map(|h| &h.0)))),
        ("entries", Some(hashes(heads.entries.iter().map(|h| &h.0)))),
    ])
}

fn read_heads(mut fields: Fields) -> Result<Heads, RecordError> {
    let heads = Heads {
        chain: record_hashes(&mut fields, "chain")?,
        entries: record_hashes(&mut fields, "entries")?,
    };
    fields.finish()?;
    Ok(heads)
}

pub(crate) fn heads_from(stored: &[u8]) -> Result<Heads, RecordError> {
    read_heads(Fields::read(stored)?)
}

fn stated_from(stored: &[u8]) -> Result<Stated, RecordError> {
    let mut fields = Fields::read(stored)?;
    let statement = SignerRecord::decode(&fields.bytes("statement")?)?;
    if !matches!(statement.claims(), SignerClaims::Statement(_)) {
        return Err(RecordError::Malformed("it is no statement".to_owned()));
    }
    let seen = read_heads(fields.map("seen")?)?;
    fields.finish()?;
    Ok(Stated { statement, seen })
}

impl Freshness {
    /// What signers have said of the group in `store`, as it was kept. `clock` is this host's, and an error of it lengthens or shortens a statement by as much.
    ///
    /// # Errors
    ///
    /// [`StoreError`], as when what is stored is damaged.
    pub async fn open(store: Arc<GroupStore>, clock: Arc<dyn Clock>) -> Result<Self, StoreError> {
        let damaged =
            |key: &str, error: RecordError| StoreError::Corrupt(format!("{key}: {error}"));
        let mut state = State::default();
        for key in store.storage().keys(&vouched_prefix(&store.id())).await? {
            let Some(stored) = store.storage().get(&key).await? else {
                return Err(StoreError::Corrupt(format!("{key} is gone")));
            };
            let record = SignerRecord::decode(&stored).map_err(|error| damaged(&key, error))?;
            state.vouched.insert(record.hash(), record);
        }
        let key = stated_key(&store.id());
        if let Some(stored) = store.storage().get(&key).await? {
            state.stated = Some(stated_from(&stored).map_err(|error| damaged(&key, error))?);
        }
        let freshness = Freshness {
            store,
            clock,
            state: Mutex::new(State::default()),
        };
        // What settles a record is kept apart from the record of it, and a crash can come between the two.
        if let Some(stated) = &state.stated {
            let group = freshness.store.group().await;
            if let Ok(reach) = group.reach(&stated.seen) {
                freshness.store.settle(reach.last()).await?;
            }
        }
        freshness.settle(&mut state).await?;
        *freshness.state.lock().await = state;
        Ok(freshness)
    }

    /// Settles what the acknowledgements and stops in `state` do, and forgets those that rest on a record that went or never counts again.
    async fn settle(&self, state: &mut State) -> Result<(), StoreError> {
        loop {
            let group = self.store.group().await;
            let void = group.void_for_good();
            let gone: Vec<RecordHash> = state
                .vouched
                .iter()
                .filter(|(_, record)| match record.claims() {
                    SignerClaims::Acknowledgement(claims) => {
                        group.record(&claims.record).is_none() || void.contains(&claims.record)
                    }
                    SignerClaims::Stop(claims) => {
                        group.admin_claims(&claims.replacement).is_none()
                            || claims.heads.all().any(|head| group.record(head).is_none())
                    }
                    SignerClaims::Statement(_) => false,
                })
                .map(|(hash, _)| *hash)
                .collect();
            for hash in gone {
                let key = format!("{}{hash}", vouched_prefix(&self.store.id()));
                self.store.storage().delete(&key).await?;
                state.vouched.remove(&hash);
            }
            let Some(record) = promised_by_quorum(&group, &state.vouched) else {
                return Ok(());
            };
            if !self.store.settle(record).await? {
                return Ok(());
            }
        }
    }

    /// The group's records.
    #[must_use]
    pub fn store(&self) -> &Arc<GroupStore> {
        &self.store
    }

    pub(crate) fn clock(&self) -> &dyn Clock {
        &*self.clock
    }

    /// The group and who signs for it.
    pub(crate) async fn view(&self) -> (Group, Service) {
        let state = self.state.lock().await;
        let group = self.store.group().await;
        let service = Service::of(&group, &state.vouched);
        (group, service)
    }

    /// Takes an encoded [`SignerRecord`] if it proves itself, whoever passed it on, and has stored it when it returns. A statement needs the signatures of 2f+1 of the 3f+1 signers in office. Acknowledgements and stops are taken one signer at a time.
    ///
    /// # Errors
    ///
    /// [`FreshnessError`], which changes nothing.
    pub async fn accept(&self, encoded: &[u8]) -> Result<Accepted, FreshnessError> {
        let record = SignerRecord::decode(encoded).map_err(FreshnessError::Record)?;
        let mut state = self.state.lock().await;
        let mut group = self.store.group().await;
        if Service::of(&group, &state.vouched).change.is_none() {
            self.store.await_nothing().await;
            group.await_nothing();
        }
        let (id, term) = record.claims().office();
        if id != group.id() {
            return Err(SignerRefusal::OtherGroup.into());
        }
        let signers = &group
            .admin_claims(&term)
            .ok_or_else(|| SignerRefusal::Missing(BTreeSet::from([term])))?
            .terms
            .freshness_signers;
        // Before anything it names is looked at, so that nobody else can send a host looking for records.
        let record = record.verified(self.store.verifier(), signers).await;
        let needed = match record.claims() {
            SignerClaims::Statement(_) => quorum(signers),
            _ => 1,
        };
        if record.signature_count() < needed {
            return Err(SignerRefusal::TooFewSignatures {
                valid: record.signature_count(),
                needed,
            }
            .into());
        }
        match record.claims() {
            SignerClaims::Statement(claims) => {
                let service = Service::of(&group, &state.vouched);
                let Some((stated, last)) =
                    self.follow(&group, &service, state.stated.as_ref(), &record, claims)?
                else {
                    return Ok(Accepted::Known);
                };
                self.store.settle(last).await?;
                self.settle(&mut state).await?;
                let stored = to_vec(&map([
                    ("statement", Some(bytes(&stated.statement.encode()))),
                    ("seen", Some(heads_value(&stated.seen))),
                ]));
                self.keep(&stated_key(&id), stored).await?;
                state.stated = Some(stated);
                self.store.changed();
                Ok(Accepted::New)
            }
            SignerClaims::Acknowledgement(claims) => {
                if group.record(&claims.record).is_none() {
                    return Err(SignerRefusal::Missing(BTreeSet::from([claims.record])).into());
                }
                if group.void_for_good().contains(&claims.record) {
                    let why = "it acknowledges an entry that never counts again";
                    return Err(SignerRefusal::Invalid(why.to_owned()).into());
                }
                let accepted = self.vouch(&group, &mut state, record).await?;
                self.settle(&mut state).await?;
                Ok(accepted)
            }
            SignerClaims::Stop(claims) => {
                if group.admin_claims(&claims.replacement).is_none() {
                    return Err(SignerRefusal::Missing(BTreeSet::from([claims.replacement])).into());
                }
                if let Err(unreached) = group.reach(&claims.heads) {
                    if let Unreached::Missing(missing) = &unreached {
                        // Only a change that waits needs it, and the exception must not outlast that.
                        let service = Service::of(&group, &state.vouched);
                        if service.current.record == claims.term
                            && service.change == Some(claims.replacement)
                        {
                            let signers = record.signers().copied();
                            self.store.await_entries(signers, missing).await;
                        }
                    }
                    return Err(SignerRefusal::from(unreached).into());
                }
                let accepted = self.vouch(&group, &mut state, record).await?;
                self.settle(&mut state).await?;
                Ok(accepted)
            }
        }
    }

    /// What is stated once `statement` follows `before`, with the last record of the admin chain that it settles, or `None` when it adds nothing.
    fn follow(
        &self,
        group: &Group,
        service: &Service,
        before: Option<&Stated>,
        statement: &SignerRecord,
        claims: &StatementClaims,
    ) -> Result<Option<(Stated, RecordHash)>, SignerRefusal> {
        if claims.term != service.current.record {
            return Err(SignerRefusal::NotInOffice { term: claims.term });
        }
        if claims.expires <= self.clock.now_unix_ms() {
            return Err(SignerRefusal::Expired { at: claims.expires });
        }
        let reach = group.reach(&claims.heads)?;
        let mut seen = before
            .map_or_else(Heads::default, |stated| stated.seen.clone())
            .still_binding(group);
        let mut named = seen.clone();
        named.chain.extend([claims.term, group.settled()]);
        let behind = named.beyond(&reach);
        if !behind.is_empty() {
            return Err(SignerRefusal::Behind(behind));
        }
        if !group.follows(&reach.last(), &group.settled()) {
            return Err(SignerRefusal::Rival);
        }
        let mut lasting = statement;
        if let Some(stated) = before {
            let earlier = stated.claims();
            if earlier.expires >= claims.expires && !service.supersedes(earlier.term) {
                lasting = &stated.statement;
            }
        }
        seen.advance(&claims.heads, &reach);
        let adds = before
            .is_none_or(|stated| stated.seen != seen || stated.statement.hash() != lasting.hash());
        let last = reach.last();
        Ok(adds.then(|| {
            let statement = lasting.clone();
            (Stated { statement, seen }, last)
        }))
    }

    /// Keeps an acknowledgement or a stop, together with the signatures already held on the same, in place of the acknowledgements that say no more than it does.
    async fn vouch(
        &self,
        group: &Group,
        state: &mut State,
        mut record: SignerRecord,
    ) -> Result<Accepted, FreshnessError> {
        let hash = record.hash();
        if let SignerClaims::Stop(claims) = record.claims() {
            // Two different stops prove that a signer is dishonest, and a third would add nothing.
            let already: BTreeSet<DeviceId> = stops_in(&state.vouched, claims.term)
                .into_iter()
                .filter(|(_, said)| said.iter().filter(|said| **said != claims).count() > 1)
                .map(|(signer, _)| signer)
                .collect();
            record.drop_signatures(&already);
            if record.signature_count() == 0 {
                return Err(SignerRefusal::Invalid(
                    "its signer already stopped twice, and said two other things".to_owned(),
                )
                .into());
            }
        }
        if says_less(group, &record, &state.vouched) {
            return Ok(Accepted::Known);
        }
        let held = state.vouched.get(&hash);
        let before = held.map_or(0, SignerRecord::signature_count);
        if let Some(held) = held {
            record.merge(held);
        }
        if record.signature_count() == before {
            return Ok(Accepted::Known);
        }
        let covered: Vec<RecordHash> = state
            .vouched
            .iter()
            .filter(|(held, other)| **held != hash && says_as_much(group, &record, other))
            .map(|(held, _)| *held)
            .collect();
        let key = |hash| format!("{}{hash}", vouched_prefix(&self.store.id()));
        self.keep(&key(hash), record.encode()).await?;
        for covered in covered {
            self.store
                .storage()
                .delete(&key(covered))
                .await
                .map_err(StoreError::Core)?;
            state.vouched.remove(&covered);
        }
        state.vouched.insert(hash, record);
        self.store.changed();
        Ok(if before == 0 {
            Accepted::New
        } else {
            Accepted::MoreSignatures
        })
    }

    async fn keep(&self, key: &str, value: Vec<u8>) -> Result<(), StoreError> {
        Ok(self.store.storage().set(key, value).await?)
    }

    /// The group with whether its records are known to be current, both at one moment. Whoever lets a peer do something on the strength of the records takes both from here.
    pub async fn standing_group(&self) -> (Group, Standing) {
        let state = self.state.lock().await;
        let group = self.store.group().await;
        let service = Service::of(&group, &state.vouched);
        let standing = match state.stated.as_ref().map(Stated::claims) {
            Some(claims) if !service.supersedes(claims.term) => {
                if self.clock.now_unix_ms() < claims.expires {
                    Standing::Current {
                        until: claims.expires,
                    }
                } else {
                    Standing::Lapsed { at: claims.expires }
                }
            }
            _ => Standing::Unstated,
        };
        (group, standing)
    }

    /// The group with everyone its records name, by whom they may be shown: its members, its admins and its signers.
    #[cfg(feature = "invitations")]
    pub(crate) async fn named(&self) -> (Group, BTreeSet<DeviceId>) {
        let (group, service) = self.view().await;
        let mut named = group.members();
        named.extend(group.terms().admins.keys());
        named.extend(&group.terms().freshness_signers);
        named.extend(&service.current.signers);
        (group, named)
    }

    /// All that is kept, for another device to take in this order: the stops, the statement, which can need them, and the acknowledgements, which are the most.
    #[cfg(feature = "invitations")]
    pub(crate) async fn signer_records(&self) -> Vec<SignerRecord> {
        let state = self.state.lock().await;
        let stated = state.stated.as_ref().map(|stated| &stated.statement);
        let (stops, acknowledgements): (Vec<_>, Vec<_>) = state
            .vouched
            .values()
            .partition(|record| matches!(record.claims(), SignerClaims::Stop(_)));
        let all = stops.into_iter().chain(stated).chain(acknowledgements);
        all.cloned().collect()
    }

    /// Who signs now, with the entries that a statement has to name for any of them to sign it, as far as is known here: what the last statement named, what they started from, and what each acknowledged.
    pub(crate) async fn spoken_for(&self) -> BTreeSet<RecordHash> {
        let state = self.state.lock().await;
        let group = self.store.group().await;
        let service = Service::of(&group, &state.vouched);
        let mut entries = service.current.start.entries.clone();
        if let Some(stated) = &state.stated {
            entries.extend(&stated.seen.entries);
        }
        for signer in &service.current.signers {
            let acknowledged = acknowledged_by(&state.vouched, service.current.record, signer);
            // An honest one acknowledges no more, so one that did cannot make statements too long.
            for (_, last) in group.last_of(acknowledged.iter()) {
                entries.extend(last.into_iter().take(MAX_BRANCHES));
            }
        }
        entries
    }

    /// What `signer` acknowledged since it is in office.
    pub(crate) async fn acknowledged_by(&self, signer: &DeviceId) -> BTreeSet<RecordHash> {
        let state = self.state.lock().await;
        let group = self.store.group().await;
        let term = Service::of(&group, &state.vouched).current.record;
        acknowledged_by(&state.vouched, term, signer)
    }

    /// The held entries that never count again and that nothing kept from the signers names, for no peer to be told of.
    #[cfg(feature = "invitations")]
    pub(crate) async fn done_with(&self) -> BTreeSet<RecordHash> {
        let state = self.state.lock().await;
        let group = self.store.group().await;
        let stops = state.vouched.values().map(SignerRecord::claims);
        let stated = state
            .stated
            .as_ref()
            .map(|stated| stated.statement.claims());
        let named = stops.chain(stated).filter_map(|claims| match claims {
            SignerClaims::Stop(claims) => Some(&claims.heads.entries),
            SignerClaims::Statement(claims) => Some(&claims.heads.entries),
            SignerClaims::Acknowledgement(_) => None,
        });
        let line = group.line();
        let forced = line
            .iter()
            .filter_map(|(_, claims)| claims.forced_start.as_ref());
        let needed = group.entries_to(named.chain(forced).flatten());
        &group.void_for_good() - &needed
    }

    /// Whether the records held are known to be current.
    pub async fn standing(&self) -> Standing {
        self.standing_group().await.1
    }

    /// Who signs statements now, and whether a change of them is waiting.
    pub async fn office(&self) -> Office {
        let state = self.state.lock().await;
        let group = self.store.group().await;
        let service = Service::of(&group, &state.vouched);
        let current = service.current;
        Office {
            change: service.change.map(|record| PendingChange {
                record,
                stopped: stops(&state.vouched, current.record, record).0,
                needed: quorum(&current.signers),
            }),
            term: current.record,
            signers: current.signers,
            holds_window: !current.forced,
        }
    }

    /// Whether every later statement has to name `record`, by the acknowledgements held here. `None` when the record is not held.
    ///
    /// Whoever removes a member asks this, because the freshness window bounds only a complete removal.
    pub async fn completion(&self, record: &RecordHash) -> Option<Completion> {
        let state = self.state.lock().await;
        let group = self.store.group().await;
        group.record(record)?;
        if group.is_void(record) {
            return Some(Completion::Void);
        }
        let service = Service::of(&group, &state.vouched);
        Some(service.completion(&group, &state.vouched, record))
    }

    /// The removals, of members and of admins, and the records that withdraw a grant, that count and are not complete by the acknowledgements held here.
    pub async fn incomplete_removals(&self) -> Vec<RecordHash> {
        let state = self.state.lock().await;
        let group = self.store.group().await;
        let service = Service::of(&group, &state.vouched);
        group
            .removals()
            .into_iter()
            .filter(|removal| {
                service.completion(&group, &state.vouched, removal) != Completion::Complete
            })
            .collect()
    }
}
