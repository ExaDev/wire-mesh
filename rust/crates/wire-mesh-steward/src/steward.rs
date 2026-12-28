//! One steward of a job: what it agreed to, what it promised, and what it signs for hosts.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use wire_mesh_kernel::ports::{CoreError, Identity, KeyValueStorage};
use wire_mesh_kernel::wire::fields::{bytes, map, FieldError, Fields};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::value::CborValue;

use crate::agreement::{Agreement, By, Stage, Step, Timing, Voted};
use crate::entry::{Entry, EntryHash, Standing};
use crate::grant::{Ask, Grant, GrantClaims, GrantRefusal};
use crate::message::{malformed, Claims, Decided, Phase, Says, Signed, Word};
use crate::terms::{Terms, TermsHash};

/// The most agreed entries sent in answer to one question. Whoever is further behind asks again.
const MAX_ANSWER: usize = 16;

/// Judges for a steward what no agreement can: whether something may be so.
#[async_trait::async_trait]
pub trait Judge: Send + Sync {
    /// Whether this steward would have `entry` be agreed on now. For a lease, whether the holder may have the job; for a checkpoint or a result, whether the content is stored where the job says and came from the host with the lease. It is asked again each time, so what is not so yet may be later.
    async fn allows(&self, entry: &Entry) -> bool;

    /// Whether this steward would still sign a grant of the lease to `holder`.
    async fn may_hold(&self, holder: &DeviceId) -> bool;
}

/// Why a steward could not do as asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StewardError {
    /// The key is not that of one of the job's stewards, or that of one that was removed.
    NotASteward,
    /// It signs no such grant.
    Refused(GrantRefusal),
    /// Signing or storage failed.
    Core(CoreError),
    /// What storage holds is not what a steward of this job kept there.
    Corrupt(String),
}

impl std::fmt::Display for StewardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StewardError::NotASteward => f.write_str("the key is not a steward's of this job"),
            StewardError::Refused(refusal) => write!(f, "{refusal}"),
            StewardError::Core(error) => write!(f, "{error}"),
            StewardError::Corrupt(why) => write!(f, "the stored agreement cannot be read: {why}"),
        }
    }
}

impl std::error::Error for StewardError {}

impl From<CoreError> for StewardError {
    fn from(error: CoreError) -> Self {
        StewardError::Core(error)
    }
}

/// What a steward knows and has promised.
struct State {
    log: Vec<Decided>,
    standing: Standing,
    agreement: Agreement,
    /// What it was asked to have agreed, in the order it was.
    wanted: Vec<Entry>,
    /// The end of the wait after its own last signature on a lease, before which it agrees to no other.
    waits_until: Option<Duration>,
    repeated: Option<Duration>,
    /// Whether entries may have been agreed that this steward has not heard of, as while it was off.
    behind: bool,
    removed: BTreeSet<DeviceId>,
}

/// One steward of one job, on the one device that signs with its key.
///
/// What it promised is in its storage before it says it, so its key must not sign on two devices, nor from storage put back from an old copy: either forgets a promise, and is then a dishonest steward. Two stewards of different jobs may share a storage.
///
/// Every `now` is of one clock that never goes back and goes on while the device sleeps, from whatever moment. A steward that is opened again waits as if it had signed a grant just then, because the clock may have started anew.
pub struct Steward {
    terms: Terms,
    name: TermsHash,
    timing: Timing,
    key: Arc<dyn Identity>,
    storage: Arc<dyn KeyValueStorage>,
    judge: Arc<dyn Judge>,
    state: Mutex<State>,
}

fn log_key(name: &TermsHash, height: u64) -> String {
    // In the order of their numbers when sorted as text.
    format!("stewards/{name}/log/{height:020}")
}

fn stage_key(name: &TermsHash) -> String {
    format!("stewards/{name}/stage")
}

/// Removes everything that a steward of the job with `terms` has in `storage`. It forgets every promise, so it is for a job that no host may run any more, and never to begin again as a steward of the same job.
///
/// # Errors
///
/// When the storage fails. Some of it may be left then, and this can be done again.
pub async fn forget(storage: &dyn KeyValueStorage, terms: &Terms) -> Result<(), CoreError> {
    let kept = storage.keys(&format!("stewards/{}/", terms.hash())).await?;
    storage.delete_all(&kept).await
}

impl Steward {
    /// The steward whose key is `key`, as far as `storage` has it. `starts_after` is how long the lease of an authority before this one may still last and its margin, counted from now: this steward agrees to no lease before.
    ///
    /// # Errors
    ///
    /// [`StewardError`].
    pub async fn open(
        terms: Terms,
        timing: Timing,
        key: Arc<dyn Identity>,
        storage: Arc<dyn KeyValueStorage>,
        judge: Arc<dyn Judge>,
        now: Duration,
        starts_after: Duration,
    ) -> Result<Self, StewardError> {
        let own = *key.device_id();
        if !terms.stewards().contains(&own) {
            return Err(StewardError::NotASteward);
        }
        let name = terms.hash();
        let (mut log, mut standing) = (Vec::new(), Standing::default());
        for stored in storage.keys(&format!("stewards/{name}/log/")).await? {
            let corrupt = |why: &str| StewardError::Corrupt(format!("{stored}: {why}"));
            let entry = storage.get(&stored).await?;
            let entry = entry.ok_or_else(|| corrupt("it is gone"))?;
            let Ok(Word::Decided(decided)) = Word::decode(&entry) else {
                return Err(corrupt("it is no agreed entry"));
            };
            let height = log.len() as u64;
            // Its votes were checked before it was kept, by stewards some of whom may be removed by now.
            if decided.height != height
                || stored != log_key(&name, height)
                || !standing.takes(&decided.entry, &terms)
            {
                return Err(corrupt("it does not follow the one before"));
            }
            standing.enter(&decided.entry);
            log.push(decided);
        }
        let height = log.len() as u64;
        let agreement = match storage.get(&stage_key(&name)).await? {
            None => Agreement::new(own, height),
            Some(stored) => {
                let (of, stage, said) = read_stage(&stored)
                    .map_err(|error| StewardError::Corrupt(error.to_string()))?;
                match of == height {
                    true => Agreement::resume(own, height, stage, said),
                    // An entry is kept before the stage of the next place is.
                    false => Agreement::new(own, height),
                }
            }
        };
        let own_wait = standing.lease.map(|_| terms.replacement_wait());
        let wait = own_wait.unwrap_or_default().max(starts_after);
        Ok(Steward {
            state: Mutex::new(State {
                log,
                standing,
                agreement,
                wanted: Vec::new(),
                waits_until: (!wait.is_zero()).then(|| now + wait),
                repeated: None,
                behind: true,
                removed: BTreeSet::new(),
            }),
            terms,
            name,
            timing,
            key,
            storage,
            judge,
        })
    }

    /// What the job's stewards go by.
    #[must_use]
    pub fn terms(&self) -> &Terms {
        &self.terms
    }

    /// The entries agreed so far, as this steward knows them.
    pub async fn log(&self) -> Vec<Decided> {
        self.state.lock().await.log.clone()
    }

    /// The number and holder of the last lease, while grants of it can be signed.
    pub async fn lease(&self) -> Option<(u64, DeviceId)> {
        let state = self.state.lock().await;
        let lease = state.standing.lease;
        lease.filter(|(number, _)| state.standing.runs(*number))
    }

    /// The number that the next lease has, and whether this steward would agree to one at `now`: it waits until the last one is over by its own last signature.
    pub async fn next_lease(&self, now: Duration) -> (u64, bool) {
        let state = self.state.lock().await;
        let next = state.standing.lease.map_or(0, |(number, _)| number) + 1;
        (next, state.waits_until.is_none_or(|until| now >= until))
    }

    /// Takes nothing more from `steward`, and forgets what it said about what is not yet agreed: it was removed from the group, or its device revoked. How many it takes to decide stays the same. It is not kept: say it again after [`Steward::open`].
    pub async fn exclude(&self, steward: DeviceId) {
        let mut state = self.state.lock().await;
        state.agreement.exclude(&steward);
        state.removed.insert(steward);
    }

    /// Has `entry` agreed on as soon as it can be. Returns what goes to every other steward.
    ///
    /// Nothing comes of an entry that can never follow those there are, and one of these is forgotten once another has taken its place.
    ///
    /// # Errors
    ///
    /// [`StewardError`], and nothing was said.
    pub async fn want(&self, entry: Entry, now: Duration) -> Result<Vec<Word>, StewardError> {
        let mut state = self.state.lock().await;
        if state.standing.takes(&entry, &self.terms) && !state.wanted.contains(&entry) {
            state.wanted.push(entry);
        }
        self.go_on(&mut state, now).await
    }

    /// Takes what another steward sent. Returns what goes to every other steward.
    ///
    /// # Errors
    ///
    /// [`StewardError`], and nothing was said.
    pub async fn receive(&self, word: Word, now: Duration) -> Result<Vec<Word>, StewardError> {
        let mut state = self.state.lock().await;
        let height = state.agreement.height();
        match word {
            Word::Ask { from } => return self.agreed_from(&state, from).await,
            Word::Decided(decided) => {
                if decided.height > height {
                    return Ok(vec![Word::Ask { from: height }]);
                }
                let takes = decided.height == height
                    && state.standing.takes(&decided.entry, &self.terms)
                    && decided.holds(&self.terms, &state.removed, &*self.key).await;
                if !takes {
                    return Ok(Vec::new());
                }
                self.enter(&mut state, decided, now).await?;
            }
            Word::Signed(signed) => {
                let from = signed.signer();
                let counts = signed.claims.terms == self.name
                    && self.terms.stewards().contains(&from)
                    && !state.removed.contains(&from);
                let has = signed.claims.height == height && state.agreement.has(&signed);
                if !counts || has || !signed.verifies(&*self.key).await {
                    return Ok(Vec::new());
                }
                if signed.claims.height > height {
                    return Ok(vec![Word::Ask { from: height }]);
                }
                if signed.claims.height < height {
                    if signed.is_agreed() {
                        return Ok(Vec::new());
                    }
                    // Whoever says this has not heard what came of it.
                    return self.agreed_from(&state, signed.claims.height).await;
                }
                state.agreement.hear(signed, &self.terms);
            }
        }
        self.go_on(&mut state, now).await
    }

    /// Does what time has made due. It is to be called more often than any wait of [`Timing`] lasts. Returns what goes to every other steward.
    ///
    /// # Errors
    ///
    /// [`StewardError`], and nothing was said.
    pub async fn tick(&self, now: Duration) -> Result<Vec<Word>, StewardError> {
        let mut state = self.state.lock().await;
        let mut words = self.go_on(&mut state, now).await?;
        if std::mem::take(&mut state.behind) {
            let from = state.agreement.height();
            words.push(Word::Ask { from });
        }
        let due = state
            .repeated
            .is_none_or(|last| now >= last + self.timing.repeat);
        if due && state.agreement.has_begun() {
            state.repeated = Some(now);
            // What others said too, since some may hear each other only through this one.
            let said = state.agreement.said().cloned().map(Word::Signed);
            words.extend(said);
        }
        Ok(words)
    }

    /// Signs a grant of the lease that `ask` names, so that the host may begin or go on.
    ///
    /// # Errors
    ///
    /// [`StewardError::Refused`], or another when it could not be signed.
    pub async fn grant(&self, ask: Ask, now: Duration) -> Result<Grant, StewardError> {
        let mut state = self.state.lock().await;
        if state.removed.contains(self.key.device_id()) {
            return Err(StewardError::NotASteward);
        }
        let last = state.standing.lease.map_or(0, |(number, _)| number);
        if ask.number > last {
            // The host knows of an entry that this steward missed, and the next tick asks for it.
            state.behind = true;
            return Err(GrantRefusal::NotYet.into());
        }
        let has_it = state.standing.lease == Some((ask.number, ask.holder));
        if !has_it || !state.standing.runs(ask.number) {
            return Err(GrantRefusal::Over.into());
        }
        if state.agreement.stage.promised {
            return Err(GrantRefusal::Replaced.into());
        }
        if !self.judge.may_hold(&ask.holder).await {
            return Err(GrantRefusal::NotAllowed.into());
        }
        // Before it is signed, so that no delay in signing makes the wait shorter.
        state.wait(now + self.terms.replacement_wait());
        let claims = GrantClaims {
            terms: self.name,
            ask,
        };
        Ok(Grant::sign(&*self.key, claims).await?)
    }

    /// The entries agreed from `height` on, each with this steward's own word that it is.
    async fn agreed_from(&self, state: &State, height: u64) -> Result<Vec<Word>, StewardError> {
        let mut words = Vec::new();
        let from = usize::try_from(height).unwrap_or(usize::MAX);
        for decided in state.log.iter().skip(from).take(MAX_ANSWER) {
            let claims = Claims {
                terms: self.name,
                height: decided.height,
                round: 0,
                says: Says::Vote {
                    phase: Phase::Agreed,
                    entry: Some(decided.entry.clone()),
                },
            };
            words.push(Word::Decided(decided.clone()));
            words.push(Word::Signed(Signed::sign(&*self.key, claims).await?));
        }
        Ok(words)
    }

    async fn keep_stage(&self, agreement: &Agreement) -> Result<(), StewardError> {
        let said = agreement.own().cloned().collect::<Vec<_>>();
        let stored = write_stage(agreement.height(), &agreement.stage, &said);
        Ok(self.storage.set(&stage_key(&self.name), stored).await?)
    }

    async fn enter(
        &self,
        state: &mut State,
        decided: Decided,
        now: Duration,
    ) -> Result<(), StewardError> {
        let key = log_key(&self.name, decided.height);
        let stored = Word::Decided(decided.clone()).encode();
        self.storage.set(&key, stored).await?;
        state.standing.enter(&decided.entry);
        if matches!(decided.entry, Entry::Lease { .. }) {
            // The host has until then to ask for its first grant, or another one gets the job.
            state.wait(now + self.terms.replacement_wait());
        }
        state.log.push(decided);
        let State {
            wanted, standing, ..
        } = state;
        wanted.retain(|entry| standing.takes(entry, &self.terms));
        state.agreement = Agreement::new(*self.key.device_id(), state.log.len() as u64);
        state.repeated = None;
        Ok(())
    }

    /// Says all there is to say now, and enters what is agreed.
    async fn go_on(&self, state: &mut State, now: Duration) -> Result<Vec<Word>, StewardError> {
        let mut words = Vec::new();
        if state.removed.contains(self.key.device_id()) {
            return Ok(words);
        }
        loop {
            if let Some(decided) = state.agreement.decided(&self.terms) {
                words.push(Word::Decided(decided.clone()));
                self.enter(state, decided, now).await?;
                continue;
            }
            let allowed = self.allowed(state, now).await;
            let by = By {
                now,
                terms: &self.terms,
                timing: &self.timing,
                allows: &|entry| allowed.contains(&entry.hash()),
                wanted: &state.wanted,
            };
            // On a copy, which takes the place of the agreement only once it is in storage. Where signing or storage fails, or whoever called this gives up, nothing was said, and nothing is there to be repeated or counted that a restart would forget.
            let mut agreement = state.agreement.clone();
            let Some((round, says)) = agreement.next(&by) else {
                state.agreement = agreement;
                return Ok(words);
            };
            let claims = Claims {
                terms: self.name,
                height: agreement.height(),
                round,
                says,
            };
            let signed = Signed::sign(&*self.key, claims).await?;
            agreement.hear(signed.clone(), &self.terms);
            self.keep_stage(&agreement).await?;
            state.agreement = agreement;
            words.push(Word::Signed(signed));
        }
    }

    /// Those of the entries in question that this steward would have come next.
    async fn allowed(&self, state: &State, now: Duration) -> BTreeSet<EntryHash> {
        let said = state.agreement.said();
        let mut entries: BTreeMap<EntryHash, &Entry> = said
            .filter_map(|signed| match &signed.claims.says {
                Says::Proposal { entry, .. } => Some(entry),
                Says::Vote { entry, .. } => entry.as_ref(),
            })
            .chain(&state.wanted)
            .map(|entry| (entry.hash(), entry))
            .collect();
        let waited = state.waits_until.is_none_or(|until| now >= until);
        entries.retain(|_, entry| {
            let early = matches!(entry, Entry::Lease { .. }) && !waited;
            !early && state.standing.takes(entry, &self.terms)
        });
        let mut allowed = BTreeSet::new();
        for (hash, entry) in entries {
            if self.judge.allows(entry).await {
                allowed.insert(hash);
            }
        }
        allowed
    }
}

impl State {
    fn wait(&mut self, until: Duration) {
        self.waits_until = self.waits_until.max(Some(until));
    }
}

const STEPS: [(Step, &str); 3] = [
    (Step::Propose, "propose"),
    (Step::Prevote, "prevote"),
    (Step::Precommit, "precommit"),
];

fn write_stage(height: u64, stage: &Stage, said: &[Signed]) -> Vec<u8> {
    let voted = |voted: &Option<Voted>| {
        voted.as_ref().map(|voted| {
            map([
                ("entry", Some(voted.entry.value())),
                ("round", Some(CborValue::UInt(voted.round))),
            ])
        })
    };
    let step = STEPS.iter().find(|(step, _)| *step == stage.step);
    let said = said
        .iter()
        .map(|signed| bytes(&Word::Signed(signed.clone()).encode()));
    to_vec(&map([
        ("height", Some(CborValue::UInt(height))),
        ("round", Some(CborValue::UInt(stage.round))),
        (
            "step",
            step.map(|(_, name)| CborValue::Text((*name).to_owned())),
        ),
        ("locked", voted(&stage.locked)),
        ("valid", voted(&stage.valid)),
        ("promised", Some(CborValue::UInt(u64::from(stage.promised)))),
        ("said", Some(CborValue::Array(said.collect()))),
    ]))
}

fn read_stage(stored: &[u8]) -> Result<(u64, Stage, Vec<Signed>), FieldError> {
    fn voted(fields: &mut Fields, key: &str) -> Result<Option<Voted>, FieldError> {
        if !fields.has(key) {
            return Ok(None);
        }
        let mut voted = fields.map(key)?;
        let entry = Entry::read(voted.map("entry")?)?;
        let round = voted.uint("round")?;
        voted.finish()?;
        Ok(Some(Voted { entry, round }))
    }
    let mut fields = Fields::read(stored)?;
    let height = fields.uint("height")?;
    let named = fields.text("step")?;
    let step = STEPS.iter().find(|(_, name)| *name == named);
    let stage = Stage {
        round: fields.uint("round")?,
        step: step.ok_or_else(|| malformed("it is at no known step"))?.0,
        locked: voted(&mut fields, "locked")?,
        valid: voted(&mut fields, "valid")?,
        promised: fields.uint("promised")? != 0,
    };
    let mut said = Vec::new();
    for word in fields.array("said")? {
        let CborValue::Bytes(word) = word else {
            return Err(malformed("it said something that is no word"));
        };
        match Word::decode(&word)? {
            Word::Signed(signed) => said.push(signed),
            _ => return Err(malformed("it said something that it did not sign")),
        }
    }
    fields.finish()?;
    Ok((height, stage, said))
}
