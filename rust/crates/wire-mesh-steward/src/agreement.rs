//! How stewards agree on the entry at one place in the order: Tendermint, as algorithm 1 of <https://arxiv.org/abs/1807.04938> has it. The comments name its lines.
//!
//! It differs from the paper in three ways that leave its proof as it is. A vote holds the entry and not its hash, so nobody waits for a proposal to know what was voted for. A steward that nobody gave anything to propose lets its turn pass, so that nothing is said while nothing is wanted. And a steward that would not have what is proposed waits as long as for a proposal before it votes for nothing, since it may only be later than others to see what the entry rests on.
//!
//! There is no clock, key or storage in here. [`Agreement::next`] says what to sign next, and what was signed comes back by [`Agreement::hear`] like the word of any other steward.

use std::collections::BTreeMap;
use std::time::Duration;

use wire_mesh_kernel::wire::identity::DeviceId;

use crate::entry::Entry;
use crate::message::{Decided, Phase, Says, Signed};
use crate::terms::Terms;

/// How long stewards wait for each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// How long each step of the first round waits for those who say nothing. It is to be longer than a word takes from one steward to another.
    pub step: Duration,
    /// How much longer each step of the next round waits. With it the wait becomes long enough at last, whatever a word takes.
    pub more: Duration,
    /// How long until a steward repeats what it said, since what it sent may be lost. It is to be a small part of `step`, so that what is lost once still comes in time.
    pub repeat: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            step: Duration::from_secs(3),
            more: Duration::from_secs(1),
            repeat: Duration::from_secs(1),
        }
    }
}

impl Timing {
    fn of(&self, round: u64) -> Duration {
        let rounds = u32::try_from(round).unwrap_or(u32::MAX);
        self.step.saturating_add(self.more.saturating_mul(rounds))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Step {
    Propose,
    Prevote,
    Precommit,
}

/// An entry and the round it was voted for in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Voted {
    pub(crate) entry: Entry,
    pub(crate) round: u64,
}

/// What a steward has to remember of a place in the order, so that it never votes against itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stage {
    pub(crate) round: u64,
    pub(crate) step: Step,
    pub(crate) locked: Option<Voted>,
    pub(crate) valid: Option<Voted>,
    /// Whether it voted for an entry that replaces the lease before it.
    pub(crate) promised: bool,
}

impl Stage {
    fn first() -> Self {
        Stage {
            round: 0,
            step: Step::Propose,
            locked: None,
            valid: None,
            promised: false,
        }
    }
}

type Votes = BTreeMap<DeviceId, (Option<Entry>, Signed)>;

/// One steward's part in agreeing on the entry at one place.
#[derive(Debug, Clone)]
pub(crate) struct Agreement {
    own: DeviceId,
    height: u64,
    pub(crate) stage: Stage,
    /// Whether this place is being decided. Until someone wants an entry nothing is said.
    begun: bool,
    proposed: bool,
    propose_until: Option<Duration>,
    prevote_until: Option<Duration>,
    precommit_until: Option<Duration>,
    /// The first proposal of each round by the steward whose turn it was.
    proposals: BTreeMap<u64, (Entry, Option<u64>, Signed)>,
    /// The first vote of each steward in each phase of each round. A second is no vote.
    votes: BTreeMap<(u64, Phase), Votes>,
    /// The highest round each steward spoke in.
    highest: BTreeMap<DeviceId, u64>,
}

/// What an agreement goes by, which can differ each time it is asked.
pub(crate) struct By<'a> {
    pub(crate) now: Duration,
    pub(crate) terms: &'a Terms,
    pub(crate) timing: &'a Timing,
    /// Whether this steward would have an entry come next.
    pub(crate) allows: &'a (dyn Fn(&Entry) -> bool + Sync),
    /// What it would propose, the first that is allowed.
    pub(crate) wanted: &'a [Entry],
}

impl Agreement {
    pub(crate) fn new(own: DeviceId, height: u64) -> Self {
        Self::resume(own, height, Stage::first(), Vec::new())
    }

    /// The part of a steward that had come to `stage` and said `said`.
    pub(crate) fn resume(own: DeviceId, height: u64, stage: Stage, said: Vec<Signed>) -> Self {
        let mut agreement = Agreement {
            own,
            height,
            stage,
            begun: false,
            proposed: false,
            propose_until: None,
            prevote_until: None,
            precommit_until: None,
            proposals: BTreeMap::new(),
            votes: BTreeMap::new(),
            highest: BTreeMap::new(),
        };
        for signed in said {
            // Its own proposal is one whoever's turn it was.
            agreement.enter(own, signed, own);
        }
        agreement.proposed = agreement.proposals.contains_key(&agreement.stage.round);
        // It said something here, so the others may be waiting for it.
        agreement.begun = !agreement.votes.is_empty() || !agreement.proposals.is_empty();
        agreement
    }

    pub(crate) fn height(&self) -> u64 {
        self.height
    }

    pub(crate) fn has_begun(&self) -> bool {
        self.begun
    }

    /// Takes what a steward of `terms` signed about this place. Returns whether it is new.
    pub(crate) fn hear(&mut self, signed: Signed, terms: &Terms) -> bool {
        let round = signed.claims.round;
        let from = signed.signer();
        if let Says::Vote {
            phase: Phase::Agreed,
            ..
        } = signed.claims.says
        {
            return round == 0 && self.enter(from, signed, from);
        }
        self.begun = true;
        let highest = self.highest.entry(from).or_insert(round);
        *highest = round.max(*highest);
        // Of later rounds only that they were reached is kept, so that nobody can fill the memory with them. What is missed so is repeated.
        if round > self.stage.round + 1 {
            return false;
        }
        self.enter(from, signed, terms.proposer(self.height, round))
    }

    /// Whether what `signed` says is already held, or something else by the same steward in its place. Then its signature need not be looked at.
    pub(crate) fn has(&self, signed: &Signed) -> bool {
        let round = signed.claims.round;
        match &signed.claims.says {
            Says::Proposal { .. } => self.proposals.contains_key(&round),
            Says::Vote { phase, .. } => {
                let votes = self.votes.get(&(round, *phase));
                votes.is_some_and(|votes| votes.contains_key(&signed.signer()))
            }
        }
    }

    fn enter(&mut self, from: DeviceId, signed: Signed, proposer: DeviceId) -> bool {
        let round = signed.claims.round;
        match signed.claims.says.clone() {
            Says::Proposal { entry, valid_round } => {
                if from != proposer || self.proposals.contains_key(&round) {
                    return false;
                }
                self.proposals.insert(round, (entry, valid_round, signed));
            }
            Says::Vote { phase, entry } => {
                let votes = self.votes.entry((round, phase)).or_default();
                if votes.contains_key(&from) {
                    return false;
                }
                votes.insert(from, (entry, signed));
            }
        }
        true
    }

    /// Forgets all that `steward` said.
    pub(crate) fn exclude(&mut self, steward: &DeviceId) {
        self.highest.remove(steward);
        for votes in self.votes.values_mut() {
            votes.remove(steward);
        }
        self.proposals
            .retain(|_, (_, _, signed)| signed.signer() != *steward);
    }

    fn count(&self, round: u64, phase: Phase) -> usize {
        self.votes.get(&(round, phase)).map_or(0, BTreeMap::len)
    }

    fn count_for(&self, round: u64, phase: Phase, entry: Option<&Entry>) -> usize {
        let votes = self.votes.get(&(round, phase)).into_iter().flatten();
        votes
            .filter(|(_, (voted, _))| voted.as_ref() == entry)
            .count()
    }

    /// The entry that `enough` stewards voted for in this phase of this round.
    fn elected(&self, round: u64, phase: Phase, enough: usize) -> Option<&Entry> {
        let votes = self.votes.get(&(round, phase))?;
        let mut entries = votes.values().filter_map(|(entry, _)| entry.as_ref());
        entries.find(|entry| self.count_for(round, phase, Some(entry)) >= enough)
    }

    /// What was decided here, if anything was: what 2f+1 voted for (line 49), or what f+1 hold as decided.
    pub(crate) fn decided(&self, terms: &Terms) -> Option<Decided> {
        let (key, entry) = self.votes.keys().find_map(|(round, phase)| {
            let enough = match phase {
                Phase::Prevote => return None,
                Phase::Precommit => terms.quorum(),
                Phase::Agreed => terms.tolerated() + 1,
            };
            let entry = self.elected(*round, *phase, enough)?;
            Some(((*round, *phase), entry.clone()))
        })?;
        let votes = self.votes.get(&key)?.values();
        let votes = votes.filter(|(voted, _)| voted.as_ref() == Some(&entry));
        Some(Decided {
            height: self.height,
            votes: votes.map(|(_, signed)| signed.clone()).collect(),
            entry,
        })
    }

    /// Everything said about this place, to be repeated.
    pub(crate) fn said(&self) -> impl Iterator<Item = &Signed> {
        let proposals = self.proposals.values().map(|(_, _, signed)| signed);
        let votes = self.votes.values().flat_map(BTreeMap::values);
        proposals.chain(votes.map(|(_, signed)| signed))
    }

    /// Everything this steward said about this place.
    pub(crate) fn own(&self) -> impl Iterator<Item = &Signed> {
        self.said().filter(|signed| signed.signer() == self.own)
    }

    fn start(&mut self, round: u64) {
        self.stage.round = round;
        self.stage.step = Step::Propose;
        self.proposed = false;
        self.propose_until = None;
        self.prevote_until = None;
        self.precommit_until = None;
    }

    fn vote(&mut self, phase: Phase, entry: Option<Entry>) -> Says {
        self.stage.step = match phase {
            Phase::Prevote => Step::Prevote,
            Phase::Precommit | Phase::Agreed => Step::Precommit,
        };
        self.stage.promised |= entry.as_ref().is_some_and(Entry::replaces);
        Says::Vote { phase, entry }
    }

    /// Whether this steward may prevote for `entry`, which 2f+1 voted for in `valid_round` if in any (lines 23 and 29).
    fn may_prevote(&self, entry: &Entry, valid_round: Option<u64>) -> bool {
        self.stage.locked.as_ref().is_none_or(|locked| {
            locked.entry == *entry || valid_round.is_some_and(|valid| locked.round <= valid)
        })
    }

    /// What this steward says next about this place, to be signed and heard before it is asked again. `None` when there is nothing until it hears more or time has passed.
    pub(crate) fn next(&mut self, by: &By<'_>) -> Option<(u64, Says)> {
        let wanted = by.wanted.iter().find(|entry| (by.allows)(entry));
        self.begun |= wanted.is_some();
        if !self.begun {
            return None;
        }
        loop {
            if let Some(says) = self.step(by, wanted)? {
                return Some((self.stage.round, says));
            }
        }
    }

    /// Takes one step: `Some(None)` when something changed and nothing is to be said, and `None` when nothing did.
    fn step(&mut self, by: &By<'_>, wanted: Option<&Entry>) -> Option<Option<Says>> {
        let (quorum, some_honest) = (by.terms.quorum(), by.terms.tolerated() + 1);
        // Line 55: so many are in a later round that one of them is honest.
        let mut highest: Vec<u64> = self.highest.values().copied().collect();
        highest.sort_unstable_by(|a, b| b.cmp(a));
        let reached = highest.get(some_honest - 1).copied();
        if let Some(later) = reached.filter(|later| *later > self.stage.round) {
            self.start(later);
            return Some(None);
        }
        let round = self.stage.round;
        let wait = by.timing.of(round);

        if self.stage.step == Step::Propose {
            // Lines 14 to 19.
            if !self.proposed && by.terms.proposer(self.height, round) == self.own {
                self.proposed = true;
                let valid = self.stage.valid.clone();
                let proposal = match valid {
                    Some(valid) => Some((valid.entry, Some(valid.round))),
                    None => wanted.map(|entry| (entry.clone(), None)),
                };
                if let Some((entry, valid_round)) = proposal {
                    return Some(Some(Says::Proposal { entry, valid_round }));
                }
            }
            if let Some((entry, valid_round, _)) = self.proposals.get(&round) {
                let known = match valid_round {
                    // Line 22.
                    None => true,
                    // Line 28.
                    Some(valid) => {
                        *valid < round
                            && self.count_for(*valid, Phase::Prevote, Some(entry)) >= quorum
                    }
                };
                if known {
                    if !self.may_prevote(entry, *valid_round) {
                        return Some(Some(self.vote(Phase::Prevote, None)));
                    }
                    if (by.allows)(entry) {
                        let entry = entry.clone();
                        return Some(Some(self.vote(Phase::Prevote, Some(entry))));
                    }
                    // It is asked again until the wait below is over, as if the proposal were on its way. With no steward to spare, one vote for nothing costs all of them the round.
                }
            }
            // Lines 20 and 57.
            let until = *self.propose_until.get_or_insert(by.now + wait);
            if by.now >= until {
                return Some(Some(self.vote(Phase::Prevote, None)));
            }
        }

        // Line 36.
        if self.stage.step >= Step::Prevote {
            let elected = self.elected(round, Phase::Prevote, quorum).cloned();
            let is_new = self.stage.valid.as_ref().map(|valid| valid.round) != Some(round);
            if let Some(entry) = elected.filter(|entry| is_new && (by.allows)(entry)) {
                let voted = Voted { entry, round };
                self.stage.valid = Some(voted.clone());
                if self.stage.step == Step::Prevote {
                    self.stage.locked = Some(voted.clone());
                    return Some(Some(self.vote(Phase::Precommit, Some(voted.entry))));
                }
                return Some(None);
            }
        }
        if self.stage.step == Step::Prevote {
            // Line 44.
            if self.count_for(round, Phase::Prevote, None) >= quorum {
                return Some(Some(self.vote(Phase::Precommit, None)));
            }
            // Lines 34 and 61.
            if self.count(round, Phase::Prevote) >= quorum {
                let until = *self.prevote_until.get_or_insert(by.now + wait);
                if by.now >= until {
                    return Some(Some(self.vote(Phase::Precommit, None)));
                }
            }
        }
        // Lines 47 and 65.
        if self.count(round, Phase::Precommit) >= quorum {
            let until = *self.precommit_until.get_or_insert(by.now + wait);
            if by.now >= until {
                self.start(round + 1);
                return Some(None);
            }
        }
        None
    }
}
