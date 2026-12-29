//! Stewards of one job together, over a network that loses, repeats and reorders what they send, with a dishonest one among them.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::ports::{CoreError, Identity, KeyValueStorage};
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::message::{Claims, Phase, Says, Signed};
use crate::{
    forget, Ask, Entry, Grant, GrantRefusal, Judge, Steward, StewardError, Terms, Timing, Word,
};

const LEASE: Duration = Duration::from_secs(60);
/// The lease and the margin of a replacement.
const WAIT: Duration = Duration::from_secs(70);
const TICK: Duration = Duration::from_millis(500);
/// Longer than several rounds take.
const SOON: Duration = Duration::from_secs(30);

const A: DeviceId = DeviceId([0xA; 32]);
const B: DeviceId = DeviceId([0xB; 32]);

fn key(number: u8) -> Arc<NodeIdentity> {
    Arc::new(NodeIdentity::from_ed25519_secret(&[number; 32]).expect("key"))
}

/// Allows everything but what it was told to refuse: the hosts in the first, and any checkpoint while the second is set.
#[derive(Default)]
struct Refusing(Mutex<BTreeSet<DeviceId>>, Mutex<bool>);

#[async_trait::async_trait]
impl Judge for Refusing {
    async fn allows(&self, entry: &Entry) -> bool {
        match entry {
            Entry::Lease { holder, .. } => self.may_hold(holder).await,
            Entry::Checkpoint { .. } => !*self.1.lock().expect("lock"),
            _ => true,
        }
    }

    async fn may_hold(&self, holder: &DeviceId) -> bool {
        !self.0.lock().expect("lock").contains(holder)
    }
}

struct Seat {
    key: Arc<NodeIdentity>,
    storage: Arc<MemoryStorage>,
    judge: Arc<Refusing>,
    /// `None` while the steward is off, or when the test speaks for it.
    steward: Option<Steward>,
}

/// The stewards of one job and what is on its way between them.
struct Table {
    terms: Terms,
    seats: BTreeMap<DeviceId, Seat>,
    now: Duration,
    on_the_way: Vec<(DeviceId, Vec<u8>)>,
    chance: StdRng,
    /// The part of the words that is lost.
    lost: f64,
}

impl Table {
    async fn new(number: u8, seed: u64) -> Self {
        let keys: Vec<_> = (1..=number).map(key).collect();
        let stewards = keys.iter().map(|key| *key.device_id());
        let terms = Terms::new([5; 32], 1, stewards, LEASE).expect("terms");
        let seats = keys.into_iter().map(|key| {
            let seat = Seat {
                storage: Arc::new(MemoryStorage::default()),
                judge: Arc::default(),
                steward: None,
                key: Arc::clone(&key),
            };
            (*key.device_id(), seat)
        });
        let mut table = Table {
            seats: seats.collect(),
            terms,
            now: Duration::from_secs(1000),
            on_the_way: Vec::new(),
            chance: StdRng::seed_from_u64(seed),
            lost: 0.0,
        };
        for steward in table.names() {
            table.switch_on(steward).await;
        }
        table
    }

    fn names(&self) -> Vec<DeviceId> {
        self.seats.keys().copied().collect()
    }

    async fn switch_on(&mut self, steward: DeviceId) {
        let seat = self.seats.get_mut(&steward).expect("a seat");
        let opened = Steward::open(
            self.terms.clone(),
            Timing::default(),
            Arc::clone(&seat.key) as Arc<dyn Identity>,
            Arc::clone(&seat.storage) as _,
            Arc::clone(&seat.judge) as _,
            self.now,
            Duration::ZERO,
        );
        seat.steward = Some(opened.await.expect("open"));
    }

    fn switch_off(&mut self, steward: DeviceId) {
        self.seats.get_mut(&steward).expect("a seat").steward = None;
    }

    fn steward(&self, name: DeviceId) -> &Steward {
        let steward = self.seats[&name].steward.as_ref();
        steward.expect("it is on")
    }

    fn on(&self) -> Vec<DeviceId> {
        let on = self.seats.iter().filter(|(_, seat)| seat.steward.is_some());
        on.map(|(name, _)| *name).collect()
    }

    fn send(&mut self, from: DeviceId, words: &[Word]) {
        for word in words {
            for to in self.names() {
                if to != from {
                    self.on_the_way.push((to, word.encode()));
                }
            }
        }
    }

    async fn want(&mut self, at: &[DeviceId], entry: &Entry) {
        for name in at {
            let words = self.steward(*name).want(entry.clone(), self.now).await;
            self.send(*name, &words.expect("want"));
        }
    }

    /// Lets `time` pass, with everything that is said meanwhile in some order.
    async fn pass(&mut self, time: Duration) {
        let end = self.now + time;
        while self.now < end {
            self.now += TICK;
            for name in self.on() {
                let words = self.steward(name).tick(self.now).await.expect("tick");
                self.send(name, &words);
            }
            // What is sent in answer may take until the next tick.
            for _ in 0..self.on_the_way.len() * 2 {
                if self.on_the_way.is_empty() {
                    break;
                }
                let at = self.chance.gen_range(0..self.on_the_way.len());
                let (to, word) = self.on_the_way.swap_remove(at);
                if self.chance.gen_bool(0.1) {
                    self.on_the_way.push((to, word.clone()));
                }
                if self.chance.gen_bool(self.lost) {
                    continue;
                }
                let Some(steward) = self.seats[&to].steward.as_ref() else {
                    continue;
                };
                let word = Word::decode(&word).expect("a word");
                let words = steward.receive(word, self.now).await.expect("receive");
                self.send(to, &words);
            }
        }
    }

    async fn agreed(&self, name: DeviceId) -> Vec<Entry> {
        let log = self.steward(name).log().await;
        log.iter().map(|decided| decided.entry().clone()).collect()
    }

    /// What all that are on have agreed, which is the same.
    async fn all_agreed(&self) -> Vec<Entry> {
        let on = self.on();
        let first = self.agreed(on[0]).await;
        for other in &on[1..] {
            assert_eq!(self.agreed(*other).await, first);
        }
        first
    }

    fn ask(&mut self, number: u64, holder: DeviceId) -> Ask {
        Ask {
            number,
            holder,
            question: self.chance.gen(),
            carries: None,
        }
    }

    /// The grant that the host gathers for `ask` now, and whether it holds.
    async fn granted(&self, ask: &Ask) -> bool {
        let mut gathered: Option<Grant> = None;
        for name in self.on() {
            let Ok(signed) = self.steward(name).grant(ask.clone(), self.now).await else {
                continue;
            };
            let signed = Grant::decode(&signed.encode()).expect("a grant");
            let signed = signed.only_of(&name).expect("its own signature");
            match &mut gathered {
                None => gathered = Some(signed),
                Some(grant) => assert!(grant.merge(signed)),
            }
        }
        let Some(grant) = gathered else { return false };
        let verifier = key(99);
        let none = BTreeSet::new();
        grant.holds(&self.terms, ask, &none, &*verifier).await
    }

    async fn lease(&mut self, number: u64, holder: DeviceId) {
        let on = self.on();
        self.want(&on, &Entry::Lease { number, holder }).await;
        self.pass(SOON).await;
    }

    /// Signs as a steward that keeps no promise.
    async fn forge(&self, name: DeviceId, height: u64, round: u64, says: Says) -> Word {
        let claims = Claims {
            terms: self.terms.hash(),
            height,
            round,
            says,
        };
        let signed = Signed::sign(&*self.seats[&name].key, claims).await;
        Word::Signed(signed.expect("sign"))
    }
}

fn lease(number: u64, holder: DeviceId) -> Entry {
    Entry::Lease { number, holder }
}

fn result(number: u64, content: u8) -> Entry {
    Entry::Result {
        number,
        content: [content; 32],
    }
}

/// The job's whole life with one of four stewards off and nobody else there: a host gets the lease, is cut off, another gets the job, and only that one's result counts.
#[tokio::test]
async fn with_one_steward_off_a_job_is_leased_and_leased_again_and_an_old_result_is_refused() {
    for off in 0..4 {
        let mut table = Table::new(4, off).await;
        table.lost = 0.2;
        let off = table.names()[usize::try_from(off).expect("a few")];
        table.switch_off(off);
        let on = table.on();
        table.lease(1, A).await;
        assert_eq!(table.all_agreed().await, [lease(1, A)]);
        let ask = table.ask(1, A);
        assert!(table.granted(&ask).await);
        let checkpoint = Entry::Checkpoint {
            number: 1,
            content: [1; 32],
        };
        table.want(&on, &checkpoint).await;
        table.pass(SOON).await;

        // From here on A is cut off. Its lease is waited out, and only then does B get the job.
        let last_signed = table.now;
        let ask = table.ask(1, A);
        assert!(table.granted(&ask).await);
        table.want(&on, &lease(2, B)).await;
        table.pass(last_signed + WAIT - table.now - TICK).await;
        assert_eq!(table.all_agreed().await, [lease(1, A), checkpoint.clone()]);
        table.pass(SOON).await;
        let first_three = [lease(1, A), checkpoint, lease(2, B)];
        assert_eq!(table.all_agreed().await, first_three);
        let ask = table.ask(2, B);
        assert!(table.granted(&ask).await);

        // A comes back with its result, and B ends too.
        table.want(&on, &result(1, 1)).await;
        table.pass(SOON).await;
        table.want(&on, &result(2, 2)).await;
        table.pass(SOON).await;
        let last = table.all_agreed().await.pop();
        assert_eq!(last, Some(result(2, 2)));
        assert_eq!(table.all_agreed().await.len(), 4);
        for (number, holder) in [(1, A), (2, B)] {
            let ask = table.ask(number, holder);
            assert!(!table.granted(&ask).await);
        }

        // The one that was off asks for it all when it is back.
        table.switch_on(off).await;
        table.pass(SOON).await;
        assert_eq!(table.all_agreed().await.len(), 4);
    }
}

/// With one of four off the other three have to vote for the same. One of them that sees a little later than the others that a checkpoint is stored does not cost them the round.
#[tokio::test]
async fn a_steward_that_sees_later_what_is_proposed_still_votes_for_it() {
    let mut table = Table::new(4, 3).await;
    table.lease(1, A).await;
    let proposer = table.terms.proposer(1, 0);
    let mut others = table.names();
    others.retain(|name| *name != proposer);
    let [off, late, other] = others[..] else {
        panic!("there are four")
    };
    table.switch_off(off);
    *table.seats[&late].judge.1.lock().expect("lock") = true;
    let checkpoint = Entry::Checkpoint {
        number: 1,
        content: [1; 32],
    };
    table.want(&[proposer, other], &checkpoint).await;
    table.pass(2 * TICK).await;
    assert_eq!(table.all_agreed().await, [lease(1, A)]);
    *table.seats[&late].judge.1.lock().expect("lock") = false;
    table.want(&[late], &checkpoint).await;
    // Less than one wait in all, so it is the first round's proposal.
    table.pass(Timing::default().step - 3 * TICK).await;
    assert_eq!(table.all_agreed().await, [lease(1, A), checkpoint]);
}

/// One of four is dishonest: it proposes one host to some and another to others, and votes for both in every round. Whatever the order, no two stewards take different hosts for one number, and no two hosts gather a grant for one.
#[tokio::test]
async fn a_steward_that_votes_twice_cannot_give_two_hosts_one_number() {
    for seed in 0..12 {
        let mut table = Table::new(4, seed).await;
        table.lost = 0.1;
        let names = table.names();
        let twice = names[usize::try_from(seed % 4).expect("a few")];
        table.switch_off(twice);
        let honest = table.on();
        // The honest ones are of two minds as well, as when each host asked others first.
        table.want(&honest[..1], &lease(1, A)).await;
        table.want(&honest[1..], &lease(1, B)).await;
        for _ in 0..20 {
            for round in 0..4 {
                for (at, to) in honest.iter().enumerate() {
                    let holder = if at % 2 == 0 { A } else { B };
                    let entry = lease(1, holder);
                    let proposal = Says::Proposal {
                        entry: entry.clone(),
                        valid_round: None,
                    };
                    let mut words = vec![table.forge(twice, 0, round, proposal).await];
                    for phase in [Phase::Prevote, Phase::Precommit, Phase::Agreed] {
                        let entry = Some(entry.clone());
                        let round = if phase == Phase::Agreed { 0 } else { round };
                        let vote = Says::Vote { phase, entry };
                        words.push(table.forge(twice, 0, round, vote).await);
                    }
                    let sent = words.iter().map(|word| (*to, word.encode()));
                    table.on_the_way.extend(sent);
                }
            }
            table.pass(2 * TICK).await;
        }
        table.pass(2 * SOON).await;
        let agreed = table.all_agreed().await;
        assert_eq!(agreed.len(), 1, "seed {seed}");
        let mut granted = 0;
        for holder in [A, B] {
            let ask = table.ask(1, holder);
            let mut signed = 0;
            for name in &honest {
                let grant = table.steward(*name).grant(ask.clone(), table.now).await;
                signed += usize::from(grant.is_ok());
            }
            // The dishonest one signs for both.
            granted += usize::from(signed + 1 >= table.terms.quorum());
        }
        assert_eq!(granted, 1, "seed {seed}");
    }
}

/// A steward that voted for the next lease renews the last no more, and one that signs late can neither extend a lease nor have a second result recorded.
#[tokio::test]
async fn a_steward_renews_nothing_it_has_voted_to_replace() {
    let mut table = Table::new(4, 1).await;
    table.lease(1, A).await;
    let names = table.names();
    table.pass(WAIT).await;
    // Two are not enough to replace the lease, and have voted for it.
    for name in &names[2..] {
        table.switch_off(*name);
    }
    table.want(&names[..2], &lease(2, B)).await;
    table.pass(SOON).await;
    let old = table.ask(1, A);
    for name in &names[..2] {
        let refused = table.steward(*name).grant(old.clone(), table.now).await;
        assert_eq!(refused, Err(StewardError::Refused(GrantRefusal::Replaced)));
    }
    // It is remembered over a restart.
    table.switch_on(names[0]).await;
    let refused = table.steward(names[0]).grant(old.clone(), table.now).await;
    assert_eq!(refused, Err(StewardError::Refused(GrantRefusal::Replaced)));
    // So however many of the others sign, the old lease has too few.
    for name in &names[2..] {
        table.switch_on(*name).await;
    }
    assert!(!table.granted(&old).await);
}

#[tokio::test]
async fn a_grant_is_for_one_question_and_counts_only_with_a_quorum_of_stewards_left() {
    let mut table = Table::new(4, 2).await;
    table.lease(1, A).await;
    let ask = table.ask(1, A);
    let mut signed = Vec::new();
    for name in table.names() {
        let grant = table.steward(name).grant(ask.clone(), table.now).await;
        signed.push(grant.expect("grant"));
    }
    let gather = |of: &[Grant]| {
        let mut grant = of[0].clone();
        assert!(of[1..].iter().all(|other| grant.merge(other.clone())));
        grant
    };
    let (verifier, none) = (key(99), BTreeSet::new());
    let terms = &table.terms;
    let three = gather(&signed[..3]);
    assert!(three.holds(terms, &ask, &none, &*verifier).await);
    let two = gather(&signed[..2]);
    assert!(!two.holds(terms, &ask, &none, &*verifier).await);
    let mut other = ask.clone();
    other.question[0] ^= 1;
    assert!(!three.holds(terms, &other, &none, &*verifier).await);
    let removed = BTreeSet::from([table.names()[0]]);
    assert!(!three.holds(terms, &ask, &removed, &*verifier).await);
    let elsewhere = Terms::new([6; 32], 1, table.names(), LEASE).expect("terms");
    assert!(!three.holds(&elsewhere, &ask, &none, &*verifier).await);
}

/// A dishonest steward answers first, with a worthless signature under the name of each of the others.
#[tokio::test]
async fn no_steward_can_keep_the_signatures_of_others_out_of_a_grant() {
    let mut table = Table::new(4, 9).await;
    table.lease(1, A).await;
    let (names, ask) = (table.names(), table.ask(1, A));
    let mut signed = Vec::new();
    for name in &names {
        let grant = table.steward(*name).grant(ask.clone(), table.now).await;
        signed.push((*name, grant.expect("grant")));
    }
    let mut spoilt = signed[0].1.clone();
    for (_, grant) in &signed[1..] {
        assert!(spoilt.merge(grant.spoilt()));
    }
    signed[0].1 = spoilt;
    let gathered = |of: Vec<Grant>| {
        let mut of = of.into_iter();
        let mut grant = of.next().expect("one grant");
        assert!(of.all(|other| grant.merge(other)));
        grant
    };
    let (verifier, none) = (key(99), BTreeSet::new());
    let as_they_came = gathered(signed.iter().map(|(_, grant)| grant.clone()).collect());
    let held = as_they_came.holds(&table.terms, &ask, &none, &*verifier);
    assert!(!held.await, "the worthless signatures are in the way");
    let each_its_own = signed.into_iter().map(|(name, grant)| grant.only_of(&name));
    let each_its_own = gathered(each_its_own.map(|grant| grant.expect("its own")).collect());
    let held = each_its_own.holds(&table.terms, &ask, &none, &*verifier);
    assert!(held.await);
    assert_eq!(each_its_own.only_of(&A), None, "it is no steward's");
}

#[tokio::test]
async fn nothing_is_left_in_storage_of_a_job_that_is_forgotten() {
    let mut table = Table::new(4, 10).await;
    table.lease(1, A).await;
    let name = table.names()[0];
    let storage = Arc::clone(&table.seats[&name].storage);
    let kept = storage.keys("").await.expect("keys");
    assert!(!kept.is_empty());
    let elsewhere = Terms::new([6; 32], 1, table.names(), LEASE).expect("terms");
    forget(&*storage, &elsewhere).await.expect("forget");
    assert_eq!(storage.keys("").await.expect("keys"), kept);
    forget(&*storage, &table.terms).await.expect("forget");
    assert_eq!(storage.keys("").await.expect("keys"), Vec::<String>::new());
}

/// The quorum does not shrink: with one of four removed the other three decide, and with one more off nobody does, whatever the removed one says.
#[tokio::test]
async fn a_removed_steward_is_ignored() {
    let mut table = Table::new(4, 3).await;
    let names = table.names();
    let removed = names[3];
    for name in &names {
        table.steward(*name).exclude(removed).await;
    }
    table.lease(1, A).await;
    assert_eq!(table.agreed(names[0]).await, [lease(1, A)]);
    // It signs nothing itself once it knows.
    let ask = table.ask(1, A);
    let refused = table.steward(removed).grant(ask, table.now).await;
    assert_eq!(refused, Err(StewardError::NotASteward));

    table.switch_off(removed);
    table.switch_off(names[2]);
    let entry = result(1, 1);
    table.want(&names[..2], &entry).await;
    for round in 0..4 {
        for phase in [Phase::Prevote, Phase::Precommit] {
            let entry = Some(entry.clone());
            let vote = Says::Vote { phase, entry };
            let word = table.forge(removed, 1, round, vote).await;
            table.send(removed, &[word]);
        }
    }
    table.pass(SOON).await;
    assert_eq!(table.agreed(names[0]).await, [lease(1, A)]);

    // One that was away while the removed one still counted learns what was agreed from the others.
    table.switch_on(names[2]).await;
    table.steward(names[2]).exclude(removed).await;
    table.pass(SOON).await;
    assert_eq!(table.agreed(names[2]).await, [lease(1, A), entry]);
}

/// What was agreed by votes of one removed since is still learned, by the word of f+1 that are left.
#[tokio::test]
async fn an_entry_agreed_with_a_steward_removed_since_is_learned_from_those_left() {
    let mut table = Table::new(4, 4).await;
    let names = table.names();
    let (late, removed) = (names[0], names[3]);
    table.switch_off(late);
    table.lease(1, A).await;
    table.switch_off(removed);
    table.switch_on(late).await;
    for name in &names[..3] {
        table.steward(*name).exclude(removed).await;
    }
    table.pass(SOON).await;
    assert_eq!(table.agreed(late).await, [lease(1, A)]);
    let log = table.steward(late).log().await;
    let excluded = BTreeSet::from([removed]);
    let verifier = key(99);
    assert!(log[0].holds(&table.terms, &excluded, &*verifier).await);
}

#[tokio::test]
async fn the_old_stewards_sign_nothing_after_a_handover() {
    let mut table = Table::new(7, 5).await;
    table.lease(1, A).await;
    let on = table.on();
    let handover = Entry::Handover { authority: [9; 32] };
    table.want(&on, &handover).await;
    table.pass(SOON).await;
    let expected = [lease(1, A), handover];
    assert_eq!(table.all_agreed().await, expected);
    let ask = table.ask(1, A);
    assert!(!table.granted(&ask).await);
    table.want(&on, &result(1, 1)).await;
    table.pass(WAIT).await;
    table.want(&on, &lease(2, B)).await;
    table.pass(SOON).await;
    assert_eq!(table.all_agreed().await, expected);

    // Those after them wait out the lease that the old ones may have signed last.
    let seat = &table.seats[&on[0]];
    let next = Terms::new([5; 32], 2, table.names(), LEASE).expect("terms");
    let opened = Steward::open(
        next,
        Timing::default(),
        Arc::clone(&seat.key) as Arc<dyn Identity>,
        Arc::new(MemoryStorage::default()),
        Arc::clone(&seat.judge) as _,
        table.now,
        table.terms.replacement_wait(),
    );
    let opened = opened.await.expect("open");
    assert_eq!(opened.next_lease(table.now + WAIT - TICK).await, (1, false));
    assert_eq!(opened.next_lease(table.now + WAIT).await, (1, true));
}

/// Storage that takes nothing while it is told to fail.
#[derive(Default)]
struct Failing {
    kept: MemoryStorage,
    fails: Mutex<bool>,
}

#[async_trait::async_trait]
impl KeyValueStorage for Failing {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        self.kept.get(key).await
    }

    async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
        if *self.fails.lock().expect("lock") {
            return Err(CoreError::Storage("it is full".to_owned()));
        }
        self.kept.set(key, value).await
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        self.kept.delete(key).await
    }

    async fn keys(&self, prefix: &str) -> Result<Vec<String>, CoreError> {
        self.kept.keys(prefix).await
    }
}

/// What a steward could not store it has not said, neither at once nor when it repeats what it said. After a restart it may then say something else.
#[tokio::test]
async fn a_steward_says_nothing_that_it_could_not_store() {
    let table = Table::new(4, 8).await;
    let first = table.names()[0];
    let seat = &table.seats[&first];
    let storage = Arc::new(Failing::default());
    let open = || {
        Steward::open(
            table.terms.clone(),
            Timing::default(),
            Arc::clone(&seat.key) as Arc<dyn Identity>,
            Arc::clone(&storage) as _,
            Arc::clone(&seat.judge) as _,
            table.now,
            Duration::ZERO,
        )
    };
    let signed = |words: &[Word]| words.iter().any(|word| matches!(word, Word::Signed(_)));
    let steward = open().await.expect("open");
    *storage.fails.lock().expect("lock") = true;
    // It is its turn, so it would propose and vote.
    let wanted = steward.want(lease(1, A), table.now).await;
    assert!(matches!(wanted, Err(StewardError::Core(_))), "{wanted:?}");
    for later in 0..4 {
        let words = steward.tick(table.now + later * TICK * 4).await;
        assert!(!words.is_ok_and(|words| signed(&words)));
    }
    *storage.fails.lock().expect("lock") = false;
    let steward = open().await.expect("open");
    let words = steward.want(lease(1, B), table.now).await.expect("want");
    assert!(signed(&words));
    let kept = storage.keys("").await.expect("keys");
    assert_eq!(kept.len(), 1, "{kept:?}");
}

/// One that missed a lease while it was off is needed for its grants once another is off, and has asked for it by then.
#[tokio::test]
async fn a_steward_that_comes_back_grants_a_lease_it_missed() {
    let mut table = Table::new(4, 9).await;
    let names = table.names();
    table.switch_off(names[0]);
    table.lease(1, A).await;
    table.switch_on(names[0]).await;
    table.pass(2 * TICK).await;
    table.switch_off(names[1]);
    let ask = table.ask(1, A);
    assert!(table.granted(&ask).await);
}

/// Stewards that are switched off and on at any moment never vote against what they said before.
#[tokio::test]
async fn stewards_that_restart_agree_all_the_same() {
    for seed in 0..12 {
        let mut table = Table::new(4, seed).await;
        table.lost = 0.2;
        let names = table.names();
        table.want(&names[..2], &lease(1, A)).await;
        table.want(&names[2..], &lease(1, B)).await;
        for _ in 0..40 {
            let at = table.chance.gen_range(0..names.len());
            table.switch_off(names[at]);
            table.pass(TICK).await;
            table.switch_on(names[at]).await;
            table.pass(TICK).await;
        }
        table.want(&names, &lease(1, A)).await;
        table.pass(3 * SOON).await;
        assert_eq!(table.all_agreed().await.len(), 1, "seed {seed}");
    }
}

#[tokio::test]
async fn a_host_that_may_not_have_the_job_gets_no_lease_and_loses_the_one_it_has() {
    let mut table = Table::new(4, 6).await;
    let refuse = |table: &Table, host| {
        for seat in table.seats.values() {
            seat.judge.0.lock().expect("lock").insert(host);
        }
    };
    refuse(&table, B);
    table.lease(1, B).await;
    assert!(table.all_agreed().await.is_empty());
    table.lease(1, A).await;
    refuse(&table, A);
    let ask = table.ask(1, A);
    assert!(!table.granted(&ask).await);
    let on = table.on();
    table.want(&on, &Entry::Ended { number: 1 }).await;
    table.pass(SOON).await;
    table.want(&on, &result(1, 1)).await;
    table.pass(SOON).await;
    let expected = [lease(1, A), Entry::Ended { number: 1 }];
    assert_eq!(table.all_agreed().await, expected);
}

#[tokio::test]
async fn a_word_is_read_as_it_was_written_and_a_changed_one_is_not_taken() {
    let table = Table::new(4, 7).await;
    let names = table.names();
    // The first tick asks for what was missed.
    let steward = table.steward(names[1]);
    let first = steward.tick(table.now).await.expect("tick");
    assert_eq!(first, [Word::Ask { from: 0 }]);
    let says = Says::Vote {
        phase: Phase::Precommit,
        entry: None,
    };
    let word = table.forge(names[0], 0, 0, says).await;
    let encoded = word.encode();
    assert_eq!(Word::decode(&encoded), Ok(word));
    let ask = Word::Ask { from: 3 };
    assert_eq!(Word::decode(&ask.encode()), Ok(ask));
    for at in 0..encoded.len() {
        let mut changed = encoded.clone();
        changed[at] ^= 1;
        let Ok(word) = Word::decode(&changed) else {
            continue;
        };
        let steward = table.steward(names[1]);
        steward.receive(word, table.now).await.expect("receive");
        let words = steward.tick(table.now).await.expect("tick");
        assert!(words.is_empty(), "byte {at}");
    }
}

/// Takes only a future that a runtime with several threads can run.
fn on_any_thread<F: Future + Send>(future: F) -> F {
    future
}

#[tokio::test]
async fn whatever_a_steward_does_can_go_on_on_another_thread() {
    let table = Table::new(4, 0).await;
    let now = table.now;
    let seat = &table.seats[&table.names()[0]];
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::default());
    let steward = on_any_thread(Steward::open(
        table.terms.clone(),
        Timing::default(),
        Arc::clone(&seat.key) as Arc<dyn Identity>,
        Arc::clone(&storage),
        Arc::clone(&seat.judge) as _,
        now,
        Duration::ZERO,
    ));
    let steward = steward.await.expect("open");
    let lease = Entry::Lease {
        number: 1,
        holder: A,
    };
    let words = on_any_thread(steward.want(lease, now)).await.expect("want");
    for word in words {
        let heard = on_any_thread(steward.receive(word, now)).await;
        heard.expect("receive");
    }
    on_any_thread(steward.tick(now)).await.expect("tick");
    assert!(on_any_thread(steward.log()).await.is_empty());
    assert_eq!(on_any_thread(steward.lease()).await, None);
    assert_eq!(on_any_thread(steward.next_lease(now)).await, (1, true));
    on_any_thread(steward.exclude(B)).await;
    let ask = Ask {
        number: 1,
        holder: A,
        question: [0; 32],
        carries: None,
    };
    let refused = on_any_thread(steward.grant(ask, now)).await;
    assert!(refused.is_err());
    let forgotten = on_any_thread(forget(&*storage, &table.terms)).await;
    forgotten.expect("forget");
}
