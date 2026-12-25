//! The rules of `conformance/spec/freshness.md`, one test for each promise and one for each way to break it.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wire_mesh_group::{
    Accepted, AcknowledgementClaims, Action, Admin, AdminClaims, AdminError, Claims, Completion,
    EntryClaims, Freshness, FreshnessError, Gate, GateRefusal, GrantHash, GroupStore, Heads,
    Office, Record, RecordError, RecordHash, Refusal, Signer, SignerError, SignerRecord,
    SignerRefusal, Standing, StatementClaims, StopClaims, StoreError, Terms,
};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::domain::RevocationView;
use wire_mesh_kernel::ports::{Clock, Identity, KeyValueStorage};
use wire_mesh_kernel::wire::identity::DeviceId;

const START: u64 = 1_700_000_000_000;
const HOUR: u64 = 60 * 60 * 1000;
const WINDOW: u64 = 24 * HOUR;

type Key = Arc<NodeIdentity>;

fn key() -> Key {
    Arc::new(NodeIdentity::generate_ed25519())
}

fn keys(count: usize) -> Vec<Key> {
    (0..count).map(|_| key()).collect()
}

fn id(key: &Key) -> DeviceId {
    *key.device_id()
}

fn ids(keys: &[Key]) -> BTreeSet<DeviceId> {
    keys.iter().map(id).collect()
}

struct ManualClock(AtomicU64);

impl ManualClock {
    fn advance(&self, by: u64) {
        self.0.fetch_add(by, Ordering::SeqCst);
    }

    fn set(&self, to: u64) {
        self.0.store(to, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// `claims` with the signature of each of `signers`, signed without asking whether they should.
async fn signed(signers: &[&Key], claims: impl Into<Claims>) -> Record {
    let claims = claims.into();
    let mut record = Record::sign(&**signers[0], claims.clone())
        .await
        .expect("sign");
    for signer in &signers[1..] {
        let one = Record::sign(&***signer, claims.clone())
            .await
            .expect("sign");
        assert!(record.merge(&one));
    }
    record
}

/// The same for what freshness signers sign, as dishonest ones would.
async fn vouched(
    signers: &[&Key],
    claims: impl Into<wire_mesh_group::SignerClaims>,
) -> SignerRecord {
    let claims = claims.into();
    let mut record = SignerRecord::sign(&**signers[0], claims.clone())
        .await
        .expect("sign");
    for signer in &signers[1..] {
        let one = SignerRecord::sign(&***signer, claims.clone())
            .await
            .expect("sign");
        assert!(record.merge(&one));
    }
    record
}

/// One device with a store and a clock of its own.
struct Desk {
    key: Key,
    storage: Arc<dyn KeyValueStorage>,
    store: Arc<GroupStore>,
    freshness: Arc<Freshness>,
    clock: Arc<ManualClock>,
    admin: Admin,
    signer: Signer,
}

async fn open(
    key: &Key,
    storage: Arc<dyn KeyValueStorage>,
    founding: &Record,
    clock: Arc<ManualClock>,
) -> Desk {
    let store = GroupStore::found(
        Arc::clone(&storage),
        Arc::clone(key) as Arc<dyn Identity>,
        founding.group(),
        founding.clone(),
    )
    .await
    .expect("store");
    let store = Arc::new(store);
    let freshness = Freshness::open(Arc::clone(&store), Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .expect("freshness");
    let freshness = Arc::new(freshness);
    Desk {
        key: Arc::clone(key),
        storage,
        admin: Admin::new(Arc::clone(key) as Arc<dyn Identity>, Arc::clone(&store)),
        signer: Signer::new(
            Arc::clone(key) as Arc<dyn Identity>,
            Arc::clone(&freshness),
            Duration::from_millis(WINDOW),
        ),
        store,
        freshness,
        clock,
    }
}

impl Desk {
    async fn told(&self, records: &[&Record]) {
        let encoded: Vec<Vec<u8>> = records.iter().map(|record| record.encode()).collect();
        for outcome in self.store.accept_all(&encoded).await.expect("store") {
            outcome.expect("accept");
        }
    }

    /// Offers what signers signed, as bytes.
    async fn shown(&self, record: &SignerRecord) -> Result<Accepted, SignerRefusal> {
        match self.freshness.accept(&record.encode()).await {
            Ok(accepted) => Ok(accepted),
            Err(FreshnessError::Refused(refusal)) => Err(refusal),
            Err(other) => panic!("{other}"),
        }
    }

    async fn restarted(self, founding: &Record) -> Desk {
        open(&self.key, self.storage, founding, self.clock).await
    }

    async fn claims(&self) -> StatementClaims {
        self.signer.propose().await.expect("propose")
    }

    async fn standing(&self) -> Standing {
        self.freshness.standing().await
    }

    async fn completion(&self, record: &Record) -> Completion {
        self.freshness
            .completion(&record.hash())
            .await
            .expect("held")
    }

    fn gate(&self) -> Gate {
        Gate::new(Arc::clone(&self.freshness), Arc::new(RevocationView::new()))
    }
}

/// A group of three admins, with some signers and a host, all on one clock.
struct Pool {
    admins: Vec<Key>,
    signers: Vec<Key>,
    founding: Record,
    clock: Arc<ManualClock>,
    desks: Vec<Desk>,
    host: Desk,
}

async fn pool(signers: usize) -> Pool {
    let (admins, signers) = (keys(3), keys(signers));
    let terms = Terms::new(
        admins.iter().map(|key| key.identity_key().clone()),
        2,
        ids(&signers),
    );
    let founding = signed(
        &[&admins[0], &admins[1]],
        AdminClaims::founding([7; 16], terms),
    )
    .await;
    let clock = Arc::new(ManualClock(AtomicU64::new(START)));
    let mut pool = Pool {
        host: open(
            &key(),
            Arc::new(MemoryStorage::new()),
            &founding,
            Arc::clone(&clock),
        )
        .await,
        admins,
        signers: Vec::new(),
        founding,
        clock,
        desks: Vec::new(),
    };
    for signer in &signers {
        let desk = pool.desk(signer).await;
        pool.desks.push(desk);
    }
    pool.signers = signers;
    pool
}

impl Pool {
    async fn desk(&self, key: &Key) -> Desk {
        open(
            key,
            Arc::new(MemoryStorage::new()),
            &self.founding,
            Arc::clone(&self.clock),
        )
        .await
    }

    /// The next entry of an admin's log, written by hand.
    async fn entry(
        &self,
        admin: usize,
        after: Option<&Record>,
        member: DeviceId,
        action: Action,
    ) -> Record {
        let claims = EntryClaims {
            group: self.founding.group(),
            admin: id(&self.admins[admin]),
            number: after.map_or(0, |record| match record.claims() {
                Claims::Entry(entry) => entry.number + 1,
                Claims::Admin(_) => panic!("not an entry"),
            }),
            previous: after.map(Record::hash),
            member,
            action,
        };
        signed(&[&self.admins[admin]], claims).await
    }

    async fn tell_all(&self, records: &[&Record]) {
        for desk in &self.desks {
            desk.told(records).await;
        }
        self.host.told(records).await;
    }

    /// The statement on `claims` by those of the first `count` signers' desks, each asked honestly.
    async fn stated(&self, claims: &StatementClaims, count: usize) -> SignerRecord {
        stated(&self.desks[..count], claims).await
    }

    /// A change of the signers to `signers`, signed by two admins.
    async fn change(&self, desk: &Desk, signers: &[Key], forced: Option<Heads>) -> Record {
        let group = desk.store.group().await;
        let mut terms = group.terms().clone();
        terms.freshness_signers = ids(signers);
        let mut claims = group.propose(terms, BTreeMap::new());
        claims.forced_start = forced.map(|heads| heads.entries);
        signed(&[&self.admins[0], &self.admins[1]], claims).await
    }
}

async fn stated(desks: &[Desk], claims: &StatementClaims) -> SignerRecord {
    let mut record: Option<SignerRecord> = None;
    for desk in desks {
        let one = desk.signer.sign(claims).await.expect("sign");
        match &mut record {
            Some(record) => assert!(record.merge(&one)),
            None => record = Some(one),
        }
    }
    record.expect("a signer")
}

fn admit() -> Action {
    Action::Admit {
        removals: BTreeSet::new(),
    }
}

fn hashes(records: &[&Record]) -> BTreeSet<RecordHash> {
    records.iter().map(|record| record.hash()).collect()
}

#[tokio::test]
async fn a_cut_off_host_takes_no_work_once_the_window_has_passed() {
    let pool = pool(1).await;
    let member = id(&key());
    let admission = pool.entry(0, None, member, admit()).await;
    pool.tell_all(&[&admission]).await;
    let gate = pool.host.gate();
    assert_eq!(gate.member(member).await, Err(GateRefusal::NoStatement));

    let claims = pool.desks[0].claims().await;
    let statement = pool.stated(&claims, 1).await;
    assert_eq!(pool.host.shown(&statement).await, Ok(Accepted::New));
    assert!(claims.issued <= START && claims.expires - claims.issued == WINDOW);
    assert_eq!(
        pool.host.standing().await,
        Standing::Current {
            until: claims.expires
        }
    );
    let cleared = gate.member(member).await.expect("cleared");
    assert_eq!((cleared.member, cleared.until), (member, claims.expires));

    // The member is removed, and the host is cut off from that.
    pool.clock.set(claims.expires - 1);
    assert!(gate.member(member).await.is_ok());
    pool.clock.set(claims.expires);
    let lapsed = Err(GateRefusal::StatementExpired { at: claims.expires });
    assert_eq!(gate.member(member).await, lapsed);

    // Neither offering the old statement again nor a restart helps.
    assert_eq!(
        pool.host.shown(&statement).await,
        Err(SignerRefusal::Expired { at: claims.expires })
    );
    let host = pool.host.restarted(&pool.founding).await;
    assert_eq!(host.gate().member(member).await, lapsed);
}

#[tokio::test]
async fn a_connected_host_refuses_a_removed_member_at_once_as_worker_and_as_sender() {
    let pool = pool(1).await;
    let member = id(&key());
    let desk = pool.desk(&pool.admins[0]).await;
    let admission = desk
        .admin
        .admit(member, &BTreeSet::new())
        .await
        .expect("admit");
    pool.tell_all(&[&admission]).await;
    let statement = pool.stated(&pool.desks[0].claims().await, 1).await;
    pool.host.shown(&statement).await.expect("fresh");
    // What a requester does with work, data or a key for a peer of the group.
    let sent = AtomicU64::new(0);
    let send = || async {
        let cleared = pool.host.gate().member(member).await?;
        sent.fetch_add(1, Ordering::SeqCst);
        Ok::<_, GateRefusal>(cleared.until)
    };
    assert!(send().await.is_ok());
    let removal = desk.admin.remove(member).await.expect("remove");
    pool.host.told(&[&removal]).await;
    assert_eq!(send().await, Err(GateRefusal::NotAMember));
    assert_eq!(sent.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_requester_without_a_current_statement_sends_a_member_nothing() {
    let pool = pool(4).await;
    let member = id(&key());
    let admission = pool.entry(0, None, member, admit()).await;
    pool.tell_all(&[&admission]).await;
    assert!(pool.host.store.group().await.is_member(&member));
    let gate = pool.host.gate();
    assert_eq!(gate.member(member).await, Err(GateRefusal::NoStatement));
    // Two of four signatures are no statement.
    let claims = pool.desks[0].claims().await;
    let two = pool.stated(&claims, 2).await;
    assert!(pool.host.shown(&two).await.is_err());
    assert_eq!(gate.member(member).await, Err(GateRefusal::NoStatement));
}

#[tokio::test]
async fn a_statement_takes_2f_and_1_signatures_of_the_signers_in_office() {
    let pool = pool(4).await;
    let claims = pool.desks[0].claims().await;
    let too_few = Err(SignerRefusal::TooFewSignatures {
        valid: 2,
        needed: 3,
    });
    let mut two = pool.stated(&claims, 2).await;
    assert_eq!(pool.host.shown(&two).await, too_few);
    // Nor with a stranger's signature, nor with an admin's.
    let (stranger, admin) = (key(), &pool.admins[0]);
    assert!(two.merge(&vouched(&[&stranger, admin], claims.clone()).await));
    assert_eq!(pool.host.shown(&two).await, too_few);
    // Nor with a signature that a signer made on something else.
    let mut other = claims.clone();
    other.expires -= 1;
    let elsewhere = vouched(&[&pool.signers[2]], other).await;
    assert!(!two.merge(&elsewhere));
    let three = pool.stated(&claims, 3).await;
    assert_eq!(pool.host.shown(&three).await, Ok(Accepted::New));
    assert_eq!(pool.host.shown(&three).await, Ok(Accepted::Known));
}

#[tokio::test]
async fn a_statement_behind_an_accepted_one_in_any_log_is_refused() {
    let pool = pool(1).await;
    let first = pool.entry(0, None, id(&key()), admit()).await;
    let second = pool.entry(1, None, id(&key()), admit()).await;
    let removal = pool
        .entry(1, Some(&second), id(&key()), Action::Remove)
        .await;
    pool.tell_all(&[&first, &second]).await;
    let old = pool.desks[0].claims().await;
    pool.tell_all(&[&removal]).await;
    let new = pool.desks[0].claims().await;
    assert_eq!(new.heads.entries, hashes(&[&first, &removal]));
    let new = pool.stated(&new, 1).await;
    pool.host.shown(&new).await.expect("fresh");

    // A dishonest signer signs the old heads again with a later issue time.
    pool.clock.advance(HOUR);
    let mut later = old;
    later.issued += HOUR;
    later.expires += HOUR;
    let behind = vouched(&[&pool.signers[0]], later.clone()).await;
    let refused = Err(SignerRefusal::Behind(hashes(&[&removal])));
    assert_eq!(pool.host.shown(&behind).await, refused);
    // It leaves the one accepted before in force, and a restart does not forget what that named.
    assert!(matches!(
        pool.host.standing().await,
        Standing::Current { .. }
    ));
    let host = pool.host.restarted(&pool.founding).await;
    assert_eq!(host.shown(&behind).await, refused);

    // Behind in the other log as well as in this one.
    later.heads.entries = BTreeSet::new();
    let behind = vouched(&[&pool.signers[0]], later).await;
    assert_eq!(
        host.shown(&behind).await,
        Err(SignerRefusal::Behind(hashes(&[&first, &removal])))
    );
}

#[tokio::test]
async fn a_statement_behind_in_the_admin_chain_is_refused() {
    let pool = pool(1).await;
    let old = pool.desks[0].claims().await;
    let group = pool.host.store.group().await;
    let mut terms = group.terms().clone();
    terms.member_threshold = 2;
    let raised = signed(
        &[&pool.admins[0], &pool.admins[1]],
        group.propose(terms, BTreeMap::new()),
    )
    .await;
    pool.tell_all(&[&raised]).await;
    let new = pool.stated(&pool.desks[0].claims().await, 1).await;
    pool.host.shown(&new).await.expect("fresh");
    let behind = vouched(&[&pool.signers[0]], old).await;
    assert_eq!(
        pool.host.shown(&behind).await,
        Err(SignerRefusal::Behind(hashes(&[&raised])))
    );
}

#[tokio::test]
async fn a_statement_names_the_last_entry_of_every_branch() {
    let pool = pool(1).await;
    let first = pool.entry(0, None, id(&key()), admit()).await;
    let branches = [
        pool.entry(0, Some(&first), id(&key()), admit()).await,
        pool.entry(0, Some(&first), id(&key()), Action::Remove)
            .await,
    ];
    pool.tell_all(&[&first, &branches[0], &branches[1]]).await;
    let claims = pool.desks[0].claims().await;
    assert_eq!(claims.heads.entries, hashes(&[&branches[0], &branches[1]]));
    pool.host
        .shown(&pool.stated(&claims, 1).await)
        .await
        .expect("fresh");
    let mut one = claims;
    one.heads.entries = hashes(&[&branches[0]]);
    assert_eq!(
        pool.host
            .shown(&vouched(&[&pool.signers[0]], one).await)
            .await,
        Err(SignerRefusal::Behind(hashes(&[&branches[1]])))
    );
}

#[tokio::test]
async fn once_entries_are_voided_a_lower_head_is_accepted() {
    let pool = pool(1).await;
    let honest = pool.entry(2, None, id(&key()), admit()).await;
    let stolen = pool
        .entry(2, Some(&honest), id(&key()), Action::Remove)
        .await;
    pool.tell_all(&[&honest, &stolen]).await;
    // The signer has both signed and acknowledged what the thief wrote.
    pool.desks[0]
        .signer
        .acknowledge(stolen.hash())
        .await
        .expect("acknowledge");
    let before = pool.desks[0].claims().await;
    pool.host
        .shown(&pool.stated(&before, 1).await)
        .await
        .expect("fresh");

    let group = pool.host.store.group().await;
    let mut terms = group.terms().clone();
    terms.admins.remove(&id(&pool.admins[2]));
    let undo = signed(
        &[&pool.admins[0], &pool.admins[1]],
        group.propose(
            terms,
            BTreeMap::from([(id(&pool.admins[2]), Some(honest.hash()))]),
        ),
    )
    .await;
    // The voiding is judged by the chain that the statement names, so a host that never sees the record is not told less than before.
    let mut early = before.clone();
    early.heads.entries = hashes(&[&honest]);
    pool.tell_all(&[&undo]).await;
    let refused = Err(SignerRefusal::Behind(hashes(&[&stolen])));
    assert_eq!(
        pool.host
            .shown(&vouched(&[&pool.signers[0]], early.clone()).await)
            .await,
        refused
    );
    assert_eq!(
        pool.desks[0].signer.sign(&early).await,
        Err(SignerError::Lacks(hashes(&[&stolen])))
    );

    let after = pool.desks[0].claims().await;
    assert_eq!(after.heads.entries, hashes(&[&honest]));
    let after = pool.stated(&after, 1).await;
    assert_eq!(pool.host.shown(&after).await, Ok(Accepted::New));
}

#[tokio::test]
async fn a_statement_that_names_records_not_held_changes_nothing() {
    let pool = pool(4).await;
    let first = pool.entry(0, None, id(&key()), admit()).await;
    pool.tell_all(&[&first]).await;
    let known = pool.stated(&pool.desks[0].claims().await, 3).await;
    pool.host.shown(&known).await.expect("fresh");
    let before = pool.host.standing().await;

    // Records that do not exist, by a quorum of dishonest signers.
    pool.clock.advance(HOUR);
    let mut claims = pool.desks[0].claims().await;
    claims.heads.entries.insert(RecordHash([9; 32]));
    let invented = vouched(&pool.signers.iter().collect::<Vec<_>>(), claims).await;
    assert_eq!(
        pool.host.shown(&invented).await,
        Err(SignerRefusal::Missing(BTreeSet::from([RecordHash(
            [9; 32]
        )])))
    );
    assert_eq!(pool.host.standing().await, before);

    // One that the host has not been sent yet: the statement counts once it has.
    let removal = pool
        .entry(0, Some(&first), id(&key()), Action::Remove)
        .await;
    for desk in &pool.desks {
        desk.told(&[&removal]).await;
    }
    let statement = pool.stated(&pool.desks[0].claims().await, 3).await;
    assert_eq!(
        pool.host.shown(&statement).await,
        Err(SignerRefusal::Missing(hashes(&[&removal])))
    );
    assert_eq!(pool.host.standing().await, before);
    pool.host.told(&[&removal]).await;
    assert_eq!(pool.host.shown(&statement).await, Ok(Accepted::New));
    assert_ne!(pool.host.standing().await, before);
}

#[tokio::test]
async fn an_unsigned_statement_does_not_send_a_host_looking_for_records() {
    let pool = pool(1).await;
    let mut claims = pool.desks[0].claims().await;
    claims.heads.entries.insert(RecordHash([9; 32]));
    let forged = vouched(&[&key()], claims).await;
    assert_eq!(
        pool.host.shown(&forged).await,
        Err(SignerRefusal::TooFewSignatures {
            valid: 0,
            needed: 1
        })
    );
}

#[tokio::test]
async fn one_dishonest_signer_of_four_cannot_make_a_completed_removal_disappear() {
    let pool = pool(4).await;
    let member = id(&key());
    let desk = pool.desk(&pool.admins[0]).await;
    let admission = desk
        .admin
        .admit(member, &BTreeSet::new())
        .await
        .expect("admit");
    pool.tell_all(&[&admission]).await;
    let omits = pool.desks[0].claims().await;
    let removal = desk.admin.remove(member).await.expect("remove");
    // The dishonest signer and two honest ones acknowledge it, which completes it. The third has not heard of it.
    for signer in &pool.desks[..2] {
        signer.told(&[&removal]).await;
        let acknowledged = signer
            .signer
            .acknowledge(removal.hash())
            .await
            .expect("acknowledge");
        desk.shown(&acknowledged).await.expect("counted");
    }
    let by_dishonest = AcknowledgementClaims {
        group: pool.founding.group(),
        term: pool.founding.hash(),
        record: removal.hash(),
    };
    desk.shown(&vouched(&[&pool.signers[3]], by_dishonest).await)
        .await
        .expect("counted");
    assert_eq!(desk.completion(&removal).await, Completion::Complete);

    // Whoever asks for a statement that omits it gets the dishonest signature and that of the signer who has not heard.
    let mut gathered = vouched(&[&pool.signers[3]], omits.clone()).await;
    for signer in &pool.desks[..3] {
        match signer.signer.sign(&omits).await {
            Ok(one) => assert!(gathered.merge(&one)),
            Err(why) => assert_eq!(why, SignerError::Lacks(hashes(&[&removal]))),
        }
    }
    assert_eq!(
        pool.host.shown(&gathered).await,
        Err(SignerRefusal::TooFewSignatures {
            valid: 2,
            needed: 3
        })
    );
}

#[tokio::test]
async fn a_signer_never_omits_what_it_acknowledged_even_after_a_restart() {
    let mut pool = pool(4).await;
    let omits = pool.desks[0].claims().await;
    let removal = pool.entry(0, None, id(&key()), Action::Remove).await;
    let later = pool.entry(0, Some(&removal), id(&key()), admit()).await;
    pool.tell_all(&[&removal, &later]).await;
    // Holding an entry is no promise, so a signer that is ahead does not hold the others up.
    let signer = pool.desks.remove(0);
    signer.signer.sign(&omits).await.expect("no promise yet");
    signer
        .signer
        .acknowledge(removal.hash())
        .await
        .expect("acknowledge");
    let lacks = Err(SignerError::Lacks(hashes(&[&removal])));
    assert_eq!(signer.signer.sign(&omits).await, lacks);
    let signer = signer.restarted(&pool.founding).await;
    assert_eq!(signer.signer.sign(&omits).await, lacks);
    // An entry that follows it brings it along.
    let mut follows = omits.clone();
    follows.heads.entries = hashes(&[&later]);
    signer.signer.sign(&follows).await.expect("covers it");
    // What it signed is a promise as well.
    follows.heads.entries = hashes(&[&removal]);
    assert_eq!(
        signer.signer.sign(&follows).await,
        Err(SignerError::Lacks(hashes(&[&later])))
    );
}

#[tokio::test]
async fn a_signer_signs_only_what_is_held_and_issued_by_now_within_the_window() {
    let pool = pool(4).await;
    let signer = &pool.desks[0].signer;
    let now = pool.clock.now_unix_ms();
    let claims = StatementClaims {
        issued: now,
        expires: now + WINDOW,
        ..pool.desks[0].claims().await
    };
    signer.sign(&claims).await.expect("issued now");
    let with = |issued, expires| StatementClaims {
        issued,
        expires,
        ..claims.clone()
    };
    // An issue time that is past only makes the statement shorter.
    signer
        .sign(&with(now - HOUR, now - HOUR + WINDOW))
        .await
        .expect("issued before");
    assert_eq!(
        signer.sign(&with(now + 1, now + WINDOW)).await,
        Err(SignerError::NotYetIssued)
    );
    assert_eq!(
        signer.sign(&with(now, now + WINDOW + 1)).await,
        Err(SignerError::LongerThanTheWindow)
    );
    let mut unknown = claims.clone();
    unknown.heads.entries.insert(RecordHash([9; 32]));
    let missing = BTreeSet::from([RecordHash([9; 32])]);
    assert_eq!(
        signer.sign(&unknown).await,
        Err(SignerError::Refused(SignerRefusal::Missing(
            missing.clone()
        )))
    );
    assert_eq!(
        signer.acknowledge(RecordHash([9; 32])).await,
        Err(SignerError::Refused(SignerRefusal::Missing(missing)))
    );
    // A key that is no signer's signs nothing.
    assert_eq!(
        pool.host.signer.sign(&claims).await,
        Err(SignerError::NotInOffice)
    );
}

#[tokio::test]
async fn an_incomplete_removal_is_shown_to_who_made_it() {
    let pool = pool(4).await;
    let desk = pool.desk(&pool.admins[0]).await;
    let member = id(&key());
    let removal = desk.admin.remove(member).await.expect("remove");
    let incomplete = |by: &[Key]| Completion::Incomplete {
        acknowledged: ids(by),
        needed: 3,
    };
    assert_eq!(desk.completion(&removal).await, incomplete(&[]));
    // A signer's word on a record that is not held is not kept.
    let of_nothing = AcknowledgementClaims {
        group: pool.founding.group(),
        term: pool.founding.hash(),
        record: RecordHash([9; 32]),
    };
    assert_eq!(
        desk.shown(&vouched(&[&pool.signers[0]], of_nothing).await)
            .await,
        Err(SignerRefusal::Missing(BTreeSet::from([RecordHash(
            [9; 32]
        )])))
    );
    for (at, signer) in pool.desks[..3].iter().enumerate() {
        assert_eq!(
            desk.completion(&removal).await,
            incomplete(&pool.signers[..at])
        );
        assert_eq!(
            desk.freshness.incomplete_removals().await,
            vec![removal.hash()]
        );
        signer.told(&[&removal]).await;
        let acknowledged = signer
            .signer
            .acknowledge(removal.hash())
            .await
            .expect("acknowledge");
        assert_eq!(desk.shown(&acknowledged).await, {
            // The three make one record between them.
            if at == 0 {
                Ok(Accepted::New)
            } else {
                Ok(Accepted::MoreSignatures)
            }
        });
        // Nobody else's word counts, nor the same signer's twice.
        assert_eq!(desk.shown(&acknowledged).await, Ok(Accepted::Known));
        let claims = AcknowledgementClaims {
            group: pool.founding.group(),
            term: pool.founding.hash(),
            record: removal.hash(),
        };
        assert!(desk
            .shown(&vouched(&[&key(), &pool.admins[1]], claims).await)
            .await
            .is_err());
    }
    assert_eq!(desk.completion(&removal).await, Completion::Complete);
    assert!(desk.freshness.incomplete_removals().await.is_empty());
    let desk = desk.restarted(&pool.founding).await;
    assert_eq!(desk.completion(&removal).await, Completion::Complete);
}

#[tokio::test]
async fn acknowledging_a_later_entry_completes_the_ones_it_follows() {
    let pool = pool(1).await;
    let removal = pool.entry(0, None, id(&key()), Action::Remove).await;
    let later = pool
        .entry(0, Some(&removal), id(&key()), Action::Remove)
        .await;
    pool.tell_all(&[&removal, &later]).await;
    let acknowledged = pool.desks[0]
        .signer
        .acknowledge(later.hash())
        .await
        .expect("acknowledge");
    pool.host.shown(&acknowledged).await.expect("counted");
    assert_eq!(pool.host.completion(&removal).await, Completion::Complete);
}

#[tokio::test]
async fn an_acknowledgement_that_a_later_one_covers_still_counts_whichever_comes_first() {
    let pool = pool(4).await;
    let earlier = pool.entry(0, None, id(&key()), Action::Remove).await;
    let later = pool.entry(0, Some(&earlier), id(&key()), admit()).await;
    pool.tell_all(&[&earlier, &later]).await;
    let word = |signers: &[usize], record: &Record| {
        let signers: Vec<_> = signers.iter().map(|at| &pool.signers[*at]).collect();
        let claims = AcknowledgementClaims {
            group: pool.founding.group(),
            term: pool.founding.hash(),
            record: record.hash(),
        };
        async move { vouched(&signers, claims).await }
    };
    // Two signers go as far as the first, a third as far as the second, and one of the two says both.
    let words = [
        word(&[0, 1], &earlier).await,
        word(&[2], &later).await,
        word(&[0], &later).await,
    ];
    for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
        let host = pool.desk(&key()).await;
        host.told(&[&earlier, &later]).await;
        for at in order {
            host.shown(&words[at]).await.expect("taken");
        }
        let acknowledged = |by: &[usize]| Completion::Incomplete {
            acknowledged: by.iter().map(|at| id(&pool.signers[*at])).collect(),
            needed: 3,
        };
        assert_eq!(host.completion(&earlier).await, Completion::Complete);
        assert_eq!(host.completion(&later).await, acknowledged(&[0, 2]));
        // One that a kept word covers is not kept beside it.
        let again = word(&[2], &earlier).await;
        assert_eq!(host.shown(&again).await, Ok(Accepted::Known));
        let host = host.restarted(&pool.founding).await;
        assert_eq!(host.completion(&earlier).await, Completion::Complete);
        assert_eq!(host.completion(&later).await, acknowledged(&[0, 2]));
        // Once the second signer has said as much, the word on the first goes, and nothing else changes.
        host.shown(&word(&[1], &later).await).await.expect("taken");
        assert_eq!(host.completion(&earlier).await, Completion::Complete);
        let kept = host.storage.keys("groups/").await.expect("keys");
        let kept = kept.iter().filter(|key| key.contains("/vouched/"));
        assert_eq!(kept.count(), 1);
        let host = host.restarted(&pool.founding).await;
        assert_eq!(host.completion(&earlier).await, Completion::Complete);
    }
}

/// Four signers, four others to replace them, the change, and a removal that three of the first acknowledged.
struct Change {
    pool: Pool,
    new: Vec<Key>,
    change: Record,
    removal: Record,
}

async fn changing() -> Change {
    let pool = pool(4).await;
    let new = keys(4);
    let removal = pool.entry(0, None, id(&key()), Action::Remove).await;
    pool.tell_all(&[&removal]).await;
    for desk in &pool.desks[..3] {
        let one = desk
            .signer
            .acknowledge(removal.hash())
            .await
            .expect("acknowledge");
        pool.host.shown(&one).await.expect("counted");
    }
    let change = pool.change(&pool.host, &new, None).await;
    pool.tell_all(&[&change]).await;
    Change {
        pool,
        new,
        change,
        removal,
    }
}

#[tokio::test]
async fn a_change_of_signers_waits_until_2f_and_1_of_the_old_ones_have_stopped() {
    let Change {
        pool,
        new,
        change,
        removal,
    } = changing().await;
    let newcomer = pool.desk(&new[0]).await;
    newcomer.told(&[&removal, &change]).await;
    let first = StatementClaims {
        term: change.hash(),
        ..pool.desks[0].claims().await
    };
    let by_new = vouched(&new.iter().collect::<Vec<_>>(), first.clone()).await;
    let mut stops = Vec::new();
    for (at, desk) in pool.desks[..3].iter().enumerate() {
        // Until then the old ones are in office, and a statement by the new ones is none.
        assert_eq!(
            pool.host.freshness.office().await,
            Office {
                term: pool.founding.hash(),
                signers: ids(&pool.signers),
                holds_window: true,
                change: Some(wire_mesh_group::PendingChange {
                    record: change.hash(),
                    stopped: ids(&pool.signers[..at]),
                    needed: 3,
                }),
            }
        );
        assert_eq!(
            pool.host.shown(&by_new).await,
            Err(SignerRefusal::NotInOffice {
                term: change.hash()
            })
        );
        assert_eq!(
            newcomer.signer.acknowledge(removal.hash()).await,
            Err(SignerError::NotInOffice)
        );
        let stop = desk.signer.stop().await.expect("stop");
        pool.host.shown(&stop).await.expect("counted");
        newcomer.shown(&stop).await.expect("counted");
        stops.push(stop);
    }
    let office = pool.host.freshness.office().await;
    assert_eq!(office.term, change.hash());
    assert_eq!(office.signers, ids(&new));
    assert!(office.holds_window && office.change.is_none());
    // The new ones cannot leave out the record that appointed them.
    let mut without = first;
    without.heads.chain = hashes(&[&pool.founding]);
    let without = vouched(&new.iter().collect::<Vec<_>>(), without).await;
    assert_eq!(
        pool.host.shown(&without).await,
        Err(SignerRefusal::Behind(hashes(&[&change])))
    );
    assert_eq!(pool.host.shown(&by_new).await, Ok(Accepted::New));
    // What was complete stays so, and the signer who did not stop is out of office.
    assert_eq!(pool.host.completion(&removal).await, Completion::Complete);
    let by_old = vouched(
        &pool.signers.iter().collect::<Vec<_>>(),
        pool.desks[3].claims().await,
    )
    .await;
    assert_eq!(
        pool.host.shown(&by_old).await,
        Err(SignerRefusal::NotInOffice {
            term: pool.founding.hash()
        })
    );
    // It survives a restart.
    let host = pool.host.restarted(&pool.founding).await;
    assert_eq!(host.freshness.office().await, office);
}

#[tokio::test]
async fn an_old_signer_that_stopped_signs_and_acknowledges_nothing_more() {
    let mut fixture = changing().await;
    let claims = fixture.pool.desks[0].claims().await;
    let removal = fixture
        .pool
        .entry(1, None, id(&key()), Action::Remove)
        .await;
    fixture.pool.tell_all(&[&removal]).await;
    let desk = fixture.pool.desks.remove(0);
    let stop = desk.signer.stop().await.expect("stop");
    assert_eq!(desk.signer.stop().await, Ok(stop.clone()), "said again");
    // It reports what it only held as well.
    let wire_mesh_group::SignerClaims::Stop(reported) = stop.claims() else {
        panic!("not a stop");
    };
    assert!(reported.heads.entries.contains(&removal.hash()));
    let host = &fixture.pool.host;
    assert_eq!(host.shown(&stop).await, Ok(Accepted::New));
    let desk = desk.restarted(&fixture.pool.founding).await;
    assert_eq!(
        desk.signer.acknowledge(removal.hash()).await,
        Err(SignerError::Stopped)
    );
    assert_eq!(desk.signer.sign(&claims).await, Err(SignerError::Stopped));
    assert_eq!(desk.signer.stop().await, Ok(stop));
}

#[tokio::test]
async fn new_signers_start_from_what_the_old_ones_reported() {
    let Change {
        pool,
        new,
        change,
        removal,
    } = changing().await;
    let newcomer = pool.desk(&new[0]).await;
    newcomer.told(&[&change]).await;
    let mut stops = Vec::new();
    for desk in &pool.desks[..3] {
        let stop = desk.signer.stop().await.expect("stop");
        // A report counts once the records it names are held.
        assert_eq!(
            newcomer.shown(&stop).await,
            Err(SignerRefusal::Missing(hashes(&[&removal])))
        );
        stops.push(stop);
    }
    newcomer.told(&[&removal]).await;
    for stop in &stops {
        assert_eq!(
            newcomer.signer.propose().await,
            Err(SignerError::NotInOffice)
        );
        newcomer.shown(stop).await.expect("counted");
    }
    let whole = newcomer.claims().await;
    assert_eq!(whole.term, change.hash());
    let mut omits = whole.clone();
    omits.heads.entries.clear();
    assert_eq!(
        newcomer.signer.sign(&omits).await,
        Err(SignerError::Lacks(hashes(&[&removal])))
    );
    newcomer.signer.sign(&whole).await.expect("sign");
}

#[tokio::test]
async fn a_signer_kept_through_a_change_is_counted_apart_in_each_set() {
    let pool = pool(4).await;
    // One of the four stays and three are new.
    let mut next = keys(3);
    next.push(pool.signers[0].clone());
    let change = pool.change(&pool.host, &next, None).await;
    pool.tell_all(&[&change]).await;
    for desk in &pool.desks[..3] {
        let stop = desk.signer.stop().await.expect("stop");
        pool.host.shown(&stop).await.expect("counted");
        for other in &pool.desks {
            other.shown(&stop).await.expect("counted");
        }
    }
    let removal = pool.entry(0, None, id(&key()), Action::Remove).await;
    pool.tell_all(&[&removal]).await;
    // The kept one acknowledges in the new set. Two of the old set acknowledge in theirs, one because it never heard of the change and one because it is dishonest.
    let kept = pool.desks[0]
        .signer
        .acknowledge(removal.hash())
        .await
        .expect("in office again");
    let wire_mesh_group::SignerClaims::Acknowledgement(claims) = kept.claims() else {
        panic!("not an acknowledgement");
    };
    assert_eq!(claims.term, change.hash());
    pool.host.shown(&kept).await.expect("counted");
    let old = AcknowledgementClaims {
        group: pool.founding.group(),
        term: pool.founding.hash(),
        record: removal.hash(),
    };
    pool.host
        .shown(&vouched(&[&pool.signers[2], &pool.signers[3]], old.clone()).await)
        .await
        .expect("counted for the old set");
    assert_eq!(
        pool.host.completion(&removal).await,
        Completion::Incomplete {
            acknowledged: BTreeSet::from([id(&pool.signers[0])]),
            needed: 3
        }
    );
    // What it said in the old set is another word than in the new, and makes three there.
    let before = vouched(&[&pool.signers[0]], old).await;
    assert_eq!(pool.host.shown(&before).await, Ok(Accepted::MoreSignatures));
    assert_eq!(pool.host.completion(&removal).await, Completion::Complete);
}

#[tokio::test]
async fn two_changes_take_effect_in_turn() {
    let Change {
        pool, new, change, ..
    } = changing().await;
    let last = keys(1);
    let second = pool.change(&pool.host, &last, None).await;
    pool.tell_all(&[&second]).await;
    let mut desks = Vec::new();
    for key in &new {
        let desk = pool.desk(key).await;
        desk.told(&pool.host.store.group().await.records()).await;
        desks.push(desk);
    }
    for desk in &pool.desks[..3] {
        let stop = desk.signer.stop().await.expect("stop");
        let wire_mesh_group::SignerClaims::Stop(claims) = stop.claims() else {
            panic!("not a stop");
        };
        assert_eq!(claims.replacement, change.hash(), "the first one waiting");
        pool.host.shown(&stop).await.expect("counted");
        for desk in &desks {
            desk.shown(&stop).await.expect("counted");
        }
        // A dishonest signer who says it stopped for the second change does not help to skip the first.
        let skipping = StopClaims {
            replacement: second.hash(),
            ..claims.clone()
        };
        let skipping = vouched(&[&pool.signers[3], &desk.key], skipping).await;
        assert!(pool.host.shown(&skipping).await.is_ok());
    }
    assert_eq!(pool.host.freshness.office().await.term, change.hash());
    for desk in &desks[..3] {
        let stop = desk.signer.stop().await.expect("stop");
        pool.host.shown(&stop).await.expect("counted");
    }
    let office = pool.host.freshness.office().await;
    assert_eq!((office.term, office.signers), (second.hash(), ids(&last)));
}

#[tokio::test]
async fn a_forced_change_is_reported_as_not_holding_the_window() {
    let pool = pool(4).await;
    let [carried, forgotten] = [
        pool.entry(0, None, id(&key()), Action::Remove).await,
        pool.entry(1, None, id(&key()), Action::Remove).await,
    ];
    pool.tell_all(&[&carried, &forgotten]).await;
    for removal in [&carried, &forgotten] {
        for desk in &pool.desks[..3] {
            let one = desk
                .signer
                .acknowledge(removal.hash())
                .await
                .expect("acknowledge");
            pool.host.shown(&one).await.expect("counted");
        }
        assert_eq!(pool.host.completion(removal).await, Completion::Complete);
    }
    let statement = pool.stated(&pool.desks[0].claims().await, 3).await;
    pool.host.shown(&statement).await.expect("fresh");

    // The old signers cannot be reached. The admins name the heads they hold, which lack one removal.
    let new = keys(4);
    let start = Heads {
        chain: BTreeSet::new(),
        entries: hashes(&[&carried]),
    };
    let forced = pool.change(&pool.host, &new, Some(start)).await;
    pool.host.told(&[&forced]).await;
    let office = pool.host.freshness.office().await;
    assert_eq!((office.term, &office.signers), (forced.hash(), &ids(&new)));
    assert!(!office.holds_window);
    // A host that learns of it goes by the new signers from then on.
    assert_eq!(pool.host.standing().await, Standing::Unstated);
    assert_eq!(
        pool.host.completion(&carried).await,
        Completion::Complete,
        "the new signers start from it"
    );
    assert_eq!(
        pool.host.completion(&forgotten).await,
        Completion::Incomplete {
            acknowledged: BTreeSet::new(),
            needed: 3
        }
    );
    // The new signers start from what the record carries.
    let newcomer = pool.desk(&new[0]).await;
    newcomer.told(&[&carried, &forced]).await;
    let mut claims = newcomer.claims().await;
    newcomer.signer.sign(&claims).await.expect("sign");
    claims.heads.entries.clear();
    let other = pool.desk(&new[1]).await;
    other.told(&[&carried, &forced]).await;
    assert_eq!(
        other.signer.sign(&claims).await,
        Err(SignerError::Lacks(hashes(&[&carried])))
    );
}

#[tokio::test]
async fn admins_force_only_a_change_of_signers_and_from_entries_they_hold() {
    let pool = pool(1).await;
    let desk = pool.desk(&pool.admins[0]).await;
    let group = desk.store.group().await;
    let mut same = group.propose(group.terms().clone(), BTreeMap::new());
    same.forced_start = Some(BTreeSet::new());
    assert!(matches!(
        desk.admin.sign(&same).await,
        Err(AdminError::Store(wire_mesh_group::StoreError::Refused(_)))
    ));
    let mut terms = group.terms().clone();
    terms.freshness_signers = ids(&keys(1));
    let mut unknown = group.propose(terms, BTreeMap::new());
    unknown.forced_start = Some(BTreeSet::from([RecordHash([9; 32])]));
    assert_eq!(
        desk.admin.sign(&unknown).await,
        Err(AdminError::UnknownEntry(RecordHash([9; 32])))
    );
}

/// A record by which `admins` put `terms` in force after the one that `group` holds.
async fn next(
    group: &wire_mesh_group::Group,
    admins: &[&Key],
    terms: Terms,
    removed: &[&Key],
) -> Record {
    let removed = removed.iter().map(|admin| (id(admin), None)).collect();
    signed(admins, group.propose(terms, removed)).await
}

/// A group that one admin founded, who was its one signer too, and two others then took over from: the first record adds them and the second leaves the founder out, with one of them as the signer.
struct TakenOver {
    founder: Key,
    others: Vec<Key>,
    founding: Record,
    added: Record,
    removed: Record,
    clock: Arc<ManualClock>,
}

async fn taken_over() -> TakenOver {
    let (founder, others) = (key(), keys(2));
    let of = |admins: &[&Key], threshold: usize, signer: &Key| {
        Terms::new(
            admins.iter().map(|key| key.identity_key().clone()),
            threshold,
            [id(signer)],
        )
    };
    let founding = AdminClaims::founding([7; 16], of(&[&founder], 1, &founder));
    let founding = signed(&[&founder], founding).await;
    let clock = Arc::new(ManualClock(AtomicU64::new(START)));
    let desk = open(
        &founder,
        Arc::new(MemoryStorage::new()),
        &founding,
        Arc::clone(&clock),
    )
    .await;
    let group = desk.store.group().await;
    let terms = of(&[&founder, &others[0], &others[1]], 2, &founder);
    let added = next(&group, &[&founder], terms, &[]).await;
    desk.told(&[&added]).await;
    let group = desk.store.group().await;
    let terms = of(&[&others[0], &others[1]], 2, &others[0]);
    let mut removed = group.propose(terms, BTreeMap::from([(id(&founder), None)]));
    removed.forced_start = Some(BTreeSet::new());
    let removed = signed(&[&others[0], &others[1]], removed).await;
    TakenOver {
        founder,
        others,
        founding,
        added,
        removed,
        clock,
    }
}

impl TakenOver {
    async fn desk(&self, key: &Key) -> Desk {
        open(
            key,
            Arc::new(MemoryStorage::new()),
            &self.founding,
            Arc::clone(&self.clock),
        )
        .await
    }

    /// A record that follows the founding one as `added` does, signed by the founder alone.
    async fn rival(&self) -> Record {
        let group = self.desk(&self.founder).await.store.group().await;
        let mut terms = group.terms().clone();
        terms.grants.insert(GrantHash([3; 32]));
        next(&group, &[&self.founder], terms, &[]).await
    }
}

#[tokio::test]
async fn the_removal_of_an_admin_stands_whatever_its_key_signs_afterwards() {
    let group = taken_over().await;
    let rival = group.rival().await;
    let signer = group.desk(&group.others[0]).await;
    let line = [&group.added, &group.removed];
    signer.told(&line).await;
    let acknowledged = signer.signer.acknowledge(group.removed.hash()).await;
    let acknowledged = acknowledged.expect("acknowledge");
    let stated = signer.signer.sign(&signer.claims().await).await;
    let stated = stated.expect("state");
    let member = id(&key());
    let admission = signed(
        &[&group.others[1]],
        EntryClaims {
            group: group.founding.group(),
            admin: id(&group.others[1]),
            number: 0,
            previous: None,
            member,
            action: admit(),
        },
    )
    .await;
    // Either of what a signer says of the removal is enough.
    for word in [&acknowledged, &stated] {
        let host = group.desk(&key()).await;
        host.told(&line).await;
        host.told(&[&admission]).await;
        host.shown(word).await.expect("taken");
        for _ in 0..2 {
            let _ = host.store.accept(&rival.encode()).await;
        }
        let holds = |held: wire_mesh_group::Group| {
            assert_eq!(held.head(), group.removed.hash());
            assert_eq!(held.conflict(), None);
            assert!(held.is_member(&member));
        };
        holds(host.store.group().await);
        assert_eq!(host.freshness.office().await.term, group.removed.hash());
        let host = host.restarted(&group.founding).await;
        holds(host.store.group().await);
        assert_eq!(host.freshness.office().await.term, group.removed.hash());
    }
}

/// Two rivals that follow the founding record of `pool`, each signed by two of its admins.
async fn rivals(pool: &Pool) -> [Record; 2] {
    let group = pool.desk(&key()).await.store.group().await;
    let mut rivals = Vec::new();
    for threshold in [2, 3] {
        let mut terms = group.terms().clone();
        terms.member_threshold = threshold;
        rivals.push(next(&group, &[&pool.admins[0], &pool.admins[1]], terms, &[]).await);
    }
    rivals.try_into().expect("two")
}

#[tokio::test]
async fn a_statement_names_both_records_of_a_conflict() {
    let pool = pool(1).await;
    let rivals = rivals(&pool).await;
    pool.desks[0].told(&[&rivals[0], &rivals[1]]).await;
    let claims = pool.desks[0].claims().await;
    assert_eq!(claims.heads.chain, hashes(&[&rivals[0], &rivals[1]]));
    let both = pool.stated(&claims, 1).await;
    // So a host that knew of one of them learns of the conflict from the next statement.
    pool.host.told(&[&rivals[0]]).await;
    assert_eq!(
        pool.host.shown(&both).await,
        Err(SignerRefusal::Missing(hashes(&[&rivals[1]])))
    );
    pool.host.told(&[&rivals[1]]).await;
    pool.host.shown(&both).await.expect("covers both");
    let group = pool.host.store.group().await;
    assert!(group.conflict().is_some());
    assert_eq!(group.settled(), pool.founding.hash());
    // One that leaves out either is behind, and its signer gives no such word.
    for rival in &rivals {
        let mut one = claims.clone();
        one.heads.chain = hashes(&[rival]);
        assert!(matches!(
            pool.desks[0].signer.sign(&one).await,
            Err(SignerError::Lacks(_))
        ));
        assert!(matches!(
            pool.desks[0].signer.acknowledge(rival.hash()).await,
            Err(SignerError::Rival(_))
        ));
        let one = vouched(&[&pool.signers[0]], one).await;
        assert!(matches!(
            pool.host.shown(&one).await,
            Err(SignerRefusal::Behind(_))
        ));
    }
}

#[tokio::test]
async fn a_statement_settles_one_of_two_rivals_and_ends_the_conflict() {
    let pool = pool(4).await;
    let [kept, other] = rivals(&pool).await;
    let member = pool.entry(0, None, id(&key()), admit()).await;
    pool.tell_all(&[&member]).await;
    for desk in &pool.desks[..3] {
        desk.told(&[&kept]).await;
    }
    let statement = pool.stated(&pool.desks[0].claims().await, 3).await;
    for order in [[&kept, &other], [&other, &kept]] {
        let host = pool.desk(&key()).await;
        host.told(&[&member]).await;
        host.told(&order).await;
        assert!(host.store.group().await.conflict().is_some());
        host.shown(&statement).await.expect("fresh");
        let host = host.restarted(&pool.founding).await;
        let group = host.store.group().await;
        assert_eq!((group.head(), group.conflict()), (kept.hash(), None));
        assert_eq!(group.record(&other.hash()), None);
        assert_eq!(group.settled(), kept.hash());
        // It is refused from then on, with those who signed both.
        let refused = host.store.accept(&other.encode()).await;
        let both = ids(&pool.admins[..2]);
        assert_eq!(
            refused,
            Err(StoreError::Refused(Refusal::Settled {
                double_signers: both.clone()
            }))
        );
        assert_eq!(host.store.group().await.double_signers(), &both);
    }
}

#[tokio::test]
async fn a_signer_signs_for_no_rival_of_what_it_signed_for() {
    let pool = pool(4).await;
    let rivals = rivals(&pool).await;
    // One signer acknowledges each, and then all of them hold both.
    for (desk, rival) in pool.desks.iter().zip(&rivals) {
        desk.told(&[rival]).await;
        desk.signer.acknowledge(rival.hash()).await.expect("free");
    }
    for desk in &pool.desks {
        desk.told(&[&rivals[0], &rivals[1]]).await;
    }
    for (at, desk) in pool.desks[..2].iter().enumerate() {
        let own = desk.claims().await;
        assert_eq!(own.heads.chain, hashes(&[&rivals[at]]));
        desk.signer.sign(&own).await.expect("its own side");
        let both = pool.desks[2].claims().await;
        assert_eq!(both.heads.chain.len(), 2);
        assert_eq!(
            desk.signer.sign(&both).await,
            Err(SignerError::Rival(hashes(&[&rivals[1 - at]])))
        );
        assert_eq!(
            desk.signer.acknowledge(rivals[1 - at].hash()).await,
            Err(SignerError::Rival(hashes(&[&rivals[1 - at]])))
        );
    }
    // Once a quorum settles the other side, the signer goes with it.
    let quorum: Vec<&Key> = pool.signers[1..].iter().collect();
    let settled = vouched(&quorum, pool.desks[1].claims().await).await;
    let changed = &pool.desks[0];
    changed.shown(&settled).await.expect("fresh");
    let claims = changed.claims().await;
    assert_eq!(claims.heads.chain, hashes(&[&rivals[1]]));
    changed.signer.sign(&claims).await.expect("sign");
}

#[tokio::test]
async fn a_change_of_signers_is_settled_by_the_stops_for_it() {
    let Change { pool, change, .. } = changing().await;
    let group = pool.desk(&key()).await.store.group().await;
    let mut terms = group.terms().clone();
    terms.member_threshold = 2;
    let rival = next(&group, &[&pool.admins[0], &pool.admins[2]], terms, &[]).await;
    for desk in &pool.desks[..3] {
        let stop = desk.signer.stop().await.expect("stop");
        pool.host.shown(&stop).await.expect("counted");
    }
    assert!(matches!(
        pool.host.store.accept(&rival.encode()).await,
        Err(StoreError::Refused(Refusal::Settled { .. }))
    ));
    assert_eq!(pool.host.freshness.office().await.term, change.hash());
}

#[tokio::test]
async fn an_entry_counts_again_when_a_conflict_takes_back_what_voided_it() {
    let pool = pool(1).await;
    let desk = &pool.desks[0];
    let removal = pool.entry(2, None, id(&key()), Action::Remove).await;
    pool.tell_all(&[&removal]).await;
    let named = pool.stated(&desk.claims().await, 1).await;
    pool.host.shown(&named).await.expect("fresh");
    // One record voids it, and before any signer says a word of that record its rival comes.
    let group = pool.host.store.group().await;
    let mut terms = group.terms().clone();
    terms.admins.remove(&id(&pool.admins[2]));
    let two = [&pool.admins[0], &pool.admins[1]];
    let undo = next(&group, &two, terms, &[&pool.admins[2]]).await;
    pool.tell_all(&[&undo]).await;
    let mut terms = group.terms().clone();
    terms.member_threshold = 2;
    let rival = next(&group, &[&pool.admins[0], &pool.admins[2]], terms, &[]).await;
    pool.tell_all(&[&rival]).await;
    let claims = desk.claims().await;
    assert_eq!(claims.heads.entries, hashes(&[&removal]));
    let mut omits = claims.clone();
    omits.heads.entries.clear();
    assert_eq!(
        desk.signer.sign(&omits).await,
        Err(SignerError::Lacks(hashes(&[&removal])))
    );
    let omits = vouched(&[&pool.signers[0]], omits).await;
    assert_eq!(
        pool.host.shown(&omits).await,
        Err(SignerRefusal::Behind(hashes(&[&removal])))
    );
    let names = pool.stated(&claims, 1).await;
    assert_eq!(pool.host.shown(&names).await, Ok(Accepted::New));
}

#[tokio::test]
async fn a_voided_removal_is_neither_complete_nor_waited_for() {
    let pool = pool(1).await;
    let removal = pool.entry(2, None, id(&key()), Action::Remove).await;
    pool.tell_all(&[&removal]).await;
    let group = pool.host.store.group().await;
    let mut terms = group.terms().clone();
    terms.admins.remove(&id(&pool.admins[2]));
    let undo = signed(
        &[&pool.admins[0], &pool.admins[1]],
        group.propose(terms, BTreeMap::from([(id(&pool.admins[2]), None)])),
    )
    .await;
    pool.tell_all(&[&undo]).await;
    assert_eq!(pool.host.completion(&removal).await, Completion::Void);
    // What waits is the record that removed the admin.
    assert_eq!(
        pool.host.freshness.incomplete_removals().await,
        vec![undo.hash()]
    );
    let signer = &pool.desks[0].signer;
    let acknowledged = signer.acknowledge(undo.hash()).await.expect("acknowledge");
    pool.host.shown(&acknowledged).await.expect("taken");
    assert_eq!(pool.host.completion(&undo).await, Completion::Complete);
    assert!(pool.host.freshness.incomplete_removals().await.is_empty());
}

#[tokio::test]
async fn a_group_has_one_signer_or_3f_and_1_and_no_more_than_a_record_names() {
    let admins = keys(1);
    for count in [0, 1, 2, 3, 4, 5, 6, 7, 64, 67] {
        let terms = Terms::new(
            admins.iter().map(|key| key.identity_key().clone()),
            1,
            (0..count).map(|at| DeviceId([u8::try_from(at).expect("few"); 32])),
        );
        let record = signed(&[&admins[0]], AdminClaims::founding([7; 16], terms)).await;
        let read = Record::decode(&record.encode());
        assert_eq!(
            read.is_ok(),
            [1, 4, 7, 64].contains(&count),
            "{count}: {read:?}"
        );
    }
}

#[tokio::test]
async fn what_signers_sign_is_read_only_in_its_one_form() {
    let pool = pool(1).await;
    let claims = pool.desks[0].claims().await;
    let signer = &pool.signers[0];
    let statement = vouched(&[signer], claims.clone()).await;
    assert_eq!(
        SignerRecord::decode(&statement.encode()),
        Ok(statement.clone())
    );
    let mut trailing = statement.encode();
    trailing.push(0);
    assert!(SignerRecord::decode(&trailing).is_err());
    assert_eq!(
        SignerRecord::decode(&vec![0; wire_mesh_group::MAX_RECORD_BYTES + 1]),
        Err(RecordError::TooLong)
    );
    let mut backwards = claims.clone();
    backwards.expires = backwards.issued;
    assert!(SignerRecord::decode(&vouched(&[signer], backwards).await.encode()).is_err());
    // A group's records and its signers' are never taken for each other.
    assert!(Record::decode(&statement.encode()).is_err());
    assert!(SignerRecord::decode(&pool.founding.encode()).is_err());
    // Another group's are refused.
    let elsewhere = StatementClaims {
        group: wire_mesh_group::GroupId([3; 32]),
        ..claims
    };
    assert_eq!(
        pool.host.shown(&vouched(&[signer], elsewhere).await).await,
        Err(SignerRefusal::OtherGroup)
    );
}

/// A record by which the first two admins of `pool` remove the third, whose log then counts up to `last`.
async fn without_the_third(pool: &Pool, last: Option<&Record>) -> Record {
    let group = pool.host.store.group().await;
    let mut terms = group.terms().clone();
    let third = id(&pool.admins[2]);
    terms.admins.remove(&third);
    let removed = BTreeMap::from([(third, last.map(Record::hash))]);
    signed(
        &[&pool.admins[0], &pool.admins[1]],
        group.propose(terms, removed),
    )
    .await
}

#[tokio::test]
async fn a_host_takes_no_entry_that_a_settled_removal_voids() {
    let pool = pool(1).await;
    let first = pool.entry(2, None, id(&key()), admit()).await;
    let last = pool.entry(2, Some(&first), id(&key()), admit()).await;
    let void = pool.entry(2, None, id(&key()), Action::Remove).await;
    let late = pool.entry(2, None, id(&key()), Action::Remove).await;
    let undo = without_the_third(&pool, Some(&last)).await;
    let host = &pool.host;
    // While nothing is settled the void ones could count again, so they are kept.
    host.told(&[&undo, &void]).await;
    let desk = &pool.desks[0];
    desk.told(&[&undo]).await;
    let word = desk.signer.acknowledge(undo.hash()).await;
    host.shown(&word.expect("acknowledge")).await.expect("new");
    // Those that count are still taken.
    host.told(&[&first, &last]).await;
    let held = host.store.group().await.records().len();
    assert!(host.store.accept(&late.encode()).await.is_err());
    assert_eq!(host.store.group().await.records().len(), held);
    // An admin who is still there goes on.
    let other = pool.entry(1, None, id(&key()), admit()).await;
    host.told(&[&other]).await;
}

#[tokio::test]
async fn a_log_of_many_branches_keeps_no_signer_from_signing() {
    let pool = pool(1).await;
    let desk = &pool.desks[0];
    let first = pool.entry(2, None, id(&key()), Action::Remove).await;
    pool.tell_all(&[&first]).await;
    let word = desk.signer.acknowledge(first.hash()).await;
    pool.host
        .shown(&word.expect("acknowledge"))
        .await
        .expect("new");
    let honest = pool.entry(1, None, id(&key()), Action::Remove).await;
    pool.tell_all(&[&honest]).await;
    let mut branches = Vec::new();
    for _ in 0..40 {
        branches.push(pool.entry(2, None, id(&key()), Action::Remove).await);
    }
    pool.tell_all(&branches.iter().collect::<Vec<_>>()).await;
    let claims = desk.claims().await;
    // However many there are, the statement does not grow with them.
    assert_eq!(claims.heads.entries, hashes(&[&first, &honest]));
    let statement = desk.signer.sign(&claims).await.expect("sign");
    pool.host.shown(&statement).await.expect("taken");
    assert_eq!(desk.claims().await.heads, claims.heads, "the same again");
    // Once the admin's removal is settled, nothing of the log is named.
    let undo = without_the_third(&pool, None).await;
    pool.tell_all(&[&undo]).await;
    let word = desk.signer.acknowledge(undo.hash()).await;
    let word = word.expect("acknowledge");
    pool.host.shown(&word).await.expect("new");
    let claims = desk.claims().await;
    assert_eq!(claims.heads.entries, hashes(&[&honest]));
    let statement = desk.signer.sign(&claims).await.expect("sign");
    pool.host.shown(&statement).await.expect("taken");
}

#[tokio::test]
async fn a_signer_acknowledges_only_what_it_goes_on_to_name() {
    let pool = pool(1).await;
    let desk = &pool.desks[0];
    let mut branches = Vec::new();
    for _ in 0..9 {
        branches.push(pool.entry(2, None, id(&key()), Action::Remove).await);
    }
    pool.tell_all(&branches.iter().collect::<Vec<_>>()).await;
    let mut taken = BTreeSet::new();
    for branch in &branches {
        match desk.signer.acknowledge(branch.hash()).await {
            Ok(word) => {
                pool.host.shown(&word).await.expect("new");
                taken.insert(branch.hash());
            }
            Err(refusal) => assert_eq!(refusal, SignerError::TooManyBranches(id(&pool.admins[2]))),
        }
    }
    assert_eq!(taken.len(), 8);
    assert_eq!(desk.claims().await.heads.entries, taken);
    // The removal left out is shown as incomplete, and asking for it goes no further.
    assert_eq!(pool.host.freshness.incomplete_removals().await.len(), 1);
}
#[tokio::test]
async fn a_stop_counts_that_names_an_entry_which_a_settled_removal_voids() {
    let pool = pool(4).await;
    let new = keys(4);
    let entry = pool.entry(2, None, id(&key()), Action::Remove).await;
    let change = pool.change(&pool.host, &new, None).await;
    for desk in &pool.desks {
        desk.told(&[&entry, &change]).await;
    }
    pool.host.told(&[&change]).await;
    let early = pool.desks[0].signer.stop().await.expect("stop");
    let undo = without_the_third(&pool, None).await;
    pool.host.told(&[&undo]).await;
    let mut stops = Vec::new();
    for desk in &pool.desks[1..] {
        desk.told(&[&undo]).await;
        let word = desk.signer.acknowledge(undo.hash()).await;
        let word = word.expect("acknowledge");
        pool.host.shown(&word).await.expect("new");
        stops.push(desk);
    }
    // The host holds the removal before it hears of the entry, which only the stop names.
    assert_eq!(
        pool.host.shown(&early).await,
        Err(SignerRefusal::Missing(hashes(&[&entry])))
    );
    pool.host.told(&[&entry]).await;
    pool.host.shown(&early).await.expect("counted");
    for desk in &stops[..2] {
        let stop = desk.signer.stop().await.expect("stop");
        pool.host.shown(&stop).await.expect("counted");
    }
    assert_eq!(pool.host.freshness.office().await.term, change.hash());
}

#[tokio::test]
async fn hosts_agree_on_the_office_whichever_stop_of_a_dishonest_signer_came_first() {
    let Change {
        pool,
        change,
        removal,
        ..
    } = changing().await;
    let desk = pool.desk(&key()).await;
    desk.told(&[&removal, &change]).await;
    let second = pool.change(&desk, &keys(4), None).await;
    let stop_of = |replacement: RecordHash, entries: BTreeSet<RecordHash>| {
        let claims = StopClaims {
            group: pool.founding.group(),
            term: pool.founding.hash(),
            replacement,
            heads: Heads {
                chain: hashes(&[&change]),
                entries,
            },
        };
        let signer = &pool.signers[0];
        async move { vouched(&[signer], claims).await }
    };
    let one = stop_of(change.hash(), hashes(&[&removal])).await;
    let other = stop_of(second.hash(), hashes(&[&removal])).await;
    let third = stop_of(change.hash(), BTreeSet::new()).await;
    let mut honest = Vec::new();
    for desk in &pool.desks[1..3] {
        honest.push(desk.signer.stop().await.expect("stop"));
    }
    for order in [[&one, &other], [&other, &one]] {
        let host = pool.desk(&key()).await;
        host.told(&[&removal, &change, &second]).await;
        for stop in order {
            assert_eq!(host.shown(stop).await, Ok(Accepted::New));
        }
        // Two prove what the signer is, and a third would add nothing.
        assert!(matches!(
            host.shown(&third).await,
            Err(SignerRefusal::Invalid(_))
        ));
        assert_eq!(host.freshness.office().await.term, pool.founding.hash());
        for stop in &honest {
            host.shown(stop).await.expect("counted");
        }
        assert_eq!(host.freshness.office().await.term, change.hash());
        let host = host.restarted(&pool.founding).await;
        assert_eq!(host.freshness.office().await.term, change.hash());
    }
}

#[tokio::test]
async fn a_stop_of_a_past_term_keeps_no_void_entries_coming() {
    let group = taken_over().await;
    let host = group.desk(&key()).await;
    host.told(&[&group.added, &group.removed]).await;
    let signer = group.desk(&group.others[0]).await;
    signer.told(&[&group.added, &group.removed]).await;
    let word = signer.signer.acknowledge(group.removed.hash()).await;
    host.shown(&word.expect("acknowledge")).await.expect("new");
    let late = StopClaims {
        group: group.founding.group(),
        term: group.founding.hash(),
        replacement: group.removed.hash(),
        heads: Heads {
            chain: hashes(&[&group.removed]),
            entries: BTreeSet::from([RecordHash([4; 32])]),
        },
    };
    let late = vouched(&[&group.founder], late).await;
    assert!(host.shown(&late).await.is_err());
    let void = EntryClaims {
        group: group.founding.group(),
        admin: id(&group.founder),
        number: 0,
        previous: None,
        member: id(&key()),
        action: Action::Remove,
    };
    let void = signed(&[&group.founder], void).await;
    assert!(host.store.accept(&void.encode()).await.is_err());
}
