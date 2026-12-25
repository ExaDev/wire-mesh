//! The rules of `conformance/spec/groups.md`, one test for each promise and one for each way to break it.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use wire_mesh_group::{
    Accepted, Action, Admin, AdminClaims, AdminError, Claims, EntryClaims, GrantHash, Group,
    GroupId, GroupStore, Place, Record, RecordError, RecordHash, Refusal, StoreError, Terms,
    MAX_RECORD_BYTES,
};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::ports::{CoreError, Identity, KeyValueStorage};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};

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

fn terms(admins: &[Key], admin_threshold: usize, member_threshold: usize) -> Terms {
    let mut terms = Terms::new(
        admins.iter().map(|key| key.identity_key().clone()),
        admin_threshold,
        [id(&admins[0])],
    );
    terms.member_threshold = member_threshold;
    terms
}

/// `claims` with the signature of each of `signers`, signed without asking whether they should.
async fn signed(signers: &[&Key], claims: impl Into<Claims>) -> Record {
    let claims = claims.into();
    let mut record: Option<Record> = None;
    for signer in signers {
        let one = Record::sign(&***signer, claims.clone())
            .await
            .expect("sign");
        match &mut record {
            Some(record) => assert!(record.merge(&one)),
            None => record = Some(one),
        }
    }
    record.expect("a signer")
}

async fn founding(admins: &[Key], admin_threshold: usize, member_threshold: usize) -> Record {
    let claims = AdminClaims::founding([7; 16], terms(admins, admin_threshold, member_threshold));
    signed(&admins.iter().collect::<Vec<_>>(), claims).await
}

/// A host that takes what it is offered, with no storage.
async fn host(founding: &Record) -> Group {
    Group::found(&*key(), founding.group(), founding.clone())
        .await
        .expect("found")
}

async fn take(group: &mut Group, record: &Record) -> Result<Accepted, Refusal> {
    // Every record travels as bytes.
    let record = Record::decode(&record.encode()).expect("read back");
    group.accept(&*key(), record).await
}

async fn host_with(founding: &Record, records: &[&Record]) -> Group {
    let mut group = host(founding).await;
    for record in records {
        take(&mut group, record).await.expect("take");
    }
    group
}

/// An admin with a device and storage of their own.
struct Desk {
    storage: Arc<dyn KeyValueStorage>,
    store: Arc<GroupStore>,
    admin: Admin,
}

async fn desk(key: &Key, founding: &Record) -> Desk {
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
    let store = GroupStore::found(
        Arc::clone(&storage),
        Arc::clone(key) as Arc<dyn Identity>,
        founding.group(),
        founding.clone(),
    )
    .await
    .expect("store");
    let store = Arc::new(store);
    Desk {
        storage,
        admin: Admin::new(Arc::clone(key) as Arc<dyn Identity>, Arc::clone(&store)),
        store,
    }
}

impl Desk {
    async fn told(&self, records: &[&Record]) {
        for record in records {
            self.store.accept(&record.encode()).await.expect("accept");
        }
    }
}

/// An entry written by hand, as a thief with the key would.
fn entry(
    group: GroupId,
    admin: &Key,
    after: Option<&Record>,
    member: DeviceId,
    action: Action,
) -> EntryClaims {
    EntryClaims {
        group,
        admin: id(admin),
        number: after.map_or(0, |record| match record.claims() {
            Claims::Entry(entry) => entry.number + 1,
            Claims::Admin(_) => panic!("not an entry"),
        }),
        previous: after.map(Record::hash),
        member,
        action,
    }
}

fn admit(removals: &[&Record]) -> Action {
    Action::Admit {
        removals: removals.iter().map(|record| record.hash()).collect(),
    }
}

/// Every order of `records` in which each comes after the one it follows.
fn orders(records: &[Record]) -> Vec<Vec<&Record>> {
    fn extend<'a>(
        records: &'a [Record],
        order: &mut Vec<&'a Record>,
        found: &mut Vec<Vec<&'a Record>>,
    ) {
        if order.len() == records.len() {
            found.push(order.clone());
            return;
        }
        for record in records {
            let placed = |hash: &RecordHash| order.iter().any(|other| other.hash() == *hash);
            let ready = match record.claims() {
                Claims::Entry(entry) => entry.previous.as_ref().is_none_or(placed),
                Claims::Admin(claims) => match &claims.place {
                    Place::Founding { .. } => true,
                    Place::Following {
                        number, previous, ..
                    } => *number == 1 || placed(previous),
                },
            };
            if ready && !placed(&record.hash()) {
                order.push(record);
                extend(records, order, found);
                order.pop();
            }
        }
    }
    let mut found = Vec::new();
    extend(records, &mut Vec::new(), &mut found);
    found
}

#[tokio::test]
async fn it_takes_k_admins_to_admit() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 2).await;
    let member = id(&key());
    let (first, second) = (
        desk(&admins[0], &founding).await,
        desk(&admins[1], &founding).await,
    );
    let one = first
        .admin
        .admit(member, &BTreeSet::new())
        .await
        .expect("admit");
    let again = first
        .admin
        .admit(member, &BTreeSet::new())
        .await
        .expect("admit");
    let mut group = host_with(&founding, &[&one, &again]).await;
    assert!(!group.is_member(&member), "one admin counts once");
    let two = second
        .admin
        .admit(member, &BTreeSet::new())
        .await
        .expect("admit");
    take(&mut group, &two).await.expect("take");
    assert_eq!(group.members(), BTreeSet::from([member]));
}

#[tokio::test]
async fn one_admin_cannot_change_the_chain_of_a_2_of_3_group() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let mut group = host(&founding).await;
    let next = group.propose(terms(&admins, 2, 3), BTreeMap::new());
    let alone = signed(&[&admins[0]], next.clone()).await;
    let too_few = Err(Refusal::TooFewSignatures {
        valid: 1,
        needed: 2,
    });
    assert_eq!(take(&mut group, &alone).await, too_few);
    // Nor with a stranger's signature, nor with one that another admin did not make.
    let stranger = key();
    let helped = signed(&[&admins[0], &stranger], next.clone()).await;
    assert_eq!(take(&mut group, &helped).await, too_few);
    let forger = InAnothersName {
        claimed: admins[1].clone(),
        signs: key(),
    };
    let forged = Record::sign(&forger, next.clone().into())
        .await
        .expect("sign");
    let mut backed = alone.clone();
    assert!(backed.merge(&forged));
    assert_eq!(backed.signers().count(), 2);
    assert_eq!(take(&mut group, &backed).await, too_few);
    // The forgery got there first, and what the admin signs is gathered without it.
    let genuine = signed(&[&admins[1]], next.clone()).await;
    assert!(backed.merge(&genuine));
    assert_eq!(take(&mut group, &backed).await, too_few);
    assert_eq!(group.head(), founding.hash());
    let both = signed(&[&admins[0], &admins[2]], next).await;
    assert_eq!(take(&mut group, &both).await, Ok(Accepted::New));
    assert_eq!(group.terms().member_threshold, 3);
}

/// Signs with a key of its own and says that another did.
struct InAnothersName {
    claimed: Key,
    signs: Key,
}

#[async_trait::async_trait]
impl Identity for InAnothersName {
    fn device_id(&self) -> &DeviceId {
        self.claimed.device_id()
    }

    fn identity_key(&self) -> &IdentityKey {
        self.claimed.identity_key()
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.signs.sign(message).await
    }

    async fn verify(
        &self,
        key: &IdentityKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CoreError> {
        self.signs.verify(key, message, signature).await
    }

    fn derive_device_id(&self, public_key: &[u8]) -> DeviceId {
        self.signs.derive_device_id(public_key)
    }
}

fn replace(bytes: &mut [u8], from: &[u8], to: &[u8]) {
    let at = bytes
        .windows(from.len())
        .position(|window| window == from)
        .expect("there");
    bytes[at..at + to.len()].copy_from_slice(to);
}

fn tampered(record: &Record, change: impl FnOnce(&mut Vec<u8>)) -> Result<Record, RecordError> {
    let mut bytes = record.encode();
    change(&mut bytes);
    Record::decode(&bytes)
}

#[tokio::test]
async fn two_admins_replace_the_third_whose_key_is_lost() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let member = id(&key());
    let mut desks = Vec::new();
    for admin in &admins {
        desks.push(desk(admin, &founding).await);
    }
    // The key is lost after it admitted somebody, who stays a member.
    let admitted = desks[2]
        .admin
        .admit(member, &BTreeSet::new())
        .await
        .expect("admit");
    let new = key();
    let after = [admins[0].clone(), admins[1].clone(), new.clone()];
    let mut signatures = Vec::new();
    for desk in &desks[..2] {
        desk.told(&[&admitted]).await;
        let group = desk.store.group().await;
        let removed = BTreeMap::from([(id(&admins[2]), group.last_entry(&id(&admins[2])))]);
        let proposal = group.propose(terms(&after, 2, 1), removed);
        signatures.push(desk.admin.sign(&proposal).await.expect("sign"));
    }
    let mut record = signatures[0].clone();
    assert!(record.merge(&signatures[1]));
    let mut group = host_with(&founding, &[&admitted, &record]).await;
    assert!(group.terms().admins.contains_key(&id(&new)));
    assert!(!group.terms().admins.contains_key(&id(&admins[2])));
    assert!(group.is_member(&member));
    // The new admin acts, and the lost key does not when it is found.
    let other = id(&key());
    let by_new = signed(
        &[&new],
        entry(founding.group(), &new, None, other, admit(&[])),
    )
    .await;
    take(&mut group, &by_new).await.expect("take");
    assert!(group.is_member(&other));
    let found = id(&key());
    let by_old = signed(
        &[&admins[2]],
        entry(
            founding.group(),
            &admins[2],
            Some(&admitted),
            found,
            admit(&[]),
        ),
    )
    .await;
    take(&mut group, &by_old).await.expect("take");
    assert!(!group.is_member(&found));
}

#[tokio::test]
async fn two_admins_admitting_at_once_both_count() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let (a, b) = (id(&key()), id(&key()));
    let first = desk(&admins[0], &founding).await;
    let second = desk(&admins[1], &founding).await;
    let one = first.admin.admit(a, &BTreeSet::new()).await.expect("admit");
    let two = second
        .admin
        .admit(b, &BTreeSet::new())
        .await
        .expect("admit");
    for order in [[&one, &two], [&two, &one]] {
        let group = host_with(&founding, &order).await;
        assert_eq!(group.members(), BTreeSet::from([a, b]));
        assert!(group.forks().is_empty());
    }
}

#[tokio::test]
async fn a_removal_beats_an_admission_made_at_the_same_time() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 2).await;
    let member = id(&key());
    let mut desks = Vec::new();
    for admin in &admins {
        desks.push(desk(admin, &founding).await);
    }
    // One admin removes, though it takes two to admit.
    let records = vec![
        desks[0]
            .admin
            .admit(member, &BTreeSet::new())
            .await
            .expect("admit"),
        desks[1]
            .admin
            .admit(member, &BTreeSet::new())
            .await
            .expect("admit"),
        desks[2].admin.remove(member).await.expect("remove"),
    ];
    for order in orders(&records) {
        assert!(!host_with(&founding, &order).await.is_member(&member));
    }
}

#[tokio::test]
async fn a_removed_member_returns_once_k_admins_each_name_every_removal() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 2).await;
    let group = founding.group();
    let member = id(&key());
    let [a, b, c] = [&admins[0], &admins[1], &admins[2]];
    let remove = |admin, after| entry(group, admin, after, member, Action::Remove);
    let by_a = signed(&[a], remove(a, None)).await;
    let by_b = signed(&[b], remove(b, None)).await;
    // Each names one removal, so together they name both and neither counts.
    let a_half = signed(&[a], entry(group, a, Some(&by_a), member, admit(&[&by_a]))).await;
    let b_half = signed(&[b], entry(group, b, Some(&by_b), member, admit(&[&by_b]))).await;
    let mut host = host_with(&founding, &[&by_a, &by_b, &a_half, &b_half]).await;
    assert!(!host.is_member(&member));
    // One admin naming both is one of the two it takes.
    let c_whole = signed(&[c], entry(group, c, None, member, admit(&[&by_a, &by_b]))).await;
    take(&mut host, &c_whole).await.expect("take");
    assert!(!host.is_member(&member));
    // The second names both once they have confirmed both.
    let desk = desk(a, &founding).await;
    desk.told(&[&by_a, &by_b, &a_half, &b_half, &c_whole]).await;
    let a_whole = desk
        .admin
        .admit(member, &BTreeSet::from([by_a.hash(), by_b.hash()]))
        .await
        .expect("admit");
    take(&mut host, &a_whole).await.expect("take");
    assert!(host.is_member(&member));
    // A later removal is not named by any of them.
    let again = signed(&[b], remove(b, Some(&b_half))).await;
    take(&mut host, &again).await.expect("take");
    assert!(!host.is_member(&member));
}

#[tokio::test]
async fn raising_k_lapses_members_too_few_admins_admitted() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let (kept, lapsed) = (id(&key()), id(&key()));
    let desk = desk(&admins[0], &founding).await;
    let records = [
        desk.admin
            .admit(kept, &BTreeSet::new())
            .await
            .expect("admit"),
        desk.admin
            .admit(lapsed, &BTreeSet::new())
            .await
            .expect("admit"),
        signed(
            &[&admins[1]],
            entry(founding.group(), &admins[1], None, kept, admit(&[])),
        )
        .await,
    ];
    let mut group = host_with(&founding, &records.iter().collect::<Vec<_>>()).await;
    let raise = group.propose(terms(&admins, 2, 2), BTreeMap::new());
    // The admins see who would lapse before they sign.
    let effect = group.effect_of(&raise).expect("follows");
    assert_eq!(effect.lapsing, BTreeSet::from([lapsed]));
    assert!(effect.joining.is_empty());
    let raised = signed(&[&admins[0], &admins[1]], raise).await;
    take(&mut group, &raised).await.expect("take");
    assert_eq!(group.members(), BTreeSet::from([kept]));
    // The missing signature brings them back.
    let more = signed(
        &[&admins[2]],
        entry(founding.group(), &admins[2], None, lapsed, admit(&[])),
    )
    .await;
    take(&mut group, &more).await.expect("take");
    assert_eq!(group.members(), BTreeSet::from([kept, lapsed]));
}

/// A log of `thief` whose honest entries admit one member and remove another, and whose stolen ones, from the first entry on, admit a third and remove a fourth. Another admin had admitted the removed two.
struct Theft {
    admins: Vec<Key>,
    founding: Record,
    records: Vec<Record>,
    honest_last: RecordHash,
    honest_member: DeviceId,
    honestly_removed: DeviceId,
    thiefs_friend: DeviceId,
    thiefs_victim: DeviceId,
}

async fn theft() -> Theft {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let group = founding.group();
    let [honest_member, honestly_removed, thiefs_friend, thiefs_victim] =
        std::array::from_fn(|_| id(&key()));
    let (thief, other) = (&admins[0], &admins[1]);
    let first = signed(
        &[thief],
        entry(group, thief, None, honest_member, admit(&[])),
    )
    .await;
    let second = signed(
        &[thief],
        entry(group, thief, Some(&first), honestly_removed, Action::Remove),
    )
    .await;
    let branch = signed(
        &[thief],
        entry(group, thief, Some(&first), thiefs_friend, admit(&[])),
    )
    .await;
    let branch_end = signed(
        &[thief],
        entry(group, thief, Some(&branch), thiefs_victim, Action::Remove),
    )
    .await;
    let vouched = signed(
        &[other],
        entry(group, other, None, honestly_removed, admit(&[])),
    )
    .await;
    let vouched_too = signed(
        &[other],
        entry(group, other, Some(&vouched), thiefs_victim, admit(&[])),
    )
    .await;
    Theft {
        honest_last: second.hash(),
        records: vec![first, second, branch, branch_end, vouched, vouched_too],
        admins,
        founding,
        honest_member,
        honestly_removed,
        thiefs_friend,
        thiefs_victim,
    }
}

impl Theft {
    /// The record by which the other two replace the thief, trusting its log up to `last`.
    async fn undo(&self, group: &Group, last: Option<RecordHash>) -> Record {
        let after = [self.admins[1].clone(), self.admins[2].clone(), key()];
        let proposal = group.propose(
            terms(&after, 2, 1),
            BTreeMap::from([(id(&self.admins[0]), last)]),
        );
        signed(&[&self.admins[1], &self.admins[2]], proposal).await
    }
}

#[tokio::test]
async fn a_forked_log_counts_on_every_branch_whatever_order_it_arrives_in() {
    let theft = theft().await;
    let orders = orders(&theft.records);
    assert!(orders.len() > 2);
    for order in orders {
        let group = host_with(&theft.founding, &order).await;
        assert_eq!(
            group.members(),
            BTreeSet::from([theft.honest_member, theft.thiefs_friend])
        );
        let [fork] = &group.forks()[..] else {
            panic!("one log is forked");
        };
        assert_eq!((fork.admin, fork.number), (id(&theft.admins[0]), 1));
        assert_eq!(fork.entries.len(), 2);
    }
}

#[tokio::test]
async fn removing_an_admin_voids_what_follows_the_entry_named_on_every_branch() {
    let theft = theft().await;
    let undo = {
        let group = host_with(&theft.founding, &theft.records.iter().collect::<Vec<_>>()).await;
        assert_eq!(
            group.last_entry(&id(&theft.admins[0])),
            None,
            "it is forked"
        );
        let undo = theft.undo(&group, Some(theft.honest_last)).await;
        let Claims::Admin(claims) = undo.claims() else {
            panic!("an admin record");
        };
        // The admins see whose removal would be voided, to remove them again first.
        let effect = group.effect_of(claims).expect("follows");
        assert_eq!(effect.joining, BTreeSet::from([theft.thiefs_victim]));
        assert_eq!(effect.lapsing, BTreeSet::from([theft.thiefs_friend]));
        undo
    };
    // The other admin's log comes first, since only the thief's meets the voiding.
    let (of_thief, of_other) = theft.records.split_at(4);
    let mut records = of_thief.to_vec();
    records.push(undo);
    let orders = orders(&records);
    assert_eq!(
        orders.len(),
        15,
        "3 orders of the log, each with the voiding at 5 places"
    );
    for order in orders {
        let order: Vec<&Record> = of_other.iter().chain(order).collect();
        let group = host_with(&theft.founding, &order).await;
        assert_eq!(
            group.members(),
            BTreeSet::from([theft.honest_member, theft.thiefs_victim])
        );
        assert!(group.missing().is_empty());
    }
}

#[tokio::test]
async fn naming_no_entry_voids_a_whole_log() {
    let theft = theft().await;
    let mut group = host_with(&theft.founding, &theft.records.iter().collect::<Vec<_>>()).await;
    let undo = theft.undo(&group, None).await;
    take(&mut group, &undo).await.expect("take");
    assert_eq!(
        group.members(),
        BTreeSet::from([theft.honestly_removed, theft.thiefs_victim])
    );
}

#[tokio::test]
async fn without_the_entry_named_a_log_keeps_people_out_and_lets_nobody_in() {
    let theft = theft().await;
    let [first, second, branch, branch_end, vouched, vouched_too] = &theft.records[..] else {
        panic!("six records");
    };
    let undo = {
        let group = host(&theft.founding).await;
        theft.undo(&group, Some(theft.honest_last)).await
    };
    let mut group = host_with(
        &theft.founding,
        &[first, branch, branch_end, vouched, vouched_too, &undo],
    )
    .await;
    assert_eq!(group.missing(), BTreeSet::from([theft.honest_last]));
    // `honestly_removed` is a member until the removal arrives, as before any removal arrives. The friend is not, nor the victim.
    assert_eq!(group.members(), BTreeSet::from([theft.honestly_removed]));
    take(&mut group, second).await.expect("take");
    assert!(group.missing().is_empty());
    assert_eq!(
        group.members(),
        BTreeSet::from([theft.honest_member, theft.thiefs_victim])
    );
}

#[tokio::test]
async fn a_removed_admins_key_is_never_an_admin_again() {
    let admins = keys(4);
    let founding = founding(&admins[..3], 2, 1).await;
    let mut group = host(&founding).await;
    let out = [admins[0].clone(), admins[1].clone(), admins[3].clone()];
    let removal = group.propose(terms(&out, 2, 1), BTreeMap::from([(id(&admins[2]), None)]));
    let removal = signed(&[&admins[0], &admins[1]], removal).await;
    take(&mut group, &removal).await.expect("take");
    let back = group.propose(terms(&admins, 3, 1), BTreeMap::new());
    let back = signed(&[&admins[0], &admins[1]], back).await;
    assert!(matches!(
        take(&mut group, &back).await,
        Err(Refusal::Invalid(_))
    ));
}

/// Two records that follow the founding one, each signed by the proposer and by one honest admin who saw only that one.
async fn two_proposals(group: &Group, admins: &[Key]) -> [Record; 2] {
    let one = group.propose(terms(admins, 2, 2), BTreeMap::new());
    let other = group.propose(terms(admins, 2, 3), BTreeMap::new());
    [
        signed(&[&admins[0], &admins[1]], one).await,
        signed(&[&admins[0], &admins[2]], other).await,
    ]
}

#[tokio::test]
async fn a_proposer_who_sends_two_admins_different_records_is_named() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    // The honest two each sign what they were sent, as their own memory allows.
    let group = host(&founding).await;
    let one = group.propose(terms(&admins, 2, 2), BTreeMap::new());
    let other = group.propose(terms(&admins, 2, 3), BTreeMap::new());
    let mut rivals = Vec::new();
    for (honest, proposal) in [(&admins[1], one), (&admins[2], other)] {
        let desk = desk(honest, &founding).await;
        let mut record = desk.admin.sign(&proposal).await.expect("sign");
        assert!(record.merge(&signed(&[&admins[0]], proposal).await));
        rivals.push(record);
    }
    for order in [[&rivals[0], &rivals[1]], [&rivals[1], &rivals[0]]] {
        let group = host_with(&founding, &order).await;
        let conflict = group.conflict().expect("found");
        assert_eq!(conflict.number, 1);
        assert_eq!(
            conflict.records,
            rivals.iter().map(Record::hash).collect::<BTreeSet<_>>()
        );
        assert_eq!(conflict.double_signers, BTreeSet::from([id(&admins[0])]));
        // The last record with no rival still holds.
        assert_eq!(group.head(), founding.hash());
        assert_eq!(group.terms().member_threshold, 1);
    }
}

#[tokio::test]
async fn a_proposal_too_few_signed_is_no_rival() {
    let admins = keys(4);
    let founding = founding(&admins, 3, 1).await;
    let mut group = host(&founding).await;
    for (honest, member_threshold) in [(&admins[1], 2), (&admins[2], 3)] {
        let proposal = group.propose(terms(&admins, 3, member_threshold), BTreeMap::new());
        let record = signed(&[&admins[0], honest], proposal).await;
        assert_eq!(
            take(&mut group, &record).await,
            Err(Refusal::TooFewSignatures {
                valid: 2,
                needed: 3
            })
        );
    }
    assert_eq!(group.conflict(), None);
}

#[tokio::test]
async fn a_conflict_lets_nobody_new_in_and_still_removes_even_after_a_restart() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let group_id = founding.group();
    let desk = desk(&admins[1], &founding).await;
    let (stays, goes, late) = (id(&key()), id(&key()), id(&key()));
    for member in [stays, goes] {
        desk.admin
            .admit(member, &BTreeSet::new())
            .await
            .expect("admit");
    }
    let [one, other] = two_proposals(&desk.store.group().await, &admins).await;
    // By the first record both would lapse. Its rival takes that back, and they were not members when the rival arrived.
    let mut lapsed = desk.store.group().await;
    take(&mut lapsed, &one).await.expect("take");
    assert!(lapsed.members().is_empty());
    take(&mut lapsed, &other).await.expect("take");
    assert!(lapsed.members().is_empty());

    let harmless = {
        let mut grants = terms(&admins, 2, 1);
        grants.grants.insert(GrantHash([1; 32]));
        desk.store.group().await.propose(grants, BTreeMap::new())
    };
    let harmless = signed(&[&admins[0], &admins[1]], harmless).await;
    desk.told(&[&harmless, &other]).await;
    assert_eq!(
        desk.admin.admit(late, &BTreeSet::new()).await,
        Err(AdminError::InConflict)
    );
    let admission = signed(
        &[&admins[2]],
        entry(group_id, &admins[2], None, late, admit(&[])),
    )
    .await;
    desk.told(&[&admission]).await;
    let removal = desk.admin.remove(goes).await.expect("remove");
    // Admitted again, `goes` would be somebody new.
    let back = signed(
        &[&admins[2]],
        entry(
            group_id,
            &admins[2],
            Some(&admission),
            goes,
            admit(&[&removal]),
        ),
    )
    .await;
    desk.told(&[&back]).await;
    assert_eq!(desk.store.group().await.members(), BTreeSet::from([stays]));
    let reopened = GroupStore::open(
        Arc::clone(&desk.storage),
        key() as Arc<dyn Identity>,
        group_id,
    )
    .await
    .expect("open")
    .expect("kept");
    let reopened = reopened.group().await;
    assert_eq!(reopened.members(), BTreeSet::from([stays]));
    assert!(reopened.conflict().is_some());
}

#[tokio::test]
async fn a_late_signature_can_name_another_double_signer() {
    let admins = keys(5);
    let founding = founding(&admins, 3, 1).await;
    let mut group = host(&founding).await;
    let one = group.propose(terms(&admins, 3, 2), BTreeMap::new());
    let other = group.propose(terms(&admins, 3, 3), BTreeMap::new());
    let [a, b, c, d, e] = std::array::from_fn(|i| &admins[i]);
    let first = signed(&[a, b, c], one.clone()).await;
    let second = signed(&[c, d, e], other).await;
    take(&mut group, &first).await.expect("take");
    take(&mut group, &second).await.expect("take");
    let named = |group: &Group| group.conflict().expect("found").double_signers;
    assert_eq!(named(&group), BTreeSet::from([id(c)]));
    let more = signed(&[d], one).await;
    assert_eq!(take(&mut group, &more).await, Ok(Accepted::MoreSignatures));
    assert_eq!(take(&mut group, &more).await, Ok(Accepted::Known));
    assert_eq!(named(&group), BTreeSet::from([id(c), id(d)]));
}

#[tokio::test]
async fn an_honest_admin_signs_one_record_for_each_number_even_after_a_restart() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let desk = desk(&admins[0], &founding).await;
    let group = desk.store.group().await;
    let one = group.propose(terms(&admins, 2, 2), BTreeMap::new());
    let other = group.propose(terms(&admins, 2, 3), BTreeMap::new());
    let signed_one = desk.admin.sign(&one).await.expect("sign");
    assert_eq!(desk.admin.sign(&one).await.as_ref(), Ok(&signed_one));
    let settled = Err(AdminError::AlreadySigned(signed_one.hash()));
    assert_eq!(desk.admin.sign(&other).await, settled);
    let store = GroupStore::open(
        Arc::clone(&desk.storage),
        Arc::clone(&admins[0]) as Arc<dyn Identity>,
        founding.group(),
    )
    .await
    .expect("open")
    .expect("kept");
    let restarted = Admin::new(Arc::clone(&admins[0]) as Arc<dyn Identity>, Arc::new(store));
    assert_eq!(restarted.sign(&other).await, settled);
}

#[tokio::test]
async fn an_admin_signs_only_what_they_can_answer_for() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let desk = desk(&admins[0], &founding).await;
    let group = desk.store.group().await;
    let after = [admins[0].clone(), admins[1].clone(), key()];
    let unknown = RecordHash([9; 32]);
    let removal = |last| {
        group.propose(
            terms(&after, 2, 1),
            BTreeMap::from([(id(&admins[2]), last)]),
        )
    };
    assert_eq!(
        desk.admin.sign(&removal(Some(unknown))).await,
        Err(AdminError::UnknownEntry(unknown))
    );
    // Terms no group may have are refused before they are remembered, so the number is still free.
    let mut split = terms(&admins, 2, 1);
    split.admin_threshold = 1;
    assert!(matches!(
        desk.admin
            .sign(&group.propose(split, BTreeMap::new()))
            .await,
        Err(AdminError::Store(StoreError::Record(_)))
    ));
    desk.admin.sign(&removal(None)).await.expect("sign");
    let stranger = Admin::new(key() as Arc<dyn Identity>, Arc::clone(&desk.store));
    assert_eq!(
        stranger.sign(&removal(None)).await,
        Err(AdminError::NotAnAdmin)
    );
    assert_eq!(
        stranger.admit(id(&key()), &BTreeSet::new()).await,
        Err(AdminError::NotAnAdmin)
    );
}

#[tokio::test]
async fn an_admin_writes_nothing_after_their_own_log_forked() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let desk = desk(&admins[0], &founding).await;
    desk.admin
        .admit(id(&key()), &BTreeSet::new())
        .await
        .expect("admit");
    let elsewhere = signed(
        &[&admins[0]],
        entry(
            founding.group(),
            &admins[0],
            None,
            id(&key()),
            Action::Remove,
        ),
    )
    .await;
    desk.told(&[&elsewhere]).await;
    assert_eq!(
        desk.admin.admit(id(&key()), &BTreeSet::new()).await,
        Err(AdminError::OwnLogForked)
    );
}

#[tokio::test]
async fn thresholds_must_make_two_quorums_share_an_admin_and_survive_a_loss() {
    for (admins, admin_threshold, member_threshold, allowed) in [
        (1, 1, 1, true),
        (2, 2, 1, true),
        (2, 1, 1, false),
        (3, 2, 3, true),
        (3, 1, 1, false),
        (3, 3, 1, false),
        (3, 2, 0, false),
        (3, 2, 4, false),
        (4, 2, 1, false),
        (4, 3, 1, true),
        (5, 3, 1, true),
        (5, 4, 1, true),
    ] {
        let record = founding(&keys(admins), admin_threshold, member_threshold).await;
        assert_eq!(
            Record::decode(&record.encode()).is_ok(),
            allowed,
            "{admin_threshold} and {member_threshold} of {admins}"
        );
    }
    for (signers, allowed) in [(0, false), (1, true), (2, false), (3, false), (4, true)] {
        let admins = keys(4);
        let mut terms = terms(&admins, 3, 1);
        terms.freshness_signers = admins[..signers].iter().map(id).collect();
        let record = signed(&[&admins[0]], AdminClaims::founding([0; 16], terms)).await;
        assert_eq!(
            Record::decode(&record.encode()).is_ok(),
            allowed,
            "{signers} freshness signers"
        );
    }
}

#[tokio::test]
async fn a_record_that_does_not_prove_itself_is_refused() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let group_id = founding.group();
    let member = id(&key());
    let mut group = host(&founding).await;

    // Signed by somebody who is no admin, and by a stranger in an admin's name.
    let stranger = key();
    let by_stranger = signed(
        &[&stranger],
        entry(group_id, &stranger, None, member, admit(&[])),
    )
    .await;
    assert_eq!(
        take(&mut group, &by_stranger).await,
        Err(Refusal::NotAnAdmin(id(&stranger)))
    );
    let in_anothers_name = signed(
        &[&stranger],
        entry(group_id, &admins[0], None, member, admit(&[])),
    )
    .await;
    assert_eq!(
        take(&mut group, &in_anothers_name).await,
        Err(Refusal::BadSignature)
    );

    // Replayed into another group of the same admins.
    let again = AdminClaims::founding([8; 16], terms(&admins, 2, 1));
    let again = signed(&[&admins[0], &admins[1]], again).await;
    assert_ne!(again.group(), group_id);
    let mut other = host(&again).await;
    let genuine = signed(
        &[&admins[0]],
        entry(group_id, &admins[0], None, member, admit(&[])),
    )
    .await;
    assert_eq!(take(&mut other, &genuine).await, Err(Refusal::OtherGroup));
    let next = signed(
        &[&admins[0], &admins[1]],
        group.propose(terms(&admins, 2, 2), BTreeMap::new()),
    )
    .await;
    assert_eq!(take(&mut other, &next).await, Err(Refusal::OtherGroup));
    assert_eq!(
        Group::found(&*key(), group_id, again).await.err(),
        Some(Refusal::OtherGroup)
    );

    // Out of place: a gap, another admin's entry before it, a number that skips.
    let later = signed(
        &[&admins[0]],
        entry(group_id, &admins[0], Some(&genuine), member, Action::Remove),
    )
    .await;
    assert_eq!(
        take(&mut group, &later).await,
        Err(Refusal::Missing(genuine.hash()))
    );
    take(&mut group, &genuine).await.expect("take");
    let grafted = signed(
        &[&admins[1]],
        entry(group_id, &admins[1], Some(&genuine), member, Action::Remove),
    )
    .await;
    assert!(matches!(
        take(&mut group, &grafted).await,
        Err(Refusal::Invalid(_))
    ));
    let mut skips = entry(group_id, &admins[0], Some(&genuine), member, Action::Remove);
    skips.number += 1;
    assert!(matches!(
        take(&mut group, &signed(&[&admins[0]], skips).await).await,
        Err(Refusal::Invalid(_))
    ));

    // A record that hides whom it removes, or removes who stays.
    let fewer = [admins[0].clone(), admins[1].clone(), key()];
    let hidden = group.propose(terms(&fewer, 2, 1), BTreeMap::new());
    let stays = group.propose(
        terms(&admins, 2, 1),
        BTreeMap::from([(id(&admins[2]), None)]),
    );
    for claims in [hidden, stays] {
        assert!(matches!(
            take(&mut group, &signed(&[&admins[0], &admins[1]], claims).await).await,
            Err(Refusal::Invalid(_))
        ));
    }
    // Somebody who is no admin may pass on what admins signed, and does so twice without effect.
    assert_eq!(take(&mut group, &genuine).await, Ok(Accepted::Known));
    assert_eq!(group.members(), BTreeSet::from([member]));
}

#[tokio::test]
async fn a_record_is_read_only_in_its_one_form() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let entry = signed(
        &[&admins[0]],
        entry(
            founding.group(),
            &admins[0],
            None,
            id(&key()),
            admit(&[&founding]),
        ),
    )
    .await;
    for record in [&founding, &entry] {
        let bytes = record.encode();
        assert_eq!(Record::decode(&bytes).as_ref(), Ok(record));
        for end in 0..bytes.len() {
            assert!(Record::decode(&bytes[..end]).is_err());
        }
        assert!(Record::decode(&[&bytes[..], &[0]].concat()).is_err());
    }
    assert_eq!(
        Record::decode(&vec![0; MAX_RECORD_BYTES + 1]),
        Err(RecordError::TooLong)
    );
    // An unknown type of record is not one.
    assert!(tampered(&entry, |bytes| {
        replace(bytes, b"group-member-entry", b"group-member-other");
    })
    .is_err());
    assert!(tampered(&entry, |bytes| replace(bytes, b"admit", b"admix")).is_err());
}

#[tokio::test]
async fn a_group_is_the_same_after_a_restart_and_a_damaged_one_is_not_opened() {
    let theft = theft().await;
    let desk = desk(&theft.admins[1], &theft.founding).await;
    desk.told(&theft.records.iter().collect::<Vec<_>>()).await;
    let undo = theft
        .undo(&desk.store.group().await, Some(theft.honest_last))
        .await;
    desk.told(&[&undo]).await;
    let open = || {
        GroupStore::open(
            Arc::clone(&desk.storage),
            key() as Arc<dyn Identity>,
            theft.founding.group(),
        )
    };
    let before = desk.store.group().await;
    let after = open().await.expect("open").expect("kept").group().await;
    assert_eq!(after.members(), before.members());
    assert_eq!(after.records(), before.records());
    // What one host holds is enough for another, in the order it gives.
    let mut copy = host(&theft.founding).await;
    for record in before.records() {
        take(&mut copy, record).await.expect("take");
    }
    assert_eq!(copy.members(), before.members());

    let key = format!(
        "groups/{}/record/{}",
        theft.founding.group(),
        theft.records[0].hash()
    );
    desk.storage.delete(&key).await.expect("delete");
    assert!(matches!(open().await, Err(StoreError::Corrupt(_))));
}

/// Storage that fails once it has written as often as it may, as a machine that loses power does.
struct Failing {
    inner: MemoryStorage,
    writes_left: Mutex<usize>,
}

#[async_trait::async_trait]
impl KeyValueStorage for Failing {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, CoreError> {
        self.inner.get(key).await
    }

    async fn set(&self, key: &str, value: Vec<u8>) -> Result<(), CoreError> {
        {
            let mut left = self.writes_left.lock().expect("no test panicked with it");
            *left = left
                .checked_sub(1)
                .ok_or_else(|| CoreError::Storage("no power".to_owned()))?;
        }
        self.inner.set(key, value).await
    }

    async fn delete(&self, key: &str) -> Result<(), CoreError> {
        self.inner.delete(key).await
    }

    async fn keys(&self, prefix: &str) -> Result<Vec<String>, CoreError> {
        self.inner.keys(prefix).await
    }
}

#[tokio::test]
async fn a_host_that_catches_up_never_shows_a_member_whose_removal_was_made_again() {
    let theft = theft().await;
    let old: Vec<&Record> = theft.records.iter().collect();
    // Before they void the thief's log, the others make its removal of `thiefs_victim` their own.
    let again = signed(
        &[&theft.admins[2]],
        entry(
            theft.founding.group(),
            &theft.admins[2],
            None,
            theft.thiefs_victim,
            Action::Remove,
        ),
    )
    .await;
    let undo = {
        let group = host_with(&theft.founding, &old).await;
        theft.undo(&group, Some(theft.honest_last)).await
    };
    let ahead = host_with(&theft.founding, &[&old[..], &[&again, &undo]].concat()).await;
    assert_eq!(ahead.members(), BTreeSet::from([theft.honest_member]));
    let news: Vec<Vec<u8>> = ahead
        .records()
        .iter()
        .map(|record| record.encode())
        .collect();

    // Nor does one that is sent them in several messages, wherever these end.
    let mut in_parts = host_with(&theft.founding, &old).await;
    for record in ahead.records() {
        take(&mut in_parts, record).await.expect("take");
        assert!(!in_parts.is_member(&theft.thiefs_victim));
    }
    assert_eq!(in_parts.members(), ahead.members());

    // In another order the voiding can come before the removal, and the victim is a member in between.
    let mut one_at_a_time = host_with(&theft.founding, &old).await;
    take(&mut one_at_a_time, &undo).await.expect("take");
    assert!(one_at_a_time.is_member(&theft.thiefs_victim));

    // Two more members, taken after the storage failed.
    let (x, y) = (id(&key()), id(&key()));
    let other = &theft.admins[1];
    let admit_x = entry(
        theft.founding.group(),
        other,
        old.last().copied(),
        x,
        admit(&[]),
    );
    let admit_x = signed(&[other], admit_x).await;
    let admit_y = entry(theft.founding.group(), other, Some(&admit_x), y, admit(&[]));
    let later = [admit_x.encode(), signed(&[other], admit_y).await.encode()];

    // However many writes succeed before the storage fails, it is the old group or the new one.
    let (mut stayed, mut moved) = (0, 0);
    for writes in 0..5 {
        let storage = Arc::new(Failing {
            inner: MemoryStorage::new(),
            writes_left: Mutex::new(usize::MAX),
        });
        let as_storage = || Arc::clone(&storage) as Arc<dyn KeyValueStorage>;
        let group = theft.founding.group();
        let store = GroupStore::found(as_storage(), key(), group, theft.founding.clone())
            .await
            .expect("store");
        for record in &old {
            store.accept(&record.encode()).await.expect("accept");
        }
        *storage.writes_left.lock().expect("free") = writes;
        let taken = store.accept_all(&news).await;
        // The step itself and the two records that are new.
        assert_eq!(taken.is_ok(), writes >= 3);
        assert!(!store.group().await.is_member(&theft.thiefs_victim));
        *storage.writes_left.lock().expect("free") = usize::MAX;
        let mut new = [x, y];
        new.sort();
        for joined in [&[][..], &new] {
            if !joined.is_empty() {
                store.accept_all(&later).await.expect("stored");
            }
            let reopened = GroupStore::open(as_storage(), key(), group)
                .await
                .expect("open")
                .expect("kept")
                .group()
                .await;
            assert!(!reopened.is_member(&theft.thiefs_victim));
            assert!(joined.iter().all(|member| reopened.is_member(member)));
            assert_eq!(
                reopened.record(&undo.hash()).is_some(),
                reopened.record(&again.hash()).is_some()
            );
            if reopened.record(&undo.hash()).is_some() {
                moved += 1;
            } else {
                stayed += 1;
            }
        }
    }
    assert_eq!((stayed, moved), (2, 8));
}

#[tokio::test]
async fn a_refused_record_does_not_stop_the_others_taken_with_it() {
    let admins = keys(3);
    let founding = founding(&admins, 2, 1).await;
    let desk = desk(&admins[0], &founding).await;
    let member = id(&key());
    let genuine = signed(
        &[&admins[1]],
        entry(founding.group(), &admins[1], None, member, admit(&[])),
    )
    .await;
    let alone = desk
        .store
        .group()
        .await
        .propose(terms(&admins, 2, 3), BTreeMap::new());
    let alone = signed(&[&admins[1]], alone).await;
    let outcomes = desk
        .store
        .accept_all(&[vec![0], alone.encode(), genuine.encode(), genuine.encode()])
        .await
        .expect("stored");
    assert!(matches!(
        &outcomes[..],
        [
            Err(StoreError::Record(_)),
            Err(StoreError::Refused(Refusal::TooFewSignatures { .. })),
            Ok(Accepted::New),
            Ok(Accepted::Known),
        ]
    ));
    assert!(desk.store.group().await.is_member(&member));
}
