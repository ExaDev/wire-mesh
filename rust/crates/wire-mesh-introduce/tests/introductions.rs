//! The rules of `conformance/spec/introductions.md`, one test for each.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wire_mesh_group::{
    Action, AdminClaims, Claims, EntryClaims, Freshness, GroupStore, Record, Signer, Terms,
};
use wire_mesh_introduce::{
    mint_introduction, GroupIntroducer, Introducer, Marked, Passed, Peer, Records, Refusal, Rules,
    MAX_DEVICES_PER_MEMBER, MAX_HELD, MAX_VOUCHES_PER_VOUCHER,
};
use wire_mesh_invite::issue_device_certificate;
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::mint::mint_revocation_entry;
use wire_mesh_kernel::domain::peer_advert::sign_peer_advert;
use wire_mesh_kernel::domain::RevocationView;
use wire_mesh_kernel::ports::{Clock, CoreError, Identity};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};
use wire_mesh_kernel::wire::transport::PeerAdvert;
use wire_mesh_kernel::wire::value::CanonicalMap;

const HOUR: Duration = Duration::from_secs(60 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum May {
    Models,
    Storage,
    Jobs,
}

fn set(rights: &[May]) -> BTreeSet<May> {
    rights.iter().copied().collect()
}

/// A member with one device of its own.
struct Person {
    member: NodeIdentity,
    device: NodeIdentity,
}

impl Person {
    fn new() -> Self {
        Person {
            member: NodeIdentity::generate_ed25519(),
            device: NodeIdentity::generate_ed25519(),
        }
    }

    fn id(&self) -> DeviceId {
        *self.member.device_id()
    }

    async fn advert(&self) -> PeerAdvert {
        let mut advert = PeerAdvert {
            device: *self.device.device_id(),
            addresses: vec!["203.0.113.5:4433".to_owned()],
            snapshot_seconds: 1_800_000_000,
            identity_key: self.device.identity_key().clone(),
            signature: Vec::new(),
            extra: CanonicalMap::new(),
        };
        sign_peer_advert(&self.device, &mut advert)
            .await
            .expect("sign");
        advert
    }

    /// This person's records of itself, passed on with no vouch.
    async fn passed(&self) -> Passed {
        self.passed_for(HOUR).await
    }

    /// The same, with a certificate that lasts `lifetime`.
    async fn passed_for(&self, lifetime: Duration) -> Passed {
        Passed {
            vouch: None,
            certificate: issue_device_certificate(
                &self.member,
                &SystemClock,
                *self.device.device_id(),
                lifetime,
            )
            .await
            .expect("certificate"),
            advert: self.advert().await,
        }
    }

    /// This person's records of itself, with `voucher`'s introduction.
    async fn passed_by(&self, voucher: &Person) -> Passed {
        self.passed_with(voucher, b"one", HOUR).await
    }

    async fn passed_with(&self, voucher: &Person, token_id: &[u8], lasting: Duration) -> Passed {
        let expires = SystemClock.now_unix_ms() + u64::try_from(lasting.as_millis()).expect("fits");
        let vouch = mint_introduction(
            &voucher.member,
            &SystemClock,
            token_id.to_vec(),
            self.id(),
            expires,
        )
        .await
        .expect("vouch");
        Passed {
            vouch: Some(vouch),
            ..self.passed().await
        }
    }
}

struct Host {
    rules: Rules<May>,
    records: Records,
    revocations: RevocationView,
}

impl Host {
    fn new() -> Self {
        Host {
            rules: Rules::default(),
            records: Records::default(),
            revocations: RevocationView::new(),
        }
    }

    /// A host that holds `rights` for `peer` and marks it as an introducer of peers who get `introduced`.
    fn trusting(peer: &Person, rights: &[May], introduced: &[May]) -> Self {
        let mut host = Host::new();
        host.rules.direct.insert(peer.id(), set(rights));
        host.rules
            .introducers
            .insert(peer.id(), Marked::new(set(introduced)));
        host
    }

    fn deepen(&mut self, introducer: &Person, depth: u8) {
        self.rules
            .introducers
            .get_mut(&introducer.id())
            .expect("marked")
            .depth = NonZeroU8::new(depth).expect("not zero");
    }

    /// Takes what is passed on, as bytes.
    async fn take(&mut self, passed: &Passed) -> Result<DeviceId, Refusal> {
        self.take_at(&SystemClock, passed).await
    }

    async fn take_at(&mut self, clock: &dyn Clock, passed: &Passed) -> Result<DeviceId, Refusal> {
        let verifier = NodeIdentity::generate_ed25519();
        self.take_with(&verifier, clock, &[], passed).await
    }

    async fn take_with(
        &mut self,
        verifier: &dyn Identity,
        clock: &dyn Clock,
        groups: &[&Freshness],
        passed: &Passed,
    ) -> Result<DeviceId, Refusal> {
        let passed = Passed::decode(&passed.encode()).expect("read back");
        self.records
            .take(
                verifier,
                clock,
                &self.revocations,
                &self.rules,
                groups,
                passed,
            )
            .await
    }

    async fn peers_at(
        &self,
        clock: &dyn Clock,
        groups: &[&Freshness],
    ) -> BTreeMap<DeviceId, Peer<May>> {
        self.records
            .peers(
                &NodeIdentity::generate_ed25519(),
                clock,
                &self.revocations,
                &self.rules,
                groups,
            )
            .await
    }

    async fn peers(&self) -> BTreeMap<DeviceId, Peer<May>> {
        self.peers_at(&SystemClock, &[]).await
    }

    async fn rights(&self, person: &Person) -> Option<BTreeSet<May>> {
        self.peers()
            .await
            .remove(&person.id())
            .map(|peer| peer.rights)
    }
}

#[tokio::test]
async fn a_peer_a_marked_introducer_vouches_for_is_known_from_records_it_signed_itself() {
    let (a, b) = (Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models], &[May::Models]);
    assert_eq!(host.take(&b.passed_by(&a).await).await, Ok(b.id()));
    let peer = host.peers().await.remove(&b.id()).expect("known");
    assert_eq!(
        peer.introduced_by,
        BTreeSet::from([Introducer::Peer(a.id())])
    );
    assert_eq!(peer.adverts, vec![b.advert().await]);
}

#[tokio::test]
async fn what_the_introduced_peer_did_not_sign_is_refused_whoever_passes_it_on() {
    let (a, b, c) = (Person::new(), Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models], &[May::Models]);

    // An address the introducer changed.
    let mut altered = b.passed_by(&a).await;
    altered.advert.addresses = vec!["198.51.100.1:1".to_owned()];
    assert_eq!(host.take(&altered).await, Err(Refusal::Advert));

    // A time no peer can hold exactly.
    let mut far = b.passed_by(&a).await;
    far.advert.snapshot_seconds = i64::MAX;
    sign_peer_advert(&b.device, &mut far.advert)
        .await
        .expect("sign");
    assert_eq!(host.take(&far).await, Err(Refusal::Advert));

    // A certificate that is not for the advert's device.
    let mut swapped = b.passed_by(&a).await;
    swapped.certificate = c.passed().await.certificate;
    assert!(matches!(
        host.take(&swapped).await,
        Err(Refusal::Certificate(_))
    ));

    // A vouch for another member than the certificate's.
    let mut other = b.passed_by(&a).await;
    other.vouch = c.passed_by(&a).await.vouch;
    assert_eq!(host.take(&other).await, Err(Refusal::VouchForAnother));

    assert!(!host.peers().await.contains_key(&b.id()));
}

#[tokio::test]
async fn being_introduced_grants_nothing_by_default() {
    let (a, b) = (Person::new(), Person::new());
    let mut unmarked = Host::new();
    unmarked.rules.direct.insert(a.id(), set(&[May::Models]));
    unmarked.take(&b.passed_by(&a).await).await.expect("take");
    assert_eq!(unmarked.rights(&b).await, None);

    let mut marked_for_nothing = Host::trusting(&a, &[May::Models], &[]);
    marked_for_nothing
        .take(&b.passed_by(&a).await)
        .await
        .expect("take");
    assert_eq!(marked_for_nothing.rights(&b).await, Some(set(&[])));
}

#[tokio::test]
async fn an_introduced_peer_gets_only_what_the_host_set_for_that_introducer() {
    let (a, b) = (Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models, May::Storage, May::Jobs], &[May::Storage]);
    host.take(&b.passed_by(&a).await).await.expect("take");
    assert_eq!(host.rights(&b).await, Some(set(&[May::Storage])));
}

#[tokio::test]
async fn an_introduced_peer_never_holds_more_than_its_introducer_holds_now() {
    let (a, b) = (Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models, May::Storage], &[May::Models, May::Jobs]);
    host.take(&b.passed_by(&a).await).await.expect("take");
    assert_eq!(host.rights(&b).await, Some(set(&[May::Models])));

    host.rules.direct.insert(a.id(), set(&[]));
    assert_eq!(host.rights(&b).await, Some(set(&[])));
    host.rules.direct.remove(&a.id());
    assert_eq!(host.rights(&b).await, Some(set(&[])));
}

#[tokio::test]
async fn introductions_go_one_hop_unless_the_depth_is_raised() {
    let (a, b, c) = (Person::new(), Person::new(), Person::new());
    let both = [May::Models, May::Storage];
    let mut host = Host::trusting(&a, &both, &both);
    host.take(&b.passed_by(&a).await).await.expect("take");
    host.take(&c.passed_by(&b).await).await.expect("take");
    assert_eq!(host.rights(&c).await, None);

    host.deepen(&a, 2);
    assert_eq!(host.rights(&c).await, Some(set(&both)));
    let d = Person::new();
    host.take(&d.passed_by(&c).await).await.expect("take");
    assert_eq!(host.rights(&d).await, None);

    // Nor more than the peer in between holds.
    host.rules.direct.insert(b.id(), set(&[May::Storage]));
    assert_eq!(host.rights(&c).await, Some(set(&[May::Storage])));
}

#[tokio::test]
async fn a_withdrawn_introduction_lapses() {
    let (a, b) = (Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models], &[May::Models]);
    let brief = Duration::from_secs(5 * 60);
    host.take(&b.passed_with(&a, b"one", brief).await)
        .await
        .expect("take");

    // It runs out, though the peer's own certificate still holds.
    struct Later;
    impl Clock for Later {
        fn now_unix_ms(&self) -> u64 {
            SystemClock.now_unix_ms() + 10 * 60 * 1000
        }
    }
    assert!(!host.peers_at(&Later, &[]).await.contains_key(&b.id()));
    assert!(host.rights(&b).await.is_some());

    // The introducer revokes it.
    let entry = mint_revocation_entry(&a.member, b"one".to_vec(), SystemClock.now_unix_ms())
        .await
        .expect("revocation");
    host.revocations
        .verify_and_insert(&entry, &a.member)
        .await
        .expect("admitted");
    assert_eq!(host.rights(&b).await, None);

    // It can introduce the same peer again.
    host.take(&b.passed_with(&a, b"two", HOUR).await)
        .await
        .expect("take");
    assert_eq!(host.rights(&b).await, Some(set(&[May::Models])));

    // The host unmarks the introducer.
    host.rules.introducers.clear();
    assert_eq!(host.rights(&b).await, None);
}

#[tokio::test]
async fn a_peer_the_host_has_since_trusted_directly_stays_when_the_introduction_goes() {
    let (a, b) = (Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models], &[May::Models]);
    host.take(&b.passed_by(&a).await).await.expect("take");
    host.rules.direct.insert(b.id(), set(&[May::Jobs]));
    // What the host set by name is what holds, introduction or not.
    assert_eq!(host.rights(&b).await, Some(set(&[May::Jobs])));
    host.rules.introducers.clear();
    let peer = host.peers().await.remove(&b.id()).expect("stays");
    assert_eq!(peer.rights, set(&[May::Jobs]));
    assert!(peer.introduced_by.is_empty());
}

#[tokio::test]
async fn a_local_block_always_wins_and_the_peer_is_not_added_again() {
    let (a, b, c) = (Person::new(), Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models], &[May::Models]);
    host.deepen(&a, 2);
    host.take(&b.passed_by(&a).await).await.expect("take");
    host.take(&c.passed_by(&b).await).await.expect("take");

    host.rules.blocked.insert(b.id());
    host.rules.direct.insert(b.id(), set(&[May::Models]));
    assert_eq!(host.rights(&b).await, None);
    // A blocked peer passes nobody on.
    assert_eq!(host.rights(&c).await, None);
    assert_eq!(
        host.take(&b.passed_by(&a).await).await,
        Err(Refusal::Blocked)
    );

    // A blocked introducer introduces nobody.
    host.rules.blocked = BTreeSet::from([a.id()]);
    assert_eq!(host.rights(&c).await, None);

    // A blocked device of a peer is not given back.
    host.rules.blocked = BTreeSet::from([*c.device.device_id()]);
    assert_eq!(host.rights(&c).await, None);
    assert_eq!(
        host.take(&c.passed_by(&b).await).await,
        Err(Refusal::Blocked)
    );
}

#[tokio::test]
async fn each_direction_is_accepted_separately() {
    let (a, b, c) = (Person::new(), Person::new(), Person::new());
    let mut at_b = Host::trusting(&a, &[May::Models], &[May::Models]);
    let mut at_c = Host::new();
    at_c.rules.direct.insert(a.id(), set(&[May::Models]));
    at_b.take(&c.passed_by(&a).await).await.expect("take");
    at_c.take(&b.passed_by(&a).await).await.expect("take");
    assert!(at_b.rights(&c).await.is_some());
    assert_eq!(at_c.rights(&b).await, None);
}

async fn signed(signer: &NodeIdentity, claims: impl Into<Claims>) -> Record {
    Record::sign(signer, claims.into()).await.expect("sign")
}

/// A group of two admins that admits by both and whose first admin signs its statements, as one host keeps it.
struct Kept {
    admins: [Arc<NodeIdentity>; 2],
    freshness: Arc<Freshness>,
    clock: Arc<Shifted>,
}

/// The system's time, moved forward by what a test sets.
#[derive(Default)]
struct Shifted(std::sync::atomic::AtomicU64);

impl Clock for Shifted {
    fn now_unix_ms(&self) -> u64 {
        SystemClock.now_unix_ms() + self.0.load(Ordering::SeqCst)
    }
}

impl Kept {
    async fn found() -> Self {
        let admins = [(); 2].map(|()| Arc::new(NodeIdentity::generate_ed25519()));
        let mut terms = Terms::new(
            admins.iter().map(|admin| admin.identity_key().clone()),
            2,
            [*admins[0].device_id()],
        );
        terms.member_threshold = 2;
        let claims = AdminClaims::founding([7; 16], terms);
        let mut founding = signed(&admins[0], claims.clone()).await;
        assert!(founding.merge(&signed(&admins[1], claims).await));
        let verifier = Arc::clone(&admins[0]) as Arc<dyn Identity>;
        let storage = Arc::new(MemoryStorage::new());
        let store = GroupStore::found(storage, verifier, founding.group(), founding).await;
        let clock = Arc::new(Shifted::default());
        let reading = Arc::clone(&clock) as Arc<dyn Clock>;
        let freshness = Freshness::open(Arc::new(store.expect("found")), reading).await;
        Kept {
            admins,
            freshness: Arc::new(freshness.expect("open")),
            clock,
        }
    }

    fn id(&self) -> wire_mesh_group::GroupId {
        self.freshness.store().id()
    }

    /// Has the signer state what the group's records are, for `HOUR`.
    async fn state(&self) {
        let key = Arc::clone(&self.admins[0]) as Arc<dyn Identity>;
        let signer = Signer::new(key, Arc::clone(&self.freshness), HOUR);
        let claims = signer.propose().await.expect("propose");
        let statement = signer.sign(&claims).await.expect("sign");
        let accepted = self.freshness.accept(&statement.encode()).await;
        accepted.expect("a statement");
    }

    /// Has the admin `by` say `action` of `member`, after its own entry `previous`.
    async fn entry(
        &self,
        by: usize,
        previous: Option<&Record>,
        member: DeviceId,
        action: Action,
    ) -> Record {
        let admin = &self.admins[by];
        let claims = EntryClaims {
            group: self.id(),
            admin: *admin.device_id(),
            number: match previous.map(Record::claims) {
                Some(Claims::Entry(entry)) => entry.number + 1,
                _ => 0,
            },
            previous: previous.map(Record::hash),
            member,
            action,
        };
        let record = signed(admin, claims).await;
        let accepted = self.freshness.store().accept(&record.encode()).await;
        accepted.expect("take");
        record
    }

    /// Has both admins admit `members`.
    async fn admit(&self, members: &[Person]) {
        for by in 0..2 {
            let mut previous = None;
            for member in members {
                let admit = Action::Admit {
                    removals: BTreeSet::new(),
                };
                previous = Some(self.entry(by, previous.as_ref(), member.id(), admit).await);
            }
        }
    }
}

#[tokio::test]
async fn a_marked_groups_admins_introduce_those_they_have_admitted() {
    let b = Person::new();
    let group = Kept::found().await;
    let mut host = Host::new();
    host.rules.groups.insert(
        group.id(),
        GroupIntroducer {
            holds: set(&[May::Models, May::Storage]),
            introduced: Marked::new(set(&[May::Storage, May::Jobs])),
        },
    );
    host.take(&b.passed().await).await.expect("take");
    let admit = Action::Admit {
        removals: BTreeSet::new(),
    };

    let first = group.entry(0, None, b.id(), admit.clone()).await;
    assert!(!host
        .peers_at(&SystemClock, &[&group.freshness])
        .await
        .contains_key(&b.id()));

    group.entry(1, None, b.id(), admit).await;
    group.state().await;
    let peer = host
        .peers_at(&SystemClock, &[&group.freshness])
        .await
        .remove(&b.id())
        .expect("known");
    assert_eq!(peer.rights, set(&[May::Storage]));
    assert_eq!(
        peer.introduced_by,
        BTreeSet::from([Introducer::Group(group.id())])
    );

    group.entry(0, Some(&first), b.id(), Action::Remove).await;
    assert!(!host
        .peers_at(&SystemClock, &[&group.freshness])
        .await
        .contains_key(&b.id()));
}

#[tokio::test]
async fn a_group_whose_records_are_not_known_to_be_current_introduces_nobody() {
    let members = [Person::new()];
    let group = Kept::found().await;
    group.admit(&members).await;
    let mut host = Host::new();
    host.rules
        .groups
        .insert(group.id(), introducing(&[May::Storage]));
    host.take(&members[0].passed().await).await.expect("take");
    let known = || async {
        let peers = host.peers_at(&SystemClock, &[&group.freshness]).await;
        peers.contains_key(&members[0].id())
    };
    assert!(!known().await);
    group.state().await;
    assert!(known().await);
    let hour = u64::try_from(HOUR.as_millis()).expect("fits");
    group.clock.0.store(hour, Ordering::SeqCst);
    assert!(!known().await);
}

/// A group that holds `rights` and whose members get them.
fn introducing(rights: &[May]) -> GroupIntroducer<May> {
    GroupIntroducer {
        holds: set(rights),
        introduced: Marked::new(set(rights)),
    }
}

#[tokio::test]
async fn introductions_that_no_path_follows_make_way_for_a_marked_introducers_peer() {
    let (a, b) = (Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models], &[May::Models]);
    let members: Vec<Person> = (0..MAX_HELD / MAX_VOUCHES_PER_VOUCHER)
        .map(|_| Person::new())
        .collect();
    let group = Kept::found().await;
    group.admit(&members).await;
    host.rules
        .groups
        .insert(group.id(), introducing(&[May::Models]));
    // Set by name, which marks nobody as an introducer either.
    host.rules
        .direct
        .insert(members[0].id(), set(&[May::Models]));
    let verifier = NodeIdentity::generate_ed25519();
    let known = [&*group.freshness];
    // One member introduced many times over, so that the introductions fill their room before the devices do.
    let friend = Person::new();
    for member in &members {
        for number in 0..MAX_VOUCHES_PER_VOUCHER {
            let token_id = number.to_be_bytes();
            let passed = friend.passed_with(member, &token_id, HOUR).await;
            let taken = host.take_with(&verifier, &SystemClock, &known, &passed);
            taken.await.expect("take");
        }
    }
    let passed = b.passed_by(&a).await;
    let taken = host.take_with(&verifier, &SystemClock, &known, &passed);
    assert_eq!(taken.await, Ok(b.id()));
    assert_eq!(host.rights(&b).await, Some(set(&[May::Models])));
}

/// Counts the signatures it is asked to check.
struct Counting(NodeIdentity, AtomicUsize);

#[async_trait::async_trait]
impl Identity for Counting {
    fn device_id(&self) -> &DeviceId {
        self.0.device_id()
    }

    fn identity_key(&self) -> &IdentityKey {
        self.0.identity_key()
    }

    async fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.0.sign(message).await
    }

    async fn verify(
        &self,
        key: &IdentityKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CoreError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.verify(key, message, signature).await
    }

    fn derive_device_id(&self, public_key: &[u8]) -> DeviceId {
        self.0.derive_device_id(public_key)
    }
}

#[tokio::test]
async fn a_record_that_finds_no_room_has_no_signature_checked_but_its_own() {
    let (a, one) = (Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models], &[May::Models]);
    let verifier = Counting(NodeIdentity::generate_ed25519(), AtomicUsize::new(0));
    let first = one.passed_by(&a).await;
    let taken = host.take_with(&verifier, &SystemClock, &[], &first).await;
    taken.expect("take");
    let its_own = verifier.1.swap(0, Ordering::SeqCst);
    assert!(its_own > 0);
    for _ in 1..MAX_VOUCHES_PER_VOUCHER {
        host.take(&Person::new().passed_by(&a).await)
            .await
            .expect("take");
    }
    let more = Person::new().passed_by(&a).await;
    let taken = host.take_with(&verifier, &SystemClock, &[], &more).await;
    assert_eq!(taken, Err(Refusal::Full));
    assert_eq!(verifier.1.load(Ordering::SeqCst), its_own);

    // A revoked one makes way all the same.
    let entry = mint_revocation_entry(&a.member, b"one".to_vec(), SystemClock.now_unix_ms());
    let entry = entry.await.expect("revocation");
    let admitted = host.revocations.verify_and_insert(&entry, &a.member).await;
    admitted.expect("admitted");
    host.take(&Person::new().passed_with(&a, b"two", HOUR).await)
        .await
        .expect("take");
}

#[tokio::test]
async fn a_member_with_no_room_left_of_its_own_costs_nobody_else_a_record() {
    let (mut many, unmarked) = (Person::new(), Person::new());
    let mut host = Host::new();
    host.take(&unmarked.passed().await).await.expect("take");
    for _ in 0..MAX_DEVICES_PER_MEMBER {
        many.device = NodeIdentity::generate_ed25519();
        host.take(&many.passed().await).await.expect("take");
    }
    many.device = NodeIdentity::generate_ed25519();
    assert_eq!(host.take(&many.passed().await).await, Err(Refusal::Full));
    // The host names the other one later, and still has what it passed on.
    host.rules.direct.insert(unmarked.id(), set(&[May::Models]));
    let peer = host.peers().await.remove(&unmarked.id()).expect("known");
    assert_eq!(peer.adverts, vec![unmarked.advert().await]);
}

/// Fills `host` with as many members as it holds devices of, each passing itself on.
async fn fill(host: &mut Host, named: bool) {
    for _ in 0..MAX_HELD {
        let person = Person::new();
        if named {
            host.rules.direct.insert(person.id(), set(&[]));
        }
        host.take(&person.passed().await).await.expect("take");
    }
}

#[tokio::test]
async fn records_nothing_reaches_make_way_for_a_marked_introducers_peer() {
    let (a, b) = (Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models], &[May::Models]);
    fill(&mut host, false).await;
    assert_eq!(host.take(&b.passed_by(&a).await).await, Ok(b.id()));
    assert!(host.rights(&b).await.is_some());
}

#[tokio::test]
async fn expired_records_make_way_and_those_that_count_do_not() {
    let (newcomer, another) = (Person::new(), Person::new());
    let mut host = Host::new();
    fill(&mut host, true).await;
    host.rules.direct.insert(newcomer.id(), set(&[]));
    assert_eq!(
        host.take(&newcomer.passed_for(3 * HOUR).await).await,
        Err(Refusal::Full)
    );
    struct Later;
    impl Clock for Later {
        fn now_unix_ms(&self) -> u64 {
            SystemClock.now_unix_ms() + u64::try_from((2 * HOUR).as_millis()).expect("fits")
        }
    }
    let passed = another.passed_for(3 * HOUR).await;
    assert_eq!(host.take_at(&Later, &passed).await, Ok(another.id()));
}

#[tokio::test]
async fn one_introducer_or_member_cannot_take_all_the_room() {
    let (a, other) = (Person::new(), Person::new());
    let mut host = Host::trusting(&a, &[May::Models], &[May::Models]);
    host.rules.direct.insert(other.id(), set(&[May::Models]));
    host.rules
        .introducers
        .insert(other.id(), Marked::new(set(&[May::Models])));
    for _ in 0..MAX_VOUCHES_PER_VOUCHER {
        host.take(&Person::new().passed_by(&a).await)
            .await
            .expect("take");
    }
    assert_eq!(
        host.take(&Person::new().passed_by(&a).await).await,
        Err(Refusal::Full)
    );
    let mut many = Person::new();
    for _ in 0..MAX_DEVICES_PER_MEMBER {
        many.device = NodeIdentity::generate_ed25519();
        host.take(&many.passed_by(&other).await)
            .await
            .expect("take");
    }
    many.device = NodeIdentity::generate_ed25519();
    assert_eq!(
        host.take(&many.passed_by(&other).await).await,
        Err(Refusal::Full)
    );
}
