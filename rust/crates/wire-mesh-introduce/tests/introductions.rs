//! The rules of `conformance/spec/introductions.md`, one test for each.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU8;
use std::time::Duration;

use wire_mesh_core::adapters::{NodeIdentity, SystemClock};
use wire_mesh_core::domain::mint::mint_revocation_entry;
use wire_mesh_core::domain::peer_advert::sign_peer_advert;
use wire_mesh_core::domain::RevocationView;
use wire_mesh_core::ports::{Clock, Identity};
use wire_mesh_group::{Action, AdminClaims, Claims, EntryClaims, Group, Record, Terms};
use wire_mesh_introduce::{
    mint_introduction, GroupIntroducer, Introducer, Marked, Passed, Peer, Records, Refusal, Rules,
};
use wire_mesh_invite::issue_device_certificate;
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::transport::PeerAdvert;
use wire_mesh_wire::value::CanonicalMap;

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
        Passed {
            vouch: None,
            certificate: issue_device_certificate(
                &self.member,
                &SystemClock,
                *self.device.device_id(),
                HOUR,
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
        let passed = Passed::decode(&passed.encode()).expect("read back");
        self.records
            .take(
                &NodeIdentity::generate_ed25519(),
                &SystemClock,
                &self.revocations,
                &self.rules,
                passed,
            )
            .await
    }

    async fn peers_at(
        &self,
        clock: &dyn Clock,
        groups: &[&Group],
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

/// A group of two admins that admits by both, and the hosts' copy of it.
async fn group(admins: &[NodeIdentity; 2]) -> Group {
    let mut terms = Terms::new(
        admins.iter().map(|admin| admin.identity_key().clone()),
        2,
        [*admins[0].device_id()],
    );
    terms.member_threshold = 2;
    let claims = AdminClaims::founding([7; 16], terms);
    let mut founding = signed(&admins[0], claims.clone()).await;
    assert!(founding.merge(&signed(&admins[1], claims).await));
    Group::found(&admins[0], founding.group(), founding.clone())
        .await
        .expect("found")
}

async fn entry(
    group: &mut Group,
    admin: &NodeIdentity,
    previous: Option<&Record>,
    member: DeviceId,
    action: Action,
) -> Record {
    let record = signed(
        admin,
        EntryClaims {
            group: group.id(),
            admin: *admin.device_id(),
            number: previous.map_or(0, |_| 1),
            previous: previous.map(Record::hash),
            member,
            action,
        },
    )
    .await;
    group.accept(admin, record.clone()).await.expect("take");
    record
}

#[tokio::test]
async fn a_marked_groups_admins_introduce_those_they_have_admitted() {
    let admins = [
        NodeIdentity::generate_ed25519(),
        NodeIdentity::generate_ed25519(),
    ];
    let b = Person::new();
    let mut group = group(&admins).await;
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

    let first = entry(&mut group, &admins[0], None, b.id(), admit.clone()).await;
    assert!(!host
        .peers_at(&SystemClock, &[&group])
        .await
        .contains_key(&b.id()));

    entry(&mut group, &admins[1], None, b.id(), admit).await;
    let peer = host
        .peers_at(&SystemClock, &[&group])
        .await
        .remove(&b.id())
        .expect("known");
    assert_eq!(peer.rights, set(&[May::Storage]));
    assert_eq!(
        peer.introduced_by,
        BTreeSet::from([Introducer::Group(group.id())])
    );

    entry(&mut group, &admins[0], Some(&first), b.id(), Action::Remove).await;
    assert!(!host
        .peers_at(&SystemClock, &[&group])
        .await
        .contains_key(&b.id()));
}
