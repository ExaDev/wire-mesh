//! What a group takes from invitations: a redeemed one makes a request that admins answer, and no member, and a removal ends what an invitation, a device certificate or a delegation gave.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use wire_mesh_group::{
    read_membership_request, verify_group_grant, Action, Admin, AdminClaims, AdminError, Claims,
    Freshness, Gate, GateRefusal, GroupStore, KeptGroups, MembershipRequest, Record,
    RequestRefusal, Signer, Standing, Terms, VerifiedGroupGrant,
};
use wire_mesh_invite::{
    device_certificate_id, issue_device_certificate, join, BookOptions, CredentialRefusal,
    Invitation, InvitationBook, InvitationHandler, Join, NoGroups, Purpose, Removals,
    DEFAULT_CERTIFICATE_LIFETIME, INVITATION_VERB,
};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::mint::{
    mint_capability_token, mint_revocation_entry, MintCapabilityToken,
};
use wire_mesh_kernel::domain::{RevocationStore, RevocationView, TokenRejection};
use wire_mesh_kernel::ports::{Clock, Identity, KeyValueStorage, Transport};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_tokio::adapters::{TlsIdentity, TlsTransport};
use wire_mesh_tokio::domain::{HandlerRegistry, Session};

const HOUR: Duration = Duration::from_secs(60 * 60);

type Key = Arc<NodeIdentity>;

fn key() -> Key {
    Arc::new(NodeIdentity::generate_ed25519())
}

async fn revocations(device: &Key) -> Arc<RevocationStore> {
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
    Arc::new(
        RevocationStore::load(storage, &**device)
            .await
            .expect("load"),
    )
}

/// The grant that `invitee` gets by redeeming an invitation that `inviter` makes for `group`.
async fn redeemed(inviter: &Key, group: Option<String>, invitee: &Key) -> CoseSign1 {
    let device = key();
    let shared: Arc<OnceLock<Arc<InvitationBook>>> = Arc::default();
    let serving = Arc::clone(&shared);
    let listening = TlsTransport::new(TlsIdentity::of(&device).expect("tls"))
        .require_client_cert(true)
        .listen(
            "127.0.0.1:0",
            Arc::new(move |connection| {
                let handler = InvitationHandler {
                    book: Arc::clone(serving.get().expect("made before anyone is invited")),
                    peer: connection.peer_device_id(),
                };
                tokio::spawn(async move {
                    let registry = HandlerRegistry::new()
                        .registered_only()
                        .register(INVITATION_VERB, Arc::new(handler));
                    let (_session, mut events) =
                        Session::accept(connection, ["core/management".to_owned()], registry)
                            .await
                            .expect("session");
                    while events.recv().await.is_some() {}
                });
            }),
        )
        .await
        .expect("listen");
    let book = Arc::new(InvitationBook::new(BookOptions {
        storage: Arc::new(MemoryStorage::new()),
        member: Arc::clone(inviter) as Arc<dyn Identity>,
        device: Arc::clone(&device) as Arc<dyn Identity>,
        clock: Arc::new(SystemClock),
        revocations: revocations(&device).await,
        removals: Arc::new(NoGroups),
        certificate_lifetime: DEFAULT_CERTIFICATE_LIFETIME,
        revocations: &wire_mesh_kernel::domain::RevocationView::new(),
        grant_lifetime: HOUR,
        addresses: vec![listening.address()],
        relays: Vec::new(),
        log: Arc::new(|_| {}),
    }));
    assert!(shared.set(Arc::clone(&book)).is_ok());
    let invitation = book
        .invite(Purpose::Peer { group }, HOUR)
        .await
        .expect("invite");
    let invitation = Invitation::from_text(&invitation.to_text()).expect("read back");
    join(Join {
        invitation: &invitation,
        device: key(),
        member: Some(&**invitee),
        clock: &SystemClock,
        certificate_lifetime: DEFAULT_CERTIFICATE_LIFETIME,
        revocations: &wire_mesh_kernel::domain::RevocationView::new(),
    })
    .await
    .expect("join")
    .credentials
    .grant
    .expect("a grant")
}

/// Three admins, of whom two change the chain and two admit, each with a store of their own.
async fn admins() -> (Vec<Key>, Vec<(Arc<GroupStore>, Admin)>) {
    let keys = [key(), key(), key()];
    let mut terms = Terms::new(
        keys.iter().map(|key| key.identity_key().clone()),
        2,
        [*keys[0].device_id()],
    );
    terms.member_threshold = 2;
    let claims = Claims::Admin(AdminClaims::founding([1; 16], terms));
    let mut founding = Record::sign(&*keys[0], claims.clone()).await.expect("sign");
    assert!(founding.merge(&Record::sign(&*keys[1], claims).await.expect("sign")));
    let mut desks = Vec::new();
    for key in &keys {
        let store = GroupStore::found(
            Arc::new(MemoryStorage::new()),
            Arc::clone(key) as Arc<dyn Identity>,
            founding.group(),
            founding.clone(),
        )
        .await
        .expect("found");
        let store = Arc::new(store);
        let admin = Admin::new(Arc::clone(key) as Arc<dyn Identity>, Arc::clone(&store));
        desks.push((store, admin));
    }
    (keys.to_vec(), desks)
}

async fn request(
    store: &GroupStore,
    grant: &CoseSign1,
) -> Result<MembershipRequest, RequestRefusal> {
    let verifier = key();
    read_membership_request(
        &*verifier,
        &SystemClock,
        &*revocations(&verifier).await,
        &store.group().await,
        grant,
    )
    .await
}

#[tokio::test]
async fn redeeming_an_invitation_is_no_membership_and_k_admins_signatures_are() {
    let (keys, desks) = admins().await;
    let invitee = key();
    let member: DeviceId = *invitee.device_id();
    let name = desks[0].0.group().await.id().to_string();
    let grant = redeemed(&keys[0], Some(name.clone()), &invitee).await;
    for (store, _) in &desks {
        assert!(!store.group().await.is_member(&member));
    }

    // Shown the grant, any admin learns who asks and who invited them.
    let asked = request(&desks[1].0, &grant).await.expect("a request");
    assert_eq!(
        asked,
        MembershipRequest {
            member,
            inviter: *keys[0].device_id(),
            removals: BTreeSet::new(),
        }
    );
    let mut entries = Vec::new();
    for (_, admin) in &desks[..2] {
        for (store, _) in &desks {
            assert!(!store.group().await.is_member(&member));
        }
        entries.push(
            admin
                .admit(asked.member, &asked.removals)
                .await
                .expect("admit"),
        );
    }
    for (store, _) in &desks {
        for entry in &entries {
            store.accept(&entry.encode()).await.expect("accept");
        }
        assert!(store.group().await.is_member(&member));
    }

    // The new member may invite in turn, which is a request and no more.
    let guest = key();
    let grant = redeemed(&invitee, Some(name), &guest).await;
    let asked = request(&desks[2].0, &grant).await.expect("a request");
    assert_eq!(asked.inviter, member);
    assert!(!desks[2].0.group().await.is_member(guest.device_id()));
}

#[tokio::test]
async fn a_grant_for_no_group_or_another_or_from_an_outsider_is_no_request() {
    let (keys, desks) = admins().await;
    let store = &desks[0].0;
    let name = store.group().await.id().to_string();
    let invitee = key();
    for other in [None, Some("another group".to_owned())] {
        let grant = redeemed(&keys[0], other, &invitee).await;
        assert_eq!(
            request(store, &grant).await,
            Err(RequestRefusal::OtherGroup)
        );
    }
    let grant = redeemed(&key(), Some(name.clone()), &invitee).await;
    assert_eq!(request(store, &grant).await, Err(RequestRefusal::Inviter));
    let mut forged = redeemed(&keys[0], Some(name), &invitee).await;
    forged.signature[0] ^= 1;
    assert!(matches!(
        request(store, &forged).await,
        Err(RequestRefusal::Grant(_))
    ));
}

#[tokio::test]
async fn a_removal_ends_the_grants_that_invitations_into_the_group_gave() {
    let (keys, desks) = admins().await;
    let (inviter, invitee) = (key(), key());
    let (inviting, invited) = (*inviter.device_id(), *invitee.device_id());
    let store = &desks[2].0;
    let name = store.group().await.id().to_string();
    let of_admin = redeemed(&keys[0], Some(name.clone()), &invitee).await;
    let of_member = redeemed(&inviter, Some(name), &invitee).await;
    let verifier = key();
    let revocations = revocations(&verifier).await;
    let freshness = Freshness::open(Arc::clone(store), Arc::new(SystemClock)).await;
    let freshness = Arc::new(freshness.expect("freshness"));
    let holds = |grant: &CoseSign1, granter| {
        let (verifier, revocations) = (Arc::clone(&verifier), Arc::clone(&revocations));
        let (freshness, grant) = (Arc::clone(&freshness), grant.clone());
        async move {
            verify_group_grant(
                &*verifier,
                &SystemClock,
                &*revocations,
                &freshness,
                &grant,
                granter,
                invited,
            )
            .await
            .map(|VerifiedGroupGrant { standing, .. }| standing)
        }
    };
    let admin = *keys[0].device_id();
    // The invitee may connect to ask, before anybody has answered. Nothing says yet that the records are current, and the caller is told.
    assert_eq!(holds(&of_admin, admin).await, Ok(Standing::Unstated));
    // Whoever is no member has nobody to invite.
    assert_eq!(
        holds(&of_member, inviting).await,
        Err(RequestRefusal::Inviter)
    );

    let mut admissions = Vec::new();
    for (_, admin) in &desks[..2] {
        for member in [inviting, invited] {
            let admission = admin.admit(member, &BTreeSet::new()).await;
            admissions.push(admission.expect("admit"));
        }
    }
    for (store, _) in &desks {
        for admission in &admissions {
            store.accept(&admission.encode()).await.expect("accept");
        }
    }
    let signer = Signer::new(
        Arc::clone(&keys[0]) as Arc<dyn Identity>,
        Arc::clone(&freshness),
        HOUR,
    );
    let claims = signer.propose().await.expect("propose");
    let statement = signer.sign(&claims).await.expect("sign");
    let accepted = freshness.accept(&statement.encode()).await;
    accepted.expect("a statement");
    let current = Ok(Standing::Current {
        until: claims.expires,
    });
    assert_eq!(holds(&of_admin, admin).await, current);
    assert_eq!(holds(&of_member, inviting).await, current);

    // Removing the inviter ends what they granted and nothing else.
    let removal = desks[0].1.remove(inviting).await.expect("remove");
    store.accept(&removal.encode()).await.expect("accept");
    assert_eq!(
        holds(&of_member, inviting).await,
        Err(RequestRefusal::Inviter)
    );
    assert_eq!(holds(&of_admin, admin).await, current);

    // Removing the invitee ends the rest.
    let removal = desks[0].1.remove(invited).await.expect("remove");
    store.accept(&removal.encode()).await.expect("accept");
    assert_eq!(holds(&of_admin, admin).await, Err(RequestRefusal::Removed));
}

#[tokio::test]
async fn nobody_removed_is_admitted_again_unless_the_admin_confirms_it() {
    let (keys, desks) = admins().await;
    let invitee = key();
    let member = *invitee.device_id();
    let (store, admin) = &desks[0];
    let name = store.group().await.id().to_string();
    let grant = redeemed(&keys[0], Some(name), &invitee).await;
    let mut removals = BTreeSet::new();
    for (_, admin) in &desks[..2] {
        let removal = admin.remove(member).await.expect("remove");
        store.accept(&removal.encode()).await.expect("accept");
        removals.insert(removal.hash());
    }
    // The grant from before the removal still asks, and whoever reads the request learns of both.
    let asked = request(store, &grant).await.expect("a request");
    assert_eq!(asked.removals, removals);
    let first: BTreeSet<_> = removals.iter().copied().take(1).collect();
    for confirmed in [&BTreeSet::new(), &first] {
        assert_eq!(
            admin.admit(member, confirmed).await,
            Err(AdminError::Removed(&removals - confirmed))
        );
    }
    let admission = admin.admit(member, &asked.removals).await.expect("admit");
    let Claims::Entry(entry) = admission.claims() else {
        panic!("not an entry");
    };
    assert_eq!(entry.action, Action::Admit { removals });
}

struct ManualClock(AtomicU64);

impl Clock for ManualClock {
    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A host that holds a statement for the next day on a group of these members, its clock, and an admin's desk.
async fn stated(members: &[&Key]) -> (Arc<Freshness>, Arc<ManualClock>, Admin) {
    let (keys, mut desks) = admins().await;
    let clock = Arc::new(ManualClock(AtomicU64::new(1_700_000_000_000)));
    let store = Arc::clone(&desks[0].0);
    for member in members {
        for (_, admin) in &desks[..2] {
            let admission = admin
                .admit(*member.device_id(), &BTreeSet::new())
                .await
                .expect("admit");
            store.accept(&admission.encode()).await.expect("accept");
        }
    }
    let freshness = Freshness::open(store, Arc::clone(&clock) as Arc<dyn Clock>)
        .await
        .expect("open");
    let freshness = Arc::new(freshness);
    let signer = Signer::new(
        Arc::clone(&keys[0]) as Arc<dyn Identity>,
        Arc::clone(&freshness),
        24 * HOUR,
    );
    let claims = signer.propose().await.expect("propose");
    let statement = signer.sign(&claims).await.expect("sign");
    freshness.accept(&statement.encode()).await.expect("fresh");
    (freshness, clock, desks.remove(0).1)
}

#[tokio::test]
async fn an_expired_or_revoked_device_certificate_is_refused() {
    let (member, device) = (key(), key());
    let bearer = *device.device_id();
    let (freshness, clock, _) = stated(&[&member]).await;
    let now = clock.now_unix_ms();
    let certificate = issue_device_certificate(&*member, &*clock, bearer, HOUR)
        .await
        .expect("certify");
    let gate = Gate::new(Arc::clone(&freshness), Arc::new(RevocationView::new()));
    let cleared = gate.device(bearer, &certificate).await.expect("cleared");
    assert_eq!(cleared.member, *member.device_id());
    // The certificate ends before the statement does.
    let hour = u64::try_from(HOUR.as_millis()).expect("an hour");
    assert_eq!(cleared.until, now + hour);

    // It is that device's alone, and a member's.
    assert!(matches!(
        gate.device(*key().device_id(), &certificate).await,
        Err(GateRefusal::Certificate(_))
    ));
    let strangers = issue_device_certificate(&*key(), &*clock, bearer, HOUR)
        .await
        .expect("certify");
    assert_eq!(
        gate.device(bearer, &strangers).await,
        Err(GateRefusal::NotAMember)
    );

    let entry = mint_revocation_entry(
        &*member,
        device_certificate_id(member.device_id(), &bearer),
        now,
    )
    .await
    .expect("revoke");
    let mut revoked = RevocationView::new();
    revoked
        .verify_and_insert(&entry, &*member)
        .await
        .expect("insert");
    assert!(matches!(
        Gate::new(freshness, Arc::new(revoked))
            .device(bearer, &certificate)
            .await,
        Err(GateRefusal::Certificate(CredentialRefusal::Token(
            TokenRejection::Revoked { .. }
        )))
    ));

    clock.0.fetch_add(hour, Ordering::SeqCst);
    assert!(matches!(
        gate.device(bearer, &certificate).await,
        Err(GateRefusal::Certificate(CredentialRefusal::Token(
            TokenRejection::Expired { .. }
        )))
    ));
}

/// A token from `issuer` to `bearer`, passed on from `parent` if there is one.
async fn passed(
    issuer: &Key,
    clock: &ManualClock,
    bearer: &Key,
    parent: Option<&CoseSign1>,
    further: u64,
) -> CoseSign1 {
    let hour = u64::try_from(HOUR.as_millis()).expect("an hour");
    mint_capability_token(MintCapabilityToken {
        identity: &**issuer,
        clock,
        token_id: vec![u8::try_from(further).expect("few"); 16],
        bearer: *bearer.device_id(),
        capability: CapabilityVerb("example.com/pool:work".to_owned()),
        scope: CapabilityScope {
            kind: "example.com".to_owned(),
            path: None,
        },
        expires: clock.now_unix_ms() + hour,
        not_before: None,
        delegations_remaining: Some(further),
        parent,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
    .expect("mint")
}

#[tokio::test]
async fn removing_whoever_passed_a_token_on_voids_it_and_all_that_rests_on_it() {
    let (owner, ann, bob, cat) = (key(), key(), key(), key());
    let (freshness, clock, admin) = stated(&[&ann, &bob, &cat]).await;
    let gate = Gate::new(Arc::clone(&freshness), Arc::new(RevocationView::new()));
    let to_ann = passed(&owner, &clock, &ann, None, 2).await;
    let to_bob = passed(&ann, &clock, &bob, Some(&to_ann), 1).await;
    let to_cat = passed(&bob, &clock, &cat, Some(&to_bob), 0).await;
    let (ann, bob, cat) = (*ann.device_id(), *bob.device_id(), *cat.device_id());
    // The owner, who gave the first, need not be a member.
    let delegated = gate.delegation(&to_cat, cat).await.expect("holds");
    assert_eq!(delegated.root, *owner.device_id());

    // Ann is not whom Cat has it from, and removing her ends it nevertheless.
    let removal = admin.remove(ann).await.expect("remove");
    freshness
        .store()
        .accept(&removal.encode())
        .await
        .expect("accept");
    for (token, bearer) in [(&to_bob, bob), (&to_cat, cat)] {
        assert_eq!(
            gate.delegation(token, bearer).await,
            Err(GateRefusal::DelegatorRemoved(ann))
        );
    }
    assert_eq!(
        gate.delegation(&to_ann, ann).await,
        Err(GateRefusal::NotAMember)
    );
    // They are members still, and lost only what rested on her.
    assert!(gate.member(cat).await.is_ok());

    clock.0.fetch_add(24 * 60 * 60 * 1000, Ordering::SeqCst);
    assert!(matches!(
        gate.delegation(&to_cat, cat).await,
        Err(GateRefusal::StatementExpired { .. })
    ));
}

#[tokio::test]
async fn a_book_learns_whom_a_kept_group_removed_and_that_the_invited_were_not() {
    let (_, desks) = admins().await;
    let member = *key().device_id();
    let (store, admin) = &desks[0];
    let groups = KeptGroups::default();
    let name = store.id().to_string();
    assert!(!groups.is_removed(&name, member).await);
    let removal = admin.remove(member).await.expect("remove");
    assert!(!groups.is_removed(&name, member).await);
    // A group the device came to keep after the book was made counts from then on.
    groups.keep(Arc::clone(store));
    assert!(groups.is_removed(&name, member).await);
    assert!(!groups.is_removed("another group", member).await);

    let seen = BTreeSet::from([removal.hash()]);
    admin.admit(member, &seen).await.expect("admit");
    assert!(groups.is_removed(&name, member).await);
    let second = desks[1].0.accept(&removal.encode()).await;
    second.expect("accept");
    let admission = desks[1].1.admit(member, &seen).await.expect("admit");
    store.accept(&admission.encode()).await.expect("accept");
    assert!(!groups.is_removed(&name, member).await);
}
