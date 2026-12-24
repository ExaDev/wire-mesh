//! An invitation into a group, redeemed over mutual TLS on this machine: it makes a request that admins answer, and no member.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use wire_mesh_core::adapters::{MemoryStorage, NodeIdentity, SystemClock, TlsTransport};
use wire_mesh_core::domain::{HandlerRegistry, RevocationStore, Session};
use wire_mesh_core::ports::{Identity, KeyValueStorage, Transport};
use wire_mesh_group::{
    read_membership_request, Admin, AdminClaims, Claims, GroupStore, MembershipRequest, Record,
    RequestRefusal, Terms,
};
use wire_mesh_invite::{
    join, BookOptions, Invitation, InvitationBook, InvitationHandler, Join, Purpose,
    DEFAULT_CERTIFICATE_LIFETIME, INVITATION_VERB,
};
use wire_mesh_relay::tls_identity;
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::tokens::CoseSign1;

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
    let listening = TlsTransport::new(tls_identity(&device).expect("tls"))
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
        certificate_lifetime: DEFAULT_CERTIFICATE_LIFETIME,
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
            inviter: *keys[0].device_id()
        }
    );
    let mut entries = Vec::new();
    for (_, admin) in &desks[..2] {
        for (store, _) in &desks {
            assert!(!store.group().await.is_member(&member));
        }
        entries.push(admin.admit(asked.member).await.expect("admit"));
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
