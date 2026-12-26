//! Invitations between peers over real connections on this machine: mutual TLS between the two, and a relay that both must be admitted to.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use wire_mesh_invite::{
    issue_device_certificate, join, renew, verify_device_certificate, verify_peer_grant, BookError,
    BookEvent, BookOptions, CredentialRefusal, Credentials, HeldRelay, Invitation, InvitationBook,
    InvitationHandler, InvitationState, Join, JoinError, Joined, NoGroups, Outcome, Purpose,
    Refusal, Removals, Route, Via, DEFAULT_CERTIFICATE_LIFETIME, INVITATION_VERB,
};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::cose::sign_cose_sign1;
use wire_mesh_kernel::domain::mint::mint_key_retirement;
use wire_mesh_kernel::domain::{bytes_to_hex, RevocationStore, RevocationView, TokenRejection};
use wire_mesh_kernel::ports::{Clock, Identity, KeyValueStorage, ListenGuard, Transport};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{
    ManageCommand, ManageOutcome, ManageParams, RevocationEntry,
};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_relay::{
    dial, join_relay, mint_relay_grant, JoinRelay, Membership, RefusedToken, Relay, RelayOptions,
    RelaySettings,
};
use wire_mesh_tokio::adapters::{TlsIdentity, TlsTransport};
use wire_mesh_tokio::domain::{HandlerRegistry, Session};

const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = DEFAULT_CERTIFICATE_LIFETIME;
const MONTH: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Longer than any step here takes, so a step that never happens fails instead of hanging.
const STEP: Duration = Duration::from_secs(20);

/// How often a relay here reads its revocations again.
const RECHECK_EVERY: Duration = Duration::from_millis(100);

const PEER: Purpose = Purpose::Peer { group: None };

/// The system's time, moved forward by what a test adds.
#[derive(Default)]
struct ShiftedClock(AtomicU64);

impl ShiftedClock {
    fn advance(&self, by: Duration) {
        let by = u64::try_from(by.as_millis()).expect("fits");
        self.0.fetch_add(by, Ordering::SeqCst);
    }
}

impl Clock for ShiftedClock {
    fn now_unix_ms(&self) -> u64 {
        SystemClock.now_unix_ms() + self.0.load(Ordering::SeqCst)
    }
}

fn key() -> Arc<NodeIdentity> {
    Arc::new(NodeIdentity::generate_ed25519())
}

/// Who was removed from which group, as a test says.
#[derive(Default)]
struct Removed(Mutex<BTreeSet<(String, DeviceId)>>);

#[async_trait::async_trait]
impl Removals for Removed {
    async fn is_removed(&self, group: &str, member: DeviceId) -> bool {
        let removed = self.0.lock().expect("lock");
        removed.contains(&(group.to_owned(), member))
    }
}

/// A machine nobody has heard of, with a member's key of its own.
struct Clean {
    device: Arc<NodeIdentity>,
    member: Arc<NodeIdentity>,
}

impl Clean {
    fn new() -> Self {
        Clean {
            device: key(),
            member: key(),
        }
    }

    fn id(&self) -> DeviceId {
        *self.device.device_id()
    }

    async fn join(&self, invitation: &Invitation) -> Result<Joined, JoinError> {
        join(Join {
            invitation,
            device: Arc::clone(&self.device),
            member: Some(&*self.member),
            clock: &SystemClock,
            certificate_lifetime: DAY,
            revocations: &wire_mesh_kernel::domain::RevocationView::new(),
        })
        .await
    }

    async fn certificate(&self) -> CoseSign1 {
        issue_device_certificate(&*self.member, &SystemClock, self.id(), DAY)
            .await
            .expect("certificate")
    }
}

struct Inviter {
    member: Arc<NodeIdentity>,
    device: Arc<NodeIdentity>,
    storage: Arc<dyn KeyValueStorage>,
    revocations: Arc<RevocationStore>,
    removed: Arc<Removed>,
    clock: Arc<ShiftedClock>,
    book: Arc<InvitationBook>,
    events: mpsc::UnboundedReceiver<BookEvent>,
    _listening: Option<Box<dyn ListenGuard>>,
}

impl Inviter {
    /// Listens for peers itself.
    async fn listening() -> Self {
        Self::start(true, Vec::new(), key()).await
    }

    async fn start(listen: bool, relays: Vec<HeldRelay>, device: Arc<NodeIdentity>) -> Self {
        let member = key();
        let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
        let clock = Arc::new(ShiftedClock::default());
        let revocations = Arc::new(
            RevocationStore::load(Arc::clone(&storage), &*device)
                .await
                .expect("load"),
        );
        // The port is known only once it is open, and the book only once the port is known.
        let shared: Arc<std::sync::OnceLock<Arc<InvitationBook>>> = Arc::default();
        let mut addresses = Vec::new();
        let mut listening = None;
        if listen {
            let serving = Arc::clone(&shared);
            let guard = TlsTransport::new(TlsIdentity::of(&device).expect("tls"))
                .require_client_cert(true)
                .listen(
                    "127.0.0.1:0",
                    Arc::new(move |connection| {
                        let book =
                            Arc::clone(serving.get().expect("made before anyone is invited"));
                        let handler = InvitationHandler {
                            book,
                            peer: connection.peer_device_id(),
                        };
                        tokio::spawn(async move {
                            let registry = HandlerRegistry::new()
                                .registered_only()
                                .register(INVITATION_VERB, Arc::new(handler));
                            let (_session, mut events) = Session::accept(
                                connection,
                                ["core/management".to_owned()],
                                registry,
                            )
                            .await
                            .expect("session");
                            while events.recv().await.is_some() {}
                        });
                    }),
                )
                .await
                .expect("listen");
            addresses.push(guard.address());
            listening = Some(guard);
        }
        let (log, events) = mpsc::unbounded_channel();
        let removed = Arc::new(Removed::default());
        let book = Arc::new(InvitationBook::new(BookOptions {
            storage: Arc::clone(&storage),
            member: Arc::clone(&member) as Arc<dyn Identity>,
            device: Arc::clone(&device) as Arc<dyn Identity>,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
            revocations: Arc::clone(&revocations),
            removals: Arc::clone(&removed) as Arc<dyn Removals>,
            certificate_lifetime: DAY,
            grant_lifetime: MONTH,
            addresses,
            relays,
            log: Arc::new(move |event| {
                let _ = log.send(event);
            }),
        }));
        assert!(shared.set(Arc::clone(&book)).is_ok());
        Inviter {
            member,
            device,
            storage,
            revocations,
            removed,
            clock,
            book,
            events,
            _listening: listening,
        }
    }

    async fn invite(&self, purpose: Purpose) -> Invitation {
        let invitation = self.book.invite(purpose, HOUR).await.expect("invitation");
        // What a person is sent is text, so every test goes through it.
        Invitation::from_text(&invitation.to_text()).expect("read back")
    }

    /// What the inviter is next told, which must be about `device`.
    async fn seen(&mut self, device: DeviceId) -> Outcome {
        let event = tokio::time::timeout(STEP, self.events.recv())
            .await
            .expect("the inviter is told")
            .expect("the book is there");
        assert_eq!(event.device, device);
        event.outcome
    }

    async fn state(&self) -> InvitationState {
        let all = self.book.invitations().await.expect("read");
        assert_eq!(all.len(), 1);
        all[0].state
    }

    /// Whether the inviter's own device would let `grant`'s bearer in.
    async fn admits(&self, joined: &Joined, member: DeviceId) -> Result<(), CredentialRefusal> {
        verify_peer_grant(
            &*self.device,
            &*self.clock,
            &*self.revocations,
            joined.credentials.grant.as_ref().expect("grant"),
            *self.member.device_id(),
            member,
        )
        .await
        .map(|_| ())
    }

    async fn renewed_by(
        &self,
        device: &NodeIdentity,
        certificate: Option<&CoseSign1>,
    ) -> Result<Credentials, JoinError> {
        let address = self._listening.as_ref().expect("listening").address();
        let connection = dial(device, *self.device.device_id(), &address)
            .await
            .expect("dial");
        let (session, _events) = Session::accept(
            connection,
            ["core/management".to_owned()],
            HandlerRegistry::new(),
        )
        .await
        .expect("session");
        renew(
            Via {
                session: &session,
                through_relay_to: None,
            },
            device,
            &*self.clock,
            &RevocationView::new(),
            *self.member.device_id(),
            *self.device.device_id(),
            certificate,
        )
        .await
    }
}

/// Whose key signed `entry`.
fn signer(entry: &RevocationEntry) -> DeviceId {
    entry.decode_claims().expect("claims").issuer
}

fn refused(code: &str) -> Result<Joined, JoinError> {
    Err(JoinError::Refused(code.to_owned()))
}

#[tokio::test]
async fn a_clean_machine_becomes_a_peer_from_the_invitation_alone_and_no_other_can_after_it() {
    let mut inviter = Inviter::listening().await;
    let invitation = inviter
        .invite(Purpose::Peer {
            group: Some("lab".to_owned()),
        })
        .await;
    let (guest, late) = (Clean::new(), Clean::new());
    let member = *guest.member.device_id();
    let joined = guest.join(&invitation).await.expect("joined");
    assert_eq!(inviter.seen(guest.id()).await, Outcome::Redeemed { member });

    let granted = verify_peer_grant(
        &*inviter.device,
        &SystemClock,
        &*inviter.revocations,
        joined.credentials.grant.as_ref().expect("grant"),
        *inviter.member.device_id(),
        member,
    )
    .await
    .expect("the grant holds");
    assert_eq!(granted.group.as_deref(), Some("lab"));
    // It is the guest's and nobody else's.
    assert!(matches!(
        inviter.admits(&joined, *late.member.device_id()).await,
        Err(CredentialRefusal::Token(TokenRejection::BearerMismatch))
    ));

    assert_eq!(late.join(&invitation).await, refused("already_redeemed"));
    assert_eq!(
        inviter.seen(late.id()).await,
        Outcome::Refused(Refusal::AlreadyRedeemed)
    );
    // The guest whose answer was lost is no second guest.
    let again = guest.join(&invitation).await.expect("given again");
    assert_eq!(inviter.seen(guest.id()).await, Outcome::Renewed);
    inviter.admits(&again, member).await.expect("holds");
    assert!(matches!(
        inviter.state().await,
        InvitationState::Redeemed { device, .. } if device == guest.id()
    ));
}

#[tokio::test]
async fn of_two_devices_that_redeem_at_once_one_does() {
    let inviter = Inviter::listening().await;
    let invitation = inviter.invite(PEER).await;
    let (one, other) = (Clean::new(), Clean::new());
    let (first, second) = tokio::join!(one.join(&invitation), other.join(&invitation));
    let refusal = refused("already_redeemed");
    assert!(
        (first.is_ok() && second == refusal) || (second.is_ok() && first == refusal),
        "{first:?} {second:?}"
    );
}

#[tokio::test]
async fn an_expired_secret_and_an_unknown_one_are_refused_and_the_inviter_sees_it() {
    let mut inviter = Inviter::listening().await;
    let invitation = inviter.invite(PEER).await;
    let guest = Clean::new();

    let other = Inviter::listening().await;
    let mut unknown = other.invite(PEER).await;
    unknown.member = invitation.member;
    unknown.device = invitation.device;
    unknown.routes = invitation.routes.clone();
    assert_eq!(guest.join(&unknown).await, refused("unknown_invitation"));
    assert_eq!(
        inviter.seen(guest.id()).await,
        Outcome::Refused(Refusal::Unknown)
    );

    inviter.clock.advance(HOUR);
    assert_eq!(inviter.state().await, InvitationState::Expired);
    assert_eq!(guest.join(&invitation).await, refused("invitation_expired"));
    assert_eq!(
        inviter.seen(guest.id()).await,
        Outcome::Refused(Refusal::Expired)
    );
}

#[tokio::test]
async fn a_withdrawn_invitation_gives_nothing_and_what_it_gave_is_revoked() {
    let mut inviter = Inviter::listening().await;
    let guest = Clean::new();
    let unused = inviter.invite(PEER).await;
    let id = unused.secret.id();
    inviter.book.withdraw(&id).await.expect("withdrawn");
    assert_eq!(guest.join(&unused).await, refused("withdrawn"));
    assert_eq!(
        inviter.seen(guest.id()).await,
        Outcome::Refused(Refusal::Withdrawn)
    );
    assert_eq!(inviter.state().await, InvitationState::Withdrawn);

    let used = inviter.invite(PEER).await;
    let joined = guest.join(&used).await.expect("joined");
    let member = *guest.member.device_id();
    inviter.admits(&joined, member).await.expect("holds");
    let withdrawn = inviter.book.withdraw(&used.secret.id()).await;
    withdrawn.expect("withdrawn");
    assert!(matches!(
        inviter.admits(&joined, member).await,
        Err(CredentialRefusal::Token(TokenRejection::Revoked { .. }))
    ));
    let certificate = guest.certificate().await;
    assert_eq!(
        inviter.renewed_by(&guest.device, Some(&certificate)).await,
        Err(JoinError::Refused("withdrawn".to_owned()))
    );
}

#[tokio::test]
async fn a_member_removed_from_the_group_renews_and_redeems_nothing_for_it() {
    let mut inviter = Inviter::listening().await;
    let lab = Purpose::Peer {
        group: Some("lab".to_owned()),
    };
    let guest = Clean::new();
    let member = *guest.member.device_id();
    let first = inviter.invite(lab.clone()).await;
    guest.join(&first).await.expect("joined");
    let second = inviter.invite(lab).await;
    let elsewhere = inviter.invite(PEER).await;

    let removal = ("lab".to_owned(), member);
    let removed = Arc::clone(&inviter.removed);
    removed.0.lock().expect("lock").insert(removal.clone());
    let certificate = guest.certificate().await;
    assert_eq!(
        inviter.renewed_by(&guest.device, Some(&certificate)).await,
        Err(JoinError::Refused("withdrawn".to_owned()))
    );
    for invitation in [&first, &second] {
        assert_eq!(guest.join(invitation).await, refused("withdrawn"));
    }
    inviter.seen(guest.id()).await;
    assert_eq!(
        inviter.seen(guest.id()).await,
        Outcome::Refused(Refusal::Withdrawn)
    );
    // The refusal did not use up the secret, and what names another group or none is no part of it.
    let all = inviter.book.invitations().await.expect("read");
    let open = |id| {
        all.iter()
            .any(|one| one.id == id && one.state == InvitationState::Open)
    };
    assert!(open(second.secret.id()));
    guest.join(&elsewhere).await.expect("joined");

    // Nor is a member who is back.
    removed.0.lock().expect("lock").remove(&removal);
    guest.join(&second).await.expect("joined");
}

/// Presents `certificate` with the invitation's secret, as a device that ignores the rules would.
async fn redeem_with(
    invitation: &Invitation,
    device: &NodeIdentity,
    secret: Vec<u8>,
    certificate: Option<&CoseSign1>,
) -> String {
    let Route::Direct { address } = &invitation.routes[0] else {
        panic!("not direct");
    };
    let connection = dial(device, invitation.device, address)
        .await
        .expect("dial");
    let (session, _events) = Session::accept(
        connection,
        ["core/management".to_owned()],
        HandlerRegistry::new(),
    )
    .await
    .expect("session");
    let params: CanonicalMap<String, CborValue> = [
        Some(("verb", CborValue::Text("invitation.redeem".to_owned()))),
        Some(("secret", CborValue::Bytes(secret))),
        certificate.map(|token| ("certificate", CborValue::Bytes(token.encode_to_vec()))),
    ]
    .into_iter()
    .flatten()
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    let outcome = session
        .send_manage_request(
            ManageCommand {
                verb: CapabilityVerb(INVITATION_VERB.to_owned()),
                params: ManageParams::Json(params),
            },
            CapabilityScope {
                kind: "peer".to_owned(),
                path: None,
            },
            None,
            Some(STEP),
        )
        .await
        .expect("answered");
    match outcome {
        ManageOutcome::Error(error) => error.code,
        ManageOutcome::Ok(_) => "ok".to_owned(),
    }
}

/// The secret, read out of the invitation's text as an attacker who has it would.
fn secret_of(invitation: &Invitation) -> Vec<u8> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(invitation.to_text().as_bytes())
        .expect("base64");
    let CborValue::Map(map) = wire_mesh_kernel::wire::decode_exact(&bytes).expect("cbor") else {
        panic!("not a map");
    };
    match map.get(&CborValue::Text("secret".to_owned())) {
        Some(CborValue::Bytes(secret)) => secret.clone(),
        other => panic!("no secret: {other:?}"),
    }
}

#[tokio::test]
async fn a_device_without_a_valid_certificate_is_refused_and_leaves_the_invitation_open() {
    let mut inviter = Inviter::listening().await;
    let invitation = inviter.invite(PEER).await;
    let guest = Clean::new();
    let secret = secret_of(&invitation);
    let good = guest.certificate().await;

    let mut claims = good.decode_claims().expect("claims");
    claims.expires = SystemClock.now_unix_ms() - 1;
    let expired = sign_cose_sign1(&*guest.member, &claims.encode_to_vec())
        .await
        .expect("sign");
    claims.expires += 1_000_000;
    let forged = sign_cose_sign1(&*guest.device, &claims.encode_to_vec())
        .await
        .expect("sign");
    let someone_elses = Clean::new().certificate().await;
    let own = issue_device_certificate(&*inviter.member, &SystemClock, guest.id(), DAY)
        .await
        .expect("certificate");
    let not_one = mint_relay_grant(
        &*guest.member,
        &SystemClock,
        guest.id(),
        SystemClock.now_unix_ms() + 1_000_000,
        0,
    )
    .await
    .expect("token");
    // The guest's own member says the device is no longer theirs.
    let withdrawn = Clean::new();
    let revoked = withdrawn.certificate().await;
    let entry = wire_mesh_kernel::domain::mint::mint_revocation_entry(
        &*withdrawn.member,
        wire_mesh_invite::device_certificate_id(withdrawn.member.device_id(), &withdrawn.id()),
        SystemClock.now_unix_ms(),
    )
    .await
    .expect("revoke");
    inviter
        .revocations
        .admit_and_persist(&*inviter.device, entry)
        .await
        .expect("told");

    for (device, certificate, code) in [
        (&guest, None, "certificate_required"),
        (&guest, Some(&expired), "expired"),
        (&guest, Some(&forged), "bad_signature"),
        (&guest, Some(&someone_elses), "bearer_mismatch"),
        (&guest, Some(&own), "own_member"),
        (&guest, Some(&not_one), "wrong_capability"),
        (&withdrawn, Some(&revoked), "revoked"),
    ] {
        let answer = redeem_with(&invitation, &device.device, secret.clone(), certificate).await;
        assert_eq!(answer, code);
        let Outcome::Refused(refusal) = inviter.seen(device.id()).await else {
            panic!("not refused");
        };
        assert_eq!(refusal.code(), code);
    }
    for wrong in [Vec::new(), vec![0; 31], vec![0; 64 * 1024]] {
        let answer = redeem_with(&invitation, &guest.device, wrong, Some(&good)).await;
        assert_eq!(answer, "malformed");
    }
    assert_eq!(inviter.state().await, InvitationState::Open);
    guest.join(&invitation).await.expect("joined");
}

#[tokio::test]
async fn an_answer_signed_by_a_retired_key_is_refused() {
    let inviter = Inviter::listening().await;
    let invitation = inviter.invite(Purpose::OwnDevice).await;
    let mut revocations = RevocationView::new();
    let retirement = mint_key_retirement(&*inviter.member, SystemClock.now_unix_ms())
        .await
        .expect("retire");
    revocations
        .verify_and_insert(&retirement, &*inviter.member)
        .await
        .expect("admitted");
    let answer = join(Join {
        invitation: &invitation,
        device: key(),
        member: None,
        clock: &SystemClock,
        certificate_lifetime: DAY,
        revocations: &revocations,
    })
    .await;
    assert!(matches!(answer, Err(JoinError::BadAnswer(_))), "{answer:?}");
}

#[tokio::test]
async fn a_device_of_the_inviters_own_is_certified_for_a_day_renews_and_can_be_revoked() {
    let mut inviter = Inviter::listening().await;
    let invitation = inviter.invite(Purpose::OwnDevice).await;
    let laptop = key();
    let id = *laptop.device_id();
    let joined = join(Join {
        invitation: &invitation,
        device: Arc::clone(&laptop),
        member: None,
        clock: &SystemClock,
        certificate_lifetime: DAY,
        revocations: &wire_mesh_kernel::domain::RevocationView::new(),
    })
    .await
    .expect("joined");
    let member = *inviter.member.device_id();
    assert_eq!(inviter.seen(id).await, Outcome::Redeemed { member });
    let certificate = joined.credentials.certificate.expect("certificate");
    assert_eq!(joined.credentials.grant, None);

    let verify = |certificate: CoseSign1| {
        let (reader, clock, revocations) = (
            key(),
            Arc::clone(&inviter.clock),
            Arc::clone(&inviter.revocations),
        );
        async move {
            verify_device_certificate(&*reader, &*clock, &*revocations, &certificate, id).await
        }
    };
    let first = verify(certificate.clone()).await.expect("holds");
    assert_eq!(first.member, member);
    let day = u64::try_from(DAY.as_millis()).expect("fits");
    assert!(first.expires <= inviter.clock.now_unix_ms() + day);

    inviter.clock.advance(DAY / 2);
    let renewed = inviter.renewed_by(&laptop, None).await.expect("renewed");
    let renewed = renewed.certificate.expect("certificate");
    let second = verify(renewed.clone()).await.expect("holds");
    assert!(second.expires >= first.expires + day / 2);

    inviter.clock.advance(DAY / 2);
    assert!(matches!(
        verify(certificate).await,
        Err(CredentialRefusal::Token(TokenRejection::Expired { .. }))
    ));
    verify(renewed.clone())
        .await
        .expect("the renewed one still holds");
    // A device that slept past its certificate's end is still the member's.
    inviter.clock.advance(3 * DAY);
    let after_sleep = inviter.renewed_by(&laptop, None).await.expect("renewed");
    let after_sleep = after_sleep.certificate.expect("certificate");
    verify(after_sleep.clone()).await.expect("holds");

    let entries = inviter.book.revoke_device(id).await.expect("revoked");
    let signers: Vec<DeviceId> = entries.iter().map(signer).collect();
    assert_eq!(signers, [member, *inviter.device.device_id()]);
    assert!(matches!(
        verify(after_sleep).await,
        Err(CredentialRefusal::Token(TokenRejection::Revoked { .. }))
    ));
    assert_eq!(
        inviter.renewed_by(&laptop, None).await,
        Err(JoinError::Refused("withdrawn".to_owned()))
    );
}

#[tokio::test]
async fn only_a_device_that_was_given_something_can_renew_it() {
    let mut inviter = Inviter::listening().await;
    let guest = Clean::new();
    let invitation = inviter.invite(PEER).await;
    guest.join(&invitation).await.expect("joined");
    inviter.seen(guest.id()).await;

    let stranger = Clean::new();
    let own = stranger.certificate().await;
    let copied = guest.certificate().await;
    for certificate in [None, Some(&own), Some(&copied)] {
        assert_eq!(
            inviter.renewed_by(&stranger.device, certificate).await,
            Err(JoinError::Refused("not_invited".to_owned()))
        );
    }
    // The grant is the member's, so another of the guest's devices renews it too.
    let second = key();
    let certified =
        issue_device_certificate(&*guest.member, &SystemClock, *second.device_id(), DAY)
            .await
            .expect("certificate");
    let renewed = inviter.renewed_by(&second, Some(&certified)).await;
    assert!(renewed.expect("renewed").grant.is_some());
}

#[tokio::test]
async fn a_restarted_inviter_remembers_what_was_redeemed_and_keeps_no_secret() {
    let inviter = Inviter::listening().await;
    let invitation = inviter.invite(PEER).await;
    let secret = secret_of(&invitation);
    for key in inviter.storage.keys("").await.expect("keys") {
        let value = inviter
            .storage
            .get(&key)
            .await
            .expect("read")
            .expect("there");
        let kept = format!("{key} {}", String::from_utf8_lossy(&value));
        assert!(!kept.contains(&bytes_to_hex(&secret)), "{kept}");
        assert!(!value.windows(secret.len()).any(|part| part == secret));
    }
    Clean::new().join(&invitation).await.expect("joined");

    let again = InvitationBook::new(BookOptions {
        storage: Arc::clone(&inviter.storage),
        member: Arc::clone(&inviter.member) as Arc<dyn Identity>,
        device: Arc::clone(&inviter.device) as Arc<dyn Identity>,
        clock: Arc::new(SystemClock),
        revocations: Arc::clone(&inviter.revocations),
        removals: Arc::new(NoGroups),
        certificate_lifetime: DAY,
        grant_lifetime: MONTH,
        addresses: Vec::new(),
        relays: Vec::new(),
        log: Arc::new(|_| {}),
    });
    assert!(matches!(
        again.invitations().await.expect("read")[0].state,
        InvitationState::Redeemed { .. }
    ));
    // With no address and no relay, nobody could redeem another.
    assert!(again.invite(PEER, HOUR).await.is_err());
}

#[tokio::test]
async fn a_relay_whose_grant_has_ended_or_is_too_narrow_does_not_stop_the_other_routes() {
    let owner = key();
    let device = key();
    let held = |delegations| {
        let (owner, bearer) = (Arc::clone(&owner), *device.device_id());
        async move {
            let expires =
                SystemClock.now_unix_ms() + u64::try_from(HOUR.as_millis()).expect("fits");
            HeldRelay {
                address: "192.0.2.1:7443".to_owned(),
                relay: *owner.device_id(),
                grant: mint_relay_grant(&*owner, &SystemClock, bearer, expires, delegations)
                    .await
                    .expect("grant"),
            }
        }
    };
    let ending = held(2).await;
    let inviter = Inviter::start(true, vec![ending.clone()], Arc::clone(&device)).await;
    let guest = Clean::new();
    assert_eq!(inviter.invite(PEER).await.routes.len(), 2);
    inviter.clock.advance(HOUR);
    let invitation = inviter.invite(PEER).await;
    assert_eq!(invitation.routes.len(), 1);
    let joined = guest.join(&invitation).await.expect("joined");
    assert_eq!(joined.credentials.routes, invitation.routes);
    let certificate = guest.certificate().await;
    inviter
        .renewed_by(&guest.device, Some(&certificate))
        .await
        .expect("renewed");

    let alone = Inviter::start(false, vec![ending], Arc::clone(&device)).await;
    alone.clock.advance(HOUR);
    assert_eq!(alone.book.invite(PEER, HOUR).await, Err(BookError::NoRoute));
    let narrow = Inviter::start(false, vec![held(1).await], Arc::clone(&device)).await;
    assert!(matches!(
        narrow.book.invite(PEER, HOUR).await,
        Err(BookError::RelayGrant { .. })
    ));
}

/// A relay run by someone who is neither the inviter nor the guest.
struct Relayed {
    _relay: Relay,
    owner: Arc<NodeIdentity>,
    kept: Arc<dyn KeyValueStorage>,
    clock: Arc<ShiftedClock>,
    inviter: Inviter,
    membership: Membership,
    told: mpsc::UnboundedReceiver<RefusedToken>,
}

impl Relayed {
    async fn start() -> Self {
        let owner = key();
        let clock = Arc::new(ShiftedClock::default());
        let kept: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
        let relay = Relay::start(
            &RelaySettings {
                enabled: true,
                listen: "127.0.0.1:0".to_owned(),
            },
            Arc::clone(&owner),
            Arc::clone(&kept),
            Arc::clone(&clock) as Arc<dyn Clock>,
            RelayOptions {
                recheck_interval: RECHECK_EVERY,
                ..RelayOptions::default()
            },
            Arc::new(|_| {}),
        )
        .await
        .expect("start")
        .expect("switched on");
        let device = key();
        let year = u64::try_from((12 * MONTH).as_millis()).expect("fits");
        let grant = mint_relay_grant(
            &*owner,
            &SystemClock,
            *device.device_id(),
            SystemClock.now_unix_ms() + year,
            2,
        )
        .await
        .expect("grant");
        let held = HeldRelay {
            address: relay.address().to_owned(),
            relay: *owner.device_id(),
            grant: grant.clone(),
        };
        let inviter = Inviter::start(false, vec![held], Arc::clone(&device)).await;
        let (tell, told) = mpsc::unbounded_channel();
        let handler = InvitationHandler {
            book: Arc::clone(&inviter.book),
            peer: None,
        };
        let membership = join_relay(JoinRelay {
            address: relay.address().to_owned(),
            relay: *owner.device_id(),
            identity: device,
            token: Some(grant),
            domains: vec!["core/management".to_owned()],
            registry: HandlerRegistry::new()
                .registered_only()
                .register(INVITATION_VERB, Arc::new(handler)),
            on_token_refused: Some(Arc::new(move |refused| {
                let _ = tell.send(refused);
            })),
            direct: None,
        })
        .await
        .expect("the inviter joins");
        Relayed {
            _relay: relay,
            owner,
            kept,
            clock,
            inviter,
            membership,
            told,
        }
    }

    /// Tells the relay of `entries`, as its owner would.
    async fn tell(&self, entries: &[RevocationEntry]) {
        let store = RevocationStore::load(Arc::clone(&self.kept), &*self.owner).await;
        let store = store.expect("load");
        for entry in entries {
            let told = store.admit_and_persist(&*self.owner, entry.clone()).await;
            told.expect("admitted");
        }
    }

    /// Asks the relay to admit `identity` by the ticket in `route`, again and again until it does, or until it says that the ticket is revoked when `revoked`.
    async fn answers(&self, identity: &Arc<NodeIdentity>, route: &Route, revoked: bool) {
        let Route::Relay {
            address,
            relay,
            ticket,
        } = route
        else {
            panic!("{route:?}");
        };
        let mut last = String::new();
        let answered = tokio::time::timeout(STEP, async {
            loop {
                let joined = join_relay(JoinRelay {
                    address: address.clone(),
                    relay: *relay,
                    identity: Arc::clone(identity),
                    token: Some(ticket.clone()),
                    domains: vec!["core/management".to_owned()],
                    registry: HandlerRegistry::new(),
                    on_token_refused: None,
                    direct: None,
                })
                .await;
                match joined {
                    Ok(_) if !revoked => return,
                    Err(why) if revoked && why.to_string().contains("revoked") => return,
                    Ok(_) => "it was admitted".clone_into(&mut last),
                    Err(why) => last = why.to_string(),
                }
                tokio::time::sleep(RECHECK_EVERY).await;
            }
        });
        assert!(answered.await.is_ok(), "{last}");
    }

    async fn told(&mut self) -> RefusedToken {
        tokio::time::timeout(STEP, self.told.recv())
            .await
            .expect("the inviter is told")
            .expect("joined")
    }
}

#[tokio::test]
async fn a_clean_machine_joins_through_a_relay_it_has_no_grant_for_and_stays_on_it() {
    let mut relayed = Relayed::start().await;
    let invitation = relayed.inviter.invite(PEER).await;
    let guest = Clean::new();
    let joined = guest.join(&invitation).await.expect("joined");
    let member = *guest.member.device_id();
    assert_eq!(
        relayed.inviter.seen(guest.id()).await,
        Outcome::Redeemed { member }
    );

    // The ticket it was given is its own, and outlasts the invitation's.
    relayed.clock.advance(3 * HOUR);
    let [Route::Relay {
        address,
        relay,
        ticket,
    }] = &joined.credentials.routes[..]
    else {
        panic!("{:?}", joined.credentials.routes);
    };
    let membership = join_relay(JoinRelay {
        address: address.clone(),
        relay: *relay,
        identity: Arc::clone(&guest.device),
        token: Some(ticket.clone()),
        domains: vec!["core/management".to_owned()],
        registry: HandlerRegistry::new(),
        on_token_refused: None,
        direct: None,
    })
    .await
    .expect("admitted");
    let certificate = guest.certificate().await;
    let renewed = renew(
        Via {
            session: &membership.session,
            through_relay_to: Some(*relayed.inviter.device.device_id()),
        },
        &*guest.device,
        &SystemClock,
        &RevocationView::new(),
        *relayed.inviter.member.device_id(),
        *relayed.inviter.device.device_id(),
        Some(&certificate),
    )
    .await
    .expect("renewed");
    assert!(renewed.grant.is_some());
    assert_eq!(relayed.inviter.seen(guest.id()).await, Outcome::Renewed);

    let late = Clean::new();
    assert!(matches!(
        late.join(&invitation).await,
        Err(JoinError::Unreachable(_))
    ));
    relayed.membership.session.close().await.expect("close");
}

#[tokio::test]
async fn an_expired_or_over_scoped_relay_ticket_is_refused_and_shown_to_the_inviter() {
    let mut relayed = Relayed::start().await;
    let invitation = relayed.inviter.invite(PEER).await;
    let guest = Clean::new();

    // The inviter's own ticket, made to outlast the relay's grant, as only a modified copy would make it.
    let mut wider = invitation.clone();
    let Route::Relay { ticket, .. } = &mut wider.routes[0] else {
        panic!("not a relay");
    };
    let mut claims = ticket.decode_claims().expect("claims");
    claims.expires += u64::try_from((13 * MONTH).as_millis()).expect("fits");
    *ticket = sign_cose_sign1(&*relayed.inviter.device, &claims.encode_to_vec())
        .await
        .expect("sign");

    let refused_with = |result: Result<Joined, JoinError>, code: &str| match result {
        Err(JoinError::Unreachable(routes)) => {
            assert_eq!(routes.len(), 1);
            assert!(routes[0].1.contains(code), "{routes:?}");
        }
        other => panic!("not refused by the relay: {other:?}"),
    };
    let told = |code: &str| RefusedToken {
        device: guest.id(),
        code: code.to_owned(),
    };
    refused_with(guest.join(&wider).await, "delegation_exceeds_parent");
    assert_eq!(relayed.told().await, told("delegation_exceeds_parent"));

    // The secret is refused by the inviter while the ticket still works, and the ticket by the relay after that.
    relayed.inviter.clock.advance(HOUR);
    assert_eq!(guest.join(&invitation).await, refused("invitation_expired"));
    relayed.clock.advance(2 * HOUR);
    refused_with(guest.join(&invitation).await, "expired");
    assert_eq!(relayed.told().await, told("expired"));
}

#[tokio::test]
async fn a_relay_that_is_told_refuses_every_ticket_a_withdrawn_invitation_gave() {
    let relayed = Relayed::start().await;
    let book = &relayed.inviter.book;
    let guest = Clean::new();
    let used = relayed.inviter.invite(PEER).await;
    let first = guest.join(&used).await.expect("joined").credentials.routes;
    // Given again, with a later ticket.
    let second = guest.join(&used).await.expect("again").credentials.routes;
    let other = Clean::new();
    let kept = relayed.inviter.invite(PEER).await;
    let others = other.join(&kept).await.expect("joined").credentials.routes;
    let unused = relayed.inviter.invite(PEER).await;

    for route in first.iter().chain(&second) {
        relayed.answers(&guest.device, route, false).await;
    }
    for invitation in [&used, &unused] {
        let entries = book.withdraw(&invitation.secret.id()).await;
        relayed.tell(&entries.expect("withdrawn")).await;
    }
    for route in first.iter().chain(&second) {
        relayed.answers(&guest.device, route, true).await;
    }
    // Whoever has the secret gets no further than the relay either.
    match Clean::new().join(&unused).await {
        Err(JoinError::Unreachable(routes)) => {
            assert!(routes[0].1.contains("revoked"), "{routes:?}");
        }
        other => panic!("not refused by the relay: {other:?}"),
    }
    relayed.answers(&other.device, &others[0], false).await;
}
