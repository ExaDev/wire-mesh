//! Who a relay serves, over real mutual TLS connections on this machine.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::cose::sign_cose_sign1;
use wire_mesh_kernel::domain::mint::{
    mint_capability_token, mint_revocation_entry, MintCapabilityToken, MintError, MintRefusal,
};
use wire_mesh_kernel::domain::path_trace::{build_path_trace_command, path_trace_scope};
use wire_mesh_kernel::domain::{sign_peer_advert, RevocationStore};
use wire_mesh_kernel::ports::{Clock, Connection, Identity, KeyValueStorage, Transport};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{
    ManageCommand, ManageOutcome, ManageParams, ManageRequestFrame,
};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1, TokenClaims};
use wire_mesh_kernel::wire::transport::{
    GossipFrame, PeerAdvert, PingFrame, RelayConnectFrame, RelayDataFrame,
};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::Frame;
use wire_mesh_relay::{
    hand_on_relay_ticket, join_relay, mint_relay_grant, mint_relay_ticket, AdmissionRefusal,
    EndReason, JoinError, JoinRelay, Membership, RefusedToken, Relay, RelayEvent, RelayOptions,
    RelaySettings, RELAY_USE_CAPABILITY, RELAY_USE_VERB,
};
use wire_mesh_tokio::adapters::{HolePunchConfig, HolePuncher, TlsIdentity, TlsTransport};
use wire_mesh_tokio::domain::direct_paths::DirectOptions;
use wire_mesh_tokio::domain::{HandlerRegistry, SessionEvent};

const HOUR_MS: u64 = 60 * 60 * 1000;

/// Longer than any step here takes, so a step that never happens fails instead of hanging.
const STEP: Duration = Duration::from_secs(20);

/// The system's time, moved forward by what a test adds.
#[derive(Default)]
struct ShiftedClock(AtomicU64);

impl Clock for ShiftedClock {
    fn now_unix_ms(&self) -> u64 {
        SystemClock.now_unix_ms() + self.0.load(Ordering::SeqCst)
    }
}

struct Running {
    relay: Relay,
    identity: Arc<NodeIdentity>,
    storage: Arc<dyn KeyValueStorage>,
    clock: Arc<ShiftedClock>,
    events: mpsc::UnboundedReceiver<RelayEvent>,
}

fn peer() -> Arc<NodeIdentity> {
    Arc::new(NodeIdentity::generate_ed25519())
}

fn in_an_hour() -> u64 {
    SystemClock.now_unix_ms() + HOUR_MS
}

/// Before any grant made by [`in_an_hour`] expires.
fn in_half_an_hour() -> u64 {
    SystemClock.now_unix_ms() + HOUR_MS / 2
}

async fn start(options: RelayOptions) -> Running {
    start_as(peer(), options).await
}

async fn start_as(identity: Arc<NodeIdentity>, options: RelayOptions) -> Running {
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
    let clock = Arc::new(ShiftedClock::default());
    let (log, events) = mpsc::unbounded_channel();
    let relay = Relay::start(
        &RelaySettings {
            enabled: true,
            listen: "127.0.0.1:0".to_owned(),
        },
        Arc::clone(&identity),
        Arc::clone(&storage),
        Arc::clone(&clock) as Arc<dyn Clock>,
        options,
        Arc::new(move |event| {
            let _ = log.send(event);
        }),
    )
    .await
    .expect("start")
    .expect("switched on");
    Running {
        relay,
        identity,
        storage,
        clock,
        events,
    }
}

fn quick() -> RelayOptions {
    RelayOptions {
        recheck_interval: Duration::from_millis(50),
        ..RelayOptions::default()
    }
}

impl Running {
    async fn grant(&self, bearer: &NodeIdentity) -> CoseSign1 {
        mint_relay_grant(
            &*self.identity,
            &SystemClock,
            *bearer.device_id(),
            in_an_hour(),
            2,
        )
        .await
        .expect("grant")
    }

    async fn join(
        &self,
        identity: &Arc<NodeIdentity>,
        token: Option<CoseSign1>,
    ) -> Result<Membership, JoinError> {
        self.join_with(identity, token, None).await
    }

    async fn join_with(
        &self,
        identity: &Arc<NodeIdentity>,
        token: Option<CoseSign1>,
        direct: Option<DirectOptions>,
    ) -> Result<Membership, JoinError> {
        let join = self.joining(identity, token);
        join_relay(JoinRelay { direct, ..join }).await
    }

    fn joining(&self, identity: &Arc<NodeIdentity>, token: Option<CoseSign1>) -> JoinRelay {
        JoinRelay {
            address: self.relay.address().to_owned(),
            relay: *self.identity.device_id(),
            identity: Arc::clone(identity),
            token,
            domains: vec!["core/management".to_owned()],
            registry: HandlerRegistry::new(),
            on_token_refused: None,
            direct: None,
        }
    }

    /// Joins as `identity` and collects what the relay says it refused.
    async fn join_told(
        &self,
        identity: &Arc<NodeIdentity>,
        token: CoseSign1,
    ) -> (Membership, mpsc::UnboundedReceiver<RefusedToken>) {
        let (tell, told) = mpsc::unbounded_channel();
        let join = self.joining(identity, Some(token));
        let membership = join_relay(JoinRelay {
            on_token_refused: Some(Arc::new(move |refused| {
                let _ = tell.send(refused);
            })),
            ..join
        })
        .await
        .expect("admitted");
        (membership, told)
    }

    /// The code `token` is refused with when `identity` presents it.
    async fn refusal(&self, identity: &Arc<NodeIdentity>, token: Option<CoseSign1>) -> String {
        match self.join(identity, token).await {
            Err(JoinError::Refused(code)) => code,
            Err(other) => panic!("not refused by the relay: {other}"),
            Ok(_) => panic!("admitted"),
        }
    }

    async fn ended(&mut self, device: &NodeIdentity) -> EndReason {
        tokio::time::timeout(STEP, async {
            loop {
                match self.events.recv().await.expect("the relay is running") {
                    RelayEvent::Ended {
                        device: ended,
                        reason,
                    } if ended == *device.device_id() => return reason,
                    _ => {}
                }
            }
        })
        .await
        .expect("the connection ended")
    }

    /// A connection to the relay with no session over it, to send what a session would not.
    async fn connect(&self, identity: &NodeIdentity) -> Box<dyn Connection> {
        TlsTransport::new(
            TlsIdentity::from_ed25519_secret(&identity.export_secret()[..]).expect("identity"),
        )
        .connect(self.relay.address())
        .await
        .expect("connect")
    }
}

/// Asks `target` for an answer through the relay.
async fn reach(from: &Membership, target: &NodeIdentity) {
    let outcome = from
        .session
        .send_manage_request_via(
            *target.device_id(),
            build_path_trace_command(),
            path_trace_scope(),
            None,
            Some(STEP),
        )
        .await;
    assert!(matches!(outcome, Ok(ManageOutcome::Ok(_))), "{outcome:?}");
}

/// Waits for the relay to end `membership`.
async fn disconnected(membership: &mut Membership) {
    tokio::time::timeout(STEP, async {
        while let Some(event) = membership.events.recv().await {
            if matches!(event, SessionEvent::Disconnected { .. }) {
                return;
            }
        }
        panic!("the session never ended");
    })
    .await
    .expect("the member is told");
}

async fn advert(identity: &NodeIdentity) -> PeerAdvert {
    let mut advert = PeerAdvert {
        device: *identity.device_id(),
        addresses: Vec::new(),
        snapshot_seconds: i64::try_from(SystemClock.now_unix_ms() / 1000).expect("fits") + 60,
        identity_key: identity.identity_key().clone(),
        signature: Vec::new(),
        extra: CanonicalMap::new(),
    };
    sign_peer_advert(identity, &mut advert).await.expect("sign");
    advert
}

async fn ticket(holder: &NodeIdentity, grant: &CoseSign1, bearer: &NodeIdentity) -> CoseSign1 {
    mint_relay_ticket(
        holder,
        &SystemClock,
        grant,
        *bearer.device_id(),
        in_half_an_hour(),
        0,
    )
    .await
    .expect("ticket")
}

struct Custom<'a> {
    issuer: &'a NodeIdentity,
    bearer: DeviceId,
    capability: &'a str,
    path: Option<String>,
}

async fn mint(token: Custom<'_>) -> CoseSign1 {
    mint_capability_token(MintCapabilityToken {
        identity: token.issuer,
        clock: &SystemClock,
        token_id: vec![7; 16],
        bearer: token.bearer,
        capability: CapabilityVerb(token.capability.to_owned()),
        scope: CapabilityScope {
            kind: "node".to_owned(),
            path: token.path,
        },
        expires: in_an_hour(),
        not_before: None,
        delegations_remaining: None,
        parent: None,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
    .expect("mint")
}

#[tokio::test]
async fn members_that_ask_for_direct_paths_open_one_which_ends_with_the_membership() {
    let relay = start(RelayOptions::default()).await;
    let (member, other) = (peer(), peer());
    // The relay is the STUN server too.
    let direct = |identity: &NodeIdentity| DirectOptions {
        finder: Arc::new(HolePuncher::new(
            HolePunchConfig {
                bind: "127.0.0.1:0".parse().expect("address"),
                stun_servers: vec![relay.relay.address().to_owned()],
            },
            TlsIdentity::of(identity).expect("tls"),
        )),
        may_connect: Arc::new(|_| true),
        clock: Arc::new(SystemClock),
    };
    let mut joined = Vec::new();
    for identity in [&member, &other] {
        let token = relay.grant(identity).await;
        joined.push(
            relay
                .join_with(identity, Some(token), Some(direct(identity)))
                .await
                .expect("joined"),
        );
    }
    let mut far = joined.pop().expect("two joined");
    let mut near = joined.pop().expect("two joined");
    reach(&near, &other).await;
    let opened = |peer: &NodeIdentity| SessionEvent::DirectPathOpened {
        peer: *peer.device_id(),
    };
    told(&mut near, opened(&other)).await;
    told(&mut far, opened(&member)).await;
    reach(&near, &other).await;
    assert!(near.session.is_direct(other.device_id()));
    drop(relay);
    disconnected(&mut near).await;
    assert!(!near.session.is_direct(other.device_id()));
}

/// Waits for `membership` to report `wanted`.
async fn told(membership: &mut Membership, wanted: SessionEvent) {
    tokio::time::timeout(STEP, async {
        while membership.events.recv().await.expect("the session goes on") != wanted {}
    })
    .await
    .expect("the event came");
}

#[tokio::test]
async fn a_grant_holder_and_a_ticket_holder_reach_each_other() {
    let relay = start(RelayOptions::default()).await;
    let (member, guest) = (peer(), peer());
    let grant = relay.grant(&member).await;
    let ticket = ticket(&member, &grant, &guest).await;
    let on_grant = relay.join(&member, Some(grant)).await.expect("grant");
    let on_ticket = relay.join(&guest, Some(ticket)).await.expect("ticket");
    reach(&on_grant, &guest).await;
    reach(&on_ticket, &member).await;
}

#[tokio::test]
async fn a_relay_and_a_member_may_hold_es256_keys() {
    let es256 = || Arc::new(NodeIdentity::generate_es256());
    let relay = start_as(es256(), RelayOptions::default()).await;
    let member = es256();
    let grant = relay.grant(&member).await;
    relay.join(&member, Some(grant)).await.expect("admitted");
}

#[tokio::test]
async fn a_device_without_a_token_of_this_relay_is_refused() {
    let relay = start(RelayOptions::default()).await;
    let (stranger, member) = (peer(), peer());
    let own = *stranger.device_id();
    let grant = relay.grant(&member).await;

    assert_eq!(relay.refusal(&stranger, None).await, "token_required");
    let self_made = mint_relay_grant(&*stranger, &SystemClock, own, in_an_hour(), 1)
        .await
        .expect("mint");
    assert_eq!(
        relay.refusal(&stranger, Some(self_made)).await,
        "wrong_root"
    );
    assert_eq!(
        relay.refusal(&stranger, Some(grant.clone())).await,
        "bearer_mismatch"
    );
    let issuer = &relay.identity;
    let other_verb = mint(Custom {
        issuer,
        bearer: own,
        capability: "topology:get",
        path: None,
    })
    .await;
    assert_eq!(
        relay.refusal(&stranger, Some(other_verb)).await,
        "wrong_capability"
    );
    let narrower = mint(Custom {
        issuer,
        bearer: own,
        capability: RELAY_USE_CAPABILITY,
        path: Some("/elsewhere".to_owned()),
    })
    .await;
    assert_eq!(
        relay.refusal(&stranger, Some(narrower)).await,
        "wrong_scope"
    );
}

/// `token` with its claims changed and signed again by `issuer`, as a device that ignores the rules of minting would make it.
async fn forged(
    issuer: &NodeIdentity,
    token: &CoseSign1,
    change: impl FnOnce(&mut TokenClaims),
) -> CoseSign1 {
    let mut claims = token.decode_claims().expect("claims");
    change(&mut claims);
    sign_cose_sign1(issuer, &claims.encode_to_vec())
        .await
        .expect("sign")
}

#[tokio::test]
async fn a_ticket_cannot_be_passed_on_or_exceed_its_grant() {
    let relay = start(RelayOptions::default()).await;
    let (member, guest, third) = (peer(), peer(), peer());
    let grant = relay.grant(&member).await;
    let given = ticket(&member, &grant, &guest).await;

    let refused = |result: Result<CoseSign1, MintError>| match result {
        Err(MintError::Refused(refusal)) => refusal,
        other => panic!("not refused: {other:?}"),
    };
    let to = *third.device_id();
    // The ticket's own expiry, since a later reading of the clock would outlive it and be refused for that instead.
    let expires = given.decode_claims().expect("claims").expires;
    assert_eq!(
        refused(mint_relay_ticket(&*guest, &SystemClock, &given, to, expires, 0).await),
        MintRefusal::DelegationExceedsParent
    );
    assert_eq!(
        refused(mint_relay_ticket(&*member, &SystemClock, &grant, to, 2 * in_an_hour(), 0).await),
        MintRefusal::ExpiresExceedsParent
    );

    // The relay does not rely on the device that made a ticket having kept to the rules.
    let passed_on = forged(&guest, &given, |claims| {
        claims.token_id = vec![1; 16];
        claims.issuer = *guest.device_id();
        claims.issuer_key = guest.identity_key().clone();
        claims.bearer = to;
        claims.parent = Some(given.encode_to_vec());
    })
    .await;
    let outliving = forged(&member, &given, |claims| {
        claims.bearer = to;
        claims.expires = 2 * in_an_hour();
    })
    .await;
    for token in [passed_on, outliving] {
        assert_eq!(
            relay.refusal(&third, Some(token)).await,
            "delegation_exceeds_parent"
        );
    }
}

/// Mints a ticket that its bearer, a key nobody knows a device for yet, can hand on once.
async fn open_ticket(holder: &NodeIdentity, grant: &CoseSign1, to: &NodeIdentity) -> CoseSign1 {
    mint_relay_ticket(
        holder,
        &SystemClock,
        grant,
        *to.device_id(),
        in_half_an_hour(),
        1,
    )
    .await
    .expect("ticket")
}

#[tokio::test]
async fn a_ticket_handed_on_admits_the_device_it_was_handed_to_and_no_further_one() {
    let relay = start(RelayOptions::default()).await;
    let (member, carrier, guest, third) = (peer(), peer(), peer(), peer());
    let grant = relay.grant(&member).await;
    let ticket = open_ticket(&member, &grant, &carrier).await;
    let on_grant = relay.join(&member, Some(grant)).await.expect("grant");
    let handed_on = hand_on_relay_ticket(&*carrier, &ticket, *guest.device_id())
        .await
        .expect("handed on");
    let _on_ticket = relay
        .join(&guest, Some(handed_on.clone()))
        .await
        .expect("ticket");
    reach(&on_grant, &guest).await;

    let again = hand_on_relay_ticket(&*guest, &handed_on, *third.device_id())
        .await
        .expect("signed");
    assert_eq!(
        relay.refusal(&third, Some(again)).await,
        "delegation_exceeds_parent"
    );
}

#[tokio::test]
async fn the_member_that_signed_a_ticket_is_told_when_it_is_refused() {
    let relay = start(RelayOptions::default()).await;
    let (member, bystander, carrier, guest) = (peer(), peer(), peer(), peer());
    let grant = relay.grant(&member).await;
    let ticket = open_ticket(&member, &grant, &carrier).await;
    let handed_on = hand_on_relay_ticket(&*carrier, &ticket, *guest.device_id())
        .await
        .expect("handed on");
    let (_member, mut told) = relay.join_told(&member, grant.clone()).await;
    let (_bystander, mut overheard) = relay
        .join_told(&bystander, relay.grant(&bystander).await)
        .await;

    // Two tokens of the guest's own making come first: one names the member as its signer and one is signed under the member's grant by a key it was not given to. Neither tells the member anything, so the first notice is about the ticket.
    let forged_name = forged(&guest, &handed_on, |claims| {
        claims.issuer = *member.device_id();
        claims.issuer_key = member.identity_key().clone();
    })
    .await;
    assert_eq!(
        relay.refusal(&guest, Some(forged_name)).await,
        "bad_signature"
    );
    let not_the_bearer = hand_on_relay_ticket(&*guest, &grant, *guest.device_id())
        .await
        .expect("signed");
    assert_eq!(
        relay.refusal(&guest, Some(not_the_bearer)).await,
        "delegation_exceeds_parent"
    );

    let wider = forged(&carrier, &handed_on, |claims| {
        claims.delegations_remaining = Some(5);
    })
    .await;
    assert_eq!(
        relay.refusal(&guest, Some(wider)).await,
        "delegation_exceeds_parent"
    );
    // Past the ticket's end and not the grant's, which the member is still served under.
    relay.clock.0.store(3 * HOUR_MS / 4, Ordering::SeqCst);
    assert_eq!(relay.refusal(&guest, Some(handed_on)).await, "expired");
    for code in ["delegation_exceeds_parent", "expired"] {
        let refused = tokio::time::timeout(STEP, told.recv())
            .await
            .expect("told")
            .expect("joined");
        assert_eq!(
            refused,
            RefusedToken {
                device: *guest.device_id(),
                code: code.to_owned(),
            }
        );
    }
    assert!(overheard.try_recv().is_err());
}

#[tokio::test]
async fn an_expired_token_is_refused_and_one_that_expires_in_use_ends_the_connection() {
    let mut relay = start(quick()).await;
    let (member, late) = (peer(), peer());
    let grant = relay.grant(&member).await;
    let late_grant = relay.grant(&late).await;
    let mut membership = relay.join(&member, Some(grant)).await.expect("admitted");
    relay.clock.0.store(2 * HOUR_MS, Ordering::SeqCst);
    let EndReason::Refused(AdmissionRefusal::Token(rejection)) = relay.ended(&member).await else {
        panic!("ended for another reason");
    };
    assert_eq!(rejection.reason_code(), "expired");
    disconnected(&mut membership).await;
    assert_eq!(relay.refusal(&late, Some(late_grant)).await, "expired");
}

#[tokio::test]
async fn a_revoked_grant_ends_its_holder_and_every_ticket_under_it() {
    let mut relay = start(quick()).await;
    let (member, guest) = (peer(), peer());
    let grant = relay.grant(&member).await;
    let ticket = ticket(&member, &grant, &guest).await;
    let _on_ticket = relay
        .join(&guest, Some(ticket.clone()))
        .await
        .expect("admitted");
    let entry = mint_revocation_entry(
        &*relay.identity,
        grant.decode_claims().expect("claims").token_id,
        SystemClock.now_unix_ms(),
    )
    .await
    .expect("revoke");
    RevocationStore::load(Arc::clone(&relay.storage), &*relay.identity)
        .await
        .expect("load")
        .admit_and_persist(&*relay.identity, entry)
        .await
        .expect("store");
    let EndReason::Refused(AdmissionRefusal::Token(rejection)) = relay.ended(&guest).await else {
        panic!("ended for another reason");
    };
    assert_eq!(rejection.reason_code(), "revoked");
    assert_eq!(relay.refusal(&member, Some(grant)).await, "revoked");
    assert_eq!(relay.refusal(&guest, Some(ticket)).await, "revoked");
}

#[tokio::test]
async fn a_connection_that_presents_nothing_is_told_nothing_and_closed() {
    let relay = start(RelayOptions {
        admission_timeout: Duration::from_secs(2),
        ..RelayOptions::default()
    })
    .await;
    let (member, stranger) = (peer(), peer());
    let grant = relay.grant(&member).await;
    let _membership = relay.join(&member, Some(grant)).await.expect("admitted");

    // Announcing itself is what gets a device the directory from an open hub.
    let mut silent = relay.connect(&stranger).await;
    let mut frames = silent.receive().expect("frames");
    silent
        .send(Frame::Gossip(GossipFrame {
            peers: vec![advert(&stranger).await],
        }))
        .await
        .expect("send");
    let next = std::future::poll_fn(|cx| frames.as_mut().poll_next(cx));
    let received = tokio::time::timeout(STEP, next).await.expect("closed");
    assert_eq!(received, None, "a stranger was sent a frame");

    let mut asking = relay.connect(&stranger).await;
    let mut frames = asking.receive().expect("frames");
    asking
        .send(Frame::RelayConnect(RelayConnectFrame {
            target_device: *member.device_id(),
            source_device: None,
        }))
        .await
        .expect("send");
    let next = std::future::poll_fn(|cx| frames.as_mut().poll_next(cx));
    let received = tokio::time::timeout(STEP, next).await.expect("closed");
    assert_eq!(received, None, "a stranger was sent a frame");
}

#[tokio::test]
async fn a_member_cannot_speak_for_another_device() {
    let relay = start(RelayOptions::default()).await;
    let (member, watcher, other) = (peer(), peer(), peer());
    let watching = relay
        .join(&watcher, Some(relay.grant(&watcher).await))
        .await
        .expect("admitted");
    let membership = relay
        .join(&member, Some(relay.grant(&member).await))
        .await
        .expect("admitted");
    membership
        .session
        .announce(advert(&other).await)
        .await
        .expect("send");
    // The member's frames are handled in order, so by the time it has an answer the advert has been dealt with.
    reach(&membership, &watcher).await;
    let known: Vec<DeviceId> = watching
        .session
        .directory()
        .await
        .iter()
        .map(|entry| entry.advert.device)
        .collect();
    assert!(known.contains(member.device_id()));
    assert!(!known.contains(other.device_id()));
}

/// Announces `identity` over a bare connection and presents a grant, without waiting for the answer.
async fn admitted_bare(relay: &Running, identity: &NodeIdentity) -> Box<dyn Connection> {
    let link = relay.connect(identity).await;
    link.send(Frame::Gossip(GossipFrame {
        peers: vec![advert(identity).await],
    }))
    .await
    .expect("send");
    let mut params = CanonicalMap::new();
    params
        .insert(
            "verb".to_owned(),
            CborValue::Text(RELAY_USE_VERB.to_owned()),
        )
        .expect("one key");
    link.send(Frame::ManageRequest(Box::new(ManageRequestFrame {
        request_id: 0,
        command: ManageCommand {
            verb: CapabilityVerb(RELAY_USE_CAPABILITY.to_owned()),
            params: ManageParams::Json(params),
        },
        scope: path_trace_scope(),
        token: Some(relay.grant(identity).await),
    })))
    .await
    .expect("send");
    link
}

#[tokio::test]
async fn a_member_that_stops_reading_is_dropped_and_the_others_carry_on() {
    let mut relay = start(RelayOptions {
        send_timeout: Duration::from_secs(1),
        ..RelayOptions::default()
    })
    .await;
    let (stalled, sender, target) = (peer(), peer(), peer());
    // Its frames are never taken, so once its connection holds all it can they back up to the relay.
    let _never_read = admitted_bare(&relay, &stalled).await;
    let _target = relay
        .join(&target, Some(relay.grant(&target).await))
        .await
        .expect("admitted");
    // The relay handles these in order, and knows `stalled` once it has been admitted.
    let admitted = async {
        while !matches!(
            relay.events.recv().await,
            Some(RelayEvent::Admitted { device, .. }) if device == *stalled.device_id()
        ) {}
    };
    tokio::time::timeout(STEP, admitted)
        .await
        .expect("admitted");
    let mut link = admitted_bare(&relay, &sender).await;
    let mut frames = link.receive().expect("frames");
    link.send(Frame::RelayConnect(RelayConnectFrame {
        target_device: *stalled.device_id(),
        source_device: None,
    }))
    .await
    .expect("send");
    // Nothing here is signed or sealed, so filling the connection costs only the bytes it holds.
    let filling = async {
        loop {
            link.send(Frame::RelayData(RelayDataFrame {
                payload: vec![0; 64 * 1024],
                to_device: Some(*stalled.device_id()),
                from_device: None,
            }))
            .await
            .expect("send");
        }
    };
    let reason = tokio::select! {
        reason = relay.ended(&stalled) => reason,
        () = filling => unreachable!("it goes on until the relay gives up on the stalled member"),
    };
    assert_eq!(reason, EndReason::Stalled);

    link.send(Frame::Ping(PingFrame)).await.expect("send");
    let answered = async {
        loop {
            match std::future::poll_fn(|cx| frames.as_mut().poll_next(cx)).await {
                Some(Frame::Pong(_)) => return,
                Some(_) => {}
                None => panic!("the sender was dropped too"),
            }
        }
    };
    tokio::time::timeout(STEP, answered)
        .await
        .expect("the sender is still served");
    let member = peer();
    let on_relay = relay
        .join(&member, Some(relay.grant(&member).await))
        .await
        .expect("admitted");
    reach(&on_relay, &target).await;
}

#[tokio::test]
async fn a_relay_reports_that_it_has_stopped_listening() {
    let running = start(RelayOptions::default()).await;
    let mut stopped = running.relay.stopped();
    let brief = std::time::Duration::from_millis(50);
    assert!(tokio::time::timeout(brief, &mut stopped).await.is_err());
    drop(running);
    tokio::time::timeout(STEP, stopped).await.expect("told");
}

#[tokio::test]
async fn a_relay_is_off_until_it_is_switched_on_and_leaves_nothing_behind_when_dropped() {
    let settings: RelaySettings = serde_json::from_str("{}").expect("settings");
    let off = Relay::start(
        &settings,
        peer(),
        Arc::new(MemoryStorage::new()),
        Arc::new(SystemClock),
        RelayOptions::default(),
        Arc::new(|_| {}),
    )
    .await
    .expect("start");
    assert!(off.is_none());

    let running = start(RelayOptions::default()).await;
    let member = peer();
    let grant = running.grant(&member).await;
    let mut membership = running.join(&member, Some(grant)).await.expect("admitted");
    let Running {
        relay, mut events, ..
    } = running;
    drop(relay);
    let ended = tokio::time::timeout(STEP, async {
        let mut ended = Vec::new();
        // The log is dropped with the last task that could write to it.
        while let Some(event) = events.recv().await {
            if let RelayEvent::Ended { reason, .. } = event {
                ended.push(reason);
            }
        }
        ended
    })
    .await
    .expect("every task of the relay ended");
    assert_eq!(ended, [EndReason::SwitchedOff]);
    disconnected(&mut membership).await;
}
