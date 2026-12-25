//! The rules of `conformance/spec/grants.md`: one arrangement in which a grant holds, and for each rule one change to it that is refused for that reason.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wire_mesh_group::{
    Admin, AdminClaims, AdminError, Claims, Completion, Credential, Federation, Freshness,
    GateRefusal, GrantError, GrantHash, GrantRefusal, GroupGrant, GroupId, GroupStore, PassOn,
    Record, Refusal, Right, Rules, Signer, SignerRecord, Source, StoreError, Terms,
    MAX_CREDENTIAL_BYTES,
};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::domain::mint::{
    mint_capability_token, mint_revocation_entry, MintCapabilityToken,
};
use wire_mesh_kernel::domain::{
    verify_capability_token, RevocationView, TokenRejection, TokenVerdict, Widening,
};
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};

const START: u64 = 1_700_000_000_000;
const HOUR: u64 = 60 * 60 * 1000;
const WINDOW: u64 = 24 * HOUR;
/// When the grants here end, which is after several windows.
const GRANT_ENDS: u64 = START + 10 * WINDOW;

type Key = Arc<NodeIdentity>;

fn key() -> Key {
    Arc::new(NodeIdentity::generate_ed25519())
}

fn id(key: &Key) -> DeviceId {
    *key.device_id()
}

struct ManualClock(AtomicU64);

impl ManualClock {
    fn set(&self, to: u64) {
        self.0.store(to, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

async fn keep(founding: &Record, clock: &Arc<ManualClock>) -> Arc<Freshness> {
    let store = GroupStore::found(
        Arc::new(MemoryStorage::new()),
        key() as Arc<dyn Identity>,
        founding.group(),
        founding.clone(),
    )
    .await
    .expect("store");
    let clock = Arc::clone(clock) as Arc<dyn Clock>;
    Arc::new(Freshness::open(Arc::new(store), clock).await.expect("open"))
}

/// A group of three admins, of whom two change the chain, and one signer, all at one desk.
struct Circle {
    keys: Vec<Key>,
    founding: Record,
    kept: Arc<Freshness>,
    admins: Vec<Admin>,
    signer: Signer,
}

impl Circle {
    async fn new(clock: &Arc<ManualClock>) -> Circle {
        let keys = vec![key(), key(), key()];
        let signing = key();
        let terms = Terms::new(
            keys.iter().map(|key| key.identity_key().clone()),
            2,
            [id(&signing)],
        );
        let claims = Claims::Admin(AdminClaims::founding([7; 16], terms));
        let mut founding = Record::sign(&*keys[0], claims.clone()).await.expect("sign");
        assert!(founding.merge(&Record::sign(&*keys[1], claims).await.expect("sign")));
        let kept = keep(&founding, clock).await;
        let admins = keys
            .iter()
            .map(|key| {
                Admin::new(
                    Arc::clone(key) as Arc<dyn Identity>,
                    Arc::clone(kept.store()),
                )
            })
            .collect();
        let signer = Signer::new(signing, Arc::clone(&kept), Duration::from_millis(WINDOW));
        Circle {
            keys,
            founding,
            kept,
            admins,
            signer,
        }
    }

    fn id(&self) -> GroupId {
        self.founding.group()
    }

    /// The group's id where a bearer is named.
    fn bears(&self) -> DeviceId {
        DeviceId(self.id().0)
    }

    async fn proposal(&self, grants: BTreeSet<GrantHash>) -> AdminClaims {
        let group = self.kept.store().group().await;
        let mut terms = group.terms().clone();
        terms.grants = grants;
        group.propose(terms, BTreeMap::new())
    }

    async fn grants(&self) -> BTreeSet<GrantHash> {
        self.kept.store().group().await.terms().grants.clone()
    }

    async fn grant(&self, grant: &GroupGrant) {
        let mut grants = self.grants().await;
        grants.insert(grant.hash());
        let proposal = self.proposal(grants).await;
        let shown = std::slice::from_ref(grant);
        let mut record = self.admins[0]
            .sign_granting(&proposal, shown)
            .await
            .expect("sign");
        let second = self.admins[1]
            .sign_granting(&proposal, shown)
            .await
            .expect("sign");
        assert!(record.merge(&second));
        self.take(&record).await;
    }

    async fn withdraw(&self, grant: &GroupGrant) -> Record {
        let mut grants = self.grants().await;
        assert!(grants.remove(&grant.hash()));
        let proposal = self.proposal(grants).await;
        let mut record = self.admins[0].sign(&proposal).await.expect("sign");
        assert!(record.merge(&self.admins[1].sign(&proposal).await.expect("sign")));
        self.take(&record).await;
        record
    }

    async fn take(&self, record: &Record) {
        let store = self.kept.store();
        store.accept(&record.encode()).await.expect("accept");
    }

    async fn state(&self) -> SignerRecord {
        let claims = self.signer.propose().await.expect("propose");
        self.signer.sign(&claims).await.expect("sign")
    }
}

/// A host that keeps both groups.
struct Host {
    ours: Arc<Freshness>,
    theirs: Arc<Freshness>,
    clock: Arc<ManualClock>,
}

async fn told(kept: &Freshness, circle: &Circle) {
    let group = circle.kept.store().group().await;
    let records: Vec<Vec<u8>> = group.records().iter().map(|r| r.encode()).collect();
    for outcome in kept.store().accept_all(&records).await.expect("store") {
        outcome.expect("accept");
    }
}

async fn stated(kept: &Freshness, circle: &Circle) {
    told(kept, circle).await;
    let statement = circle.state().await.encode();
    kept.accept(&statement).await.expect("fresh");
}

impl Host {
    fn judging(&self, revoked: RevocationView) -> Federation {
        Federation::new(
            [Arc::clone(&self.ours), Arc::clone(&self.theirs)],
            key(),
            Arc::clone(&self.clock) as Arc<dyn Clock>,
            Arc::new(revoked),
        )
    }

    async fn asked(
        &self,
        credential: impl Into<Credential>,
        member: DeviceId,
        wanted: &Right,
        rules: &Rules,
    ) -> Result<u64, GrantRefusal> {
        // As it arrives: bytes.
        let credential = Credential::decode(&credential.into().encode()).expect("read");
        self.judging(RevocationView::new())
            .check(&credential, member, wanted, rules)
            .await
            .map(|granted| granted.until)
    }
}

fn right(path: Option<&str>) -> Right {
    Right {
        capability: CapabilityVerb("example.com/pool:work".to_owned()),
        scope: CapabilityScope {
            kind: "example.com/pool".to_owned(),
            path: path.map(str::to_owned),
        },
    }
}

fn honours(source: Source, path: Option<&str>) -> Rules {
    Rules {
        honours: BTreeMap::from([(source, vec![right(path)])]),
        blocked: BTreeSet::new(),
    }
}

fn granting(group: GroupId, bearer: DeviceId, depth: u64) -> GroupGrant {
    let Right { capability, scope } = right(Some("models"));
    GroupGrant {
        group,
        nonce: [1; 16],
        bearer,
        capability,
        scope,
        delegations_remaining: depth,
        expires: GRANT_ENDS,
        parent: None,
    }
}

fn to(bearer: DeviceId, depth: u64) -> PassOn {
    PassOn {
        token_id: vec![9; 16],
        bearer,
        scope: right(Some("models")).scope,
        delegations_remaining: depth,
        expires: GRANT_ENDS,
    }
}

/// `ours` grants `theirs` the scope `models`, to be passed on once. Bob is a member of `theirs`, and Cat of neither. A host of `ours` holds current statements of both and honours what `ours` grants.
struct Pool {
    ours: Circle,
    theirs: Circle,
    grant: GroupGrant,
    bob: Key,
    cat: Key,
    host: Host,
    rules: Rules,
    wanted: Right,
    clock: Arc<ManualClock>,
}

async fn pool() -> Pool {
    let clock = Arc::new(ManualClock(AtomicU64::new(START)));
    let (ours, theirs) = (Circle::new(&clock).await, Circle::new(&clock).await);
    let (bob, cat) = (key(), key());
    theirs.admins[0]
        .admit(id(&bob), &BTreeSet::new())
        .await
        .expect("admit");
    let grant = granting(ours.id(), theirs.bears(), 1);
    ours.grant(&grant).await;
    let host = Host {
        ours: keep(&ours.founding, &clock).await,
        theirs: keep(&theirs.founding, &clock).await,
        clock: Arc::clone(&clock),
    };
    stated(&host.ours, &ours).await;
    stated(&host.theirs, &theirs).await;
    Pool {
        rules: honours(Source::Group(ours.id()), None),
        wanted: right(Some("models/small")),
        ours,
        theirs,
        grant,
        bob,
        cat,
        host,
        clock,
    }
}

impl Pool {
    async fn passed_on(&self, by: &Key, options: PassOn) -> CoseSign1 {
        Credential::from(self.grant.clone())
            .pass_on(&**by, &*self.clock, options)
            .await
            .expect("pass on")
    }

    /// Whether Bob gets what is wanted by the grant as it is.
    async fn bob(&self) -> Result<u64, GrantRefusal> {
        self.host
            .asked(self.grant.clone(), id(&self.bob), &self.wanted, &self.rules)
            .await
    }

    async fn shows(
        &self,
        credential: impl Into<Credential>,
        who: &Key,
    ) -> Result<u64, GrantRefusal> {
        self.host
            .asked(credential, id(who), &self.wanted, &self.rules)
            .await
    }
}

#[tokio::test]
async fn a_member_of_the_group_it_was_granted_to_may_use_it_and_pass_it_on() {
    let pool = pool().await;
    let until = pool.bob().await.expect("granted");
    // The statements end before the grant does.
    assert!(until <= START + WINDOW);
    let to_cat = pool.passed_on(&pool.bob, to(id(&pool.cat), 0)).await;
    let granted = pool
        .host
        .judging(RevocationView::new())
        .check(
            &to_cat.clone().into(),
            id(&pool.cat),
            &pool.wanted,
            &pool.rules,
        )
        .await
        .expect("granted");
    assert_eq!(granted.member, id(&pool.cat));
    assert_eq!(granted.source, Source::Group(pool.ours.id()));
    assert_eq!(granted.grants, [pool.grant.hash()]);
    assert_eq!(granted.passed_on_by, [id(&pool.bob)]);
    let both = BTreeSet::from([pool.ours.id(), pool.theirs.id()]);
    assert_eq!(granted.groups, both);

    // A verifier that knows nothing of groups refuses it, so it is never taken for Bob's own word on what is his.
    let verdict = verify_capability_token(
        &*key(),
        &*pool.clock,
        &RevocationView::new(),
        &to_cat,
        Some(id(&pool.cat)),
    )
    .await;
    assert!(matches!(
        verdict,
        TokenVerdict::Invalid(TokenRejection::Malformed(_))
    ));
}

#[tokio::test]
async fn one_admins_signature_makes_no_grant() {
    let pool = pool().await;
    let mut grant = pool.grant.clone();
    grant.nonce = [2; 16];
    let grants = BTreeSet::from([pool.grant.hash(), grant.hash()]);
    let proposal = pool.ours.proposal(grants).await;
    let alone = pool.ours.admins[0]
        .sign_granting(&proposal, std::slice::from_ref(&grant))
        .await
        .expect("sign");
    let refused = pool.host.ours.store().accept(&alone.encode()).await;
    assert_eq!(
        refused,
        Err(StoreError::Refused(Refusal::TooFewSignatures {
            valid: 1,
            needed: 2
        }))
    );
    // Shown at the host by a member, it is not in force. Neither is the grant in force with more in it.
    let mut wider = pool.grant.clone();
    wider.scope.path = None;
    for made_up in [grant, wider] {
        assert_eq!(
            pool.shows(made_up.clone(), &pool.bob).await,
            Err(GrantRefusal::NotInForce {
                group: pool.ours.id(),
                grant: made_up.hash()
            })
        );
    }
    assert!(pool.bob().await.is_ok());
}

#[tokio::test]
async fn an_admin_signs_for_no_grant_unseen_or_that_the_group_cannot_make() {
    let pool = &pool().await;
    let admin = &pool.ours.admins[0];
    let offered = |grant: GroupGrant| async move {
        let grants = BTreeSet::from([pool.grant.hash(), grant.hash()]);
        let proposal = pool.ours.proposal(grants).await;
        assert_eq!(
            admin.sign(&proposal).await,
            Err(AdminError::UnknownGrant(grant.hash()))
        );
        admin.sign_granting(&proposal, &[grant]).await
    };
    let refused = |error| Err(AdminError::BadGrant(error));
    let theirs = granting(pool.theirs.id(), id(&pool.cat), 0);
    assert_eq!(offered(theirs).await, refused(GrantError::OtherGroup));
    // Passing on what another bears, and more than it has.
    let mut of_another = granting(pool.ours.id(), id(&pool.cat), 0);
    of_another.parent = Some(pool.grant.encode());
    assert_eq!(offered(of_another).await, refused(GrantError::NotTheBearer));
    let mut too_deep = granting(pool.ours.id(), id(&pool.cat), 1);
    too_deep.parent = Some(granting(pool.theirs.id(), pool.ours.bears(), 1).encode());
    assert_eq!(
        offered(too_deep).await,
        refused(GrantError::Widened(Widening::Depth))
    );
}

#[tokio::test]
async fn it_goes_no_further_than_its_depth() {
    let pool = pool().await;
    let to_cat = pool.passed_on(&pool.bob, to(id(&pool.cat), 0)).await;
    assert!(pool.shows(to_cat.clone(), &pool.cat).await.is_ok());
    // Cat has it to use and not to pass on, and an honest signer says so at once.
    let dan = key();
    let refused = Credential::from(to_cat.clone())
        .pass_on(&*pool.cat, &*pool.clock, to(id(&dan), 0))
        .await;
    assert_eq!(refused, Err(GrantError::Widened(Widening::Depth)));
    // A dishonest one signs it, and the host refuses it for the depth alone.
    let to_dan = forged(&pool.cat, &to_cat.clone().into(), to(id(&dan), 0)).await;
    assert_eq!(
        pool.shows(to_dan, &dan).await,
        Err(GrantRefusal::Widened(Widening::Depth))
    );
    let unbounded = forged(&pool.bob, &pool.grant.clone().into(), to(id(&pool.cat), 1)).await;
    assert_eq!(
        pool.shows(unbounded, &pool.cat).await,
        Err(GrantRefusal::Widened(Widening::Depth))
    );
}

/// `options` signed over `parent` whatever that allows.
async fn forged(by: &Key, parent: &Credential, options: PassOn) -> CoseSign1 {
    let clock = ManualClock(AtomicU64::new(START));
    let mut claims = mint_capability_token(MintCapabilityToken {
        identity: &**by,
        clock: &clock,
        token_id: options.token_id,
        bearer: options.bearer,
        capability: right(None).capability,
        scope: options.scope,
        expires: options.expires,
        not_before: None,
        delegations_remaining: Some(options.delegations_remaining),
        parent: None,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
    .expect("mint")
    .decode_claims()
    .expect("claims");
    claims.parent = Some(parent.encode());
    wire_mesh_kernel::domain::cose::sign_cose_sign1(&**by, &claims.encode_to_vec())
        .await
        .expect("sign")
}

#[tokio::test]
async fn it_reaches_no_higher_than_its_ceiling() {
    let mut pool = pool().await;
    let mut wider = to(id(&pool.cat), 0);
    wider.scope = right(None).scope;
    let to_cat = forged(&pool.bob, &pool.grant.clone().into(), wider).await;
    assert_eq!(
        pool.shows(to_cat, &pool.cat).await,
        Err(GrantRefusal::Widened(Widening::Scope))
    );
    // The owner would allow this, and the grant does not.
    for above in [Some("storage"), Some("modelsx"), None] {
        pool.wanted = right(above);
        assert_eq!(pool.bob().await, Err(GrantRefusal::AboveTheCeiling));
    }
    pool.wanted = right(Some("models"));
    assert!(pool.bob().await.is_ok());
    pool.wanted.capability = CapabilityVerb("example.com/pool:store".to_owned());
    assert_eq!(pool.bob().await, Err(GrantRefusal::OtherCapability));
}

#[tokio::test]
async fn the_hosts_own_rule_has_the_last_word() {
    let mut pool = pool().await;
    let refused = Err(GrantRefusal::NotAllowed(Source::Group(pool.ours.id())));
    let allowed = std::mem::take(&mut pool.rules);
    assert_eq!(pool.bob().await, refused);
    // Trusting the group that was granted something is no trust in the one that granted it.
    pool.rules = honours(Source::Group(pool.theirs.id()), None);
    assert_eq!(pool.bob().await, refused);
    pool.rules = honours(Source::Group(pool.ours.id()), Some("models/large"));
    assert_eq!(pool.bob().await, refused);
    pool.rules = allowed;
    assert!(pool.bob().await.is_ok());

    // A block holds against whoever shows it and whoever passed it on.
    let to_cat = pool.passed_on(&pool.bob, to(id(&pool.cat), 0)).await;
    pool.rules.blocked.insert(id(&pool.bob));
    let blocked = Err(GrantRefusal::Blocked(id(&pool.bob)));
    assert_eq!(pool.bob().await, blocked);
    assert_eq!(pool.shows(to_cat, &pool.cat).await, blocked);
}

#[tokio::test]
async fn it_ends_at_its_expiry_and_is_renewed_by_another() {
    let pool = pool().await;
    let mut late = to(id(&pool.cat), 0);
    late.expires += 1;
    let outlasts = forged(&pool.bob, &pool.grant.clone().into(), late).await;
    assert_eq!(
        pool.shows(outlasts, &pool.cat).await,
        Err(GrantRefusal::Widened(Widening::Expiry))
    );
    for (now, ends) in [(GRANT_ENDS - 1, false), (GRANT_ENDS, true)] {
        pool.clock.set(now);
        stated(&pool.host.ours, &pool.ours).await;
        stated(&pool.host.theirs, &pool.theirs).await;
        let expected = if ends {
            Err(GrantRefusal::Expired { at: GRANT_ENDS })
        } else {
            Ok(GRANT_ENDS)
        };
        assert_eq!(pool.bob().await, expected);
    }
    let mut renewed = pool.grant.clone();
    renewed.expires += WINDOW;
    pool.ours.grant(&renewed).await;
    stated(&pool.host.ours, &pool.ours).await;
    assert!(pool.shows(renewed, &pool.bob).await.is_ok());
}

#[tokio::test]
async fn a_withdrawn_grant_is_refused_also_by_a_host_that_was_offline() {
    let pool = pool().await;
    let to_cat = pool.passed_on(&pool.bob, to(id(&pool.cat), 0)).await;
    let until = pool.bob().await.expect("granted");
    let withdrawal = pool.ours.withdraw(&pool.grant).await;

    // It counts among what the signers must not leave out, and whoever withdrew it sees when they have promised.
    let removals = pool.ours.kept.incomplete_removals().await;
    assert_eq!(removals, [withdrawal.hash()]);
    pool.ours.signer.attend().await.expect("acknowledge");
    assert!(pool.ours.kept.incomplete_removals().await.is_empty());
    assert_eq!(
        pool.ours.kept.completion(&withdrawal.hash()).await,
        Some(Completion::Complete)
    );

    // The host is offline. It goes by the grant until its statement ends, and no longer.
    pool.clock.set(until - 1);
    assert!(pool.bob().await.is_ok());
    pool.clock.set(until);
    stated(&pool.host.theirs, &pool.theirs).await;
    assert_eq!(
        pool.bob().await,
        Err(GrantRefusal::NotCurrent {
            group: pool.ours.id(),
            refusal: GateRefusal::StatementExpired { at: until }
        })
    );

    // Back online it can have no statement without the withdrawal, which ends what was passed on as well.
    let statement = pool.ours.state().await.encode();
    assert!(pool.host.ours.accept(&statement).await.is_err());
    stated(&pool.host.ours, &pool.ours).await;
    let refused = Err(GrantRefusal::NotInForce {
        group: pool.ours.id(),
        grant: pool.grant.hash(),
    });
    assert_eq!(pool.bob().await, refused);
    assert_eq!(pool.shows(to_cat.clone(), &pool.cat).await, refused);

    // The same made again under a new nonce does not bring back what Bob passed on.
    let mut again = pool.grant.clone();
    again.nonce = [3; 16];
    pool.ours.grant(&again).await;
    stated(&pool.host.ours, &pool.ours).await;
    assert!(pool.shows(again, &pool.bob).await.is_ok());
    assert_eq!(pool.shows(to_cat, &pool.cat).await, refused);
}

#[tokio::test]
async fn a_rival_of_the_withdrawal_does_not_bring_the_grant_back() {
    let pool = pool().await;
    let group = pool.ours.kept.store().group().await;
    let withdrawing = pool.ours.proposal(BTreeSet::new()).await;
    let mut keeping = withdrawing.clone();
    keeping.terms.grants.clone_from(&group.terms().grants);
    keeping.terms.member_threshold = 2;
    // Admin 0 signs both, which no honest one does.
    for (claims, other) in [(withdrawing, 1), (keeping, 2)] {
        let claims = Claims::Admin(claims);
        let keys = &pool.ours.keys;
        let mut record = Record::sign(&*keys[0], claims.clone()).await.expect("sign");
        assert!(record.merge(&Record::sign(&*keys[other], claims).await.expect("sign")));
        pool.ours.take(&record).await;
    }
    stated(&pool.host.ours, &pool.ours).await;
    let group = pool.host.ours.store().group().await;
    assert!(group.conflict().is_some());
    assert!(group.terms().grants.contains(&pool.grant.hash()));
    assert!(matches!(
        pool.bob().await,
        Err(GrantRefusal::NotInForce { .. })
    ));
}

#[tokio::test]
async fn removing_a_member_ends_what_they_hold_and_what_they_passed_on() {
    let pool = pool().await;
    let to_cat = pool.passed_on(&pool.bob, to(id(&pool.cat), 0)).await;
    pool.theirs.admins[2]
        .remove(id(&pool.bob))
        .await
        .expect("remove");
    // The host is of the other group and learns of it with the records alone.
    assert!(pool.bob().await.is_ok());
    told(&pool.host.theirs, &pool.theirs).await;
    let refused = Err(GrantRefusal::NotAMember {
        group: pool.theirs.id(),
        member: id(&pool.bob),
    });
    assert_eq!(pool.bob().await, refused);
    assert_eq!(pool.shows(to_cat, &pool.cat).await, refused);
}

#[tokio::test]
async fn whoever_passed_it_on_can_take_it_back() {
    let pool = pool().await;
    let to_cat = pool.passed_on(&pool.bob, to(id(&pool.cat), 0)).await;
    let entry = mint_revocation_entry(&*pool.bob, vec![9; 16], START)
        .await
        .expect("revoke");
    let mut revoked = RevocationView::new();
    revoked
        .verify_and_insert(&entry, &*pool.bob)
        .await
        .expect("insert");
    let refused = pool
        .host
        .judging(revoked)
        .check(&to_cat.into(), id(&pool.cat), &pool.wanted, &pool.rules)
        .await;
    assert!(matches!(
        refused,
        Err(GrantRefusal::Token(TokenRejection::Revoked { .. }))
    ));
}

#[tokio::test]
async fn it_takes_a_current_statement_of_each_group() {
    let pool = pool().await;
    let clock = &pool.clock;
    for (ours, theirs) in [(true, false), (false, true), (true, true)] {
        let host = Host {
            ours: keep(&pool.ours.founding, clock).await,
            theirs: keep(&pool.theirs.founding, clock).await,
            clock: Arc::clone(clock),
        };
        // It holds every record of both, whether or not it knows that they are the last.
        told(&host.ours, &pool.ours).await;
        told(&host.theirs, &pool.theirs).await;
        if ours {
            stated(&host.ours, &pool.ours).await;
        }
        if theirs {
            stated(&host.theirs, &pool.theirs).await;
        }
        let lacks = |group| {
            Err(GrantRefusal::NotCurrent {
                group,
                refusal: GateRefusal::NoStatement,
            })
        };
        let asked = host
            .asked(pool.grant.clone(), id(&pool.bob), &pool.wanted, &pool.rules)
            .await;
        match (ours, theirs) {
            (true, true) => assert!(asked.is_ok()),
            (true, false) => assert_eq!(asked, lacks(pool.theirs.id())),
            _ => assert_eq!(asked, lacks(pool.ours.id())),
        }
    }
    // A host that does not keep the other group knows nobody in it.
    let alone = Federation::new(
        [Arc::clone(&pool.host.ours)],
        key(),
        Arc::clone(clock) as Arc<dyn Clock>,
        Arc::new(RevocationView::new()),
    );
    let asked = alone
        .check(
            &pool.grant.clone().into(),
            id(&pool.bob),
            &pool.wanted,
            &pool.rules,
        )
        .await;
    assert_eq!(asked, Err(GrantRefusal::NotTheBearer(id(&pool.bob))));
}

#[tokio::test]
async fn nobody_else_can_use_it() {
    let pool = pool().await;
    // Neither an outsider, nor an admin who is no member.
    for outsider in [&pool.cat, &pool.theirs.keys[0]] {
        assert_eq!(
            pool.shows(pool.grant.clone(), outsider).await,
            Err(GrantRefusal::NotAMember {
                group: pool.theirs.id(),
                member: id(outsider)
            })
        );
    }
    let to_cat = pool.passed_on(&pool.bob, to(id(&pool.cat), 0)).await;
    let dan = key();
    assert_eq!(
        pool.shows(to_cat.clone(), &dan).await,
        Err(GrantRefusal::NotTheBearer(id(&dan)))
    );
    // Nor does an outsider's word pass it on.
    let by_dan = pool.passed_on(&dan, to(id(&pool.cat), 0)).await;
    assert_eq!(
        pool.shows(by_dan, &pool.cat).await,
        Err(GrantRefusal::NotAMember {
            group: pool.theirs.id(),
            member: id(&dan)
        })
    );
    let mut altered = to_cat;
    altered.signature[0] ^= 1;
    assert_eq!(
        pool.shows(altered, &pool.cat).await,
        Err(GrantRefusal::Token(TokenRejection::BadSignature))
    );
}

#[cfg(feature = "invitations")]
#[tokio::test]
async fn a_members_device_has_it_by_its_certificate_until_that_ends() {
    use wire_mesh_group::GrantRefusal::Certificate;
    use wire_mesh_invite::{device_certificate_id, issue_device_certificate, CredentialRefusal};

    let mut pool = pool().await;
    let hour = Duration::from_millis(HOUR);
    let (laptop, other) = (id(&key()), id(&key()));
    let certified = |member: &Key, device| {
        let (member, clock) = (Arc::clone(member), Arc::clone(&pool.clock));
        async move {
            issue_device_certificate(&*member, &*clock, device, hour)
                .await
                .expect("certify")
        }
    };
    let of_bob = certified(&pool.bob, laptop).await;
    let of_cat = certified(&pool.cat, laptop).await;
    let grant = Credential::from(pool.grant.clone());
    let wanted = pool.wanted.clone();
    let federation = pool.host.judging(RevocationView::new());
    let asked = |device, certificate: CoseSign1, rules: Rules| {
        let (federation, grant, wanted) = (&federation, &grant, &wanted);
        async move {
            federation
                .check_device(grant, device, &certificate, wanted, &rules)
                .await
                .map(|granted| (granted.member, granted.until))
        }
    };
    // The certificate ends before the statements do.
    assert_eq!(
        asked(laptop, of_bob.clone(), pool.rules.clone()).await,
        Ok((id(&pool.bob), START + HOUR))
    );
    // It is that device's alone, and does nothing for who is no member.
    assert!(matches!(
        asked(other, of_bob.clone(), pool.rules.clone()).await,
        Err(Certificate(_))
    ));
    assert_eq!(
        asked(laptop, of_cat, pool.rules.clone()).await,
        Err(GrantRefusal::NotAMember {
            group: pool.theirs.id(),
            member: id(&pool.cat)
        })
    );
    // The owner can block one device and leave the member the others.
    let allowed = pool.rules.clone();
    pool.rules.blocked.insert(laptop);
    assert_eq!(
        asked(laptop, of_bob.clone(), pool.rules.clone()).await,
        Err(GrantRefusal::Blocked(laptop))
    );
    let of_other = certified(&pool.bob, other).await;
    assert!(asked(other, of_other, pool.rules.clone()).await.is_ok());

    let entry = mint_revocation_entry(
        &*pool.bob,
        device_certificate_id(&id(&pool.bob), &laptop),
        START,
    )
    .await
    .expect("revoke");
    let mut revoked = RevocationView::new();
    revoked
        .verify_and_insert(&entry, &*pool.bob)
        .await
        .expect("insert");
    assert!(matches!(
        pool.host
            .judging(revoked)
            .check_device(&grant, laptop, &of_bob, &wanted, &allowed)
            .await,
        Err(Certificate(CredentialRefusal::Token(
            TokenRejection::Revoked { .. }
        )))
    ));
    pool.clock.set(START + HOUR);
    assert!(matches!(
        asked(laptop, of_bob, allowed).await,
        Err(Certificate(CredentialRefusal::Token(
            TokenRejection::Expired { .. }
        )))
    ));
}

#[tokio::test]
async fn one_member_is_granted_to_and_grants_in_the_same_way() {
    let mut pool = pool().await;
    // From the group to one member, whom no other group vouches for.
    let to_cat = granting(pool.ours.id(), id(&pool.cat), 0);
    pool.ours.grant(&to_cat).await;
    stated(&pool.host.ours, &pool.ours).await;
    assert!(pool.shows(to_cat.clone(), &pool.cat).await.is_ok());
    assert_eq!(
        pool.shows(to_cat, &pool.bob).await,
        Err(GrantRefusal::NotTheBearer(id(&pool.bob)))
    );

    // From the owner of the host to a group, which its members use and one of them passes on.
    let owner = key();
    let Right { capability, scope } = right(Some("models"));
    let own = mint_capability_token(MintCapabilityToken {
        identity: &*owner,
        clock: &*pool.clock,
        token_id: vec![4; 16],
        bearer: pool.theirs.bears(),
        capability,
        scope,
        expires: GRANT_ENDS,
        not_before: None,
        delegations_remaining: Some(1),
        parent: None,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
    .expect("mint");
    pool.rules = honours(Source::Member(id(&owner)), None);
    assert!(pool.shows(own.clone(), &pool.bob).await.is_ok());
    let passed_on = Credential::from(own)
        .pass_on(&*pool.bob, &*pool.clock, to(id(&pool.cat), 0))
        .await
        .expect("pass on");
    assert!(pool.shows(passed_on.clone(), &pool.cat).await.is_ok());
    pool.rules = honours(Source::Member(id(&pool.bob)), None);
    assert_eq!(
        pool.shows(passed_on, &pool.cat).await,
        Err(GrantRefusal::NotAllowed(Source::Member(id(&owner))))
    );
}

#[tokio::test]
async fn a_group_passes_on_what_another_granted_it_until_either_withdraws_it() {
    for first in [true, false] {
        let mut pool = pool().await;
        let mut onward = granting(pool.theirs.id(), id(&pool.cat), 0);
        onward.parent = Some(pool.grant.encode());
        pool.theirs.grant(&onward).await;
        stated(&pool.host.theirs, &pool.theirs).await;
        assert!(pool.shows(onward.clone(), &pool.cat).await.is_ok());
        // It goes back to the first group and not to the second.
        let allowed = std::mem::replace(
            &mut pool.rules,
            honours(Source::Group(pool.theirs.id()), None),
        );
        assert_eq!(
            pool.shows(onward.clone(), &pool.cat).await,
            Err(GrantRefusal::NotAllowed(Source::Group(pool.ours.id())))
        );
        pool.rules = allowed;
        let (circle, kept, grant) = if first {
            (&pool.ours, &pool.host.ours, &pool.grant)
        } else {
            (&pool.theirs, &pool.host.theirs, &onward)
        };
        circle.withdraw(grant).await;
        told(kept, circle).await;
        assert_eq!(
            pool.shows(onward.clone(), &pool.cat).await,
            Err(GrantRefusal::NotInForce {
                group: circle.id(),
                grant: grant.hash()
            })
        );
    }
}

#[test]
fn a_credential_that_is_too_long_or_not_of_its_form_is_not_read() {
    let grant = granting(GroupId([1; 32]), DeviceId([2; 32]), 3);
    let encoded = grant.encode();
    assert_eq!(
        Credential::decode(&encoded),
        Ok(Credential::Grant(grant.clone()))
    );
    let mut long = grant.clone();
    long.parent = Some(vec![0; MAX_CREDENTIAL_BYTES]);
    let mut verb = grant.clone();
    verb.capability = CapabilityVerb("work".to_owned());
    let mut scope = grant;
    scope.scope.path = Some(String::new());
    let trailing = [encoded, vec![0]].concat();
    for bad in [long.encode(), verb.encode(), scope.encode(), trailing] {
        assert!(Credential::decode(&bad).is_err());
    }
}
