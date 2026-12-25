//! Removals, and what signers sign, passed between devices over mutual TLS on this machine.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wire_mesh_group::{
    records_right, Action, Admin, AdminClaims, Claims, Completion, Credential, EntryClaims,
    Exchange, ExchangeError, ExchangeHandler, Federation, Freshness, Gate, GateRefusal,
    GrantRefusal, GroupGrant, GroupId, GroupStore, Record, RecordHash, Right, Rules, Signer,
    SignerRecord, Source, Standing, StatementClaims, Terms, GROUP_RECORDS_VERB,
};
use wire_mesh_invite::{issue_device_certificate, Via, DEFAULT_CERTIFICATE_LIFETIME};
use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity, SystemClock};
use wire_mesh_kernel::domain::RevocationView;
use wire_mesh_kernel::ports::{Clock, Identity, KeyValueStorage, ListenGuard, Transport};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageCommand, ManageOk, ManageOutcome, ManageParams};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb};
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_relay::dial;
use wire_mesh_tokio::adapters::{TlsIdentity, TlsTransport};
use wire_mesh_tokio::domain::session::{IncomingManageRequest, ManageRequestHandler};
use wire_mesh_tokio::domain::{HandlerRegistry, Session};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// Longer than any test takes on a busy machine. Nothing waits for it to pass.
const PATIENCE: Duration = Duration::from_secs(120);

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

/// A record signed by hand.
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

async fn founded(admins: &[Key], signers: &[Key]) -> Record {
    let terms = Terms::new(
        admins.iter().map(|key| key.identity_key().clone()),
        2,
        signers.iter().map(id),
    );
    let claims = AdminClaims::founding([3; 16], terms);
    signed(&[&admins[0], &admins[1]], claims).await
}

/// A device that keeps the group and answers for it.
struct Node {
    /// The key it connects with.
    device: Key,
    store: Arc<GroupStore>,
    freshness: Arc<Freshness>,
    exchange: Arc<Exchange>,
    admin: Admin,
    listening: Box<dyn ListenGuard>,
}

/// Answers for a signer, and says in answer to every statement that `other` signed it, which does not verify.
struct Forger {
    honest: ExchangeHandler,
    other: Key,
}

#[async_trait::async_trait]
impl ManageRequestHandler for Forger {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let statement = match &request.command.params {
            ManageParams::Json(params) => params.get(&"statement".to_owned()).cloned(),
            _ => None,
        };
        let mut outcome = self.honest.handle(request).await;
        if let (Some(CborValue::Bytes(asked)), ManageOutcome::Ok(ok)) = (statement, &mut outcome) {
            let asked = SignerRecord::decode(&asked).expect("a statement");
            let mut forged = SignerRecord::sign(&*self.other, asked.claims().clone())
                .await
                .expect("sign")
                .encode();
            // The signature is what the encoding ends with.
            *forged.last_mut().expect("bytes") ^= 1;
            ok.extra = [("statement".to_owned(), CborValue::Bytes(forged))]
                .into_iter()
                .collect();
        }
        outcome
    }
}

/// The device of `member`, which connects with a key of its own.
async fn device_of(member: &Key, founding: &Record) -> Node {
    let node = node(member, key(), founding, None).await;
    let certificate = issue_device_certificate(
        &**member,
        &SystemClock,
        id(&node.device),
        DEFAULT_CERTIFICATE_LIFETIME,
    )
    .await
    .expect("certify");
    node.exchange.show_certificate(certificate).await;
    node
}

/// A device that connects with the key the group names it by.
async fn named(key: &Key, founding: &Record) -> Node {
    node(key, Arc::clone(key), founding, None).await
}

/// Answers whoever connects to `device` with the handler that `answers` makes for them.
async fn listen(
    device: &Key,
    answers: impl Fn(Option<DeviceId>) -> Arc<dyn ManageRequestHandler> + Send + Sync + 'static,
) -> Box<dyn ListenGuard> {
    TlsTransport::new(TlsIdentity::of(device).expect("tls"))
        .require_client_cert(true)
        .listen(
            "127.0.0.1:0",
            Arc::new(move |connection| {
                let handler = answers(connection.peer_device_id());
                tokio::spawn(async move {
                    let registry = HandlerRegistry::new()
                        .registered_only()
                        .register(GROUP_RECORDS_VERB, handler);
                    let (_session, mut events) =
                        Session::accept(connection, ["core/management".to_owned()], registry)
                            .await
                            .expect("session");
                    while events.recv().await.is_some() {}
                });
            }),
        )
        .await
        .expect("listen")
}

/// What `device` keeps of a group.
async fn kept(device: &Key, founding: &Record) -> Arc<Freshness> {
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
    let store = GroupStore::found(
        storage,
        Arc::clone(device) as Arc<dyn Identity>,
        founding.group(),
        founding.clone(),
    )
    .await
    .expect("store");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let freshness = Freshness::open(Arc::new(store), clock).await;
    Arc::new(freshness.expect("freshness"))
}

async fn node(member: &Key, device: Key, founding: &Record, forges: Option<Key>) -> Node {
    let freshness = kept(&device, founding).await;
    let exchange = exchange_of(member, &freshness);
    serving(member, device, freshness, exchange, forges).await
}

/// The exchange of `member`, who signs if the group says so.
fn exchange_of(member: &Key, freshness: &Arc<Freshness>) -> Exchange {
    let key = Arc::clone(member) as Arc<dyn Identity>;
    Exchange::new(
        Arc::clone(freshness),
        Arc::new(RevocationView::new()),
        Some(Signer::new(key, Arc::clone(freshness), DAY)),
    )
}

/// A device that answers for a group it keeps.
async fn serving(
    member: &Key,
    device: Key,
    freshness: Arc<Freshness>,
    exchange: Exchange,
    forges: Option<Key>,
) -> Node {
    let store = Arc::clone(freshness.store());
    let key = || Arc::clone(member) as Arc<dyn Identity>;
    let exchange = Arc::new(exchange);
    let answering = Arc::clone(&exchange);
    let listening = listen(&device, move |peer| {
        let honest = ExchangeHandler {
            groups: vec![Arc::clone(&answering)],
            peer,
        };
        match &forges {
            None => Arc::new(honest),
            Some(other) => Arc::new(Forger {
                honest,
                other: Arc::clone(other),
            }),
        }
    })
    .await;
    Node {
        admin: Admin::new(key(), Arc::clone(&store)),
        device,
        store,
        freshness,
        exchange,
        listening,
    }
}

impl Node {
    async fn dial(&self, other: &Node) -> Session {
        self.dial_at(id(&other.device), &other.listening.address())
            .await
    }

    async fn dial_at(&self, device: DeviceId, address: &str) -> Session {
        let connection = dial(&self.device, device, address).await.expect("dial");
        let registry = HandlerRegistry::new().registered_only();
        let (session, mut events) =
            Session::accept(connection, ["core/management".to_owned()], registry)
                .await
                .expect("session");
        tokio::spawn(async move { while events.recv().await.is_some() {} });
        session
    }

    async fn exchange(&self, other: &Node) -> Result<(), ExchangeError> {
        let session = self.dial(other).await;
        let via = direct(&session);
        self.exchange.exchange(id(&other.device), &via).await
    }

    /// Stays connected to `other` until the test ends.
    async fn keep_up(&self, other: &Node) {
        let session = self.dial(other).await;
        let (exchange, peer) = (Arc::clone(&self.exchange), id(&other.device));
        tokio::spawn(async move { exchange.keep_up(peer, &direct(&session)).await });
    }

    async fn state(&self, others: &[&Node]) -> Result<(), ExchangeError> {
        let mut sessions = Vec::new();
        for other in others {
            sessions.push((id(&other.device), self.dial(other).await));
        }
        let peers: Vec<_> = sessions
            .iter()
            .map(|(peer, session)| (*peer, direct(session)))
            .collect();
        self.exchange.state(&peers).await
    }

    fn gate(&self) -> Gate {
        Gate::new(Arc::clone(&self.freshness), Arc::new(RevocationView::new()))
    }

    async fn current(&self) -> bool {
        matches!(self.freshness.standing().await, Standing::Current { .. })
    }

    async fn records(&self) -> BTreeSet<RecordHash> {
        let group = self.store.group().await;
        group.records().iter().map(|record| record.hash()).collect()
    }

    async fn told(&self, record: &Record) {
        self.store.accept(&record.encode()).await.expect("accept");
    }

    /// Waits until `holds` does, looking again whenever this device holds something new.
    async fn until<F: std::future::Future<Output = bool>>(&self, holds: impl Fn() -> F) {
        let mut changes = self.store.changes();
        let waiting = async {
            while !holds().await {
                changes.changed().await.expect("the store is here");
            }
        };
        tokio::time::timeout(PATIENCE, waiting)
            .await
            .expect("it came to hold");
    }
}

fn direct(session: &Session) -> Via<'_> {
    Via {
        session,
        through_relay_to: None,
    }
}

/// So many removals that an entry which names them is nearly as long as a record can be.
fn many() -> BTreeSet<RecordHash> {
    let hashes = (0..1900u16).map(|n| {
        let mut hash = [0; 32];
        hash[..2].copy_from_slice(&n.to_be_bytes());
        RecordHash(hash)
    });
    hashes.collect()
}

/// An entry of `admin`'s log that admits `member`, after `previous`.
async fn admission(
    admin: &Key,
    founding: &Record,
    previous: Option<&Record>,
    removals: BTreeSet<RecordHash>,
) -> Record {
    let claims = EntryClaims {
        group: founding.group(),
        admin: id(admin),
        number: previous.map_or(0, |record| match record.claims() {
            Claims::Entry(entry) => entry.number + 1,
            Claims::Admin(_) => panic!("not an entry"),
        }),
        previous: previous.map(Record::hash),
        member: id(&key()),
        action: Action::Admit { removals },
    };
    signed(&[admin], claims).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_crosses_every_connection_at_once_and_is_shown_to_be_complete() {
    let (admins, signers, owner, member) = (keys(3), keys(4), key(), key());
    let founding = founded(&admins, &signers).await;
    let remover = named(&admins[0], &founding).await;
    let second = named(&admins[1], &founding).await;
    let mut signing = Vec::new();
    for signer in &signers {
        signing.push(named(signer, &founding).await);
    }
    let host = device_of(&owner, &founding).await;
    for admitted in [id(&owner), id(&member)] {
        for node in [&remover, &second] {
            let admission = node
                .admin
                .admit(admitted, &BTreeSet::new())
                .await
                .expect("admit");
            remover.told(&admission).await;
        }
    }
    // The remover knows the signers, and the host only one of them.
    for signer in &signing {
        remover.keep_up(signer).await;
    }
    signing[0].keep_up(&host).await;
    signing[0]
        .state(&[&signing[1], &signing[2], &signing[3]])
        .await
        .expect("stated");
    host.until(|| host.current()).await;
    let gate = host.gate();
    assert!(gate.member(id(&member)).await.is_ok());

    let removal = remover.admin.remove(id(&member)).await.expect("remove");
    host.until(|| async { gate.member(id(&member)).await == Err(GateRefusal::NotAMember) })
        .await;
    remover
        .until(|| async {
            remover.freshness.completion(&removal.hash()).await == Some(Completion::Complete)
        })
        .await;
    assert!(remover.freshness.incomplete_removals().await.is_empty());

    // From now on no statement leaves it out, and the signers go on making them.
    signing[1]
        .state(&[&signing[2], &signing[3]])
        .await
        .expect("stated");
    let records = signing[1].records().await;
    assert!(records.contains(&removal.hash()));
}

#[tokio::test(flavor = "multi_thread")]
async fn signers_who_hear_of_their_replacement_stop_and_the_new_ones_take_over() {
    let (admins, old, new) = (keys(3), keys(4), keys(1));
    let founding = founded(&admins, &old).await;
    let admin = named(&admins[0], &founding).await;
    let group = admin.store.group().await;
    let mut terms = group.terms().clone();
    terms.freshness_signers = BTreeSet::from([id(&new[0])]);
    let change = signed(
        &[&admins[0], &admins[1]],
        group.propose(terms, BTreeMap::new()),
    )
    .await;
    admin.told(&change).await;
    let mut signing = Vec::new();
    for signer in &old[..3] {
        let signer = named(signer, &founding).await;
        assert_eq!(admin.freshness.office().await.term, founding.hash());
        admin.exchange(&signer).await.expect("exchange");
        signing.push(signer);
    }
    let office = admin.freshness.office().await;
    assert_eq!(office.term, change.hash());
    assert!(office.holds_window);

    let replacement = named(&new[0], &founding).await;
    replacement.exchange(&admin).await.expect("exchange");
    replacement.state(&[]).await.expect("stated");
    // A host that heard nothing of the change takes it, the stops and the statement at one go.
    let unaware = named(&admins[1], &founding).await;
    unaware.exchange(&replacement).await.expect("exchange");
    assert!(unaware.current().await);
    // Whoever is a signer no more is shown nothing new.
    signing[0].exchange(&replacement).await.expect("answered");
    assert!(!signing[0].current().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signature_forged_in_anothers_name_does_not_take_its_place() {
    let (admins, signers) = (keys(3), keys(4));
    let founding = founded(&admins, &signers).await;
    let proposer = named(&signers[0], &founding).await;
    let forger = node(
        &signers[1],
        Arc::clone(&signers[1]),
        &founding,
        Some(Arc::clone(&signers[2])),
    )
    .await;
    let honest = named(&signers[2], &founding).await;
    let last = named(&signers[3], &founding).await;
    // The proposer and one honest signer are two of the three it takes.
    assert!(matches!(
        proposer.state(&[&forger, &honest]).await,
        Err(ExchangeError::Statement(_))
    ));
    assert!(!proposer.current().await);
    proposer
        .state(&[&forger, &honest, &last])
        .await
        .expect("stated");
    assert!(proposer.current().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_whom_the_group_names_is_shown_its_records() {
    let (admins, signers, member) = (keys(3), keys(1), key());
    let founding = founded(&admins, &signers).await;
    let admin = named(&admins[0], &founding).await;
    let second = named(&admins[1], &founding).await;
    for node in [&admin, &second] {
        let admission = node
            .admin
            .admit(id(&member), &BTreeSet::new())
            .await
            .expect("admit");
        admin.told(&admission).await;
    }
    let outsider = device_of(&key(), &founding).await;
    let inside = device_of(&member, &founding).await;
    let founded: BTreeSet<_> = [founding.hash()].into();
    // Whichever of the two asks.
    outsider.exchange(&admin).await.expect("answered");
    admin.exchange(&outsider).await.expect("answered");
    assert_eq!(outsider.records().await, founded);
    inside.exchange(&admin).await.expect("exchange");
    assert_eq!(inside.records().await, admin.records().await);

    // Once removed, the member hears no more.
    let before = inside.records().await;
    admin.admin.remove(id(&member)).await.expect("remove");
    inside.exchange(&admin).await.expect("answered");
    admin.exchange(&inside).await.expect("answered");
    assert_eq!(inside.records().await, before);

    // Nor does a signer sign for an outsider what it signs for an admin.
    let signer = named(&signers[0], &founding).await;
    let group = signer.store.group().await;
    let now = SystemClock.now_unix_ms();
    let claims = StatementClaims {
        group: group.id(),
        term: founding.hash(),
        heads: group.heads(),
        issued: now,
        expires: now + 1000,
    };
    let unsigned = SignerRecord::sign(&*key(), claims).await.expect("sign");
    let asked_by = |node: Node| {
        let (unsigned, signer, group) = (unsigned.encode(), &signer, group.id());
        async move {
            let session = node.dial(signer).await;
            let params = [
                ("verb", CborValue::Text("group.state".to_owned())),
                ("group", CborValue::Bytes(group.0.to_vec())),
                ("statement", CborValue::Bytes(unsigned)),
            ];
            let command = ManageCommand {
                verb: CapabilityVerb(GROUP_RECORDS_VERB.to_owned()),
                params: ManageParams::Json(
                    params
                        .into_iter()
                        .map(|(key, value)| (key.to_owned(), value))
                        .collect(),
                ),
            };
            let scope = CapabilityScope {
                kind: "group".to_owned(),
                path: None,
            };
            session
                .send_manage_request(command, scope, None, Some(PATIENCE))
                .await
                .expect("answered")
        }
    };
    let ManageOutcome::Error(refused) = asked_by(outsider).await else {
        panic!("signed for an outsider");
    };
    assert_eq!(refused.code, "not_signed");
    assert!(matches!(asked_by(admin).await, ManageOutcome::Ok(_)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_member_brings_its_own_admission() {
    let (admins, signers, member) = (keys(3), keys(1), key());
    let founding = founded(&admins, &signers).await;
    // A third admin who has not heard of it, and has admitted somebody else.
    let unaware = named(&admins[2], &founding).await;
    let other = unaware
        .admin
        .admit(id(&key()), &BTreeSet::new())
        .await
        .expect("admit");
    let joining = device_of(&member, &founding).await;
    for admin in &admins[..2] {
        let desk = named(admin, &founding).await;
        joining
            .told(
                &desk
                    .admin
                    .admit(id(&member), &BTreeSet::new())
                    .await
                    .expect("admit"),
            )
            .await;
    }
    joining.exchange(&unaware).await.expect("exchange");
    assert!(unaware.store.group().await.is_member(&id(&member)));
    assert!(joining.records().await.contains(&other.hash()));
}

#[tokio::test(flavor = "multi_thread")]
async fn records_that_do_not_fit_one_message_cross_in_several() {
    let (admins, signers) = (keys(3), keys(1));
    let founding = founded(&admins, &signers).await;
    let from = named(&admins[0], &founding).await;
    let to = named(&admins[1], &founding).await;
    let mut previous: Option<Record> = None;
    let mut size = 0;
    for _ in 0..10 {
        let entry = admission(&admins[0], &founding, previous.as_ref(), many()).await;
        size += entry.encode().len();
        from.told(&entry).await;
        previous = Some(entry);
    }
    assert!(size > 8 * wire_mesh_group::MAX_RECORD_BYTES, "{size}");
    // Asked for by one side, and brought by the other.
    to.exchange(&from).await.expect("exchange");
    assert_eq!(to.records().await, from.records().await);
    let third = named(&admins[2], &founding).await;
    from.exchange(&third).await.expect("exchange");
    assert_eq!(third.records().await, from.records().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admission_is_found_behind_more_shared_records_than_a_message_holds() {
    let (mut admins, signers, member) = (keys(3), keys(1), key());
    // A log is sent after those of the admins with lower ids.
    admins.sort_by_key(id);
    let founding = founded(&admins, &signers).await;
    let ahead = named(&admins[0], &founding).await;
    let joining = device_of(&member, &founding).await;
    let mut log: Vec<Record> = Vec::new();
    for _ in 0..16 {
        let entry = admission(&admins[0], &founding, log.last(), many()).await;
        ahead.told(&entry).await;
        log.push(entry);
    }
    // It is 8 back, and the one asking names those 7 and 15 back.
    for entry in &log[..8] {
        joining.told(entry).await;
    }
    for admin in &admins[1..] {
        let desk = named(admin, &founding).await;
        joining
            .told(
                &desk
                    .admin
                    .admit(id(&member), &BTreeSet::new())
                    .await
                    .expect("admit"),
            )
            .await;
    }
    assert!(!ahead.store.group().await.is_member(&id(&member)));
    ahead.exchange(&joining).await.expect("exchange");
    assert!(ahead.store.group().await.is_member(&id(&member)));
    assert_eq!(joining.records().await, ahead.records().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_does_not_keep_the_group_says_so() {
    let (admins, signers) = (keys(3), keys(1));
    let one = named(&admins[0], &founded(&admins, &signers).await).await;
    let other = named(&admins[0], &founded(&admins, &keys(1)).await).await;
    assert_eq!(
        one.exchange(&other).await,
        Err(ExchangeError::Refused("unknown_group".to_owned()))
    );
}

/// Answers each of the first requests with another record that a stranger signed in an admin's name, and counts the requests.
struct Flood {
    founding: Record,
    admin: DeviceId,
    asked: Arc<AtomicU64>,
}

const FORGED: u64 = 5;

#[async_trait::async_trait]
impl ManageRequestHandler for Flood {
    async fn handle(&self, _request: IncomingManageRequest) -> ManageOutcome {
        let asked = self.asked.fetch_add(1, Ordering::SeqCst);
        let mut records = Vec::new();
        if asked < FORGED {
            let claims = EntryClaims {
                group: self.founding.group(),
                admin: self.admin,
                number: 0,
                previous: None,
                member: id(&key()),
                action: Action::Remove,
            };
            let forged = Record::sign(&*key(), claims.into()).await.expect("sign");
            records.push(CborValue::Bytes(forged.encode()));
        }
        let extra = [
            ("held", Vec::new()),
            ("held-signed", Vec::new()),
            ("records", records),
            ("signer-records", Vec::new()),
        ];
        ManageOutcome::Ok(ManageOk {
            extra: extra
                .into_iter()
                .map(|(name, list)| (name.to_owned(), CborValue::Array(list)))
                .collect(),
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_records_do_not_keep_an_exchange_going() {
    let (admins, signers) = (keys(3), keys(1));
    let founding = founded(&admins, &signers).await;
    let asking = named(&admins[0], &founding).await;
    let (flooding, asked) = (key(), Arc::new(AtomicU64::new(0)));
    let flood: Arc<dyn ManageRequestHandler> = Arc::new(Flood {
        founding,
        admin: id(&admins[1]),
        asked: Arc::clone(&asked),
    });
    let listening = listen(&flooding, move |_| Arc::clone(&flood)).await;
    let session = asking.dial_at(id(&flooding), &listening.address()).await;
    asking
        .exchange
        .exchange(id(&flooding), &direct(&session))
        .await
        .expect("exchange");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(asking.records().await.len(), 1);
}

/// A device that keeps two groups that deal with each other, and answers for each.
struct Across {
    nodes: [Node; 2],
    federation: Arc<Federation>,
}

/// The device of `member` with `device` as its key, which shows `grants` for the group at the same place.
async fn across(
    member: &Key,
    device: Key,
    foundings: [&Record; 2],
    grants: [&GroupGrant; 2],
) -> Across {
    let certificate = issue_device_certificate(
        &**member,
        &SystemClock,
        id(&device),
        DEFAULT_CERTIFICATE_LIFETIME,
    )
    .await
    .expect("certify");
    let groups = [
        kept(&device, foundings[0]).await,
        kept(&device, foundings[1]).await,
    ];
    let federation = Arc::new(Federation::new(
        groups.iter().cloned(),
        key(),
        Arc::new(SystemClock),
        Arc::new(RevocationView::new()),
    ));
    let mut nodes = Vec::new();
    for (freshness, grant) in groups.into_iter().zip(grants) {
        let exchange = exchange_of(member, &freshness).across(Arc::clone(&federation));
        exchange.show_certificate(certificate.clone()).await;
        exchange.show_grant(Credential::from(grant.clone())).await;
        nodes.push(serving(member, Arc::clone(&device), freshness, exchange, None).await);
    }
    let Ok(nodes) = nodes.try_into() else {
        panic!("two groups");
    };
    Across { nodes, federation }
}

fn granting(group: GroupId, to: GroupId, right: Right) -> GroupGrant {
    let day = u64::try_from(DAY.as_millis()).expect("a day");
    GroupGrant {
        group,
        nonce: [1; 16],
        bearer: DeviceId(to.0),
        capability: right.capability,
        scope: right.scope,
        delegations_remaining: 0,
        expires: SystemClock.now_unix_ms() + 2 * day,
        parent: None,
    }
}

/// The record by which two admins leave exactly `grants` in force.
async fn grants(admins: &[Key], node: &Node, grants: &[&GroupGrant]) {
    let group = node.store.group().await;
    let mut terms = group.terms().clone();
    terms.grants = grants.iter().map(|grant| grant.hash()).collect();
    let record = signed(
        &[&admins[0], &admins[1]],
        group.propose(terms, BTreeMap::new()),
    )
    .await;
    node.told(&record).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_in_one_group_reaches_the_hosts_of_another_it_deals_with() {
    const OURS: usize = 0;
    const THEIRS: usize = 1;
    let admins = [keys(3), keys(3)];
    let signers = [keys(1), keys(1)];
    let foundings = [
        &founded(&admins[OURS], &signers[OURS]).await,
        &founded(&admins[THEIRS], &signers[THEIRS]).await,
    ];
    let [ours, theirs] = foundings.map(Record::group);
    let work = Right {
        capability: CapabilityVerb("example.com/pool:work".to_owned()),
        scope: CapabilityScope {
            kind: "example.com/pool".to_owned(),
            path: None,
        },
    };
    let to_work = granting(ours, theirs, work.clone());
    let sees = [
        &granting(ours, theirs, records_right(ours)),
        &granting(theirs, ours, records_right(theirs)),
    ];
    // An admin of each, who has nothing of the other group but its founding record and the grants.
    let (owner, bob) = (key(), key());
    let our_admin = across(&admins[OURS][0], key(), foundings, sees).await;
    let their_admin = across(&admins[THEIRS][0], key(), foundings, sees).await;
    let host = across(&owner, key(), foundings, sees).await;
    for (node, member) in [
        (&our_admin.nodes[OURS], &owner),
        (&their_admin.nodes[THEIRS], &bob),
    ] {
        node.admin
            .admit(id(member), &BTreeSet::new())
            .await
            .expect("admit");
    }
    grants(
        &admins[OURS],
        &our_admin.nodes[OURS],
        &[&to_work, sees[OURS]],
    )
    .await;
    grants(&admins[THEIRS], &their_admin.nodes[THEIRS], &[sees[THEIRS]]).await;
    let mut signing = Vec::new();
    for (group, admin) in [(OURS, &our_admin), (THEIRS, &their_admin)] {
        let signer = named(&signers[group][0], foundings[group]).await;
        admin.nodes[group]
            .exchange(&signer)
            .await
            .expect("exchange");
        signer.state(&[]).await.expect("stated");
        admin.nodes[group].keep_up(&signer).await;
        signing.push(signer);
    }
    their_admin.nodes[THEIRS]
        .keep_up(&our_admin.nodes[THEIRS])
        .await;
    for group in [OURS, THEIRS] {
        our_admin.nodes[group].keep_up(&host.nodes[group]).await;
        host.nodes[group]
            .until(|| host.nodes[group].current())
            .await;
    }

    let rules = Rules {
        honours: BTreeMap::from([(Source::Group(ours), vec![work.clone()])]),
        blocked: BTreeSet::new(),
    };
    let credential = Credential::from(to_work.clone());
    let asked = || host.federation.check(&credential, id(&bob), &work, &rules);
    assert!(asked().await.is_ok());
    // The host hears of it from its own admin, and neither is in the other group.
    their_admin.nodes[THEIRS]
        .admin
        .remove(id(&bob))
        .await
        .expect("remove");
    let removed = Err(GrantRefusal::NotAMember {
        group: theirs,
        member: id(&bob),
    });
    host.nodes[THEIRS]
        .until(|| async { asked().await == removed })
        .await;

    // The requester's side needs our records, to know whom it sends to, and gets them the same way.
    their_admin.nodes[OURS]
        .exchange(&our_admin.nodes[OURS])
        .await
        .expect("exchange");
    assert!(their_admin.nodes[OURS]
        .gate()
        .member(id(&owner))
        .await
        .is_ok());

    // The grant shows nothing to a stranger who has it, and nothing once it is withdrawn.
    let stranger = across(&key(), key(), foundings, sees).await;
    stranger.nodes[THEIRS]
        .exchange(&their_admin.nodes[THEIRS])
        .await
        .expect("answered");
    assert_eq!(stranger.nodes[THEIRS].records().await.len(), 1);
    grants(&admins[THEIRS], &their_admin.nodes[THEIRS], &[]).await;
    let before = our_admin.nodes[THEIRS].records().await;
    our_admin.nodes[THEIRS]
        .exchange(&their_admin.nodes[THEIRS])
        .await
        .expect("answered");
    assert_eq!(our_admin.nodes[THEIRS].records().await, before);
}

#[tokio::test(flavor = "multi_thread")]
async fn being_granted_something_opens_nobodys_records() {
    let (our_admins, their_admins, signers) = (keys(3), keys(3), keys(1));
    let foundings = [
        &founded(&our_admins, &signers).await,
        &founded(&their_admins, &signers).await,
    ];
    let [ours, theirs] = foundings.map(Record::group);
    // We grant them sight of our records, and claim that this shows us theirs.
    let sees = &granting(ours, theirs, records_right(ours));
    let claimed = &granting(ours, ours, records_right(theirs));
    let curious = across(&our_admins[0], key(), foundings, [sees, claimed]).await;
    let asked = across(&their_admins[0], key(), foundings, [sees, claimed]).await;
    for node in [&curious.nodes[0], &asked.nodes[0]] {
        grants(&our_admins, node, &[sees, claimed]).await;
    }
    asked.nodes[1]
        .admin
        .admit(id(&key()), &BTreeSet::new())
        .await
        .expect("admit");
    curious.nodes[1]
        .exchange(&asked.nodes[1])
        .await
        .expect("answered");
    assert_eq!(curious.nodes[1].records().await.len(), 1);
}

#[tokio::test]
async fn an_entry_that_a_settled_removal_voids_is_not_passed_on() {
    let (admins, signers) = (keys(3), keys(1));
    let founding = founded(&admins, &signers).await;
    let signer = named(&signers[0], &founding).await;
    let counts = admission(&admins[2], &founding, None, BTreeSet::new()).await;
    let void = admission(&admins[2], &founding, Some(&counts), BTreeSet::new()).await;
    signer.told(&counts).await;
    signer.told(&void).await;
    let group = signer.store.group().await;
    let mut terms = group.terms().clone();
    terms.admins.remove(&id(&admins[2]));
    let removed = BTreeMap::from([(id(&admins[2]), Some(counts.hash()))]);
    let undo = signed(&[&admins[0], &admins[1]], group.propose(terms, removed)).await;
    signer.told(&undo).await;
    signer.state(&[]).await.expect("state");
    let other = named(&admins[0], &founding).await;
    other.exchange(&signer).await.expect("exchange");
    assert!(other.current().await);
    let held = [&founding, &counts, &undo].map(Record::hash);
    assert_eq!(other.records().await, BTreeSet::from(held));
}

#[tokio::test(flavor = "multi_thread")]
async fn signers_that_promised_different_branches_of_one_log_still_state_together() {
    let (admins, signers) = (keys(3), keys(4));
    let founding = founded(&admins, &signers).await;
    let mut branches = Vec::new();
    for _ in 0..32 {
        branches.push(admission(&admins[2], &founding, None, BTreeSet::new()).await);
    }
    let mut nodes = Vec::new();
    for (key, heard) in signers.iter().zip(branches.chunks(8)) {
        let node = named(key, &founding).await;
        for branch in heard {
            node.told(branch).await;
        }
        // Each has acknowledged some of what it heard first, and signed a statement alone that names all of it.
        let identity = Arc::clone(key) as Arc<dyn Identity>;
        let signer = Signer::new(identity, Arc::clone(&node.freshness), DAY);
        for branch in &heard[..4] {
            let word = signer.acknowledge(branch.hash()).await;
            word.expect("acknowledge");
        }
        let claims = signer.propose().await.expect("propose");
        signer.sign(&claims).await.expect("sign");
        nodes.push(node);
    }
    for node in &nodes {
        for branch in &branches {
            node.told(branch).await;
        }
    }
    for (at, node) in nodes.iter().enumerate() {
        let others = nodes.iter().enumerate();
        let others = others.filter(|(other, _)| *other != at);
        let others: Vec<_> = others.map(|(_, node)| node).collect();
        node.state(&others).await.expect("state");
        assert!(node.current().await);
    }
}

/// Keeps what it was asked, and answers that it holds nothing.
struct Listener(Arc<std::sync::Mutex<Vec<ManageCommand>>>);

fn message(lists: [(&str, Vec<CborValue>); 4]) -> Vec<(String, CborValue)> {
    let lists = lists.into_iter();
    lists
        .map(|(name, list)| (name.to_owned(), CborValue::Array(list)))
        .collect()
}

fn holding_nothing() -> [(&'static str, Vec<CborValue>); 4] {
    ["held", "held-signed", "records", "signer-records"].map(|name| (name, Vec::new()))
}

#[async_trait::async_trait]
impl ManageRequestHandler for Listener {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        self.0.lock().expect("lock").push(request.command);
        ManageOutcome::Ok(ManageOk {
            extra: message(holding_nothing()).into_iter().collect(),
        })
    }
}

#[tokio::test]
async fn whoever_is_not_named_learns_nothing_of_what_the_asking_device_holds() {
    let (admins, signers) = (keys(3), keys(1));
    let founding = founded(&admins, &signers).await;
    let asking = named(&admins[0], &founding).await;
    // An admin's device is shown at once what is held, and a stranger's never.
    for (peer, sees) in [(Arc::clone(&admins[1]), true), (key(), false)] {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let heard = Arc::clone(&asked);
        let listening = listen(&peer, move |_| Arc::new(Listener(Arc::clone(&heard)))).await;
        let session = asking.dial_at(id(&peer), &listening.address()).await;
        let exchange = &asking.exchange;
        exchange
            .exchange(id(&peer), &direct(&session))
            .await
            .expect("exchange");
        let asked = asked.lock().expect("lock");
        assert!(!asked.is_empty());
        for command in asked.iter() {
            let ManageParams::Json(params) = &command.params else {
                panic!("not a message");
            };
            let empty =
                |part: &str| params.get(&part.to_owned()) == Some(&CborValue::Array(Vec::new()));
            assert_eq!(empty("held"), !sees);
            assert!(sees || empty("records"));
        }
    }
}

#[tokio::test]
async fn a_message_that_brings_more_than_one_may_is_refused_whole() {
    let (admins, signers) = (keys(3), keys(1));
    let founding = founded(&admins, &signers).await;
    let answering = named(&admins[0], &founding).await;
    let asking = named(&admins[1], &founding).await;
    let session = asking.dial(&answering).await;
    let ask = |records: Vec<CborValue>| {
        let mut lists = holding_nothing();
        lists[2].1 = records;
        let mut params = message(lists);
        params.push((
            "verb".to_owned(),
            CborValue::Text("group.exchange".to_owned()),
        ));
        params.push((
            "group".to_owned(),
            CborValue::Bytes(founding.group().0.to_vec()),
        ));
        let command = ManageCommand {
            verb: CapabilityVerb(GROUP_RECORDS_VERB.to_owned()),
            params: ManageParams::Json(params.into_iter().collect()),
        };
        let scope = CapabilityScope {
            kind: "group".to_owned(),
            path: Some(founding.group().to_string()),
        };
        session.send_manage_request(command, scope, None, Some(PATIENCE))
    };
    let removal = signed(
        &[&admins[1]],
        EntryClaims {
            group: founding.group(),
            admin: id(&admins[1]),
            number: 0,
            previous: None,
            member: id(&key()),
            action: Action::Remove,
        },
    )
    .await;
    let removal = CborValue::Bytes(removal.encode());
    let filler = |bytes: usize| CborValue::Bytes(vec![0; bytes]);
    for filling in [vec![filler(327_681)], vec![filler(0); 5000]] {
        let mut records = vec![removal.clone()];
        records.extend(filling);
        let ManageOutcome::Error(error) = ask(records).await.expect("an answer") else {
            panic!("it was taken");
        };
        assert_eq!(error.code, "malformed");
        assert_eq!(answering.records().await.len(), 1);
    }
    // What does not hold and fits does not stop what does.
    let answer = ask(vec![filler(1), removal]).await.expect("an answer");
    assert!(matches!(answer, ManageOutcome::Ok(_)));
    assert_eq!(answering.records().await.len(), 2);
}
