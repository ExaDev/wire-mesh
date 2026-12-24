//! Removals, and what signers sign, passed between devices over mutual TLS on this machine.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use wire_mesh_core::adapters::{MemoryStorage, NodeIdentity, SystemClock, TlsTransport};
use wire_mesh_core::domain::session::{IncomingManageRequest, ManageRequestHandler};
use wire_mesh_core::domain::{HandlerRegistry, RevocationView, Session};
use wire_mesh_core::ports::{Clock, Identity, KeyValueStorage, ListenGuard, Transport};
use wire_mesh_group::{
    Action, Admin, AdminClaims, Claims, Completion, EntryClaims, Exchange, ExchangeError,
    ExchangeHandler, Freshness, Gate, GateRefusal, GroupStore, Record, RecordHash, Signer,
    SignerRecord, Standing, StatementClaims, Terms, GROUP_RECORDS_VERB,
};
use wire_mesh_invite::{issue_device_certificate, Via, DEFAULT_CERTIFICATE_LIFETIME};
use wire_mesh_relay::{dial, tls_identity};
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::management::{ManageCommand, ManageOk, ManageOutcome, ManageParams};
use wire_mesh_wire::tokens::{CapabilityScope, CapabilityVerb};
use wire_mesh_wire::value::CborValue;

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
    TlsTransport::new(tls_identity(device).expect("tls"))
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

async fn node(member: &Key, device: Key, founding: &Record, forges: Option<Key>) -> Node {
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
    let store = GroupStore::found(
        storage,
        Arc::clone(&device) as Arc<dyn Identity>,
        founding.group(),
        founding.clone(),
    )
    .await
    .expect("store");
    let store = Arc::new(store);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let freshness = Arc::new(
        Freshness::open(Arc::clone(&store), clock)
            .await
            .expect("freshness"),
    );
    let key = || Arc::clone(member) as Arc<dyn Identity>;
    let exchange = Arc::new(Exchange::new(
        Arc::clone(&freshness),
        Arc::new(RevocationView::new()),
        Some(Signer::new(key(), Arc::clone(&freshness), DAY)),
    ));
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
            let admission = node.admin.admit(admitted).await.expect("admit");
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
        let admission = node.admin.admit(id(&member)).await.expect("admit");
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
    let other = unaware.admin.admit(id(&key())).await.expect("admit");
    let joining = device_of(&member, &founding).await;
    for admin in &admins[..2] {
        let desk = named(admin, &founding).await;
        joining
            .told(&desk.admin.admit(id(&member)).await.expect("admit"))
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
            .told(&desk.admin.admit(id(&member)).await.expect("admit"))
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
