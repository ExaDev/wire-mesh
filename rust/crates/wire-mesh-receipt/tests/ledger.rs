//! The rules of `conformance/spec/receipts.md` that need no connection, one test for each.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::domain::mint::mint_revocation_entry;
use wire_mesh_kernel::domain::{device_certificate_id, issue_device_certificate, RevocationView};
use wire_mesh_kernel::ports::{Clock, Identity, KeyValueStorage};
use wire_mesh_kernel::wire::fields::{bytes, map, Fields};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_kernel::wire::{decode_exact, to_vec};
use wire_mesh_receipt::{
    Balance, FormError, Ledger, LedgerRefusal, LedgerStore, Receipt, ReceiptRefusal, Recorded,
    RequestRefusal, SignError, StoreError, Tally, Unit, Usage, UsageRequest, Usages,
    MAX_RECEIPT_BYTES, MAX_REQUEST_BYTES,
};

const NOW: u64 = 1_900_000_000_000;
const MINUTE: u64 = 60_000;
const DAY: u64 = 24 * 60 * MINUTE;

struct At(u64);

impl Clock for At {
    fn now_unix_ms(&self) -> u64 {
        self.0
    }
}

fn keyed(secret: u8) -> NodeIdentity {
    NodeIdentity::from_ed25519_secret(&[secret; 32]).expect("key")
}

fn output(tokens: u64) -> Usages {
    Usages::new([Usage::Model {
        model: "small".to_owned(),
        input_tokens: 0,
        cached_tokens: 0,
        output_tokens: tokens,
    }])
    .expect("usages")
}

fn unit() -> Unit {
    Unit::OutputTokens("small".to_owned())
}

fn tally(total: u128, disputed: u128) -> BTreeMap<Unit, Tally> {
    BTreeMap::from([(unit(), Tally { total, disputed })])
}

/// Two devices that speak for themselves, and what passes between them.
struct Pair {
    host: NodeIdentity,
    requester: NodeIdentity,
}

impl Pair {
    fn new() -> Self {
        Pair {
            host: NodeIdentity::generate_ed25519(),
            requester: NodeIdentity::generate_es256(),
        }
    }

    async fn request(&self, limit: u64) -> UsageRequest {
        let host = *self.host.device_id();
        UsageRequest::sign(
            &self.requester,
            None,
            host,
            output(limit),
            NOW,
            NOW + MINUTE,
        )
        .await
        .expect("sign")
    }

    async fn receipt(&self, request: &UsageRequest, used: u64) -> Receipt {
        Receipt::sign(
            &self.host,
            None,
            request.clone(),
            NOW,
            NOW + 1,
            output(used),
        )
        .await
        .expect("sign")
    }

    async fn evidence(&self, request: &UsageRequest, used: u64) -> Receipt {
        Receipt::sign_as_evidence(
            &self.host,
            None,
            request.clone(),
            NOW,
            NOW + 1,
            output(used),
        )
        .await
        .expect("sign")
    }

    async fn signed(&self, request: &UsageRequest, used: u64) -> Receipt {
        let receipt = self.receipt(request, used).await;
        receipt.countersign(&self.requester).await.expect("sign")
    }

    /// The balance each side has of `receipts`, the requester's as the host has it.
    async fn balances(&self, receipts: &[Receipt]) -> (Balance, Balance) {
        let (host, requester) = (*self.host.device_id(), *self.requester.device_id());
        let mut ledgers = [Ledger::new(host), Ledger::new(requester)];
        for ledger in &mut ledgers {
            for receipt in receipts {
                ledger
                    .record(&self.host, receipt.clone())
                    .await
                    .expect("record");
            }
        }
        let [hosts, requesters] = ledgers;
        (
            hosts.balance(&requester),
            requesters.balance(&host).mirrored(),
        )
    }
}

/// `receipt` with the byte string under `key` replaced, or left out.
fn with_field(receipt: &Receipt, key: &str, value: Option<&[u8]>) -> Receipt {
    let mut fields = Fields::read(&receipt.encode()).expect("fields");
    let mut take = |name: &str| {
        let own = fields.has(name).then(|| fields.bytes(name).expect("bytes"));
        if name == key {
            value.map(<[u8]>::to_vec)
        } else {
            own
        }
        .map(|field| bytes(&field))
    };
    let encoded = to_vec(&map([
        ("payload", take("payload")),
        ("host-signature", take("host-signature")),
        ("requester-signature", take("requester-signature")),
    ]));
    Receipt::decode(&encoded).expect("decode")
}

#[tokio::test]
async fn both_sides_have_the_same_balance_whatever_the_order() {
    let back = Pair {
        host: keyed(7),
        requester: keyed(8),
    };
    let there = Pair {
        host: keyed(8),
        requester: keyed(7),
    };
    let (first, second, third) = (
        back.request(10).await,
        back.request(20).await,
        there.request(30).await,
    );
    // Agreed, disputed and over the limit, disputed and then settled with less, and the other way round.
    let receipts = [
        back.signed(&first, 4).await,
        back.receipt(&second, 21).await,
        there.receipt(&third, 30).await,
        there.signed(&third, 7).await,
    ];
    let expected = Balance {
        lent: tally(24, 20),
        borrowed: tally(7, 0),
    };
    for turn in 0..receipts.len() {
        let mut order = receipts.clone();
        order.rotate_left(turn);
        for _ in 0..2 {
            let (host, requester) = back.balances(&order).await;
            assert_eq!(host, expected);
            assert_eq!(requester, expected);
            assert_eq!(host.owed(&unit()), 17);
            assert_eq!(host.mirrored().owed(&unit()), -17);
            order.reverse();
        }
    }
}

#[tokio::test]
async fn a_receipt_only_the_host_signed_is_disputed_and_capped() {
    let pair = Pair::new();
    let request = pair.request(100).await;
    let (host, requester) = pair.balances(&[pair.receipt(&request, 1_000).await]).await;
    assert_eq!(host.lent, tally(100, 100));
    assert_eq!(host, requester);
}

#[tokio::test]
async fn a_receipt_both_signed_is_capped_too_and_not_disputed() {
    let pair = Pair::new();
    let request = pair.request(100).await;
    let (host, requester) = pair.balances(&[pair.signed(&request, 1_000).await]).await;
    assert_eq!(host.lent, tally(100, 0));
    assert_eq!(host, requester);
}

#[tokio::test]
async fn units_are_never_added_together() {
    let pair = Pair::new();
    let of = |model: &str| Usage::Model {
        model: model.to_owned(),
        input_tokens: 1,
        cached_tokens: 2,
        output_tokens: 3,
    };
    let used = Usages::new([
        of("small"),
        of("large"),
        Usage::Hardware {
            hardware: "card".to_owned(),
            milliseconds: 5,
        },
        Usage::Storage {
            bytes: 7,
            milliseconds: 11,
        },
    ])
    .expect("usages");
    let host = *pair.host.device_id();
    let request = UsageRequest::sign(&pair.requester, None, host, used.clone(), NOW, NOW + 1)
        .await
        .expect("sign");
    let receipt = Receipt::sign(&pair.host, None, request, NOW, NOW, used)
        .await
        .expect("sign");
    let (balance, _) = pair.balances(&[receipt]).await;
    let amounts: BTreeMap<Unit, u128> = balance
        .lent
        .into_iter()
        .map(|(unit, tally)| (unit, tally.total))
        .collect();
    let named = |unit: fn(String) -> Unit, name: &str| unit(name.to_owned());
    assert_eq!(
        amounts,
        BTreeMap::from([
            (named(Unit::InputTokens, "small"), 1),
            (named(Unit::InputTokens, "large"), 1),
            (named(Unit::CachedTokens, "small"), 2),
            (named(Unit::CachedTokens, "large"), 2),
            (named(Unit::OutputTokens, "small"), 3),
            (named(Unit::OutputTokens, "large"), 3),
            (named(Unit::HardwareMilliseconds, "card"), 5),
            (Unit::ByteMilliseconds, 77),
        ])
    );
}

#[tokio::test]
async fn a_receipt_counts_once_however_often_it_is_brought() {
    let pair = Pair::new();
    let request = pair.request(100).await;
    let (disputed, signed) = (
        pair.receipt(&request, 5).await,
        pair.signed(&request, 5).await,
    );
    let mut ledger = Ledger::new(*pair.host.device_id());
    let mut outcomes = Vec::new();
    for receipt in [&disputed, &disputed, &signed, &signed, &disputed] {
        let outcome = ledger.record(&pair.host, receipt.clone()).await;
        outcomes.push(outcome.expect("record"));
    }
    use Recorded::{Counted, HeldAlready};
    assert_eq!(
        outcomes,
        [Counted, HeldAlready, Counted, HeldAlready, HeldAlready]
    );
    assert_eq!(ledger.balance(pair.requester.device_id()).lent, tally(5, 0));
    assert_eq!(ledger.receipts().count(), 1);
}

#[tokio::test]
async fn of_two_receipts_a_host_signed_for_one_request_all_count_the_same() {
    let pair = Pair::new();
    let request = pair.request(100).await;
    let rivals = [
        pair.receipt(&request, 5).await,
        pair.receipt(&request, 6).await,
    ];
    let (forwards, _) = pair.balances(&rivals).await;
    let [first, second] = rivals;
    let (backwards, _) = pair.balances(&[second, first]).await;
    assert_eq!(forwards, backwards);
    // The one the requester agreed to counts, whichever that is.
    for used in [5, 6] {
        let mut receipts = vec![pair.signed(&request, used).await];
        receipts.extend([
            pair.receipt(&request, 5).await,
            pair.receipt(&request, 6).await,
        ]);
        let (balance, _) = pair.balances(&receipts).await;
        assert_eq!(balance.lent, tally(used.into(), 0));
    }
}

#[tokio::test]
async fn evidence_counts_for_nothing_and_says_what_was_used() {
    let pair = Pair::new();
    let evidence = pair.evidence(&pair.request(100).await, 5).await;
    let settled = evidence.countersign(&pair.requester).await.expect("sign");
    for receipt in [evidence, settled] {
        let read = Receipt::decode(&receipt.encode()).expect("decode");
        assert_eq!(read, receipt);
        assert!(receipt.is_evidence_only());
        assert_eq!(receipt.claims().used, output(5));
        let (host, requester) = pair.balances(&[receipt]).await;
        assert_eq!((host, requester), Default::default());
    }
}

#[tokio::test]
async fn a_host_cannot_claim_what_it_gave_as_evidence() {
    let pair = Pair::new();
    let request = pair.request(100).await;
    let mut receipts = vec![
        pair.evidence(&request, 5).await,
        pair.receipt(&request, 5).await,
        pair.signed(&request, 5).await,
    ];
    for _ in 0..receipts.len() {
        receipts.rotate_left(1);
        let (host, requester) = pair.balances(&receipts).await;
        assert_eq!((host, requester), Default::default());
    }
    // Work the other way is not touched by it.
    let borrowed = pair.request(100).await;
    receipts.push(pair.receipt(&borrowed, 7).await);
    assert_eq!(pair.balances(&receipts).await.0.lent, tally(7, 7));
}

#[tokio::test]
async fn the_mark_is_signed_and_has_one_form() {
    let pair = Pair::new();
    let request = pair.request(100).await;
    let evidence = pair.evidence(&request, 5).await;
    let counted = pair.receipt(&request, 5).await;
    // The payload of the one under the signature of the other.
    let taken_off = with_field(&evidence, "payload", Some(counted.payload()));
    let put_on = with_field(&counted, "payload", Some(evidence.payload()));
    for forged in [taken_off, put_on] {
        assert_eq!(
            forged.verify(&pair.host).await,
            Err(ReceiptRefusal::HostSignature)
        );
    }
    let CborValue::Map(mut claims) = decode_exact(evidence.payload()).expect("claims") else {
        panic!("not a map");
    };
    let mark = CborValue::Text("evidence-only".to_owned());
    assert_eq!(claims.remove(&mark), Some(CborValue::Bool(true)));
    claims
        .insert(mark, CborValue::Bool(false))
        .expect("a new key");
    let encoded = to_vec(&map([
        ("payload", Some(bytes(&to_vec(&CborValue::Map(claims))))),
        ("host-signature", Some(bytes(&[0; 64]))),
    ]));
    assert!(matches!(
        Receipt::decode(&encoded),
        Err(FormError::Malformed(_))
    ));
}

#[tokio::test]
async fn a_signature_by_anyone_else_is_refused() {
    let pair = Pair::new();
    let request = pair.request(100).await;
    let receipt = pair.signed(&request, 5).await;
    let stranger = Pair {
        host: NodeIdentity::generate_ed25519(),
        requester: NodeIdentity::generate_ed25519(),
    };
    let input = [b"wire-mesh usage receipt".as_slice(), receipt.payload()].concat();
    let theirs = stranger.host.sign(&input).await.expect("sign");
    // Neither side's signature stands for the other's.
    let own = pair.requester.sign(&input).await.expect("sign");
    let verify =
        |receipt: Receipt| async move { receipt.verify(&NodeIdentity::generate_ed25519()).await };
    for signature in [&theirs, &own] {
        assert_eq!(
            verify(with_field(&receipt, "host-signature", Some(signature))).await,
            Err(ReceiptRefusal::HostSignature)
        );
    }
    assert_eq!(
        verify(with_field(&receipt, "requester-signature", Some(&theirs))).await,
        Err(ReceiptRefusal::RequesterSignature)
    );
    assert!(verify(with_field(&receipt, "requester-signature", None))
        .await
        .is_ok());
    assert_eq!(
        receipt.countersign(&stranger.requester).await,
        Err(SignError::OtherKey)
    );
}

#[tokio::test]
async fn a_host_cannot_make_up_or_raise_a_request() {
    let pair = Pair::new();
    let request = pair.request(1).await;
    // The payload of a larger request under the signature of the smaller one.
    let larger = pair.request(1_000).await;
    let signature = Fields::read(&request.encode())
        .and_then(|mut fields| fields.bytes("signature"))
        .expect("signature");
    let forged = to_vec(&map([
        ("payload", Some(bytes(larger.payload()))),
        ("signature", Some(bytes(&signature))),
    ]));
    let forged = UsageRequest::decode(&forged).expect("decode");
    let receipt = pair.receipt(&forged, 1_000).await;
    assert_eq!(
        receipt.verify(&pair.host).await,
        Err(ReceiptRefusal::Request(RequestRefusal::BadSignature))
    );
    // Nor is a signature on a request one on a receipt.
    let input = [b"wire-mesh usage request".as_slice(), receipt.payload()].concat();
    let signature = pair.requester.sign(&input).await.expect("sign");
    let honest = pair.receipt(&request, 1).await;
    assert_eq!(
        with_field(&honest, "requester-signature", Some(&signature))
            .verify(&pair.host)
            .await,
        Err(ReceiptRefusal::RequesterSignature)
    );
}

#[tokio::test]
async fn a_request_is_good_for_the_host_it_asks_and_until_it_expires() {
    let pair = Pair::new();
    let request = pair.request(1).await;
    let host = *pair.host.device_id();
    let other = NodeIdentity::generate_ed25519();
    assert_eq!(
        request
            .verify(&pair.host, &RevocationView::new(), host, NOW + MINUTE)
            .await,
        Ok(*pair.requester.device_id())
    );
    assert_eq!(
        request
            .verify(&pair.host, &RevocationView::new(), host, NOW + MINUTE + 1)
            .await,
        Err(RequestRefusal::Expired)
    );
    assert_eq!(
        request
            .verify(&other, &RevocationView::new(), *other.device_id(), NOW)
            .await,
        Err(RequestRefusal::OtherHost)
    );
    let malformed = |result: Result<Receipt, SignError>| {
        matches!(result, Err(SignError::Form(FormError::Malformed(_))))
    };
    let sign = |identity, started, ended| {
        Receipt::sign(identity, None, request.clone(), started, ended, output(1))
    };
    assert!(malformed(sign(&other, NOW, NOW).await));
    let late = NOW + MINUTE + 1;
    assert!(malformed(sign(&pair.host, late, late).await));
    assert!(malformed(sign(&pair.host, NOW, NOW - 1).await));
    assert!(sign(&pair.host, NOW + MINUTE, NOW + DAY).await.is_ok());
}

#[tokio::test]
async fn what_is_too_long_is_not_read() {
    assert_eq!(
        Receipt::decode(&vec![0; MAX_RECEIPT_BYTES + 1]),
        Err(FormError::TooLong)
    );
    assert_eq!(
        UsageRequest::decode(&vec![0; MAX_REQUEST_BYTES + 1]),
        Err(FormError::TooLong)
    );
}

#[tokio::test]
async fn others_dealings_and_a_members_own_are_not_kept() {
    let pair = Pair::new();
    let receipt = pair.signed(&pair.request(1).await, 1).await;
    let stranger = NodeIdentity::generate_ed25519();
    let mut ledger = Ledger::new(*stranger.device_id());
    assert_eq!(
        ledger.record(&stranger, receipt).await,
        Err(LedgerRefusal::BetweenOthers)
    );
    let alone = Pair {
        host: keyed(7),
        requester: keyed(7),
    };
    let receipt = alone.signed(&alone.request(1).await, 1).await;
    let mut ledger = Ledger::new(*alone.host.device_id());
    assert_eq!(
        ledger.record(&alone.host, receipt).await,
        Err(LedgerRefusal::OwnUse)
    );
    assert_eq!(ledger.others().count(), 0);
}

async fn certificate(member: &NodeIdentity, device: DeviceId, issued: u64) -> CoseSign1 {
    issue_device_certificate(member, &At(issued), device, Duration::from_millis(DAY))
        .await
        .expect("certificate")
}

#[tokio::test]
async fn a_balance_is_between_members_and_covers_all_their_devices() {
    let (lender, borrower) = (
        NodeIdentity::generate_ed25519(),
        NodeIdentity::generate_ed25519(),
    );
    let mut ledger = Ledger::new(*borrower.device_id());
    for day in 0..2 {
        // Another device of each, whose certificates have lapsed long before the receipts are read.
        let pair = Pair::new();
        let at = NOW + day * DAY;
        let (host, requester) = (*pair.host.device_id(), *pair.requester.device_id());
        let request = UsageRequest::sign(
            &pair.requester,
            Some(certificate(&borrower, requester, at).await),
            host,
            output(5),
            at,
            at + MINUTE,
        )
        .await
        .expect("sign");
        let hosts = certificate(&lender, host, at).await;
        let sign = |ended| {
            let (hosts, request) = (hosts.clone(), request.clone());
            Receipt::sign(&pair.host, Some(hosts), request, at, ended, output(5))
        };
        let lapsed = sign(at + DAY).await.expect("sign");
        assert!(matches!(
            ledger.record(&borrower, lapsed).await,
            Err(LedgerRefusal::Receipt(ReceiptRefusal::HostCertificate(_)))
        ));
        let receipt = sign(at + 1).await.expect("sign");
        ledger.record(&borrower, receipt).await.expect("record");
    }
    assert_eq!(ledger.balance(lender.device_id()).borrowed, tally(10, 10));
    assert_eq!(ledger.others().count(), 1);
}

#[tokio::test]
async fn a_certificate_for_another_device_makes_no_member() {
    let (member, pair) = (NodeIdentity::generate_ed25519(), Pair::new());
    let anothers = certificate(&member, *pair.host.device_id(), NOW).await;
    let host = *pair.host.device_id();
    let (from, until) = (NOW, NOW + MINUTE);
    let request = UsageRequest::sign(
        &pair.requester,
        Some(anothers),
        host,
        output(1),
        from,
        until,
    )
    .await
    .expect("sign");
    assert!(matches!(
        request
            .verify(&pair.host, &RevocationView::new(), host, NOW)
            .await,
        Err(RequestRefusal::Certificate(_))
    ));
}

#[tokio::test]
async fn a_device_whose_certificate_lapses_or_is_revoked_asks_for_no_member() {
    let (member, pair) = (NodeIdentity::generate_ed25519(), Pair::new());
    let (host, requester) = (*pair.host.device_id(), *pair.requester.device_id());
    let of_member = certificate(&member, requester, NOW - DAY).await;
    let ask = |issued, expires| {
        let of_member = Some(of_member.clone());
        UsageRequest::sign(&pair.requester, of_member, host, output(1), issued, expires)
    };
    let mut revocations = RevocationView::new();
    // It says that it was issued while the certificate held, which ended at NOW.
    let backdated = ask(NOW - DAY, NOW + MINUTE).await.expect("sign");
    assert!(matches!(
        backdated.verify(&pair.host, &revocations, host, NOW).await,
        Err(RequestRefusal::Certificate(_))
    ));
    assert!(matches!(
        pair.receipt(&backdated, 1).await.verify(&pair.host).await,
        Err(ReceiptRefusal::Request(RequestRefusal::Certificate(_)))
    ));

    let then = NOW - DAY + 1;
    let request = ask(then, then + MINUTE).await.expect("sign");
    assert_eq!(
        request.verify(&pair.host, &revocations, host, then).await,
        Ok(*member.device_id())
    );
    let id = device_certificate_id(member.device_id(), &requester);
    let entry = mint_revocation_entry(&member, id, then)
        .await
        .expect("revocation");
    let admitted = revocations.verify_and_insert(&entry, &member).await;
    admitted.expect("admitted");
    assert!(matches!(
        request.verify(&pair.host, &revocations, host, then).await,
        Err(RequestRefusal::Certificate(_))
    ));
}

#[tokio::test]
async fn a_ledger_is_the_same_after_a_restart() {
    let pair = Pair::new();
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
    let verifier: Arc<dyn Identity> = Arc::new(NodeIdentity::generate_ed25519());
    let open =
        |member: DeviceId| LedgerStore::open(Arc::clone(&storage), Arc::clone(&verifier), member);
    let (host, requester) = (*pair.host.device_id(), *pair.requester.device_id());
    let store = open(host).await.expect("open");
    let (first, second) = (pair.request(10).await, pair.request(10).await);
    for receipt in [
        pair.receipt(&first, 11).await,
        pair.receipt(&second, 2).await,
        pair.signed(&second, 2).await,
    ] {
        store.record(receipt).await.expect("record");
    }
    let before = store.ledger().await.balance(&requester);
    assert_eq!(before.lent, tally(12, 10));
    drop(store);
    let store = open(host).await.expect("open");
    assert_eq!(store.ledger().await.balance(&requester), before);
    assert_eq!(store.ledger().await.receipts().count(), 2);
    assert!(matches!(
        open(*verifier.device_id()).await,
        Err(StoreError::Corrupt(_))
    ));
}
