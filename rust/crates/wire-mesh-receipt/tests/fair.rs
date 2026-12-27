//! What each member of a group used, by the receipts its members show each other (`conformance/spec/receipts.md`).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::ports::{Identity, KeyValueStorage};
use wire_mesh_kernel::wire::fields::Fields;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::value::CborValue;
use wire_mesh_receipt::{
    FairOrder, LedgerRefusal, Rate, Receipt, ReceiptRefusal, Recorded, SharedReceipts, SharedStore,
    Unit, Usage, UsageRequest, Usages, MAX_RATES,
};

const NOW: u64 = 1_900_000_000_000;
const HOUR: u64 = 60 * 60 * 1000;

fn unit(model: &str) -> Unit {
    Unit::OutputTokens(model.to_owned())
}

const fn rate(points: u64, per: u64) -> Rate {
    Rate { points, per }
}

fn order(rates: impl IntoIterator<Item = (Unit, Rate)>) -> FairOrder {
    FairOrder::new(HOUR, rates).expect("an order")
}

fn small() -> FairOrder {
    order([(unit("small"), rate(1, 1))])
}

fn tokens(model: &str, output_tokens: u64) -> Usages {
    Usages::new([Usage::Model {
        model: model.to_owned(),
        input_tokens: 0,
        cached_tokens: 0,
        output_tokens,
    }])
    .expect("usages")
}

async fn request(from: &NodeIdentity, to: &NodeIdentity, model: &str) -> UsageRequest {
    UsageRequest::sign(
        from,
        None,
        *to.device_id(),
        tokens(model, 1000),
        NOW - 2 * HOUR,
        NOW + HOUR,
    )
    .await
    .expect("sign")
}

/// `host` worked for `from` until `ended`.
async fn worked(
    host: &NodeIdentity,
    from: &NodeIdentity,
    model: &str,
    used: u64,
    ended: u64,
) -> Receipt {
    let request = request(from, host, model).await;
    let used = tokens(model, used);
    Receipt::sign(host, None, request, ended, ended, used)
        .await
        .expect("sign")
}

#[tokio::test]
async fn what_a_member_used_is_added_up_over_every_host() {
    let [one, other, ann, bob] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let mut shared = SharedReceipts::default();
    for receipt in [
        worked(&one, &ann, "small", 30, NOW).await,
        worked(&other, &ann, "small", 12, NOW).await,
        worked(&one, &bob, "small", 5, NOW).await,
        // What Ann did for another makes her no less served.
        worked(&ann, &bob, "small", 2, NOW).await,
    ] {
        shared.record(&one, receipt).await.expect("record");
    }
    let used = |who: &NodeIdentity| shared.used(who.device_id(), &small(), NOW, |_| true);
    assert_eq!((used(&ann), used(&bob), used(&one)), (42, 7, 0));
    let by_one = shared.used(ann.device_id(), &small(), NOW, |parties| {
        parties.host == *one.device_id()
    });
    assert_eq!(by_one, 30);
}

#[tokio::test]
async fn units_are_compared_by_their_rates_and_one_without_counts_for_nothing() {
    let [host, ann] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let mut shared = SharedReceipts::default();
    for (model, used) in [("small", 100), ("large", 10), ("unknown", 999)] {
        let receipt = worked(&host, &ann, model, used, NOW).await;
        shared.record(&host, receipt).await.expect("record");
    }
    let order = order([(unit("small"), rate(1, 3)), (unit("large"), rate(20, 1))]);
    let used = shared.used(ann.device_id(), &order, NOW, |_| true);
    assert_eq!(used, 33 + 200);
}

#[tokio::test]
async fn work_counts_for_as_long_as_the_window() {
    let [host, ann] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let shared = SharedStore::open(
        Arc::new(MemoryStorage::new()),
        Arc::new(NodeIdentity::generate_ed25519()),
    )
    .await
    .expect("open");
    for (used, ended) in [(1, NOW - HOUR), (2, NOW - HOUR - 1), (4, NOW + 1)] {
        let receipt = worked(&host, &ann, "small", used, ended).await;
        shared.record(receipt).await.expect("record");
    }
    let used = |shared: &SharedReceipts| shared.used(ann.device_id(), &small(), NOW, |_| true);
    assert_eq!(used(&*shared.receipts().await), 5);
    shared.forget_before(NOW - HOUR).await.expect("forget");
    let kept = shared.receipts().await;
    assert_eq!((kept.len(), used(&kept)), (2, 5));
}

#[tokio::test]
async fn one_receipt_counts_for_a_request_in_whatever_order_they_come() {
    let [host, ann] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let request = request(&ann, &host, "small").await;
    let sign = |used| {
        let (host, request) = (&host, request.clone());
        async move {
            Receipt::sign(host, None, request, NOW, NOW, tokens("small", used))
                .await
                .expect("sign")
        }
    };
    let settled = sign(7).await.countersign(&ann).await.expect("sign");
    let mut receipts = vec![sign(5).await, settled, sign(6).await];
    for _ in 0..2 {
        let mut shared = SharedReceipts::default();
        for receipt in &receipts {
            shared.record(&host, receipt.clone()).await.expect("record");
        }
        assert_eq!(shared.len(), 1);
        assert_eq!(shared.used(ann.device_id(), &small(), NOW, |_| true), 7);
        receipts.reverse();
    }
}

#[tokio::test]
async fn evidence_makes_nobody_better_served() {
    let [host, ann] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let request = request(&ann, &host, "small").await;
    let evidence =
        Receipt::sign_as_evidence(&host, None, request.clone(), NOW, NOW, tokens("small", 9))
            .await
            .expect("sign");
    let claimed = Receipt::sign(&host, None, request, NOW, NOW, tokens("small", 9))
        .await
        .expect("sign");
    let mut shared = SharedReceipts::default();
    for receipt in [claimed, evidence] {
        shared.record(&host, receipt).await.expect("record");
    }
    assert_eq!(shared.used(ann.device_id(), &small(), NOW, |_| true), 0);
}

#[tokio::test]
async fn a_receipt_that_does_not_hold_or_is_for_own_use_is_refused() {
    let [host, ann, stranger] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let mut shared = SharedReceipts::default();
    let request = request(&ann, &host, "small").await;
    let signed = |by| Receipt::sign(by, None, request.clone(), NOW, NOW, tokens("small", 1));
    let receipt = signed(&host).await.expect("sign");
    // The signature of the host is put in the requester's place.
    let mut fields = Fields::read(&receipt.encode()).expect("fields");
    let (payload, signature) = (
        fields.bytes("payload").expect("payload"),
        fields.bytes("host-signature").expect("signature"),
    );
    let forged = to_vec(&wire_mesh_kernel::wire::fields::map([
        ("payload", Some(CborValue::Bytes(payload))),
        ("host-signature", Some(CborValue::Bytes(signature.clone()))),
        ("requester-signature", Some(CborValue::Bytes(signature))),
    ]));
    let forged = Receipt::decode(&forged).expect("decode");
    assert_eq!(
        shared.record(&host, forged).await,
        Err(LedgerRefusal::Receipt(ReceiptRefusal::RequesterSignature))
    );
    assert!(signed(&stranger).await.is_err());
    let own = worked(&host, &host, "small", 1, NOW).await;
    assert_eq!(shared.record(&host, own).await, Err(LedgerRefusal::OwnUse));
    assert!(shared.is_empty());
}

#[tokio::test]
async fn a_reader_is_given_what_came_after_the_last_it_had() {
    let [host, ann] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let mut shared = SharedReceipts::default();
    let first = worked(&host, &ann, "small", 1, NOW).await;
    let second = worked(&host, &ann, "small", 2, NOW).await;
    for receipt in [&first, &second] {
        shared.record(&host, receipt.clone()).await.expect("record");
    }
    let (last, _, parties) = shared.after(0).last().expect("two");
    assert_eq!(
        (parties.host, parties.requester),
        (*host.device_id(), *ann.device_id())
    );
    assert_eq!(shared.after(0).count(), 2);
    assert_eq!(shared.after(last).count(), 0);
    // A held one says nothing new, and the signature that settles one does.
    let again = shared.record(&host, first.clone()).await;
    assert_eq!(again, Ok(Recorded::HeldAlready));
    assert_eq!(shared.after(last).count(), 0);
    let settled = first.countersign(&ann).await.expect("sign");
    shared.record(&host, settled.clone()).await.expect("record");
    let news: Vec<_> = shared.after(last).map(|(_, receipt, _)| receipt).collect();
    assert_eq!(news, [&settled]);
    assert_eq!(shared.after(u64::MAX).count(), 0);
}

#[tokio::test]
async fn shared_receipts_are_the_same_after_a_restart() {
    let [host, ann] = std::array::from_fn(|_| NodeIdentity::generate_ed25519());
    let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
    let verifier: Arc<dyn Identity> = Arc::new(NodeIdentity::generate_ed25519());
    let open = || SharedStore::open(Arc::clone(&storage), Arc::clone(&verifier));
    let receipt = worked(&host, &ann, "small", 3, NOW).await;
    open()
        .await
        .expect("open")
        .record(receipt)
        .await
        .expect("record");
    let used = |shared: &SharedReceipts, who: DeviceId| shared.used(&who, &small(), NOW, |_| true);
    let kept = open().await.expect("open");
    assert_eq!(used(&*kept.receipts().await, *ann.device_id()), 3);
}

#[test]
fn an_order_that_breaks_a_rule_is_refused() {
    let one = || (unit("a"), rate(1, 1));
    assert!(FairOrder::new(HOUR, []).is_err());
    assert!(FairOrder::new(0, [one()]).is_err());
    assert!(FairOrder::new(1 << 53, [one()]).is_err());
    for wrong in [rate(0, 1), rate(1, 0), rate(1 << 53, 1), rate(1, 1 << 53)] {
        assert!(FairOrder::new(HOUR, [(unit("a"), wrong)]).is_err());
    }
    assert!(FairOrder::new(HOUR, [(unit(""), rate(1, 1))]).is_err());
    let many = |n: usize| FairOrder::new(HOUR, (0..n).map(|n| (unit(&n.to_string()), rate(1, 1))));
    assert!(many(MAX_RATES).is_ok());
    assert!(many(MAX_RATES + 1).is_err());
}

#[test]
fn an_order_has_one_encoding() {
    let order = order([
        (Unit::ByteMilliseconds, rate(1, 1 << 40)),
        (Unit::InputTokens("b".to_owned()), rate(1, 4)),
        (Unit::InputTokens("a".to_owned()), rate(1, 2)),
        (Unit::HardwareMilliseconds("card".to_owned()), rate(9, 1)),
    ]);
    let read = |value: CborValue| FairOrder::read(Fields::of(value).expect("a map"));
    assert_eq!(read(order.value()).as_ref(), Ok(&order));
    let CborValue::Map(entries) = order.value() else {
        panic!("not a map");
    };
    let key = |name: &str| CborValue::Text(name.to_owned());
    let with_rates = |change: fn(&mut Vec<CborValue>)| {
        let mut entries = entries.clone();
        let Some(CborValue::Array(mut rates)) = entries.remove(&key("rates")) else {
            panic!("no rates");
        };
        change(&mut rates);
        entries
            .insert(key("rates"), CborValue::Array(rates))
            .expect("a new key");
        read(CborValue::Map(entries))
    };
    assert!(with_rates(|_| {}).is_ok());
    assert!(with_rates(|rates| rates.reverse()).is_err());
    assert!(with_rates(|rates| rates.insert(0, rates[0].clone())).is_err());
}

#[test]
fn the_largest_amounts_do_not_wrap_round() {
    let most = (1 << 53) - 1;
    let order = order([(Unit::ByteMilliseconds, rate(most, 1))]);
    let used = |amount| order.points(&BTreeMap::from([(Unit::ByteMilliseconds, amount)]));
    assert_eq!(used(u128::MAX), u128::MAX);
    assert_eq!(used(2), 2 * u128::from(most));
}
