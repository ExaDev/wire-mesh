//! Offers of receipts over a connection, and what each side's ledger then holds.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use wire_mesh_kernel::adapters::{MemoryStorage, NodeIdentity};
use wire_mesh_kernel::ports::{Identity, ListenGuard, Transport};
use wire_mesh_receipt::{
    offer, Judge, LedgerStore, OfferError, OfferHandler, Receipt, Tally, Unit, Usage, UsageRequest,
    Usages, USAGE_RECEIPT_VERB,
};
use wire_mesh_tokio::adapters::TcpTransport;
use wire_mesh_tokio::domain::session::{HandlerRegistry, ManageRequestHandler, Session};

const NOW: u64 = 1_900_000_000_000;

/// Agrees to anything of at most `measured` milliseconds, and counts how often it is asked.
struct Measured {
    milliseconds: u64,
    asked: AtomicUsize,
}

#[async_trait::async_trait]
impl Judge for Measured {
    async fn agrees(&self, receipt: &Receipt) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        receipt.claims().used.within(&card(self.milliseconds))
    }
}

fn card(milliseconds: u64) -> Usages {
    Usages::new([Usage::Hardware {
        hardware: "card".to_owned(),
        milliseconds,
    }])
    .expect("usages")
}

struct Side {
    device: Arc<NodeIdentity>,
    ledger: Arc<LedgerStore>,
}

impl Side {
    async fn new() -> Self {
        let device = Arc::new(NodeIdentity::generate_ed25519());
        let ledger = LedgerStore::open(
            Arc::new(MemoryStorage::new()),
            Arc::clone(&device) as Arc<dyn Identity>,
            *device.device_id(),
        )
        .await
        .expect("open");
        Side {
            device,
            ledger: Arc::new(ledger),
        }
    }
}

struct Dealings {
    host: Side,
    requester: Side,
    judge: Arc<Measured>,
    session: Session,
    _listening: Box<dyn ListenGuard>,
}

impl Dealings {
    /// A host connected to a requester that takes it for `claimed`, or for the device it is.
    async fn new(
        measured: u64,
        claimed: Option<wire_mesh_kernel::wire::identity::DeviceId>,
    ) -> Self {
        let (host, requester) = (Side::new().await, Side::new().await);
        let judge = Arc::new(Measured {
            milliseconds: measured,
            asked: AtomicUsize::new(0),
        });
        let handler = OfferHandler::new(
            Arc::clone(&requester.ledger),
            Arc::clone(&requester.device) as Arc<dyn Identity>,
            Arc::clone(&judge) as Arc<dyn Judge>,
        )
        .with_peer(claimed.unwrap_or(*host.device.device_id()));
        let handler: Arc<dyn ManageRequestHandler> = Arc::new(handler);
        let domains = || ["core/management".to_owned()];
        let transport = TcpTransport::new();
        let listening = transport
            .listen(
                "127.0.0.1:0",
                Arc::new(move |connection| {
                    let registry =
                        HandlerRegistry::new().register(USAGE_RECEIPT_VERB, Arc::clone(&handler));
                    tokio::spawn(async move {
                        let (session, mut events) =
                            Session::accept(connection, domains(), registry)
                                .await
                                .expect("session");
                        while events.recv().await.is_some() {}
                        drop(session);
                    });
                }),
            )
            .await
            .expect("listen");
        let connection = transport
            .connect(&listening.address())
            .await
            .expect("connect");
        let (session, _events) = Session::accept(connection, domains(), HandlerRegistry::new())
            .await
            .expect("session");
        Dealings {
            host,
            requester,
            judge,
            session,
            _listening: listening,
        }
    }

    async fn receipt(&self, limit: u64, used: u64) -> Receipt {
        let host = *self.host.device.device_id();
        let request = UsageRequest::sign(
            &*self.requester.device,
            None,
            host,
            card(limit),
            NOW,
            NOW + 1,
        )
        .await
        .expect("sign");
        Receipt::sign(&*self.host.device, None, request, NOW, NOW, card(used))
            .await
            .expect("sign")
    }

    async fn offer(&self, receipt: Receipt) -> Result<Receipt, OfferError> {
        offer(&self.host.ledger, &self.session, None, receipt).await
    }

    /// What the host lent, once both sides have been found to agree on it.
    async fn lent(&self) -> Tally {
        let (host, requester) = (
            self.host.device.device_id(),
            self.requester.device.device_id(),
        );
        let hosts = self.host.ledger.ledger().await.balance(requester);
        let requesters = self.requester.ledger.ledger().await.balance(host);
        assert_eq!(hosts, requesters.mirrored());
        let card = Unit::HardwareMilliseconds("card".to_owned());
        hosts.lent.get(&card).copied().unwrap_or_default()
    }
}

#[tokio::test]
async fn a_receipt_the_requester_agrees_to_is_signed_by_both() {
    let dealings = Dealings::new(5, None).await;
    let receipt = dealings.receipt(10, 5).await;
    let settled = dealings.offer(receipt).await.expect("offer");
    assert!(!settled.is_disputed());
    let expected = Tally {
        total: 5,
        disputed: 0,
    };
    assert_eq!(dealings.lent().await, expected);
}

#[tokio::test]
async fn a_receipt_the_requester_does_not_agree_to_is_disputed_on_both_sides() {
    let dealings = Dealings::new(5, None).await;
    let receipt = dealings.receipt(10, 9).await;
    assert!(dealings.offer(receipt).await.expect("offer").is_disputed());
    let over = dealings.receipt(10, 11).await;
    assert!(dealings.offer(over).await.expect("offer").is_disputed());
    // What is over the limit is not put to the judge.
    assert_eq!(dealings.judge.asked.load(Ordering::SeqCst), 1);
    let expected = Tally {
        total: 19,
        disputed: 19,
    };
    assert_eq!(dealings.lent().await, expected);
}

#[tokio::test]
async fn a_corrected_receipt_replaces_the_disputed_one() {
    let dealings = Dealings::new(5, None).await;
    let wrong = dealings.receipt(10, 9).await;
    let request = wrong.claims().request.clone();
    assert!(dealings.offer(wrong).await.expect("offer").is_disputed());
    let right = Receipt::sign(&*dealings.host.device, None, request, NOW, NOW, card(5))
        .await
        .expect("sign");
    assert!(!dealings.offer(right).await.expect("offer").is_disputed());
    let expected = Tally {
        total: 5,
        disputed: 0,
    };
    assert_eq!(dealings.lent().await, expected);
}

#[tokio::test]
async fn an_offer_made_again_brings_the_signature_that_was_lost() {
    let dealings = Dealings::new(5, None).await;
    let receipt = dealings.receipt(10, 5).await;
    // The requester signed and the host never heard.
    let signed = receipt
        .countersign(&*dealings.requester.device)
        .await
        .expect("sign");
    dealings
        .requester
        .ledger
        .record(signed)
        .await
        .expect("record");
    let settled = dealings.offer(receipt).await.expect("offer");
    assert!(!settled.is_disputed());
    assert_eq!(dealings.judge.asked.load(Ordering::SeqCst), 0);
    assert_eq!(dealings.lent().await.disputed, 0);
}

#[tokio::test]
async fn a_requester_signs_no_second_receipt_when_the_host_makes_it_evidence() {
    let dealings = Dealings::new(5, None).await;
    let receipt = dealings.receipt(10, 5).await;
    let request = receipt.claims().request.clone();
    let hash = request.hash();
    assert!(!dealings.offer(receipt).await.expect("offer").is_disputed());
    let evidence =
        Receipt::sign_as_evidence(&*dealings.host.device, None, request, NOW, NOW, card(5))
            .await
            .expect("sign");
    let counts = dealings.offer(evidence.clone()).await.expect("offer");
    assert_eq!(counts, evidence);
    assert_eq!(dealings.judge.asked.load(Ordering::SeqCst), 1);
    assert_eq!(dealings.lent().await, Tally::default());
    let ledger = dealings.requester.ledger.ledger().await;
    assert_eq!(ledger.receipt(&hash), Some(&evidence));
}

#[tokio::test]
async fn evidence_is_signed_by_both_like_any_receipt() {
    let dealings = Dealings::new(5, None).await;
    let request = dealings.receipt(10, 5).await.claims().request.clone();
    let evidence =
        Receipt::sign_as_evidence(&*dealings.host.device, None, request, NOW, NOW, card(5))
            .await
            .expect("sign");
    let settled = dealings.offer(evidence).await.expect("offer");
    assert!(settled.is_evidence_only() && !settled.is_disputed());
    assert_eq!(dealings.lent().await, Tally::default());
}

/// The first receipt never arrived, and the requester agrees to neither. Which of the two counts depends on their hashes, so it is tried often enough to see both.
#[tokio::test]
async fn a_correction_after_a_lost_offer_leaves_both_sides_with_one_balance() {
    let dealings = Dealings::new(5, None).await;
    for _ in 0..16 {
        let lost = dealings.receipt(10, 9).await;
        let request = lost.claims().request.clone();
        dealings.host.ledger.record(lost).await.expect("record");
        let next = Receipt::sign(&*dealings.host.device, None, request, NOW, NOW, card(8))
            .await
            .expect("sign");
        assert!(dealings.offer(next).await.expect("offer").is_disputed());
        dealings.lent().await;
    }
}

#[tokio::test]
async fn a_requester_that_cannot_be_reached_leaves_the_receipt_disputed() {
    let dealings = Dealings::new(5, None).await;
    dealings.session.close().await.expect("close");
    let receipt = dealings.receipt(10, 5).await;
    let request = receipt.request_hash();
    assert!(matches!(
        dealings.offer(receipt).await,
        Err(OfferError::NoAnswer(_))
    ));
    let ledger = dealings.host.ledger.ledger().await;
    assert!(ledger.receipt(&request).expect("kept").is_disputed());
}

#[tokio::test]
async fn only_the_host_may_offer_and_only_to_the_requester() {
    let stranger = *NodeIdentity::generate_ed25519().device_id();
    let dealings = Dealings::new(5, Some(stranger)).await;
    let receipt = dealings.receipt(10, 5).await;
    assert_eq!(
        dealings.offer(receipt).await,
        Err(OfferError::Refused("not_the_host".to_owned()))
    );
    let (dealings, others) = (Dealings::new(5, None).await, Side::new().await);
    let host = *dealings.host.device.device_id();
    let request = UsageRequest::sign(&*others.device, None, host, card(1), NOW, NOW + 1)
        .await
        .expect("sign");
    let receipt = Receipt::sign(&*dealings.host.device, None, request, NOW, NOW, card(1))
        .await
        .expect("sign");
    assert_eq!(
        dealings.offer(receipt).await,
        Err(OfferError::Refused("not_the_requester".to_owned()))
    );
    assert_eq!(
        dealings.requester.ledger.ledger().await.receipts().count(),
        0
    );
}
