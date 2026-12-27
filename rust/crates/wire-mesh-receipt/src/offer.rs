//! Asking the requester to sign a receipt, and answering such an offer (`conformance/spec/receipts.md`).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use wire_mesh_kernel::ports::Identity;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{
    ManageCommand, ManageError, ManageOk, ManageOutcome, ManageParams,
};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_tokio::domain::session::{IncomingManageRequest, ManageRequestHandler, Session};

use crate::receipt::Receipt;
use crate::request::RequestHash;
use crate::store::{LedgerStore, StoreError};

/// The capability verb an offer is sent under. It names no authority: a receipt proves itself.
pub const USAGE_RECEIPT_VERB: &str = "usage:receipt";

const OFFER: &str = "usage.receipt";
const RECEIPT: &str = "receipt";

/// How long the requester has to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

const MALFORMED: &str = "malformed";
const NOT_THE_HOST: &str = "not_the_host";
const NOT_THE_REQUESTER: &str = "not_the_requester";
const REFUSED: &str = "refused";
const FAILED: &str = "failed";

/// Why an offer brought no answer that counts. The receipt offered is in the host's ledger all the same, and can be offered again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferError {
    /// The requester refused, with the code of its answer.
    Refused(String),
    /// The connection ended, or nothing answered in time.
    NoAnswer(String),
    /// The answer cannot be read, or is no receipt for the request.
    BadAnswer(String),
    /// The host's own ledger did not take a receipt.
    Store(StoreError),
}

impl std::fmt::Display for OfferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OfferError::Refused(code) => write!(f, "the requester refused: {code}"),
            OfferError::NoAnswer(why) => write!(f, "the requester did not answer: {why}"),
            OfferError::BadAnswer(why) => {
                write!(f, "the requester's answer cannot be read: {why}")
            }
            OfferError::Store(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for OfferError {}

fn receipt_param(receipt: &Receipt) -> (String, CborValue) {
    (RECEIPT.to_owned(), CborValue::Bytes(receipt.encode()))
}

fn read_receipt(params: &CanonicalMap<String, CborValue>) -> Result<Receipt, String> {
    match params.get(&RECEIPT.to_owned()) {
        Some(CborValue::Bytes(encoded)) => {
            Receipt::decode(encoded).map_err(|error| error.to_string())
        }
        _ => Err("it holds no receipt".to_owned()),
    }
}

fn to_command(receipt: &Receipt) -> ManageCommand {
    let verb = ("verb".to_owned(), CborValue::Text(OFFER.to_owned()));
    ManageCommand {
        verb: CapabilityVerb(USAGE_RECEIPT_VERB.to_owned()),
        params: ManageParams::Json([verb, receipt_param(receipt)].into_iter().collect()),
    }
}

fn from_command(command: &ManageCommand) -> Result<Receipt, String> {
    match &command.params {
        ManageParams::Json(params) if command.params.command_verb() == OFFER => {
            if params.len() > 2 {
                return Err("it has an unknown field".to_owned());
            }
            read_receipt(params)
        }
        _ => Err("it is another command".to_owned()),
    }
}

fn scope() -> CapabilityScope {
    CapabilityScope {
        kind: "node".to_owned(),
        path: None,
    }
}

/// Puts `receipt`, which this device signed as the host, into `ledger` and asks the requester to sign it too. `session` is with the requester's device, or with a relay that has a channel to it, and `through_relay_to` names the device then.
///
/// Returns the receipt that counts for the request afterwards. It is disputed when the requester would not sign. Offering one again is safe, and brings the signature when the answer to the last offer was lost. When another receipt of this device's goes on counting for the request, as one whose offer never arrived can, that one is offered as well, so that both sides hold it.
///
/// # Errors
///
/// [`OfferError`]. Unless it is [`OfferError::Store`] the receipt counts, disputed.
pub async fn offer(
    ledger: &LedgerStore,
    session: &Session,
    through_relay_to: Option<DeviceId>,
    receipt: Receipt,
) -> Result<Receipt, OfferError> {
    let request = receipt.request_hash();
    ledger
        .record(receipt.clone())
        .await
        .map_err(OfferError::Store)?;
    let answer = ask(ledger, session, through_relay_to, &receipt).await?;
    let counts = counting(ledger, &request).await;
    if counts == answer {
        return Ok(counts);
    }
    ask(ledger, session, through_relay_to, &counts).await?;
    Ok(counting(ledger, &request).await)
}

/// The receipt that counts for `request`, for which one was recorded.
async fn counting(ledger: &LedgerStore, request: &RequestHash) -> Receipt {
    let ledger = ledger.ledger().await;
    let counts = ledger.receipt(request).cloned();
    counts.unwrap_or_else(|| unreachable!("a receipt for the request was recorded before"))
}

/// Sends one offer, and records and returns the answer to it.
async fn ask(
    ledger: &LedgerStore,
    session: &Session,
    through_relay_to: Option<DeviceId>,
    receipt: &Receipt,
) -> Result<Receipt, OfferError> {
    let (command, timeout) = (to_command(receipt), Some(ANSWER_TIMEOUT));
    let outcome = match through_relay_to {
        None => {
            session
                .send_manage_request(command, scope(), None, timeout)
                .await
        }
        Some(device) => {
            session
                .send_manage_request_via(device, command, scope(), None, timeout)
                .await
        }
    };
    let answer = match outcome {
        Err(error) => return Err(OfferError::NoAnswer(error.to_string())),
        Ok(ManageOutcome::Error(error)) => return Err(OfferError::Refused(error.code)),
        Ok(ManageOutcome::Ok(ok)) => read_receipt(&ok.extra).map_err(OfferError::BadAnswer)?,
    };
    if answer.request_hash() != receipt.request_hash() {
        return Err(OfferError::BadAnswer(
            "it is for another request".to_owned(),
        ));
    }
    match ledger.record(answer.clone()).await {
        Ok(_) => Ok(answer),
        Err(StoreError::Refused(refusal)) => Err(OfferError::BadAnswer(refusal.to_string())),
        Err(error) => Err(OfferError::Store(error)),
    }
}

/// Decides for a requester whether what a receipt states was used.
#[async_trait::async_trait]
pub trait Judge: Send + Sync {
    /// Whether `receipt` agrees with what this device measured of the work itself. Its signatures hold and it is within the limits of the request.
    async fn agrees(&self, receipt: &Receipt) -> bool;
}

/// Answers the offers of hosts that did work for this device.
///
/// It keeps every receipt that holds, and signs one when it is within the limits and `judge` agrees. One it does not sign counts as disputed, here as at the host.
pub struct OfferHandler {
    ledger: Arc<LedgerStore>,
    device: Arc<dyn Identity>,
    judge: Arc<dyn Judge>,
    peer: Option<DeviceId>,
    /// Held from judging a receipt to keeping it signed, so that this device never signs two for one request.
    signing: Arc<Mutex<()>>,
}

struct Refused(&'static str, Option<String>);

impl OfferHandler {
    /// Answers for `device`, which signed the requests, and keeps the receipts in `ledger`.
    #[must_use]
    pub fn new(ledger: Arc<LedgerStore>, device: Arc<dyn Identity>, judge: Arc<dyn Judge>) -> Self {
        OfferHandler {
            ledger,
            device,
            judge,
            peer: None,
            signing: Arc::default(),
        }
    }

    /// The same for a session that is directly with `peer`, whose key the connection proved. A request that came through a relay names its own sender.
    #[must_use]
    pub fn with_peer(&self, peer: DeviceId) -> Self {
        OfferHandler {
            ledger: Arc::clone(&self.ledger),
            device: Arc::clone(&self.device),
            judge: Arc::clone(&self.judge),
            peer: Some(peer),
            signing: Arc::clone(&self.signing),
        }
    }

    async fn record(&self, receipt: Receipt) -> Result<(), Refused> {
        match self.ledger.record(receipt).await {
            Ok(_) => Ok(()),
            Err(StoreError::Refused(refusal)) => Err(Refused(REFUSED, Some(refusal.to_string()))),
            // What is wrong with this device's storage is not for the peer to know.
            Err(_) => Err(Refused(FAILED, None)),
        }
    }

    async fn answer(&self, sender: DeviceId, offered: Receipt) -> Result<Receipt, Refused> {
        let request = &offered.claims().request;
        if request.claims().host != sender {
            return Err(Refused(NOT_THE_HOST, None));
        }
        if request.requester() != *self.device.device_id() {
            return Err(Refused(NOT_THE_REQUESTER, None));
        }
        let request = request.hash();
        let _signing = self.signing.lock().await;
        // Looked at before the offer is taken, since one that is evidence only takes the place of one signed here.
        let signed = {
            let ledger = self.ledger.ledger().await;
            let held = ledger.receipt(&request);
            held.is_some_and(|held| !held.is_disputed())
        };
        self.record(offered.clone()).await?;
        let counts = counting(&self.ledger, &request).await;
        if signed || !offered.is_within_limits() || !self.judge.agrees(&offered).await {
            return Ok(counts);
        }
        let signed = offered
            .countersign(&*self.device)
            .await
            .map_err(|_| Refused(FAILED, None))?;
        self.record(signed).await?;
        Ok(counting(&self.ledger, &request).await)
    }
}

#[async_trait::async_trait]
impl ManageRequestHandler for OfferHandler {
    async fn handle(&self, request: IncomingManageRequest) -> ManageOutcome {
        let answer = match (
            request.from_device.or(self.peer),
            from_command(&request.command),
        ) {
            (None, _) => Err(Refused(MALFORMED, Some("it names no device".to_owned()))),
            (_, Err(why)) => Err(Refused(MALFORMED, Some(why))),
            (Some(sender), Ok(offered)) => self.answer(sender, offered).await,
        };
        match answer {
            Ok(receipt) => ManageOutcome::Ok(ManageOk {
                extra: [receipt_param(&receipt)].into_iter().collect(),
            }),
            Err(Refused(code, message)) => ManageOutcome::Error(ManageError {
                code: code.to_owned(),
                message,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_kernel::domain::bytes_from_hex;
    use wire_mesh_kernel::wire::{decode_frame, Frame};

    fn frame(name: &str) -> Frame {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../../conformance/frames.v1.json"))
                .expect("json");
        let wire = vectors["vectors"]
            .as_array()
            .expect("vectors")
            .iter()
            .find(|vector| vector["name"] == name)
            .and_then(|vector| vector["wire_hex"].as_str())
            .and_then(bytes_from_hex)
            .expect("the vector");
        decode_frame(&wire).expect("frame")
    }

    #[test]
    fn the_command_and_its_answer_are_the_ones_the_vectors_hold() {
        let Frame::ManageRequest(request) = frame("manage_request_v1_usage_receipt") else {
            panic!("not a manage-request");
        };
        let offered = from_command(&request.command).expect("an offer");
        assert_eq!(to_command(&offered), request.command);
        assert_eq!(request.scope, scope());
        assert!(offered.is_disputed());
        let Frame::ManageResponse(response) = frame("manage_response_v1_usage_receipt") else {
            panic!("not a manage-response");
        };
        let ManageOutcome::Ok(ok) = response.outcome else {
            panic!("not an answer");
        };
        let settled = read_receipt(&ok.extra).expect("a receipt");
        assert!(!settled.is_disputed());
        assert_eq!(settled.hash(), offered.hash());
    }

    #[test]
    fn another_command_or_an_unknown_field_is_no_offer() {
        let Frame::ManageRequest(request) = frame("manage_request_v1_usage_receipt") else {
            panic!("not a manage-request");
        };
        let ManageParams::Json(params) = &request.command.params else {
            panic!("not a map");
        };
        let refused = |key: &str, value: CborValue| {
            let mut params = params.clone();
            params.remove(&key.to_owned());
            params.insert(key.to_owned(), value).expect("a new key");
            let params = ManageParams::Json(params);
            let command = ManageCommand {
                verb: request.command.verb.clone(),
                params,
            };
            from_command(&command).is_err()
        };
        assert!(refused("verb", CborValue::Text("usage.other".to_owned())));
        assert!(refused("receipt", CborValue::Bytes(vec![0])));
        assert!(refused("more", CborValue::UInt(1)));
    }
}
