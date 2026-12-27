//! Usage receipts: what one member used of another's, signed by both, and the balance between them (`conformance/spec/receipts.md`).
//!
//! A device that asks for work signs a [`UsageRequest`], which says the most the work may use. The host that did it signs a [`Receipt`] of the raw facts, which holds the request, and the requester signs the same receipt. A receipt that only the host signed counts too. It is marked disputed, and like every receipt it counts for no more than its request allows.
//!
//! [`Ledger`] adds up the receipts between one member and the others, in each [`Unit`] by itself. The balance depends on which receipts it holds and never on the order they came in or on the time, so two members who hold the same receipts have the same balance. [`LedgerStore`] keeps one in storage.
//!
//! A host that may lend nothing signs its receipts as evidence only, and they count for nothing anywhere.
//!
//! A balance is a record and nothing more. What a host does about a peer who used more than they gave is its owner's own rule.
//!
//! Members of a group can show each other their receipts, which [`SharedReceipts`] adds up for each of them, so that every host can serve first whoever was served least. A [`FairOrder`] says what the units are worth beside each other for that and for nothing else.
//!
//! With the `sessions` feature, `offer` sends the requester a receipt to sign, and `OfferHandler` is the other side.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod fair;
mod ledger;
#[cfg(feature = "sessions")]
mod offer;
mod receipt;
mod request;
mod store;
mod usage;

pub use fair::{FairOrder, Rate, SharedReceipts, SharedStore, MAX_RATES};
pub use ledger::{Balance, Ledger, LedgerRefusal, Recorded, Tally};
#[cfg(feature = "sessions")]
pub use offer::{offer, Judge, OfferError, OfferHandler, USAGE_RECEIPT_VERB};
pub use receipt::{Parties, Receipt, ReceiptClaims, ReceiptRefusal, SignError, MAX_RECEIPT_BYTES};
pub use request::{
    RequestClaims, RequestHash, RequestRefusal, UsageRequest, MAX_REQUEST_BYTES, NONCE_BYTES,
};
pub use store::{LedgerStore, StoreError};
pub use usage::{FormError, Unit, Usage, Usages, MAX_NAME_BYTES, MAX_USAGES};
