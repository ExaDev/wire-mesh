//! A ledger kept in storage.

use std::sync::Arc;

use tokio::sync::{RwLock, RwLockReadGuard};
use wire_mesh_kernel::ports::{CoreError, Identity, KeyValueStorage};
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::ledger::{Ledger, LedgerRefusal, Recorded};
use crate::receipt::Receipt;
use crate::request::RequestHash;

const RECEIPTS_PREFIX: &str = "receipts/";

fn receipt_key(request: &RequestHash) -> String {
    format!("{RECEIPTS_PREFIX}{request}")
}

/// Why a kept ledger could not do as asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The receipt is not one to keep.
    Refused(LedgerRefusal),
    /// Storage failed.
    Core(CoreError),
    /// What storage holds is not a ledger of this member that was kept there.
    Corrupt(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Refused(refusal) => write!(f, "{refusal}"),
            StoreError::Core(error) => write!(f, "{error}"),
            StoreError::Corrupt(why) => write!(f, "the stored ledger cannot be read: {why}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<LedgerRefusal> for StoreError {
    fn from(refusal: LedgerRefusal) -> Self {
        StoreError::Refused(refusal)
    }
}

impl From<CoreError> for StoreError {
    fn from(error: CoreError) -> Self {
        StoreError::Core(error)
    }
}

/// A [`Ledger`] and the storage it is kept in, one key for each request. One store at a time may use that part of the storage.
pub struct LedgerStore {
    storage: Arc<dyn KeyValueStorage>,
    verifier: Arc<dyn Identity>,
    ledger: RwLock<Ledger>,
}

impl LedgerStore {
    /// The ledger of `member` as `storage` holds it, which is empty at first. `verifier` lends its signature check and nothing of its own.
    ///
    /// # Errors
    ///
    /// [`StoreError`], also when a kept receipt does not hold or is between others.
    pub async fn open(
        storage: Arc<dyn KeyValueStorage>,
        verifier: Arc<dyn Identity>,
        member: DeviceId,
    ) -> Result<Self, StoreError> {
        let mut ledger = Ledger::new(member);
        for key in storage.keys(RECEIPTS_PREFIX).await? {
            let corrupt = |why: String| StoreError::Corrupt(format!("{key}: {why}"));
            let stored = storage.get(&key).await?;
            let stored = stored.ok_or_else(|| corrupt("it is gone".to_owned()))?;
            let receipt = Receipt::decode(&stored).map_err(|error| corrupt(error.to_string()))?;
            if receipt_key(&receipt.request_hash()) != key {
                return Err(corrupt("it is for another request".to_owned()));
            }
            ledger
                .record(&*verifier, receipt)
                .await
                .map_err(|refusal| corrupt(refusal.to_string()))?;
        }
        Ok(LedgerStore {
            storage,
            verifier,
            ledger: RwLock::new(ledger),
        })
    }

    /// The ledger as it is now. It does not change while this is held.
    pub async fn ledger(&self) -> RwLockReadGuard<'_, Ledger> {
        self.ledger.read().await
    }

    /// Takes a receipt as [`Ledger::record`] does, and has it in storage before it counts.
    ///
    /// # Errors
    ///
    /// [`StoreError`], and the ledger is as it was.
    pub async fn record(&self, receipt: Receipt) -> Result<Recorded, StoreError> {
        let mut ledger = self.ledger.write().await;
        let Some(accepted) = ledger.consider(&*self.verifier, receipt).await? else {
            return Ok(Recorded::HeldAlready);
        };
        let receipt = accepted.receipt();
        self.storage
            .set(&receipt_key(&receipt.request_hash()), receipt.encode())
            .await?;
        ledger.enter(accepted);
        Ok(Recorded::Counted)
    }
}
