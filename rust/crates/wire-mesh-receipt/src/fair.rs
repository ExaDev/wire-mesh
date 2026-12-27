//! What a group goes by to serve first whoever was served least: the receipts its members show each other, and what each unit is worth beside the others.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tokio::sync::{RwLock, RwLockReadGuard};
use wire_mesh_kernel::ports::{Identity, KeyValueStorage};
use wire_mesh_kernel::wire::fields::{map, Fields};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::value::CborValue;

use crate::ledger::{Entry, LedgerRefusal, Recorded};
use crate::receipt::{Parties, Receipt};
use crate::request::RequestHash;
use crate::store::StoreError;
use crate::usage::{check_name, malformed, FormError, Unit};

/// The most units that a [`FairOrder`] has a rate for.
pub const MAX_RATES: usize = 256;

const SHARED_PREFIX: &str = "shared-receipts/";

/// How many points an amount of one unit makes: `points` for every `per` of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// The points, at least one.
    pub points: u64,
    /// The amount that makes them, at least one.
    pub per: u64,
}

impl Rate {
    /// The points of `amount`, rounded down. It is the largest number there is when they are more.
    fn of(self, amount: u128) -> u128 {
        let (points, per) = (u128::from(self.points), u128::from(self.per));
        let whole = (amount / per).saturating_mul(points);
        // Both factors are below 2^53.
        whole.saturating_add(amount % per * points / per)
    }
}

/// What a group has agreed to order waiting requests by. Points order requests and are nothing else: no balance is kept in them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FairOrder {
    window: u64,
    rates: BTreeMap<Unit, Rate>,
}

impl FairOrder {
    /// Counts the work that ended in the last `window` milliseconds, each unit by its rate. A unit with no rate counts for nothing.
    ///
    /// # Errors
    ///
    /// [`FormError`] when the window or a number of a rate is 0 or above 2^53 - 1, when there is no rate or more than [`MAX_RATES`], or when a unit has a name that no usage may have.
    pub fn new(
        window: u64,
        rates: impl IntoIterator<Item = (Unit, Rate)>,
    ) -> Result<Self, FormError> {
        let rates: BTreeMap<Unit, Rate> = rates.into_iter().collect();
        if rates.is_empty() || rates.len() > MAX_RATES {
            return Err(malformed(format!(
                "a fair order has 1 to {MAX_RATES} rates"
            )));
        }
        let numbers = rates.values().flat_map(|rate| [rate.points, rate.per]);
        let most = wire_mesh_kernel::domain::mint::MAX_EXACT_INTEGER;
        if numbers.chain([window]).any(|n| n == 0 || n > most) {
            return Err(malformed(
                "a number of the fair order is 0 or above 2^53 - 1",
            ));
        }
        for unit in rates.keys() {
            if let (kind, Some(name)) = unit.name() {
                check_name(kind, name)?;
            }
        }
        Ok(FairOrder { window, rates })
    }

    /// For how long work counts after it ended, in milliseconds.
    #[must_use]
    pub fn window(&self) -> u64 {
        self.window
    }

    /// What each unit is worth.
    #[must_use]
    pub fn rates(&self) -> &BTreeMap<Unit, Rate> {
        &self.rates
    }

    /// What `amounts` come to. It is the largest number there is when they come to more.
    #[must_use]
    pub fn points(&self, amounts: &BTreeMap<Unit, u128>) -> u128 {
        amounts
            .iter()
            .filter_map(|(unit, amount)| Some(self.rates.get(unit)?.of(*amount)))
            .fold(0, u128::saturating_add)
    }

    /// The order as a value, for the record that a group agrees on it in.
    #[must_use]
    pub fn value(&self) -> CborValue {
        let mut rates: Vec<_> = self
            .rates
            .iter()
            .map(|(unit, rate)| (unit.name(), rate))
            .collect();
        rates.sort_by_key(|(name, _)| *name);
        let rates = rates.into_iter().map(|((unit, of), rate)| {
            map([
                ("unit", Some(CborValue::Text(unit.to_owned()))),
                ("of", of.map(|of| CborValue::Text(of.to_owned()))),
                ("points", Some(CborValue::UInt(rate.points))),
                ("per", Some(CborValue::UInt(rate.per))),
            ])
        });
        map([
            ("window", Some(CborValue::UInt(self.window))),
            ("rates", Some(CborValue::Array(rates.collect()))),
        ])
    }

    /// Reads what [`FairOrder::value`] wrote.
    ///
    /// # Errors
    ///
    /// [`FormError`], also when the rates are out of order or one repeats itself.
    pub fn read(mut fields: Fields) -> Result<Self, FormError> {
        let window = fields.uint("window")?;
        let mut rates = Vec::new();
        for value in fields.array("rates")? {
            let mut one = Fields::of(value)?;
            let unit = one.text("unit")?;
            let of = one.has("of").then(|| one.text("of")).transpose()?;
            let rate = Rate {
                points: one.uint("points")?,
                per: one.uint("per")?,
            };
            one.finish()?;
            rates.push((Unit::named(&unit, of)?, rate));
        }
        fields.finish()?;
        if !rates
            .windows(2)
            .all(|pair| pair[0].0.name() < pair[1].0.name())
        {
            return Err(malformed("the rates are out of order or repeat a unit"));
        }
        Self::new(window, rates)
    }
}

struct Shared {
    entry: Entry,
    /// What the receipt counts for, so that it is worked out once.
    counted: BTreeMap<Unit, u128>,
    position: u64,
}

/// The receipts that the members of a group show each other, whoever they are between. At most one counts for each request, by the rule that a [`Ledger`](crate::Ledger) goes by.
///
/// It says what each member used, and no balance: what somebody did for others makes them no less served.
#[derive(Default)]
pub struct SharedReceipts {
    entries: BTreeMap<RequestHash, Shared>,
    /// The requests of each member, since they are asked for one member at a time.
    by_requester: BTreeMap<DeviceId, BTreeSet<RequestHash>>,
    by_position: BTreeMap<u64, RequestHash>,
    position: u64,
}

impl SharedReceipts {
    async fn consider(
        &self,
        verifier: &dyn Identity,
        receipt: Receipt,
    ) -> Result<Option<Entry>, LedgerRefusal> {
        let entry = Entry::checked(verifier, receipt).await?;
        let held = self.entries.get(&entry.receipt.request_hash());
        Ok(held
            .is_none_or(|held| entry.rank() < held.entry.rank())
            .then_some(entry))
    }

    fn enter(&mut self, entry: Entry) {
        let request = entry.receipt.request_hash();
        self.forget(&request);
        self.position += 1;
        self.by_position.insert(self.position, request);
        self.by_requester
            .entry(entry.parties.requester)
            .or_default()
            .insert(request);
        let shared = Shared {
            counted: entry.receipt.counted(),
            position: self.position,
            entry,
        };
        self.entries.insert(request, shared);
    }

    fn forget(&mut self, request: &RequestHash) {
        let Some(former) = self.entries.remove(request) else {
            return;
        };
        self.by_position.remove(&former.position);
        let requester = former.entry.parties.requester;
        if let Some(requests) = self.by_requester.get_mut(&requester) {
            requests.remove(request);
            if requests.is_empty() {
                self.by_requester.remove(&requester);
            }
        }
    }

    /// Takes a receipt, whoever showed it. One for a request that has a receipt already counts in its place or not at all.
    ///
    /// `verifier` lends its signature check and nothing of its own.
    ///
    /// # Errors
    ///
    /// [`LedgerRefusal`], and nothing has changed.
    pub async fn record(
        &mut self,
        verifier: &dyn Identity,
        receipt: Receipt,
    ) -> Result<Recorded, LedgerRefusal> {
        Ok(match self.consider(verifier, receipt).await? {
            Some(entry) => {
                self.enter(entry);
                Recorded::Counted
            }
            None => Recorded::HeldAlready,
        })
    }

    /// What `member` used, in the points of `order`: by the receipts of work that ended within its window before `now` and that `counts` lets count. Work that is said to end after `now` counts too, since the host that signed for it may have a clock that is ahead.
    #[must_use]
    pub fn used(
        &self,
        member: &DeviceId,
        order: &FairOrder,
        now: u64,
        counts: impl Fn(&Parties) -> bool,
    ) -> u128 {
        let since = now.saturating_sub(order.window);
        self.by_requester
            .get(member)
            .into_iter()
            .flatten()
            .filter_map(|request| self.entries.get(request))
            .filter(|shared| shared.entry.receipt.claims().ended >= since)
            .filter(|shared| counts(&shared.entry.parties))
            .fold(0, |sum, shared| {
                sum.saturating_add(order.points(&shared.counted))
            })
    }

    /// The receipts that came to count after `position`, each with its own and with whom it is between, in the order they did. A reader that names the last position it was given is told only what it lacks. Positions start afresh with the program.
    pub fn after(&self, position: u64) -> impl Iterator<Item = (u64, &Receipt, Parties)> {
        self.by_position
            .range(position.saturating_add(1)..)
            .filter_map(|(at, request)| {
                let entry = &self.entries.get(request)?.entry;
                Some((*at, &entry.receipt, entry.parties))
            })
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// [`SharedReceipts`] kept in storage.
pub struct SharedStore {
    storage: Arc<dyn KeyValueStorage>,
    verifier: Arc<dyn Identity>,
    shared: RwLock<SharedReceipts>,
}

fn shared_key(request: &RequestHash) -> String {
    format!("{SHARED_PREFIX}{request}")
}

impl SharedStore {
    /// What `storage` holds, which is nothing at first. `verifier` lends its signature check and nothing of its own.
    ///
    /// # Errors
    ///
    /// [`StoreError`], also when a kept receipt does not hold.
    pub async fn open(
        storage: Arc<dyn KeyValueStorage>,
        verifier: Arc<dyn Identity>,
    ) -> Result<Self, StoreError> {
        let mut shared = SharedReceipts::default();
        for key in storage.keys(SHARED_PREFIX).await? {
            let corrupt = |why: String| StoreError::Corrupt(format!("{key}: {why}"));
            let stored = storage.get(&key).await?;
            let stored = stored.ok_or_else(|| corrupt("it is gone".to_owned()))?;
            let receipt = Receipt::decode(&stored).map_err(|error| corrupt(error.to_string()))?;
            if shared_key(&receipt.request_hash()) != key {
                return Err(corrupt("it is for another request".to_owned()));
            }
            shared
                .record(&*verifier, receipt)
                .await
                .map_err(|refusal| corrupt(refusal.to_string()))?;
        }
        Ok(SharedStore {
            storage,
            verifier,
            shared: RwLock::new(shared),
        })
    }

    /// The receipts as they are now. They do not change while this is held.
    pub async fn receipts(&self) -> RwLockReadGuard<'_, SharedReceipts> {
        self.shared.read().await
    }

    /// Takes a receipt as [`SharedReceipts::record`] does, and has it in storage before it counts.
    ///
    /// # Errors
    ///
    /// [`StoreError`], and nothing has changed.
    pub async fn record(&self, receipt: Receipt) -> Result<Recorded, StoreError> {
        let mut shared = self.shared.write().await;
        let Some(entry) = shared.consider(&*self.verifier, receipt).await? else {
            return Ok(Recorded::HeldAlready);
        };
        self.storage
            .set(
                &shared_key(&entry.receipt.request_hash()),
                entry.receipt.encode(),
            )
            .await?;
        shared.enter(entry);
        Ok(Recorded::Counted)
    }

    /// Does away with the receipts of work that ended before `time`, which no window reaches any more.
    ///
    /// # Errors
    ///
    /// [`StoreError::Core`]. Those it had come to are gone.
    pub async fn forget_before(&self, time: u64) -> Result<(), StoreError> {
        let mut shared = self.shared.write().await;
        let old = shared.entries.iter();
        let old: Vec<RequestHash> = old
            .filter(|(_, shared)| shared.entry.receipt.claims().ended < time)
            .map(|(request, _)| *request)
            .collect();
        for request in old {
            self.storage.delete(&shared_key(&request)).await?;
            shared.forget(&request);
        }
        Ok(())
    }
}
