//! What members owe each other, by the receipts held.

use std::collections::{BTreeMap, BTreeSet};

use wire_mesh_kernel::ports::Identity;
use wire_mesh_kernel::wire::identity::DeviceId;

use crate::receipt::{Parties, Receipt, ReceiptRefusal};
use crate::request::RequestHash;
use crate::usage::Unit;

/// An amount in one unit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// All of it.
    pub total: u128,
    /// The part that rests on receipts the requester did not sign.
    pub disputed: u128,
}

/// What one member and another used of each other's, in each unit by itself. A unit in which nothing was used is not in it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Balance {
    /// What this member's devices did for the other.
    pub lent: BTreeMap<Unit, Tally>,
    /// What the other's devices did for this member.
    pub borrowed: BTreeMap<Unit, Tally>,
}

impl std::fmt::Display for Balance {
    /// One line for each side of each unit, always in the same order, so that two members can compare what they have.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (side, tallies) in [("lent", &self.lent), ("borrowed", &self.borrowed)] {
            for (unit, Tally { total, disputed }) in tallies {
                writeln!(f, "{side} {total} {unit} ({disputed} disputed)")?;
            }
        }
        Ok(())
    }
}

impl Balance {
    /// The same balance as the other member has it.
    #[must_use]
    pub fn mirrored(self) -> Self {
        Balance {
            lent: self.borrowed,
            borrowed: self.lent,
        }
    }

    /// Every unit that either used anything in.
    #[must_use]
    pub fn units(&self) -> BTreeSet<&Unit> {
        self.lent.keys().chain(self.borrowed.keys()).collect()
    }

    /// How much more the other member borrowed than lent in `unit`, below zero when it is less.
    #[must_use]
    pub fn owed(&self, unit: &Unit) -> i128 {
        let total = |side: &BTreeMap<Unit, Tally>| side.get(unit).map_or(0, |tally| tally.total);
        // A receipt adds less than 2^106, so no number of them that could be kept comes near 2^127.
        let signed = |amount: u128| i128::try_from(amount).unwrap_or(i128::MAX);
        signed(total(&self.lent)) - signed(total(&self.borrowed))
    }
}

/// Why a receipt is not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerRefusal {
    /// It counts for nothing.
    Receipt(ReceiptRefusal),
    /// It is between two others.
    BetweenOthers,
    /// It is for work one device of the member did for another.
    OwnUse,
}

impl LedgerRefusal {
    /// The name of this refusal.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            LedgerRefusal::Receipt(refusal) => refusal.code(),
            LedgerRefusal::BetweenOthers => "between_others",
            LedgerRefusal::OwnUse => "own_use",
        }
    }
}

impl std::fmt::Display for LedgerRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LedgerRefusal::Receipt(refusal) => write!(f, "{refusal}"),
            LedgerRefusal::BetweenOthers => f.write_str("the receipt is between two others"),
            LedgerRefusal::OwnUse => {
                f.write_str("the receipt is for a member's use of their own device")
            }
        }
    }
}

impl std::error::Error for LedgerRefusal {}

/// What came of a receipt that holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// It counts now, alone or in place of another for the same request.
    Counted,
    /// The one held for the same request goes on counting: it is this one, or comes before it.
    HeldAlready,
}

/// A receipt that holds, and between whom it is.
pub(crate) struct Entry {
    pub(crate) receipt: Receipt,
    pub(crate) parties: Parties,
}

impl Entry {
    /// `receipt` when it holds and is between two members.
    pub(crate) async fn checked(
        verifier: &dyn Identity,
        receipt: Receipt,
    ) -> Result<Self, LedgerRefusal> {
        let parties = receipt
            .verify(verifier)
            .await
            .map_err(LedgerRefusal::Receipt)?;
        if parties.host == parties.requester {
            return Err(LedgerRefusal::OwnUse);
        }
        Ok(Entry { receipt, parties })
    }

    /// Of two receipts for one request the one with the lower rank counts: one that is evidence only before any other, so that a host cannot take that back, then one that both signed before one that only the host did, and then the one with the lower hash. Everyone who holds both therefore counts the same one.
    pub(crate) fn rank(&self) -> (bool, bool, [u8; 32]) {
        (
            !self.receipt.is_evidence_only(),
            self.receipt.is_disputed(),
            self.receipt.hash(),
        )
    }
}

/// A receipt that holds and is to count, between the check of it and its entry into the ledger.
pub(crate) struct Accepted(Entry);

impl Accepted {
    pub(crate) fn receipt(&self) -> &Receipt {
        &self.0.receipt
    }
}

/// The receipts of one member's dealings with the others.
pub struct Ledger {
    member: DeviceId,
    entries: BTreeMap<RequestHash, Entry>,
    /// The sum of what `entries` count for, for each other member.
    balances: BTreeMap<DeviceId, Balance>,
}

impl Ledger {
    /// An empty ledger of `member`, by the hash of their key, or of the device's when it has no certificate.
    #[must_use]
    pub fn new(member: DeviceId) -> Self {
        Ledger {
            member,
            entries: BTreeMap::new(),
            balances: BTreeMap::new(),
        }
    }

    /// Whose it is.
    #[must_use]
    pub fn member(&self) -> DeviceId {
        self.member
    }

    /// What `receipt` would do: nothing when `None`.
    pub(crate) async fn consider(
        &self,
        verifier: &dyn Identity,
        receipt: Receipt,
    ) -> Result<Option<Accepted>, LedgerRefusal> {
        let entry = Entry::checked(verifier, receipt).await?;
        if entry.parties.host != self.member && entry.parties.requester != self.member {
            return Err(LedgerRefusal::BetweenOthers);
        }
        let held = self.entries.get(&entry.receipt.request_hash());
        Ok(held
            .is_none_or(|held| entry.rank() < held.rank())
            .then_some(Accepted(entry)))
    }

    pub(crate) fn enter(&mut self, Accepted(entry): Accepted) {
        self.tally(&entry, |sum, amount| *sum += amount);
        let request = entry.receipt.request_hash();
        if let Some(former) = self.entries.insert(request, entry) {
            self.tally(&former, |sum, amount| *sum -= amount);
        }
    }

    fn tally(&mut self, entry: &Entry, change: impl Fn(&mut u128, u128)) {
        let Parties { host, requester } = entry.parties;
        let lent = host == self.member;
        let other = if lent { requester } else { host };
        let balance = self.balances.entry(other).or_default();
        let side = if lent {
            &mut balance.lent
        } else {
            &mut balance.borrowed
        };
        for (unit, amount) in entry.receipt.counted() {
            let tally = side.entry(unit).or_default();
            change(&mut tally.total, amount);
            if entry.receipt.is_disputed() {
                change(&mut tally.disputed, amount);
            }
        }
        side.retain(|_, tally| tally.total > 0);
        if *balance == Balance::default() {
            self.balances.remove(&other);
        }
    }

    /// Takes a receipt, whoever passed it on. One for a request that has a receipt already counts in its place or not at all.
    ///
    /// `verifier` lends its signature check and nothing of its own.
    ///
    /// # Errors
    ///
    /// [`LedgerRefusal`], and the ledger is as it was.
    pub async fn record(
        &mut self,
        verifier: &dyn Identity,
        receipt: Receipt,
    ) -> Result<Recorded, LedgerRefusal> {
        Ok(match self.consider(verifier, receipt).await? {
            Some(accepted) => {
                self.enter(accepted);
                Recorded::Counted
            }
            None => Recorded::HeldAlready,
        })
    }

    /// The balance with the member `other`, which is empty when there were no dealings.
    #[must_use]
    pub fn balance(&self, other: &DeviceId) -> Balance {
        self.balances.get(other).cloned().unwrap_or_default()
    }

    /// The members there were dealings with.
    pub fn others(&self) -> impl Iterator<Item = &DeviceId> {
        self.balances.keys()
    }

    /// The receipt that counts for a request.
    #[must_use]
    pub fn receipt(&self, request: &RequestHash) -> Option<&Receipt> {
        self.entries.get(request).map(|entry| &entry.receipt)
    }

    /// Every receipt that counts.
    pub fn receipts(&self) -> impl Iterator<Item = &Receipt> {
        self.entries.values().map(|entry| &entry.receipt)
    }
}
