//! Who the stewards of a job are and how long its leases last.

use std::collections::BTreeSet;
use std::time::Duration;

use sha2::{Digest, Sha256};
use wire_mesh_kernel::wire::fields::{bytes, map};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::value::CborValue;

/// The fewest stewards that agree although one of them is dishonest.
const LEAST_STEWARDS: usize = 4;

/// The most stewards of one job.
const MAX_STEWARDS: usize = 64;

/// The least that a replacement waits beyond the lease before it.
const LEAST_MARGIN: Duration = Duration::from_secs(10);

/// The part of a lease that a replacement waits beyond it, for clocks that run at different rates.
const MARGIN_PART: u32 = 100;

/// The longest lease, which a job is held to in whole anyway (30 days).
const MAX_LEASE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Why stewards cannot look after a job so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TermsError {
    /// There are not 3f+1 of them, with f at least one.
    Number(usize),
    /// A device is named twice.
    Twice,
    /// The lease is no whole number of milliseconds from 1, or is longer than 30 days.
    Lease,
    /// Epochs are counted from 1.
    Epoch,
}

impl std::fmt::Display for TermsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TermsError::Number(number) => write!(
                f,
                "a job has 4, 7 or another 3f+1 stewards up to {MAX_STEWARDS}, not {number}"
            ),
            TermsError::Twice => f.write_str("a steward is named twice"),
            TermsError::Lease => {
                f.write_str("a lease lasts from a millisecond to 30 days, in whole milliseconds")
            }
            TermsError::Epoch => f.write_str("epochs are counted from 1"),
        }
    }
}

impl std::error::Error for TermsError {}

/// Names the terms. Everything a steward signs has it, so that nothing signed for one job, epoch or set of stewards counts for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TermsHash(pub [u8; 32]);

impl std::fmt::Display for TermsHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// What the stewards of a job go by. It does not change: other stewards are another epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    job: [u8; 32],
    epoch: u64,
    stewards: BTreeSet<DeviceId>,
    lease: Duration,
}

impl Terms {
    /// The terms of the job that `job` names, usually the hash of its signed record.
    ///
    /// # Errors
    ///
    /// [`TermsError`].
    pub fn new(
        job: [u8; 32],
        epoch: u64,
        stewards: impl IntoIterator<Item = DeviceId>,
        lease: Duration,
    ) -> Result<Self, TermsError> {
        let mut distinct = BTreeSet::new();
        for steward in stewards {
            if !distinct.insert(steward) {
                return Err(TermsError::Twice);
            }
        }
        let number = distinct.len();
        if !(LEAST_STEWARDS..=MAX_STEWARDS).contains(&number) || number % 3 != 1 {
            return Err(TermsError::Number(number));
        }
        let whole = Duration::from_millis(u64::try_from(lease.as_millis()).unwrap_or(u64::MAX));
        if lease.is_zero() || lease != whole || lease > MAX_LEASE {
            return Err(TermsError::Lease);
        }
        if epoch == 0 {
            return Err(TermsError::Epoch);
        }
        Ok(Terms {
            job,
            epoch,
            stewards: distinct,
            lease,
        })
    }

    /// The job.
    #[must_use]
    pub fn job(&self) -> [u8; 32] {
        self.job
    }

    /// Which authority over the job this is, counted from 1.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The stewards.
    #[must_use]
    pub fn stewards(&self) -> &BTreeSet<DeviceId> {
        &self.stewards
    }

    /// How long a host may go on after it asked for the lease.
    #[must_use]
    pub fn lease(&self) -> Duration {
        self.lease
    }

    /// How long a steward waits after its last signature on a lease before it agrees to another: the lease and a margin of a hundredth of it, ten seconds at least, for clocks that differ.
    #[must_use]
    pub fn replacement_wait(&self) -> Duration {
        self.lease + (self.lease / MARGIN_PART).max(LEAST_MARGIN)
    }

    /// How many stewards may be dishonest: f.
    #[must_use]
    pub fn tolerated(&self) -> usize {
        (self.stewards.len() - 1) / 3
    }

    /// How many stewards decide: 2f+1. Removing one does not change it.
    #[must_use]
    pub fn quorum(&self) -> usize {
        2 * self.tolerated() + 1
    }

    /// The steward whose turn it is to propose the entry at `height`, in this round.
    pub(crate) fn proposer(&self, height: u64, round: u64) -> DeviceId {
        let turn = height.wrapping_add(round) % self.stewards.len() as u64;
        let turn = usize::try_from(turn).unwrap_or_default();
        *self
            .stewards
            .iter()
            .nth(turn)
            .expect("the turn is less than the number of stewards")
    }

    /// The SHA-256 of the terms' encoding.
    #[must_use]
    pub fn hash(&self) -> TermsHash {
        let lease =
            u64::try_from(self.lease.as_millis()).expect("a lease of 30 days is few milliseconds");
        let stewards = self.stewards.iter().map(|steward| bytes(steward.as_ref()));
        let encoded = to_vec(&map([
            ("type", Some(CborValue::Text("steward-terms".to_owned()))),
            ("job", Some(bytes(&self.job))),
            ("epoch", Some(CborValue::UInt(self.epoch))),
            ("stewards", Some(CborValue::Array(stewards.collect()))),
            ("lease", Some(CborValue::UInt(lease))),
        ]));
        TermsHash(Sha256::digest(encoded).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terms(stewards: &[u8], lease: Duration) -> Result<Terms, TermsError> {
        let stewards = stewards.iter().map(|byte| DeviceId([*byte; 32]));
        Terms::new([0; 32], 1, stewards, lease)
    }

    #[test]
    fn only_3f_plus_1_stewards_tolerate_f() {
        let minute = Duration::from_secs(60);
        let numbers = (0..=70_u8).filter(|number| {
            let named: Vec<u8> = (0..*number).collect();
            terms(&named, minute).is_ok()
        });
        let expected = (4..=64).step_by(3);
        assert!(numbers.eq(expected));
        let seven = terms(&[1, 2, 3, 4, 5, 6, 7], minute).expect("terms");
        assert_eq!((seven.tolerated(), seven.quorum()), (2, 5));
        assert_eq!(terms(&[1, 2, 3, 3], minute), Err(TermsError::Twice));
        assert_eq!(terms(&[1, 2, 3, 4], Duration::ZERO), Err(TermsError::Lease));
    }

    #[test]
    fn a_replacement_waits_out_the_lease_and_a_margin() {
        let short = terms(&[1, 2, 3, 4], Duration::from_secs(60)).expect("terms");
        assert_eq!(short.replacement_wait(), Duration::from_secs(70));
        let long = terms(&[1, 2, 3, 4], Duration::from_secs(10_000)).expect("terms");
        assert_eq!(long.replacement_wait(), Duration::from_secs(10_100));
    }

    #[test]
    fn terms_that_differ_in_anything_have_another_name() {
        let minute = Duration::from_secs(60);
        let named = |job: u8, epoch, last: u8, lease| {
            let stewards = [1, 2, 3, last].map(|byte| DeviceId([byte; 32]));
            Terms::new([job; 32], epoch, stewards, lease)
                .expect("terms")
                .hash()
        };
        let hashes = BTreeSet::from([
            named(0, 1, 4, minute),
            named(1, 1, 4, minute),
            named(0, 2, 4, minute),
            named(0, 1, 5, minute),
            named(0, 1, 4, 2 * minute),
        ]);
        assert_eq!(hashes.len(), 5);
    }
}
