//! Stewards of a job (`conformance/spec/stewards.md`): devices that look after it while whoever submitted it is away.
//!
//! There are 3f+1 of them, of whom f may be dishonest or away. By the word of 2f+1 they agree on one order of [`Entry`]s: which host has the lease, under a number that only goes up, which checkpoints and which one result were recorded, and last of all who decides after them. The method is Tendermint's (<https://arxiv.org/abs/1807.04938>), one instance for each place in the order.
//!
//! A [`Steward`] is one of them. It does no input or output but its storage: what it returns goes to the other stewards, by whatever way there is, and it takes what they send in any order, twice or never. A host has a lease when 2f+1 stewards signed the same [`GrantClaims`], which [`Grant::holds`] checks. [`share_key`] splits the job's key so that 2f+1 of them can give it to the host with the lease, and fewer learn nothing of it.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod agreement;
mod entry;
mod grant;
mod key;
mod message;
mod steward;
mod terms;
#[cfg(test)]
mod tests;

pub use agreement::Timing;
pub use entry::{Entry, EntryHash};
pub use grant::{Ask, Grant, GrantClaims, GrantRefusal};
pub use key::{open_key, share_key, KeyShare, SealedKey, ShareError, JOB_KEY_BYTES};
pub use message::{Decided, Signed, Word, MAX_WORD_BYTES};
pub use steward::{forget, Judge, Steward, StewardError};
pub use terms::{Terms, TermsError, TermsHash};
