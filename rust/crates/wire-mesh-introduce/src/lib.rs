//! Introductions (`conformance/spec/introductions.md`): a host learns a peer from one it marked as an introducer.
//!
//! An introducer only says whom it vouches for. A peer's member key and its device's addresses come from records that peer signed itself ([`Passed`]), so whoever passes them on can neither forge nor alter them. A marked **peer** vouches with an introduction ([`mint_introduction`]). A marked **group** vouches by membership, for as long as its records are known to be current ([`Freshness`]).
//!
//! What a host allows is its own ([`Rules`]), and nothing is worked out ahead: [`Records::peers`] answers from the records, rules and revocations as they are when asked, so a withdrawal, an expiry, a removal or a block takes effect at the next question. The rules are the host's configuration to keep, and the records are bytes it can keep and take again.
//!
//! Nothing here opens a port or starts a task.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod passed;
mod records;
mod rules;

pub use passed::{
    mint_introduction, Passed, PassedError, MAX_PASSED_BYTES, PEER_INTRODUCE_CAPABILITY,
};
pub use records::{Records, Refusal, MAX_DEVICES_PER_MEMBER, MAX_HELD, MAX_VOUCHES_PER_VOUCHER};
pub use rules::{GroupIntroducer, Introducer, Marked, Peer, Rules};
pub use wire_mesh_group::Freshness;
