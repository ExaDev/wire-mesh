//! Groups of members with no coordinator (`conformance/spec/groups.md`).
//!
//! A group is two kinds of signed [`Record`], kept apart so that everyday changes cannot conflict. The **admin chain** says who the admins are, how many of them each change takes and what the group grants: M of its N admins sign each record, and each names the one before it. Each admin also keeps a **log** of their own, of the members they admit and remove, so two admins acting at once simply both count.
//!
//! [`Group`] holds the records a host has and says who is a member by them. The answer depends on which records it holds and never on the order they came in. [`GroupStore`] keeps a group in storage. [`Admin`] signs for one admin, and remembers what it signed so that it never signs two records that conflict. A redeemed invitation gives no membership: its grant is a request to join, which `read_membership_request` reads and admins answer.
//!
//! Records say who is a member, and not that they are all there are. [`Freshness`] (`conformance/spec/freshness.md`) holds the statements of the group's freshness signers that they are current, and says when a removal is complete, which means that no later statement can leave it out. [`Signer`] signs for one of them. Before a host takes work from a member, or sends them any, it asks its [`Gate`].
//!
//! A group deals with another, or with someone in none, by a [`GroupGrant`] (`conformance/spec/grants.md`), which the admin chain names and whose bearers can pass it on as far as it says. A host asks its [`Federation`] whether a [`Credential`] holds, which takes a current statement of every group it rests on, and what the host's owner allows by [`Rules`].
//!
//! Nothing here opens a port or starts a task. A record is bytes that prove themselves, so any channel may carry it and anyone may pass it on. `Exchange` passes records, and what the signers signed, over sessions the caller has.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod admin;
#[cfg(feature = "invitations")]
mod exchange;
mod federation;
mod freshness;
mod gate;
mod grant;
mod group;
mod record;
#[cfg(feature = "invitations")]
mod request;
mod signer;
mod signer_record;
mod store;

pub use admin::{Admin, AdminError};
#[cfg(feature = "invitations")]
pub use exchange::{records_right, Exchange, ExchangeError, ExchangeHandler, GROUP_RECORDS_VERB};
pub use federation::{Federation, GrantRefusal, Granted, Right, Rules, Source};
pub use freshness::{
    Completion, Freshness, FreshnessError, Office, PendingChange, SignerRefusal, Standing,
};
pub use gate::{Cleared, Delegated, Gate, GateRefusal};
pub use grant::{Credential, GrantError, GroupGrant, PassOn, MAX_CREDENTIAL_BYTES};
pub use group::{Accepted, Conflict, Fork, Group, Heads, MembershipChange, Refusal};
pub use record::{
    Action, AdminClaims, Claims, EntryClaims, GrantHash, GroupId, Place, Record, RecordError,
    RecordHash, Terms, MAX_ADMINS, MAX_RECORD_BYTES, MAX_SIGNERS,
};
#[cfg(feature = "invitations")]
pub use request::{
    read_membership_request, verify_group_grant, KeptGroups, MembershipRequest, RequestRefusal,
    VerifiedGroupGrant,
};
pub use signer::{Signer, SignerError};
pub use signer_record::{
    AcknowledgementClaims, SignerClaims, SignerRecord, StatementClaims, StopClaims,
};
pub use store::{GroupStore, StoreError};
