//! Groups of members with no coordinator (`conformance/spec/groups.md`).
//!
//! A group is two kinds of signed [`Record`], kept apart so that everyday changes cannot conflict. The **admin chain** says who the admins are, how many of them each change takes and what the group grants: M of its N admins sign each record, and each names the one before it. Each admin also keeps a **log** of their own, of the members they admit and remove, so two admins acting at once simply both count.
//!
//! [`Group`] holds the records a host has and says who is a member by them. The answer depends on which records it holds and never on the order they came in. [`GroupStore`] keeps a group in storage. [`Admin`] signs for one admin, and remembers what it signed so that it never signs two records that conflict. A redeemed invitation gives no membership: its grant is a request to join, which `read_membership_request` reads and admins answer.
//!
//! Nothing here opens a port or starts a task. A record is bytes that prove themselves, so any channel may carry it and anyone may pass it on.

#![deny(missing_docs)]

mod admin;
mod group;
mod record;
#[cfg(feature = "invitations")]
mod request;
mod store;

pub use admin::{Admin, AdminError};
pub use group::{Accepted, Conflict, Fork, Group, MembershipChange, Refusal};
pub use record::{
    Action, AdminClaims, Claims, EntryClaims, GrantHash, GroupId, Place, Record, RecordError,
    RecordHash, Terms, MAX_ADMINS, MAX_RECORD_BYTES,
};
#[cfg(feature = "invitations")]
pub use request::{read_membership_request, MembershipRequest, RequestRefusal};
pub use store::{GroupStore, StoreError};
