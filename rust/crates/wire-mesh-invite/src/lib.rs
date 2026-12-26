//! Private invitations between peers (`conformance/spec/invitations.md`).
//!
//! A **member** is a person or an organisation, known by a key they keep on as few devices as they can. Each of their devices has a key of its own and a **device certificate** ([`certificate`]) from the member's key, which lasts a day unless they say otherwise, is renewed while it lasts, and can be revoked. A **peer grant** ([`grant`]) is one member's signed word that another may connect.
//!
//! A first contact is an [`Invitation`]: who invites, where they can be reached, a secret that works once until it expires and, where a relay is needed, a ticket for it. The inviter's [`InvitationBook`] redeems the secret, for whichever device presents it first over a connection that proves the device's key, and only then issues the grant, or the certificate when the invitation is for a device of the inviter's own. [`join`](join()) is the other side. What was issued is renewed through the same book with [`renew`].
//!
//! Nothing here opens a port or starts a task by itself: an [`InvitationHandler`] answers on sessions the caller accepts.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod book;
mod command;
pub mod grant;
mod invitation;
pub mod join;

pub use book::{
    BookError, BookEvent, BookLog, BookOptions, HeldRelay, InvitationBook, InvitationHandler,
    InvitationState, InvitationSummary, NoGroups, Outcome, Refusal, Removals,
};
pub use command::{Credentials, INVITATION_VERB};
pub use grant::{mint_peer_grant, verify_peer_grant, GrantedPeer, PEER_CONNECT_CAPABILITY};
pub use invitation::{Invitation, InvitationError, InvitationId, Purpose, Route, Secret};
pub use join::{join, renew, Join, JoinError, Joined, Via};
pub use wire_mesh_kernel::domain::device_certificate as certificate;
pub use wire_mesh_kernel::domain::{
    device_certificate_id, issue_device_certificate, verify_device_certificate, CertifiedDevice,
    CredentialRefusal, DEFAULT_CERTIFICATE_LIFETIME, MEMBER_DEVICE_CAPABILITY,
};
