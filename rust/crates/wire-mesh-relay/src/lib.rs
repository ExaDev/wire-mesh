//! A relay that any peer can switch on, for its own devices and the people it chooses.
//!
//! [`Relay::start`] runs a `RelayHub` behind mutual TLS when a peer's [`RelaySettings`] switch it on. The hub itself serves whoever reaches it, as the hosted hub does. Here a connection never reaches the hub until the device at its far end, which the TLS handshake authenticated, presents a `relay:use` token whose chain starts at this relay: a **grant**, which the relay issued to that device, or a **ticket**, which the holder of a grant delegated to another device and which expires with the grant at the latest. A grant says how many times it may be delegated in a row. When a token is refused, the members who signed part of it are told. A device with neither learns nothing about who is on the relay, and nobody on it can be reached by one.
//!
//! [`join_relay`] is the other side: it connects, presents the token and returns an ordinary session through which the relay's other members are reached.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod admission;
mod link;
mod member;
mod server;

pub use admission::{
    hand_on_relay_ticket, mint_relay_grant, mint_relay_ticket, mint_relay_ticket_as, relay_of,
    verify_relay_admission, Admission, AdmissionRefusal, RefusedToken, RELAY_REFUSED_VERB,
    RELAY_USE_CAPABILITY, RELAY_USE_VERB,
};
pub use member::{dial, join_relay, JoinError, JoinRelay, Membership, RefusedTokenHook};
pub use server::{EndReason, Relay, RelayEvent, RelayLog, RelayOptions, RelaySettings};
