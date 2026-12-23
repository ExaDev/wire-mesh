//! A relay that any peer can switch on, for its own devices and the people it chooses.
//!
//! [`Relay::start`] runs core's `RelayHub` behind mutual TLS when a peer's [`RelaySettings`] switch it on. The hub itself serves whoever reaches it, as the hosted hub does. Here a connection never reaches the hub until the device at its far end, which the TLS handshake authenticated, presents a `relay:use` token whose chain starts at this relay: a **grant**, which the relay issued to that device, or a **ticket**, which the holder of a grant delegated to another device and which expires with the grant at the latest. A device with neither learns nothing about who is on the relay, and nobody on it can be reached by one.
//!
//! [`join_relay`] is the other side: it connects, presents the token and returns an ordinary session through which the relay's other members are reached.

#![deny(missing_docs)]

mod admission;
mod link;
mod member;
mod server;

pub use admission::{
    mint_relay_grant, mint_relay_ticket, relay_of, verify_relay_admission, Admission,
    AdmissionRefusal, RELAY_USE_CAPABILITY, RELAY_USE_VERB,
};
pub use member::{join_relay, JoinError, JoinRelay, Membership};
pub use server::{EndReason, Relay, RelayEvent, RelayLog, RelayOptions, RelaySettings};

use wire_mesh_core::adapters::{NodeIdentity, TlsIdentity};
use wire_mesh_core::ports::{CoreError, Identity};
use wire_mesh_wire::identity::IdentityKey;

/// The certificate of `identity`, so the device-id TLS authenticates is the one its tokens and adverts name.
fn tls_identity(identity: &NodeIdentity) -> Result<TlsIdentity, CoreError> {
    let secret = identity.export_secret();
    if identity.identity_key().alg == IdentityKey::ALG_ES256 {
        TlsIdentity::from_p256_secret(&secret[..])
    } else {
        TlsIdentity::from_ed25519_secret(&secret[..])
    }
}
