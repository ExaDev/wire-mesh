//! Unified Rust facade for the wire-mesh peer-to-peer capability mesh protocol.
//!
//! Re-exports the canonical CBOR wire layer (`wire`), the core ports/domain/adapters
//! runtime (`core` plus top-level `adapters`, `domain`, and `ports`), and the
//! FROST threshold signing layer (`threshold`, enabled via the `threshold` feature).
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub use wire_mesh_core as core;
pub use wire_mesh_core::{adapters, domain, ports};
pub use wire_mesh_wire as wire;

#[cfg(feature = "threshold")]
pub use wire_mesh_threshold as threshold;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_ports_domain_and_core_adapters_reexport_without_default_features() {
        assert_eq!(wire::identity::IdentityKey::ALG_ED25519, -8);
        let _storage = adapters::MemoryStorage::new();
        let _err = ports::CoreError::Wire("ok".to_string());
        let _sig = domain::cose::sig_structure(&[], &[]);
    }

    #[cfg(feature = "net")]
    #[test]
    fn net_feature_exposes_tcp_transport_and_session() {
        let _ = std::mem::size_of::<adapters::TcpTransport>();
        let _ = std::mem::size_of::<domain::session::ReconnectPolicy>();
    }

    #[cfg(feature = "threshold")]
    #[test]
    fn threshold_feature_reexports_frost_types() {
        let _ = std::mem::size_of::<threshold::subject::ThresholdSubject>();
    }
}
