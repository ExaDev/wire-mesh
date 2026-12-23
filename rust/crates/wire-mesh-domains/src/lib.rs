#![no_std]
#![forbid(unsafe_code)]
//! Standard `core/*` and opaque `fabric/*` domain multiplexers for `wire-mesh`.
//!
//! `wire-mesh-kernel` and `wire-mesh-domains` remain strictly oblivious to Fabric-specific
//! payload semantics: `fabric/*` channels mux opaque bytes cleanly alongside native
//! `core/{data,room,webrtc,exec}` channels.

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use thiserror::Error;

pub const DOMAIN_CORE_DATA: &str = "core/data";
pub const DOMAIN_CORE_ROOM: &str = "core/room";
pub const DOMAIN_CORE_WEBRTC: &str = "core/webrtc";
pub const DOMAIN_CORE_EXEC: &str = "core/exec";

pub const DOMAIN_FABRIC_L3_TUNNEL: &str = "fabric/l3-tunnel";
pub const DOMAIN_FABRIC_SCHED: &str = "fabric/sched";
pub const DOMAIN_FABRIC_LEASE_FS: &str = "fabric/lease-fs";
pub const DOMAIN_FABRIC_EXEC_VM: &str = "fabric/exec-vm";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainMuxError {
    #[error("unregistered domain '{0}'")]
    UnknownDomain(String),
    #[error("domain queue capacity exceeded for '{0}'")]
    QueueFull(String),
    #[error("invalid opaque domain prefix '{0}'")]
    InvalidDomainName(String),
}

/// Canonical domain classification keeping kernel agnostic to Fabric schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainKind {
    CoreData,
    CoreRoom,
    CoreWebrtc,
    CoreExec,
    OpaqueFabric,
}

impl DomainKind {
    pub fn classify(domain_id: &str) -> Result<Self, DomainMuxError> {
        match domain_id {
            DOMAIN_CORE_DATA => Ok(Self::CoreData),
            DOMAIN_CORE_ROOM => Ok(Self::CoreRoom),
            DOMAIN_CORE_WEBRTC => Ok(Self::CoreWebrtc),
            DOMAIN_CORE_EXEC => Ok(Self::CoreExec),
            other if other.starts_with("fabric/") && other.len() > "fabric/".len() => {
                Ok(Self::OpaqueFabric)
            }
            other if other.starts_with("ext.") && other.len() > 4 => Ok(Self::OpaqueFabric),
            other => Err(DomainMuxError::InvalidDomainName(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEnvelope {
    pub domain_id: String,
    pub stream_id: [u8; 16],
    pub qos_class: u8,
    pub seq: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DomainStats {
    pub rx_frames: u64,
    pub rx_bytes: u64,
}

#[derive(Debug)]
struct RegisteredChannel {
    kind: DomainKind,
    max_queue_depth: usize,
    inbox: VecDeque<DomainEnvelope>,
    stats: DomainStats,
}

/// Non-blocking opaque domain multiplexer for `core/*` and `fabric/*` streams.
#[derive(Debug)]
pub struct DomainMux {
    channels: BTreeMap<String, RegisteredChannel>,
}

impl Default for DomainMux {
    fn default() -> Self {
        Self::with_standard_domains()
    }
}

impl DomainMux {
    /// Construct a mux pre-populated with all 4 `core/*` and 4 opaque `fabric/*` domains.
    pub fn with_standard_domains() -> Self {
        let mut mux = Self {
            channels: BTreeMap::new(),
        };
        for domain in [
            DOMAIN_CORE_DATA,
            DOMAIN_CORE_ROOM,
            DOMAIN_CORE_WEBRTC,
            DOMAIN_CORE_EXEC,
            DOMAIN_FABRIC_L3_TUNNEL,
            DOMAIN_FABRIC_SCHED,
            DOMAIN_FABRIC_LEASE_FS,
            DOMAIN_FABRIC_EXEC_VM,
        ] {
            let _ = mux.register_domain(domain, 4096);
        }
        mux
    }

    pub fn register_domain(
        &mut self,
        domain_id: &str,
        max_queue_depth: usize,
    ) -> Result<DomainKind, DomainMuxError> {
        let kind = DomainKind::classify(domain_id)?;
        self.channels
            .entry(domain_id.to_string())
            .or_insert(RegisteredChannel {
                kind,
                max_queue_depth: max_queue_depth.max(1),
                inbox: VecDeque::new(),
                stats: DomainStats::default(),
            });
        Ok(kind)
    }

    pub fn is_registered(&self, domain_id: &str) -> bool {
        self.channels.contains_key(domain_id)
    }

    pub fn deliver(&mut self, env: DomainEnvelope) -> Result<DomainKind, DomainMuxError> {
        let ch = self
            .channels
            .get_mut(&env.domain_id)
            .ok_or_else(|| DomainMuxError::UnknownDomain(env.domain_id.clone()))?;
        if ch.inbox.len() >= ch.max_queue_depth {
            return Err(DomainMuxError::QueueFull(env.domain_id));
        }
        ch.stats.rx_frames = ch.stats.rx_frames.saturating_add(1);
        ch.stats.rx_bytes = ch.stats.rx_bytes.saturating_add(env.payload.len() as u64);
        let kind = ch.kind;
        ch.inbox.push_back(env);
        Ok(kind)
    }

    /// Counts a payload of `len` bytes that its receiver takes some other way, without queueing it.
    pub fn record(&mut self, domain_id: &str, len: usize) -> Result<(), DomainMuxError> {
        let ch = self
            .channels
            .get_mut(domain_id)
            .ok_or_else(|| DomainMuxError::UnknownDomain(domain_id.to_string()))?;
        ch.stats.rx_frames = ch.stats.rx_frames.saturating_add(1);
        ch.stats.rx_bytes = ch.stats.rx_bytes.saturating_add(len as u64);
        Ok(())
    }

    pub fn pop_domain(&mut self, domain_id: &str) -> Option<DomainEnvelope> {
        self.channels.get_mut(domain_id)?.inbox.pop_front()
    }

    pub fn stats(&self, domain_id: &str) -> Option<DomainStats> {
        self.channels.get(domain_id).map(|c| c.stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn a_recorded_payload_is_counted_and_not_queued() {
        let mut mux = DomainMux::with_standard_domains();
        mux.record(DOMAIN_CORE_DATA, 3).unwrap();
        let counted = DomainStats {
            rx_frames: 1,
            rx_bytes: 3,
        };
        assert_eq!(mux.stats(DOMAIN_CORE_DATA), Some(counted));
        assert_eq!(mux.pop_domain(DOMAIN_CORE_DATA), None);
        assert!(mux.record("fabric/unregistered", 3).is_err());
    }

    #[test]
    fn routes_core_and_opaque_fabric_domains_independently() {
        let mut mux = DomainMux::with_standard_domains();
        assert!(mux.register_domain("invalid/foo", 8).is_err());

        let k1 = mux
            .deliver(DomainEnvelope {
                domain_id: DOMAIN_CORE_DATA.into(),
                stream_id: [1u8; 16],
                qos_class: 2,
                seq: 1,
                payload: vec![1, 2, 3],
            })
            .unwrap();
        assert_eq!(k1, DomainKind::CoreData);

        let k2 = mux
            .deliver(DomainEnvelope {
                domain_id: DOMAIN_FABRIC_LEASE_FS.into(),
                stream_id: [2u8; 16],
                qos_class: 3,
                seq: 1,
                payload: b"opaque-fabric-payload".to_vec(),
            })
            .unwrap();
        assert_eq!(k2, DomainKind::OpaqueFabric);

        assert_eq!(
            mux.pop_domain(DOMAIN_CORE_DATA).unwrap().payload,
            vec![1, 2, 3]
        );
        assert_eq!(
            mux.pop_domain(DOMAIN_FABRIC_LEASE_FS).unwrap().payload,
            b"opaque-fabric-payload"
        );
        assert_eq!(mux.stats(DOMAIN_FABRIC_LEASE_FS).unwrap().rx_frames, 1);
    }
}
