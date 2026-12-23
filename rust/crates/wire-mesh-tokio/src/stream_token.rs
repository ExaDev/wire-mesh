#![forbid(unsafe_code)]
//! The capability token a peer presents to open a stream.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use fabric_schema::cose::{CapabilityToken, CoseSign1Envelope};
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use wire_mesh_core::adapters::SystemClock;
use wire_mesh_core::ports::Clock;

/// Signs a token that lets `subject`, and nobody else, open one stream in `domain_id` at a host that trusts `issuer` with the public half of `key`. It is valid from now until `expires_at_ms` (Unix milliseconds), in every region, and cannot be delegated. Opening a stream uses it up, so each stream needs its own.
pub fn sign_stream_token(
    issuer: HostId,
    key: &SigningKey,
    subject: HostId,
    domain_id: &str,
    expires_at_ms: u64,
) -> FabricResult<CoseSign1Envelope> {
    let now = SystemClock.now_unix_ms();
    let token = CapabilityToken {
        token_id: rand::random(),
        issuer_id: issuer,
        subject_id: subject,
        capabilities: Vec::new(),
        issued_at_ms: now,
        not_before_ms: now,
        expires_at_ms,
        hop_count: 0,
        max_hops: 0,
        audience: domain_id.to_owned(),
        residency_allow: Vec::new(),
        parent_token_digest: None,
        charging_chain: vec![issuer],
        memoize_scope: None,
        nonce: rand::random(),
        extra: BTreeMap::new(),
    };
    let payload = minicbor::to_vec(&token)
        .map_err(|e| FabricError::InvalidState(format!("encode stream token: {e}")))?;
    Ok(CoseSign1Envelope::sign_ed25519(
        key,
        issuer,
        Some("application/fabric-cap+cbor"),
        payload,
        b"",
    )?)
}
