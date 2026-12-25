#![forbid(unsafe_code)]
//! The capability token a peer presents to open a stream.

use std::collections::BTreeMap;

use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_traits::{FabricError, FabricResult};
use wire_mesh_kernel::adapters::SystemClock;
use wire_mesh_kernel::cose::{CapabilityToken, CoseSign1, EnvelopeSigner, NodeId};
use wire_mesh_kernel::ports::Clock;

/// Signs a token that lets `subject`, and nobody else, open one stream in `domain_id` at a host that trusts `issuer` with the public half of `key`. It is valid from now until `expires_at_ms` (Unix milliseconds), in every region, and cannot be delegated. Opening a stream uses it up, so each stream needs its own.
pub fn sign_stream_token(
    issuer: HostId,
    key: &impl EnvelopeSigner,
    subject: HostId,
    domain_id: &str,
    expires_at_ms: u64,
) -> FabricResult<CoseSign1Envelope> {
    let now = SystemClock.now_unix_ms();
    let token = CapabilityToken {
        token_id: rand::random(),
        issuer_id: issuer.0,
        subject_id: subject.0,
        capabilities: Vec::new(),
        issued_at_ms: now,
        not_before_ms: now,
        expires_at_ms,
        hop_count: 0,
        max_hops: 0,
        audience: domain_id.to_owned(),
        residency_allow: Vec::new(),
        parent_token_digest: None,
        charging_chain: vec![NodeId(issuer.0)],
        memoize_scope: None,
        nonce: rand::random(),
        extra: BTreeMap::new(),
    };
    let payload = minicbor::to_vec(&token)
        .map_err(|e| FabricError::InvalidState(format!("encode stream token: {e}")))?;
    let envelope = CoseSign1::sign(
        key,
        issuer.0,
        Some("application/fabric-cap+cbor"),
        payload,
        b"",
    )
    .map_err(|e| FabricError::InvalidState(e.to_string()))?;
    Ok(CoseSign1Envelope {
        protected_bytes: envelope.protected_bytes,
        // A freshly signed envelope has none.
        unprotected: BTreeMap::new(),
        payload: envelope.payload,
        signature: envelope.signature,
    })
}
