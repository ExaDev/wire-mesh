//! RFC 9052 `minicbor` `COSE_Sign1` security envelopes and all 8 remaining
//! capability verifier obligations (zero CDDL; zero allowlists on Obligation #5).

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use minicbor::{Decode, Encode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CoseError {
    #[error("CBOR encode error: {0}")]
    Encode(String),
    #[error("CBOR decode error: {0}")]
    Decode(String),
    #[error("verifier obligation #{obligation} failed: {reason}")]
    ObligationFailed { obligation: u8, reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Encode, Decode)]
#[cbor(index_only)]
pub enum CoseAlg {
    #[n(0)]
    None,
    #[n(-8)]
    EdDsa,
    #[n(-49)]
    MlDsa65,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CoseProtectedHeader {
    #[n(1)]
    pub alg: CoseAlg,
    #[n(2)]
    pub crit: Vec<i64>,
    #[n(3)]
    pub content_type: Option<String>,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub kid: Option<[u8; 32]>,
}

/// Canonical CBOR byte string wrapper so `{ "<domain>/<key>": bstr }` is encoded strictly as `bstr`.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    Serialize,
    Deserialize,
    Encode,
    Decode,
)]
#[cbor(transparent)]
pub struct CborBstr(#[cbor(with = "minicbor::bytes")] pub Vec<u8>);

impl From<Vec<u8>> for CborBstr {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

/// RFC 9052 `COSE_Sign1` single-signer envelope (`[protected, unprotected, payload, signature]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(array)]
pub struct CoseSign1 {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub protected_bytes: Vec<u8>,
    #[n(1)]
    pub unprotected: BTreeMap<i64, CborBstr>,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub payload: Vec<u8>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub signature: Vec<u8>,
}

fn sig_structure_sign1(
    protected_bytes: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CoseError> {
    #[derive(Encode)]
    struct SigStruct<'a>(
        #[n(0)] &'a str,
        #[cbor(n(1), with = "minicbor::bytes")] &'a [u8],
        #[cbor(n(2), with = "minicbor::bytes")] &'a [u8],
        #[cbor(n(3), with = "minicbor::bytes")] &'a [u8],
    );
    minicbor::to_vec(SigStruct(
        "Signature1",
        protected_bytes,
        external_aad,
        payload,
    ))
    .map_err(|e| CoseError::Encode(e.to_string()))
}

impl CoseSign1 {
    pub fn sign_ed25519(
        signing_key: &SigningKey,
        kid: [u8; 32],
        content_type: Option<&str>,
        payload: Vec<u8>,
        external_aad: &[u8],
    ) -> Result<Self, CoseError> {
        let header = CoseProtectedHeader {
            alg: CoseAlg::EdDsa,
            crit: Vec::new(),
            content_type: content_type.map(ToOwned::to_owned),
            kid: Some(kid),
        };
        let protected_bytes =
            minicbor::to_vec(&header).map_err(|e| CoseError::Encode(e.to_string()))?;
        let tbs = sig_structure_sign1(&protected_bytes, external_aad, &payload)?;
        let signature = signing_key.sign(&tbs).to_bytes().to_vec();
        Ok(Self {
            protected_bytes,
            unprotected: BTreeMap::new(),
            payload,
            signature,
        })
    }

    pub fn verify_ed25519(
        &self,
        vk: &VerifyingKey,
        external_aad: &[u8],
    ) -> Result<CoseProtectedHeader, CoseError> {
        let header: CoseProtectedHeader = minicbor::decode(&self.protected_bytes)
            .map_err(|e| CoseError::Decode(e.to_string()))?;
        if header.alg == CoseAlg::None || header.alg != CoseAlg::EdDsa {
            return Err(CoseError::ObligationFailed {
                obligation: 1,
                reason: format!("disallowed or unsupported COSE alg {:?}", header.alg),
            });
        }
        for &c in &header.crit {
            if !matches!(c, 1..=4) {
                return Err(CoseError::ObligationFailed {
                    obligation: 1,
                    reason: format!("unknown critical COSE parameter {c}"),
                });
            }
        }
        let sig_arr: [u8; 64] =
            self.signature
                .as_slice()
                .try_into()
                .map_err(|_| CoseError::ObligationFailed {
                    obligation: 1,
                    reason: String::from("invalid Ed25519 signature byte length"),
                })?;
        let sig = Signature::from_bytes(&sig_arr);
        let tbs = sig_structure_sign1(&self.protected_bytes, external_aad, &self.payload)?;
        vk.verify(&tbs, &sig)
            .map_err(|_| CoseError::ObligationFailed {
                obligation: 1,
                reason: String::from("invalid Ed25519 signature"),
            })?;
        Ok(header)
    }
}

// ---------------------------------------------------------------------------
// 4 Core Wire-Mesh Integer-Keyed CBOR Security Envelopes (1..N Maps)
// ---------------------------------------------------------------------------

/// Envelope #1: Attenuatable capability token (`1..N` canonical CBOR map).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CapabilityToken {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub token_id: [u8; 16],
    #[cbor(n(2), with = "minicbor::bytes")]
    pub issuer_id: [u8; 32],
    #[cbor(n(3), with = "minicbor::bytes")]
    pub subject_id: [u8; 32],
    #[n(4)]
    pub capabilities: Vec<String>,
    #[n(5)]
    pub issued_at_ms: u64,
    #[n(6)]
    pub not_before_ms: u64,
    #[n(7)]
    pub expires_at_ms: u64,
    #[n(8)]
    pub hop_count: u16,
    #[n(9)]
    pub max_hops: u16,
    #[n(10)]
    pub audience: String,
    #[n(11)]
    pub residency_allow: Vec<String>,
    #[cbor(n(12), with = "minicbor::bytes")]
    pub parent_token_digest: Option<[u8; 32]>,
    #[cbor(n(13), with = "minicbor::bytes")]
    pub nonce: [u8; 16],
    #[n(14)]
    pub ext: BTreeMap<String, CborBstr>,
}

impl CapabilityToken {
    pub fn canonical_digest(&self) -> Result<[u8; 32], CoseError> {
        let bytes = minicbor::to_vec(self).map_err(|e| CoseError::Encode(e.to_string()))?;
        Ok(*blake3::hash(&bytes).as_bytes())
    }
}

/// Envelope #2: Signed revocation notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct RevocationEntry {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub token_id: [u8; 16],
    #[cbor(n(2), with = "minicbor::bytes")]
    pub revoked_by: [u8; 32],
    #[n(3)]
    pub revoked_at_ms: u64,
    #[n(4)]
    pub epoch: u64,
    #[n(5)]
    pub reason: String,
}

/// Envelope #3: Signed peer gossip advertisement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct PeerAdvert {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub peer_id: [u8; 32],
    #[n(2)]
    pub epoch: u64,
    #[n(3)]
    pub addrs: Vec<String>,
    #[n(4)]
    pub residency_regions: Vec<String>,
    #[n(5)]
    pub published_at_ms: u64,
    #[n(6)]
    pub ttl_ms: u64,
    #[n(7)]
    pub ext: BTreeMap<String, CborBstr>,
}

/// Envelope #4: Signed CAS handle / domain stream binding record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct HandleRecord {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub handle_id: [u8; 16],
    #[n(2)]
    pub domain_id: String,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub root_hash: [u8; 32],
    #[cbor(n(4), with = "minicbor::bytes")]
    pub owner_peer_id: [u8; 32],
    #[n(5)]
    pub epoch: u64,
    #[n(6)]
    pub expires_at_ms: u64,
}

pub struct VerificationParams<'a> {
    pub now_ms: u64,
    pub max_clock_skew_ms: u64,
    pub expected_audience: &'a str,
    pub presenter_id: [u8; 32],
    pub target_region: Option<&'a str>,
    pub trusted_keys: &'a BTreeMap<[u8; 32], VerifyingKey>,
    pub revoked_ids: &'a BTreeSet<[u8; 16]>,
    pub external_aad: &'a [u8],
}

/// Enforces all 8 remaining security verifier obligations in strict `#![no_std]`.
#[derive(Debug, Default)]
pub struct CapabilityVerifier {
    seen_nonces: BTreeSet<([u8; 32], [u8; 16])>,
}

impl CapabilityVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn verify_chain(
        &mut self,
        chain: &[&CoseSign1],
        params: &VerificationParams<'_>,
    ) -> Result<CapabilityToken, CoseError> {
        if chain.is_empty() {
            return Err(CoseError::ObligationFailed {
                obligation: 7,
                reason: String::from("empty capability chain"),
            });
        }

        let mut tokens: Vec<CapabilityToken> = Vec::with_capacity(chain.len());

        for (idx, env) in chain.iter().enumerate() {
            let tok: CapabilityToken =
                minicbor::decode(&env.payload).map_err(|e| CoseError::Decode(e.to_string()))?;

            // Obligation 3: Trusted root / key binding.
            let vk = params.trusted_keys.get(&tok.issuer_id).ok_or_else(|| {
                CoseError::ObligationFailed {
                    obligation: 3,
                    reason: String::from("untrusted issuer_id"),
                }
            })?;

            // Obligation 1: Signature + forbidden alg=none + unknown crit parameter.
            let header = env.verify_ed25519(vk, params.external_aad)?;
            if let Some(kid) = header.kid {
                if kid != tok.issuer_id {
                    return Err(CoseError::ObligationFailed {
                        obligation: 3,
                        reason: String::from("COSE kid mismatches issuer_id"),
                    });
                }
            }

            // Obligation 2: Temporal validity.
            if tok.not_before_ms > params.now_ms.saturating_add(params.max_clock_skew_ms) {
                return Err(CoseError::ObligationFailed {
                    obligation: 2,
                    reason: String::from("token not yet valid"),
                });
            }
            if params.now_ms >= tok.expires_at_ms {
                return Err(CoseError::ObligationFailed {
                    obligation: 2,
                    reason: String::from("token expired"),
                });
            }

            // Obligation 4: Revocation check on every link.
            if params.revoked_ids.contains(&tok.token_id) {
                return Err(CoseError::ObligationFailed {
                    obligation: 4,
                    reason: String::from("token revoked"),
                });
            }

            // Obligation 7: Hop bound & chain continuity.
            if tok.hop_count > tok.max_hops {
                return Err(CoseError::ObligationFailed {
                    obligation: 7,
                    reason: String::from("hop_count exceeds max_hops"),
                });
            }
            if idx > 0 {
                let parent = &tokens[idx - 1];
                if parent.subject_id != tok.issuer_id {
                    return Err(CoseError::ObligationFailed {
                        obligation: 7,
                        reason: String::from("delegation subject/issuer discontinuity"),
                    });
                }
                if tok.hop_count != parent.hop_count.saturating_add(1) {
                    return Err(CoseError::ObligationFailed {
                        obligation: 7,
                        reason: String::from("non-monotonic hop_count"),
                    });
                }
                if tok.parent_token_digest != Some(parent.canonical_digest()?) {
                    return Err(CoseError::ObligationFailed {
                        obligation: 7,
                        reason: String::from("parent_token_digest mismatch"),
                    });
                }

                // Obligation 5: Strict monotonic attenuation (NO static allowlist!).
                for cap in &tok.capabilities {
                    if !parent.capabilities.contains(cap) {
                        return Err(CoseError::ObligationFailed {
                            obligation: 5,
                            reason: format!("escalated capability '{cap}'"),
                        });
                    }
                }
                if tok.expires_at_ms > parent.expires_at_ms {
                    return Err(CoseError::ObligationFailed {
                        obligation: 5,
                        reason: String::from("delegated expiry exceeds parent expiry"),
                    });
                }
                if !parent.residency_allow.is_empty() {
                    if tok.residency_allow.is_empty() {
                        return Err(CoseError::ObligationFailed {
                            obligation: 5,
                            reason: String::from("child dropped parent residency restriction"),
                        });
                    }
                    for region in &tok.residency_allow {
                        if !parent.residency_allow.contains(region) {
                            return Err(CoseError::ObligationFailed {
                                obligation: 5,
                                reason: format!("residency escalation '{region}'"),
                            });
                        }
                    }
                }
            } else if tok.hop_count != 0 || tok.parent_token_digest.is_some() {
                return Err(CoseError::ObligationFailed {
                    obligation: 7,
                    reason: String::from(
                        "root token must have hop_count=0 and parent_token_digest=None",
                    ),
                });
            }

            tokens.push(tok);
        }

        let leaf = tokens.pop().expect("non-empty chain");

        // Obligation 6: Subject, audience, & residency binding on leaf.
        if leaf.subject_id != params.presenter_id {
            return Err(CoseError::ObligationFailed {
                obligation: 6,
                reason: String::from("presenter_id mismatch"),
            });
        }
        if leaf.audience != params.expected_audience {
            return Err(CoseError::ObligationFailed {
                obligation: 6,
                reason: String::from("audience mismatch"),
            });
        }
        if let Some(region) = params.target_region {
            if !leaf.residency_allow.is_empty() && !leaf.residency_allow.iter().any(|r| r == region)
            {
                return Err(CoseError::ObligationFailed {
                    obligation: 6,
                    reason: format!("region '{region}' disallowed"),
                });
            }
        }

        // Obligation 8: Nonce replay guard.
        if !self.seen_nonces.insert((leaf.issuer_id, leaf.nonce)) {
            return Err(CoseError::ObligationFailed {
                obligation: 8,
                reason: String::from("replayed capability nonce"),
            });
        }

        Ok(leaf)
    }
}
