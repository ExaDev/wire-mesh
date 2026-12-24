//! RFC 9052 `minicbor` `COSE_Sign1` security envelopes and all 8 remaining capability verifier obligations (zero CDDL; zero allowlists on Obligation #5).
//!
//! The integer keys below are the canonical key map that every implementation of these envelopes shares. A key is never renumbered or reused; a test in `wire-mesh-tokio` compares the bytes with those of `fabric-schema`.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use ed25519_dalek::{Signer as _, Verifier as _};
use minicbor::{Decode, Encode};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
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
    /// ECDSA over P-256 with SHA-256.
    #[n(-7)]
    Es256,
    #[n(-8)]
    EdDsa,
    #[n(-49)]
    MlDsa65,
}

impl CoseAlg {
    /// The bit that stands for this algorithm in a `HELLO`'s `capabilities_bits`, or no bit for one that signs nothing.
    pub const fn capability_bit(self) -> u32 {
        match self {
            Self::None => 0,
            Self::EdDsa => 1,
            Self::Es256 => 1 << 1,
            Self::MlDsa65 => 1 << 2,
        }
    }
}

/// A key that signs envelopes, whichever algorithm it is for.
pub trait EnvelopeSigner {
    /// The algorithm the envelope names.
    const ALGORITHM: CoseAlg;

    /// The signature in the form RFC 9053 gives it for the algorithm.
    fn sign_bytes(&self, message: &[u8]) -> Vec<u8>;
}

impl EnvelopeSigner for ed25519_dalek::SigningKey {
    const ALGORITHM: CoseAlg = CoseAlg::EdDsa;

    fn sign_bytes(&self, message: &[u8]) -> Vec<u8> {
        self.sign(message).to_bytes().to_vec()
    }
}

impl EnvelopeSigner for p256::ecdsa::SigningKey {
    const ALGORITHM: CoseAlg = CoseAlg::Es256;

    fn sign_bytes(&self, message: &[u8]) -> Vec<u8> {
        let signature: p256::ecdsa::Signature = self.sign(message);
        signature.to_bytes().to_vec()
    }
}

/// A public key and the one algorithm it verifies, so that an envelope cannot choose another for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    Es256(p256::ecdsa::VerifyingKey),
}

impl From<ed25519_dalek::VerifyingKey> for PublicKey {
    fn from(key: ed25519_dalek::VerifyingKey) -> Self {
        Self::Ed25519(key)
    }
}

impl From<p256::ecdsa::VerifyingKey> for PublicKey {
    fn from(key: p256::ecdsa::VerifyingKey) -> Self {
        Self::Es256(key)
    }
}

impl PublicKey {
    /// The algorithms a key can be for, which are all that [`CoseSign1::verify`] accepts.
    pub const ALGORITHMS: [CoseAlg; 2] = [CoseAlg::EdDsa, CoseAlg::Es256];

    /// [`Self::ALGORITHMS`] as a `HELLO` announces them.
    pub fn capabilities_bits() -> u32 {
        Self::ALGORITHMS
            .iter()
            .fold(0, |bits, algorithm| bits | algorithm.capability_bit())
    }

    pub fn algorithm(&self) -> CoseAlg {
        match self {
            Self::Ed25519(_) => CoseAlg::EdDsa,
            Self::Es256(_) => CoseAlg::Es256,
        }
    }

    /// Whether `signature` is this key's over `message`. One of the wrong length is not.
    fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Ed25519(key) => ed25519_dalek::Signature::from_slice(signature)
                .is_ok_and(|signature| key.verify(message, &signature).is_ok()),
            Self::Es256(key) => p256::ecdsa::Signature::from_slice(signature)
                .is_ok_and(|signature| key.verify(message, &signature).is_ok()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct CoseProtectedHeader {
    #[n(1)]
    pub alg: CoseAlg,
    /// The header parameters a verifier must understand. It is left out when empty, since RFC 9052 Section 3.1 requires a `crit` that is present to hold a label.
    #[cbor(n(2), skip_if = "Vec::is_empty")]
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
    /// Signs `payload` with `signing_key`, naming the signer as `kid`.
    pub fn sign<S: EnvelopeSigner>(
        signing_key: &S,
        kid: [u8; 32],
        content_type: Option<&str>,
        payload: Vec<u8>,
        external_aad: &[u8],
    ) -> Result<Self, CoseError> {
        let header = CoseProtectedHeader {
            alg: S::ALGORITHM,
            crit: Vec::new(),
            content_type: content_type.map(ToOwned::to_owned),
            kid: Some(kid),
        };
        let protected_bytes =
            minicbor::to_vec(&header).map_err(|e| CoseError::Encode(e.to_string()))?;
        let tbs = sig_structure_sign1(&protected_bytes, external_aad, &payload)?;
        let signature = signing_key.sign_bytes(&tbs);
        Ok(Self {
            protected_bytes,
            unprotected: BTreeMap::new(),
            payload,
            signature,
        })
    }

    /// The algorithm the protected header names, which nothing has verified yet.
    pub fn named_algorithm(&self) -> Result<CoseAlg, CoseError> {
        minicbor::decode::<CoseProtectedHeader>(&self.protected_bytes)
            .map(|header| header.alg)
            .map_err(|e| CoseError::Decode(e.to_string()))
    }

    /// The envelope's protected header, once `key` has verified the signature. Fails when the header names an algorithm other than the key's, or a critical parameter unknown here.
    pub fn verify(
        &self,
        key: &PublicKey,
        external_aad: &[u8],
    ) -> Result<CoseProtectedHeader, CoseError> {
        let header: CoseProtectedHeader = minicbor::decode(&self.protected_bytes)
            .map_err(|e| CoseError::Decode(e.to_string()))?;
        if header.alg != key.algorithm() {
            return Err(CoseError::ObligationFailed {
                obligation: 1,
                reason: format!(
                    "disallowed COSE alg {:?} for a key of {:?}",
                    header.alg,
                    key.algorithm()
                ),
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
        let tbs = sig_structure_sign1(&self.protected_bytes, external_aad, &self.payload)?;
        if !key.verifies(&tbs, &self.signature) {
            return Err(CoseError::ObligationFailed {
                obligation: 1,
                reason: format!("invalid {:?} signature", header.alg),
            });
        }
        Ok(header)
    }
}

// ---------------------------------------------------------------------------
// 4 Core Wire-Mesh Integer-Keyed CBOR Security Envelopes (1..N Maps)
// ---------------------------------------------------------------------------

/// A 32-byte identity, encoded as a byte string.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Encode, Decode,
)]
#[cbor(transparent)]
pub struct NodeId(#[cbor(with = "minicbor::bytes")] pub [u8; 32]);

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
    /// Who pays, from the root payer down. A delegated token's starts with its parent's.
    #[n(13)]
    pub charging_chain: Vec<NodeId>,
    /// The scope within which a result may be reused, if one may.
    #[n(14)]
    pub memoize_scope: Option<String>,
    #[cbor(n(15), with = "minicbor::bytes")]
    pub nonce: [u8; 16],
    #[n(16)]
    pub extra: BTreeMap<String, CborBstr>,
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
    pub host_id: [u8; 32],
    #[n(2)]
    pub epoch: u64,
    /// The addresses it can be reached at.
    #[n(3)]
    pub underlays: Vec<String>,
    /// Its address inside the tunnel, as the 16 bytes of an IPv6 address.
    #[cbor(n(4), with = "minicbor::bytes")]
    pub wg_vip: [u8; 16],
    #[cbor(n(5), with = "minicbor::bytes")]
    pub capabilities_digest: [u8; 32],
    #[n(6)]
    pub published_at_ms: u64,
    #[n(7)]
    pub ttl_ms: u64,
}

/// What a handle refers to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub enum TargetKind {
    #[n(0)]
    ComputeSession,
    #[n(1)]
    Volume,
    #[n(2)]
    DeviceLease,
    #[n(3)]
    RootCheckpoint,
    #[n(4)]
    StackRelease,
    #[n(5)]
    ServiceEndpoint,
    #[n(6)]
    Custom(#[n(0)] String),
}

/// Envelope #4: Signed CAS handle / domain stream binding record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
#[cbor(map)]
pub struct HandleRecord {
    #[cbor(n(1), with = "minicbor::bytes")]
    pub handle_id: [u8; 16],
    #[n(2)]
    pub target_kind: TargetKind,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub cas_root: [u8; 32],
    #[cbor(n(4), with = "minicbor::bytes")]
    pub owner_host_id: [u8; 32],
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
    pub trusted_keys: &'a BTreeMap<[u8; 32], PublicKey>,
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
            let key = params.trusted_keys.get(&tok.issuer_id).ok_or_else(|| {
                CoseError::ObligationFailed {
                    obligation: 3,
                    reason: String::from("untrusted issuer_id"),
                }
            })?;

            // Obligation 1: Signature + forbidden alg=none + unknown crit parameter.
            let header = env.verify(key, params.external_aad)?;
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
                if !tok.charging_chain.starts_with(&parent.charging_chain) {
                    return Err(CoseError::ObligationFailed {
                        obligation: 5,
                        reason: String::from("charging_chain does not continue its parent's"),
                    });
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const SIGNER: [u8; 32] = [1; 32];
    const PRESENTER: [u8; 32] = [2; 32];
    const AAD: &[u8] = b"aad";

    fn unhex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn ed25519() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7; 32])
    }

    fn es256() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap()
    }

    /// The public halves of the two test keys.
    fn public_keys() -> [PublicKey; 2] {
        [
            ed25519().verifying_key().into(),
            (*es256().verifying_key()).into(),
        ]
    }

    /// `payload` signed with each of the two test keys.
    fn signed(payload: &[u8]) -> [CoseSign1; 2] {
        [
            CoseSign1::sign(&ed25519(), SIGNER, None, payload.to_vec(), AAD).unwrap(),
            CoseSign1::sign(&es256(), SIGNER, None, payload.to_vec(), AAD).unwrap(),
        ]
    }

    fn token(charging_chain: Vec<NodeId>) -> CapabilityToken {
        CapabilityToken {
            token_id: [3; 16],
            issuer_id: SIGNER,
            subject_id: PRESENTER,
            capabilities: Vec::new(),
            issued_at_ms: 0,
            not_before_ms: 0,
            expires_at_ms: 100,
            hop_count: 0,
            max_hops: 1,
            audience: String::from("core/data"),
            residency_allow: Vec::new(),
            parent_token_digest: None,
            charging_chain,
            memoize_scope: None,
            nonce: [4; 16],
            extra: BTreeMap::new(),
        }
    }

    fn verify(chain: &[&CoseSign1], key: PublicKey) -> Result<CapabilityToken, CoseError> {
        CapabilityVerifier::new().verify_chain(
            chain,
            &VerificationParams {
                now_ms: 1,
                max_clock_skew_ms: 0,
                expected_audience: "core/data",
                presenter_id: PRESENTER,
                target_region: None,
                trusted_keys: &BTreeMap::from([(SIGNER, key.clone()), (PRESENTER, key)]),
                revoked_ids: &BTreeSet::new(),
                external_aad: AAD,
            },
        )
    }

    /// RFC 9052 Appendix C.2.1, whose key is in Appendix C.7.1 under the id `11`.
    #[test]
    fn the_rfc_es256_example_verifies() {
        let envelope: CoseSign1 = minicbor::decode(&unhex(concat!(
            "8443a10126a1044231315454686973206973207468652063",
            "6f6e74656e742e58408eb33e4ca31d1c465ab05aac34cc6b23d58fef5c083106c4",
            "d25a91aef0b0117e2af9a291aa32e14ab834dc56ed2a223444547e01f11d3b0916",
            "e5a4c345cacb36",
        )))
        .unwrap();
        let point = unhex(concat!(
            "04",
            "bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff",
            "20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e",
        ));
        let key = PublicKey::Es256(p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap());
        assert_eq!(envelope.verify(&key, b"").unwrap().alg, CoseAlg::Es256);
        assert!(envelope.verify(&key, b"other").is_err());
    }

    #[test]
    fn an_envelope_verifies_only_with_the_key_that_signed_it() {
        for (i, envelope) in signed(b"payload").iter().enumerate() {
            for (j, key) in public_keys().iter().enumerate() {
                let verified = envelope.verify(key, AAD);
                assert_eq!(verified.is_ok(), i == j, "{i} {j}: {verified:?}");
            }
            let changes: [fn(&mut CoseSign1); 3] = [
                |e| e.payload[0] ^= 1,
                |e| e.signature[0] ^= 1,
                |e| e.signature.truncate(63),
            ];
            for change in changes {
                let mut changed = envelope.clone();
                change(&mut changed);
                assert!(changed.verify(&public_keys()[i], AAD).is_err());
            }
        }
    }

    #[test]
    fn a_header_naming_another_algorithm_than_the_keys_is_refused() {
        for (envelope, key) in signed(b"payload").into_iter().zip(public_keys()) {
            for alg in [
                CoseAlg::None,
                CoseAlg::Es256,
                CoseAlg::EdDsa,
                CoseAlg::MlDsa65,
            ] {
                if alg == key.algorithm() {
                    continue;
                }
                let mut renamed = envelope.clone();
                renamed.protected_bytes = minicbor::to_vec(CoseProtectedHeader {
                    alg,
                    crit: Vec::new(),
                    content_type: None,
                    kid: Some(SIGNER),
                })
                .unwrap();
                let refused = renamed.verify(&key, AAD);
                assert!(
                    matches!(&refused, Err(CoseError::ObligationFailed { reason, .. }) if reason.contains("disallowed")),
                    "{alg:?}: {refused:?}"
                );
            }
        }
    }

    #[test]
    fn a_token_is_verified_whichever_algorithm_signed_it() {
        let payload = minicbor::to_vec(token(Vec::new())).unwrap();
        for (envelope, key) in signed(&payload).iter().zip(public_keys()) {
            assert_eq!(verify(&[envelope], key.clone()).unwrap(), token(Vec::new()));
        }
    }

    #[test]
    fn a_delegated_token_continues_its_parents_charging_chain() {
        let parent = CapabilityToken {
            subject_id: PRESENTER,
            ..token(vec![NodeId(SIGNER)])
        };
        for (chain, accepted) in [
            (vec![NodeId(SIGNER)], true),
            (vec![NodeId(SIGNER), NodeId(PRESENTER)], true),
            (vec![NodeId(PRESENTER)], false),
            (Vec::new(), false),
        ] {
            let child = CapabilityToken {
                issuer_id: PRESENTER,
                hop_count: 1,
                parent_token_digest: Some(parent.canonical_digest().unwrap()),
                ..token(chain.clone())
            };
            let sign = |issuer, token: &CapabilityToken| {
                let payload = minicbor::to_vec(token).unwrap();
                CoseSign1::sign(&es256(), issuer, None, payload, AAD).unwrap()
            };
            let envelopes = [sign(SIGNER, &parent), sign(PRESENTER, &child)];
            let [_, key] = public_keys();
            let verified = verify(&[&envelopes[0], &envelopes[1]], key);
            assert_eq!(verified.is_ok(), accepted, "{chain:?}: {verified:?}");
        }
    }
}
