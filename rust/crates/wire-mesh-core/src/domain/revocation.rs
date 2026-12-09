//! Revocation: gossiped, signed entries that let a peer check a token
//! against a shared revocation view without a synchronous lookup against
//! the issuer for every use of the token.
//!
//! This view is a dumb store: it verifies and records entries, keyed by
//! token-id alone (a token-id can legitimately carry entries from more
//! than one issuer -- the token's own issuer, and/or any number of parties
//! holding a delegated `manage:revoke` authorization over it,
//! wire-mesh#84), and hands every recorded entry back via
//! [`RevocationView::entries_for`] unfiltered. The actual verifier
//! obligation lives in [`crate::domain::tokens::verify_capability_token`],
//! which already holds the `Identity`/`Clock` needed to verify a nested
//! `authorization` token and the target token's own scope needed to check
//! it narrows into -- none of which this store, built ahead of time, has
//! access to. Two verifier obligations from `management.cddl`:
//!
//! - An entry counts against a token when EITHER its own
//!   `revocation-claims.issuer` matches the *token's own* issuer, OR its
//!   optional `authorization` decodes and independently verifies as an
//!   ordinary capability-token -- held by this entry's own issuer, bearing
//!   `manage:revoke`, over a scope the target token's own scope narrows
//!   into.
//! - A verifier walking a token's parent chain must check *every*
//!   ancestor's own token-id against the view, not just the leaf's —
//!   revoking one ancestor thereby revokes everything delegated beneath
//!   it. [`crate::domain::tokens::verify_capability_token`] performs that
//!   sweep.

use std::collections::BTreeMap;
use std::sync::Arc;

use wire_mesh_wire::management::{RevocationClaims, RevocationEntry};
use wire_mesh_wire::tokens::CoseSign1;
use wire_mesh_wire::{decode_exact, to_vec};

use crate::domain::cose::sig_structure;
use crate::domain::room_path::{bytes_to_hex, device_id_to_hex};
use crate::ports::{CoreError, Identity, KeyValueStorage};

/// Why a revocation entry could not be admitted to the view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationError {
    /// The entry is not a well-formed COSE_Sign1 over revocation-claims.
    Malformed(String),
    /// The signature over the revocation-claims does not verify against
    /// the issuer-key embedded in the claims.
    BadSignature,
    /// `sha256(issuer-key.public-key)` does not equal the claimed issuer
    /// device-id: the entry is not self-certifying.
    IssuerMismatch,
}

impl core::fmt::Display for RevocationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RevocationError::Malformed(m) => write!(f, "malformed revocation entry: {m}"),
            RevocationError::BadSignature => write!(
                f,
                "revocation signature does not verify against the embedded issuer key"
            ),
            RevocationError::IssuerMismatch => write!(
                f,
                "sha256(issuer-key) does not equal the claimed issuer device-id"
            ),
        }
    }
}

impl std::error::Error for RevocationError {}

impl From<CoreError> for RevocationError {
    fn from(e: CoreError) -> Self {
        RevocationError::Malformed(e.to_string())
    }
}

impl From<wire_mesh_wire::DecodeError> for RevocationError {
    fn from(e: wire_mesh_wire::DecodeError) -> Self {
        RevocationError::Malformed(e.to_string())
    }
}

/// The local revocation view: every verified revocation-claims, keyed by
/// token-id.
///
/// Build it by admitting gossiped entries through [`RevocationView::verify_and_insert`]
/// (which checks each entry's own signature and self-certification) or, on
/// startup, by re-admitting raw entries persisted through the
/// [`crate::ports::KeyValueStorage`] port — the same bytes, verified the
/// same way, before being trusted.
#[derive(Debug, Clone, Default)]
pub struct RevocationView {
    entries: BTreeMap<Vec<u8>, Vec<RevocationClaims>>,
}

/// A store of revocations that could not answer. A verifier that gets it refuses to decide, since an answer it could not read must never count as "not revoked".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationUnavailable {
    /// Why the store could not answer, for a log: never read by a verifier.
    pub reason: String,
}

impl core::fmt::Display for RevocationUnavailable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the revocation store could not answer: {}", self.reason)
    }
}

impl std::error::Error for RevocationUnavailable {}

/// The revocation view a verifier consults: every recorded, already signature-verified revocation-claims for a token-id, across every issuer that has submitted one, unfiltered by the store itself. The verifier decides which entries count (an entry counts against a token when its own issuer is the token's issuer, or when it carries a verified delegated `manage:revoke` authorisation). Asynchronous so a store backed by something that is not in memory can answer it.
///
/// A store that cannot answer returns [`RevocationUnavailable`] and never an empty list: the verifiers turn it into their own refusal (`TokenRejection::RevocationUnavailable`, which the room verifiers carry unchanged), so a failing store cannot make a revoked token verify. This matches the TypeScript core, whose `RevocationCheck.entriesFor` returns a promise that may reject, and whose verifiers let that rejection propagate instead of answering.
#[async_trait::async_trait]
pub trait RevocationCheck: Send + Sync {
    /// Every revocation-claims recorded for `token_id`, or why the store cannot say.
    async fn entries_for(
        &self,
        token_id: &[u8],
    ) -> Result<Vec<RevocationClaims>, RevocationUnavailable>;
}

#[async_trait::async_trait]
impl RevocationCheck for RevocationView {
    async fn entries_for(
        &self,
        token_id: &[u8],
    ) -> Result<Vec<RevocationClaims>, RevocationUnavailable> {
        Ok(RevocationView::entries_for(self, token_id).to_vec())
    }
}

async fn verify_revocation_entry(
    entry: &RevocationEntry,
    identity: &dyn Identity,
) -> Result<RevocationClaims, RevocationError> {
    let claims = entry.decode_claims()?;
    let payload =
        entry.0.payload.as_deref().ok_or_else(|| {
            RevocationError::Malformed("revocation-entry payload is nil".to_owned())
        })?;
    let message = sig_structure(&entry.0.protected, payload);
    if !identity
        .verify(&claims.issuer_key, &message, &entry.0.signature)
        .await?
    {
        return Err(RevocationError::BadSignature);
    }
    if identity.derive_device_id(&claims.issuer_key.public_key) != claims.issuer {
        return Err(RevocationError::IssuerMismatch);
    }
    Ok(claims)
}

impl RevocationView {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_verified(&mut self, claims: RevocationClaims) {
        let bucket = self.entries.entry(claims.token_id.clone()).or_default();
        match bucket
            .iter_mut()
            .find(|existing| existing.issuer == claims.issuer)
        {
            Some(existing) => {
                if claims.revoked_at >= existing.revoked_at {
                    *existing = claims;
                }
            }
            None => bucket.push(claims),
        }
    }

    /// Verify a gossiped entry — signature over the revocation-claims per
    /// the Sig_structure convention, and the self-certifying
    /// `sha256(issuer-key.public-key) == issuer` check — and admit it to
    /// the view. Re-admitting an entry from an issuer already recorded for
    /// this token-id replaces the stored claims only when the new
    /// `revoked-at` is at least as recent, mirroring the previous
    /// timestamp-only dedup this view used before it started keeping full
    /// claims (rather than just a revoked-at, needed now to also carry a
    /// possibly-updated `authorization`).
    pub async fn verify_and_insert(
        &mut self,
        entry: &RevocationEntry,
        identity: &dyn Identity,
    ) -> Result<(), RevocationError> {
        let claims = verify_revocation_entry(entry, identity).await?;
        self.insert_verified(claims);
        Ok(())
    }

    /// Every recorded, already-signature-verified revocation-claims for
    /// `token_id`, across every issuer that has ever submitted one —
    /// unfiltered by this store. The caller (`verify_capability_token`)
    /// decides which entries actually apply.
    pub fn entries_for(&self, token_id: &[u8]) -> &[RevocationClaims] {
        self.entries.get(token_id).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn len(&self) -> usize {
        self.entries.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

const REVOCATION_KEY_PREFIX: &str = "revocations/";

fn revocation_storage_key(token_id: &[u8], issuer: &wire_mesh_wire::identity::DeviceId) -> String {
    format!(
        "{REVOCATION_KEY_PREFIX}{}/{}",
        bytes_to_hex(token_id),
        device_id_to_hex(issuer)
    )
}

/// Persistent wrapper around [`RevocationView`] backed by a [`KeyValueStorage`].
/// Every entry persisted under `revocations/<token-id-hex>/<issuer-hex>` is
/// verified again on [`RevocationStore::load`] before entering the in-memory view.
pub struct RevocationStore {
    storage: Arc<dyn KeyValueStorage>,
    view: std::sync::RwLock<RevocationView>,
    raw_entries: std::sync::RwLock<BTreeMap<String, RevocationEntry>>,
}

impl RevocationStore {
    /// Loads and re-verifies all stored revocation entries from `storage`.
    /// Entries that fail decoding or cryptographic verification return an error
    /// rather than silently dropping revocations.
    pub async fn load(
        storage: Arc<dyn KeyValueStorage>,
        identity: &dyn Identity,
    ) -> Result<Self, RevocationError> {
        let mut view = RevocationView::new();
        let mut raw_entries = BTreeMap::new();
        let keys = storage.keys(REVOCATION_KEY_PREFIX).await?;
        for key in keys {
            let Some(bytes) = storage.get(&key).await? else {
                continue;
            };
            let cose: CoseSign1 = decode_exact(&bytes)?;
            let entry = RevocationEntry(cose);
            view.verify_and_insert(&entry, identity).await?;
            raw_entries.insert(key, entry);
        }
        Ok(RevocationStore {
            storage,
            view: std::sync::RwLock::new(view),
            raw_entries: std::sync::RwLock::new(raw_entries),
        })
    }

    /// Verifies `entry`, inserts it into the in-memory view, and persists the
    /// raw canonical CBOR envelope to storage.
    pub async fn admit_and_persist(
        &self,
        identity: &dyn Identity,
        entry: RevocationEntry,
    ) -> Result<(), RevocationError> {
        let claims = verify_revocation_entry(&entry, identity).await?;
        let key = revocation_storage_key(&claims.token_id, &claims.issuer);
        let bytes = to_vec(&entry.0);
        self.storage.set(&key, bytes).await?;
        self.view
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert_verified(claims);
        self.raw_entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, entry);
        Ok(())
    }

    /// Returns a snapshot of all admitted raw revocation entries for gossiping.
    pub async fn entries(&self) -> Vec<RevocationEntry> {
        self.raw_entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Returns a cloned snapshot of the current in-memory [`RevocationView`].
    pub async fn view_snapshot(&self) -> RevocationView {
        self.view.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait::async_trait]
impl RevocationCheck for RevocationStore {
    async fn entries_for(
        &self,
        token_id: &[u8],
    ) -> Result<Vec<RevocationClaims>, RevocationUnavailable> {
        let view = self.view.read().map_err(|e| RevocationUnavailable {
            reason: format!("revocation view lock poisoned: {e}"),
        })?;
        Ok(view.entries_for(token_id).to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::node_identity::NodeIdentity;

    #[tokio::test]
    async fn non_self_certifying_entry_is_rejected_at_admission() {
        // Signed by the real key, but claiming someone else's device-id: sha256(issuer-key) != issuer.
        let issuer = NodeIdentity::generate_ed25519();
        let stranger = NodeIdentity::generate_ed25519();
        let claims = RevocationClaims {
            token_id: vec![1; 16],
            issuer: *stranger.device_id(),
            issuer_key: issuer.identity_key().clone(),
            revoked_at: 42,
            authorization: None,
        };
        let entry = RevocationEntry(
            issuer
                .mint_cose_sign1(&claims.encode_to_vec())
                .await
                .expect("mint"),
        );
        let mut view = RevocationView::new();
        let err = view.verify_and_insert(&entry, &issuer).await.unwrap_err();
        assert!(matches!(err, RevocationError::IssuerMismatch));
        assert!(view.is_empty());
    }

    #[tokio::test]
    async fn admitted_entries_are_returned_by_entries_for_regardless_of_issuer() {
        let issuer = NodeIdentity::generate_ed25519();
        let other = NodeIdentity::generate_ed25519();
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &RevocationEntry(
                issuer
                    .mint_cose_sign1(
                        &RevocationClaims {
                            token_id: vec![1; 16],
                            issuer: *issuer.device_id(),
                            issuer_key: issuer.identity_key().clone(),
                            revoked_at: 42,
                            authorization: None,
                        }
                        .encode_to_vec(),
                    )
                    .await
                    .expect("mint"),
            ),
            &issuer,
        )
        .await
        .expect("verifies");
        // entries_for returns everything recorded for the token-id, unfiltered by issuer -- filtering by which issuer actually counts is verify_capability_token's own job, not this store's.
        let entries = view.entries_for(&[1; 16]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].issuer, *issuer.device_id());
        assert_ne!(entries[0].issuer, *other.device_id());
        assert!(view.entries_for(&[2; 16]).is_empty());
    }

    #[tokio::test]
    async fn re_admitting_an_entry_from_the_same_issuer_updates_rather_than_duplicates() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut view = RevocationView::new();
        for revoked_at in [10, 42] {
            view.verify_and_insert(
                &RevocationEntry(
                    issuer
                        .mint_cose_sign1(
                            &RevocationClaims {
                                token_id: vec![1; 16],
                                issuer: *issuer.device_id(),
                                issuer_key: issuer.identity_key().clone(),
                                revoked_at,
                                authorization: None,
                            }
                            .encode_to_vec(),
                        )
                        .await
                        .expect("mint"),
                ),
                &issuer,
            )
            .await
            .expect("verifies");
        }
        let entries = view.entries_for(&[1; 16]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].revoked_at, 42);
    }

    #[tokio::test]
    async fn revocation_store_persists_and_reloads_verified_entries() {
        use crate::adapters::MemoryStorage;
        use crate::domain::mint::{mint_capability_token, MintCapabilityToken};
        use crate::domain::tokens::{verify_capability_token, TokenRejection, TokenVerdict};
        use crate::ports::Clock;
        use wire_mesh_wire::tokens::{CapabilityScope, CapabilityVerb};

        struct FixedClock(u64);
        impl Clock for FixedClock {
            fn now_unix_ms(&self) -> u64 {
                self.0
            }
        }

        let clock = FixedClock(1_000_000);
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = NodeIdentity::generate_ed25519();
        let storage: Arc<dyn KeyValueStorage> = Arc::new(MemoryStorage::new());
        let token_id = vec![9u8; 16];
        let token = mint_capability_token(MintCapabilityToken {
            identity: &issuer,
            clock: &clock,
            token_id: token_id.clone(),
            bearer: *bearer.device_id(),
            capability: CapabilityVerb("core:version".to_owned()),
            scope: CapabilityScope {
                kind: "node".to_owned(),
                path: None,
            },
            expires: 2_000_000,
            not_before: None,
            delegations_remaining: None,
            conditions: None,
            parent: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
        })
        .await
        .expect("mint token");
        let entry = RevocationEntry(
            issuer
                .mint_cose_sign1(
                    &RevocationClaims {
                        token_id: token_id.clone(),
                        issuer: *issuer.device_id(),
                        issuer_key: issuer.identity_key().clone(),
                        revoked_at: 500,
                        authorization: None,
                    }
                    .encode_to_vec(),
                )
                .await
                .expect("mint revocation"),
        );

        let store = RevocationStore::load(Arc::clone(&storage), &issuer)
            .await
            .expect("load empty");
        store
            .admit_and_persist(&issuer, entry.clone())
            .await
            .expect("admit and persist");
        assert_eq!(store.entries().await.len(), 1);

        let reloaded = RevocationStore::load(storage, &issuer)
            .await
            .expect("reload");
        assert_eq!(reloaded.entries().await.len(), 1);
        let verdict = verify_capability_token(
            &issuer,
            &clock,
            &reloaded,
            &token,
            Some(*bearer.device_id()),
        )
        .await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::Revoked { .. })
        ));
    }
}
