// ! Capability-token verification: signature against the embedded issuer ! key, the self-certifying device-id check, expiry, not-before, and ! valid-until windows, revocation of every link in the chain, and ! delegation's narrowing-only rule.
//!
//! Every check here is a verifier obligation the CDDL deliberately cannot
//! express (see `tokens.md`'s prose): a token is self-certifying — no
//! prior contact with the issuer is needed, only the token itself — and
//! delegation can only narrow authority, never widen it.

use crate::wire::identity::{DeviceId, IdentityKey};
use crate::wire::management::RevocationClaims;
use crate::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1, TokenClaims};

use crate::domain::cose::sig_structure;
use crate::domain::revocation::{RevocationCheck, RevocationUnavailable};
use crate::ports::{Clock, CoreError, Identity};

/// The capability a `revocation-claims.authorization` token must carry to
/// delegate revoke authority outside a token's own issuing chain
/// (wire-mesh#84, `conformance/spec/registry/core-capabilities.md`).
const REVOKE_CAPABILITY: &str = "manage:revoke";

/// A hard bound on delegation-chain walking. Honest chains are short; the
/// bound exists so a maliciously nested token cannot make a verifier
/// recurse without limit. Cycles are separately impossible to admit
/// because every ancestor's token-id is remembered along the walk.
pub const MAX_CHAIN_DEPTH: usize = 64;

/// Why a token was rejected.
/// The capability verb of a grant-capability (wire-mesh#323), kept in sync with
/// `conformance/spec/registry/core-capabilities.md` and the TS core's own constant.
pub const MANAGE_GRANT_CAPABILITY: &str = "manage:grant";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenRejection {
    /// Not a well-formed COSE_Sign1 over token-claims, or the chain is
    /// malformed somewhere.
    Malformed(String),
    /// The authorised-by link's obligations failed: the cited grant-capability
    /// did not fully verify, or the bearer/verb/scope/expiry/depth rules of the
    /// link, or its subject-mode conditions against the minted child.
    AuthorisationInvalid(&'static str),
    /// The issuer-key's COSE algorithm is not one this verifier implements.
    UnsupportedAlgorithm(i64),
    /// The signature over the Sig_structure does not verify against the
    /// embedded issuer-key.
    BadSignature,
    /// `sha256(issuer-key.public-key)` does not equal the claimed issuer
    /// device-id: the token is not self-certifying.
    IssuerMismatch,
    /// A link in the chain has expired.
    Expired {
        token_id: Vec<u8>,
        expires: u64,
        now: u64,
    },
    /// A link in the chain is not yet valid.
    NotYetValid {
        token_id: Vec<u8>,
        not_before: u64,
        now: u64,
    },
    /// A link's own content/action has outlived its `valid-until`, even
    /// though the token's `expires` (authorisation to present it) has not
    /// yet elapsed.
    ContentExpired {
        token_id: Vec<u8>,
        valid_until: u64,
        now: u64,
    },
    /// This link's token-id is revoked by its own issuer.
    Revoked { token_id: Vec<u8> },
    /// A delegation hop widened authority instead of narrowing it:
    /// mismatched bearer/issuer, a changed capability verb, a scope
    /// outside the parent's subtree, or an expiry beyond the parent's.
    NotNarrowed(&'static str),
    /// The chain revisits a token-id: a delegation cycle.
    ChainCycle,
    /// A link's claims fail their own grammar: the capability verb
    /// matches no tier, or the scope is malformed.
    InvalidClaims(String),
    /// The chain exceeds [`MAX_CHAIN_DEPTH`].
    ChainTooDeep,
    /// A link's own `conditions` predicate list evaluated to something
    /// other than a definite `true` for every entry -- either a predicate
    /// genuinely did not hold, or it named a node kind or `delegate`
    /// system this verifier has no support for, which fails closed the
    /// same way (see `domain::predicates`' own module doc comment).
    ConditionsNotSatisfied { token_id: Vec<u8> },
    /// The revocation store could not say whether a link of the chain is revoked, so the token is neither accepted nor called revoked: the verifier refuses to decide. A store that cannot answer must return an error for this and never an empty list, which would read as "not revoked".
    RevocationUnavailable(String),
    /// The presented (leaf) token's own `bearer` does not equal the
    /// `expected_bearer` the caller gave -- the peer presenting this
    /// token to authorise itself is not the device the token actually
    /// names. Never checked against an ancestor: in any valid chain the
    /// parent's bearer is the child's issuer (already enforced
    /// structurally), so this only ever applies to the leaf.
    BearerMismatch,
}

impl core::fmt::Display for TokenRejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TokenRejection::Malformed(m) => write!(f, "malformed token: {m}"),
            TokenRejection::AuthorisationInvalid(why) => {
                write!(f, "authorised-by link invalid: {why}")
            }
            TokenRejection::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported COSE algorithm {alg}")
            }
            TokenRejection::BadSignature => write!(
                f,
                "signature does not verify against the embedded issuer key"
            ),
            TokenRejection::IssuerMismatch => write!(
                f,
                "sha256(issuer-key) does not equal the claimed issuer device-id"
            ),
            TokenRejection::Expired {
                token_id,
                expires,
                now,
            } => write!(
                f,
                "token {} expired at {expires} (now {now})",
                hex_prefix(token_id)
            ),
            TokenRejection::NotYetValid {
                token_id,
                not_before,
                now,
            } => write!(
                f,
                "token {} not valid before {not_before} (now {now})",
                hex_prefix(token_id)
            ),
            TokenRejection::ContentExpired {
                token_id,
                valid_until,
                now,
            } => write!(
                f,
                "token {}'s content expired at {valid_until} (now {now})",
                hex_prefix(token_id)
            ),
            TokenRejection::Revoked { token_id } => write!(
                f,
                "token {} is revoked by its own issuer",
                hex_prefix(token_id)
            ),
            TokenRejection::NotNarrowed(what) => write!(f, "delegation widened authority: {what}"),
            TokenRejection::ChainCycle => write!(f, "delegation chain revisits a token-id (cycle)"),
            TokenRejection::InvalidClaims(what) => {
                write!(f, "claims violate the token grammar: {what}")
            }
            TokenRejection::ChainTooDeep => {
                write!(f, "delegation chain deeper than {MAX_CHAIN_DEPTH}")
            }
            TokenRejection::ConditionsNotSatisfied { token_id } => write!(
                f,
                "token {}'s conditions were not satisfied",
                hex_prefix(token_id)
            ),
            TokenRejection::RevocationUnavailable(why) => {
                write!(f, "the revocation store could not answer: {why}")
            }
            TokenRejection::BearerMismatch => write!(
                f,
                "the presented token's own bearer does not match the expected bearer"
            ),
        }
    }
}

impl std::error::Error for TokenRejection {}

impl TokenRejection {
    /// Returns the wire-level snake-case refusal code matching the TypeScript `TokenVerdictReason` values.
    #[must_use]
    pub fn reason_code(&self) -> &'static str {
        match self {
            TokenRejection::Malformed(_)
            | TokenRejection::UnsupportedAlgorithm(_)
            | TokenRejection::InvalidClaims(_) => "malformed",
            TokenRejection::AuthorisationInvalid(_) => "authorisation_invalid",
            TokenRejection::BadSignature => "bad_signature",
            TokenRejection::IssuerMismatch => "wrong_issuer",
            TokenRejection::Expired { .. } => "expired",
            TokenRejection::NotYetValid { .. } => "not_yet_valid",
            TokenRejection::ContentExpired { .. } => "content_expired",
            TokenRejection::Revoked { .. } => "revoked",
            TokenRejection::NotNarrowed(_) => "delegation_exceeds_parent",
            TokenRejection::ChainCycle => "chain_cycle",
            TokenRejection::ChainTooDeep => "chain_too_deep",
            TokenRejection::ConditionsNotSatisfied { .. } => "conditions_not_satisfied",
            TokenRejection::RevocationUnavailable(_) => "revocation_unavailable",
            TokenRejection::BearerMismatch => "bearer_mismatch",
        }
    }
}

fn hex_prefix(bytes: &[u8]) -> String {
    let mut out = String::new();
    for byte in bytes.iter().take(8) {
        out.push_str(&format!("{byte:02x}"));
    }
    out.push_str("...");
    out
}

impl From<CoreError> for TokenRejection {
    fn from(e: CoreError) -> Self {
        TokenRejection::Malformed(e.to_string())
    }
}

impl From<crate::wire::DecodeError> for TokenRejection {
    fn from(e: crate::wire::DecodeError) -> Self {
        TokenRejection::Malformed(e.to_string())
    }
}

/// The verdict on a presented token.
///
/// `claims` is boxed: a full `TokenClaims` dwarfs every `TokenRejection`
/// variant, and an unboxed copy would tax every verdict move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenVerdict {
    /// The token verifies. `claims` are the *presented* (leaf) token's own
    /// claims; `effective_expires` is the tightest expiry along the whole
    /// chain — the window the delegated authority is actually usable for,
    /// clamped by every ancestor.
    Valid {
        claims: Box<TokenClaims>,
        effective_expires: u64,
        /// The device-id at the root of this token's delegation chain: its
        /// own issuer when it carries no parent, otherwise the root of its
        /// parent's chain. Lets a caller (core/room's own obligation that a
        /// chain must terminate at the path's own owner, or the verifier
        /// itself for a DM) check the chain's root with one comparison
        /// instead of re-walking the parent chain a second time.
        root_issuer: DeviceId,
        /// The root ancestor's own self-certifying issuer-key -- already
        /// decoded during the walk, just threaded up rather than
        /// re-derived. Lets a caller compute an ECDH shared secret against
        /// the chain's root (e.g. room.rekey's own sender, for a named
        /// room whose token chain terminates at the owner) without a
        /// separate, out-of-band way to learn that issuer's public key.
        root_issuer_key: IdentityKey,
    },
    Invalid(TokenRejection),
}

impl TokenVerdict {
    pub fn is_valid(&self) -> bool {
        matches!(self, TokenVerdict::Valid { .. })
    }
}

/// Does one recorded revocation-claims entry actually revoke `target`, per
/// `management.md`'s own additive obligation (wire-mesh#84)? Valid when
/// EITHER the entry's own issuer equals the target token's own issuer (the
/// original, unconditional rule — only a token's own issuer may revoke it),
/// OR the entry carries an `authorization` that independently verifies as
/// an ordinary capability-token — bearing `target`, proving the
/// authorization was actually granted to the party submitting this
/// revocation, not merely referenced from someone else's — whose own
/// `capability` is [`REVOKE_CAPABILITY`] and whose own `scope` narrows
/// `target`'s scope. An authorization that fails any part of this (wrong
/// capability, scope doesn't narrow, fails ordinary verification — expired,
/// revoked, bad signature, wrong bearer) makes the entry no more valid than
/// if `authorization` were absent; it never falls back to weakening the
/// issuer-match rule.
///
/// The recursive call into [`verify_capability_token`] is boxed: an async
/// fn whose own body calls itself produces a self-referential (infinite-
/// size) future type unless the recursive call is boxed at the call site —
/// this is that box, not a stylistic choice.
async fn revocation_entry_grants_revoke(
    entry: &RevocationClaims,
    target: &TokenClaims,
    identity: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
) -> Result<bool, RevocationUnavailable> {
    if entry.issuer == target.issuer {
        return Ok(true);
    }
    let Some(authorization_bytes) = &entry.authorization else {
        return Ok(false);
    };
    let Ok(authorization_token) = CoseSign1::decode_bytes(authorization_bytes) else {
        return Ok(false);
    };
    let verdict = Box::pin(verify_capability_token(
        identity,
        clock,
        revocations,
        &authorization_token,
        None,
    ))
    .await;
    match verdict {
        TokenVerdict::Valid { claims, .. } => Ok(claims.bearer == entry.issuer
            && claims.capability.0 == REVOKE_CAPABILITY
            && target.scope.is_within(&claims.scope)),
        // The authorisation's own chain could not be swept: the entry may or may not apply, so the question is unanswered and the outer verification refuses.
        TokenVerdict::Invalid(TokenRejection::RevocationUnavailable(reason)) => {
            Err(RevocationUnavailable { reason })
        }
        TokenVerdict::Invalid(_) => Ok(false),
    }
}

/// Which claim links the token below to the one above it (wire-mesh#323): a `parent`
/// link narrows authority, an `authorised-by` link permits a mint. One token carries at
/// most one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkKind {
    Parent,
    Authorisation,
}

/// Verifies one link of a chain by itself: everything [`verify_capability_token`] checks of a token, except its relation to the tokens above and below it. For a verifier that follows a chain of its own, which checks [`widening`] between the links and who bears each.
///
/// `authorised-by` links are not for such a chain, because their conditions are about the token below, so a token whose conditions ask for one is refused.
///
/// # Errors
///
/// The [`TokenRejection`] of the first check that fails.
pub async fn verify_link(
    identity: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    token: &CoseSign1,
) -> Result<TokenClaims, TokenRejection> {
    let claims = token
        .decode_claims()
        .map_err(|error| TokenRejection::Malformed(error.to_string()))?;
    check_link(identity, clock, revocations, token, &claims, None).await?;
    Ok(claims)
}

/// The checks of [`verify_link`] on `token`, whose claims are `claims`. `subject` is the token it authorised, when it was reached through an authorised-by link.
async fn check_link(
    identity: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    token: &CoseSign1,
    claims: &TokenClaims,
    subject: Option<&crate::domain::predicates::GrantSubject<'_>>,
) -> Result<(), TokenRejection> {
    let now = clock.now_unix_ms();
    // Every link's claims must satisfy their own grammar: a signed
    // token whose verb matches no capability tier or whose scope is
    // malformed is invalid at verification time, not only where a
    // frame gate happens to check (Frame::validate covers
    // manage-requests; the verifier must not depend on that).
    if let Err(e) = claims.validate_verbs() {
        return Err(TokenRejection::InvalidClaims(e.to_string()));
    }
    if let Err(e) = claims.scope.validate() {
        return Err(TokenRejection::InvalidClaims(e.to_string()));
    }

    let Some(payload) = token.payload.clone() else {
        return Err(TokenRejection::Malformed("token payload is nil".to_owned()));
    };
    // identity.md names exactly these two algorithms; anything else is reported as unsupported rather than as a generic crypto failure.
    if !matches!(
        claims.issuer_key.alg,
        crate::wire::identity::IdentityKey::ALG_ES256
            | crate::wire::identity::IdentityKey::ALG_ED25519
    ) {
        return Err(TokenRejection::UnsupportedAlgorithm(claims.issuer_key.alg));
    }
    let message = sig_structure(&token.protected, &payload);
    match identity
        .verify(&claims.issuer_key, &message, &token.signature)
        .await
    {
        Ok(true) => {}
        Ok(false) => return Err(TokenRejection::BadSignature),
        Err(e) => return Err(TokenRejection::from(e)),
    }

    if identity.derive_device_id(&claims.issuer_key.public_key) != claims.issuer {
        return Err(TokenRejection::IssuerMismatch);
    }

    // management.md's obligation: every ancestor's own token-id is swept against the view, checking each recorded entry via revocation_entry_grants_revoke (issuer-match, or a verified delegated manage:revoke authorization -- wire-mesh#84).
    let entries = match revocations.entries_for(&claims.token_id).await {
        Ok(entries) => entries,
        Err(unavailable) => return Err(TokenRejection::RevocationUnavailable(unavailable.reason)),
    };
    for entry in &entries {
        match revocation_entry_grants_revoke(entry, claims, identity, clock, revocations).await {
            Ok(true) => {
                return Err(TokenRejection::Revoked {
                    token_id: claims.token_id.clone(),
                })
            }
            Ok(false) => {}
            Err(unavailable) => {
                return Err(TokenRejection::RevocationUnavailable(unavailable.reason))
            }
        }
    }

    // key-rotation.md: a key that has retired itself speaks for nothing, whenever the token was signed. Only the key's own entry counts, so no delegated manage:revoke authorisation can retire somebody else's key.
    let own = claims.issuer.as_bytes();
    let entries = match revocations.entries_for(own).await {
        Ok(entries) => entries,
        Err(unavailable) => return Err(TokenRejection::RevocationUnavailable(unavailable.reason)),
    };
    if entries.iter().any(|entry| entry.issuer == claims.issuer) {
        return Err(TokenRejection::Revoked {
            token_id: own.to_vec(),
        });
    }

    if claims.expires <= now {
        return Err(TokenRejection::Expired {
            token_id: claims.token_id.clone(),
            expires: claims.expires,
            now,
        });
    }
    if let Some(not_before) = claims.not_before {
        if not_before > now {
            return Err(TokenRejection::NotYetValid {
                token_id: claims.token_id.clone(),
                not_before,
                now,
            });
        }
    }
    if let Some(valid_until) = claims.valid_until {
        if valid_until <= now {
            return Err(TokenRejection::ContentExpired {
                token_id: claims.token_id.clone(),
                valid_until,
                now,
            });
        }
    }
    // The two link kinds are mutually exclusive, and a manage:grant token is minted only
    // through authorised-by, so an issuer's subject-mode bars can never be sidestepped by
    // minting the next grant-capability through a parent link instead.
    match (claims.parent.is_some(), claims.authorised_by.is_some()) {
        (true, true) => {
            return Err(TokenRejection::Malformed(
                "a token carries both parent and authorised-by".to_owned(),
            ));
        }
        (true, false) if claims.capability.0 == MANAGE_GRANT_CAPABILITY => {
            return Err(TokenRejection::AuthorisationInvalid(
                "a manage:grant token carries a parent link",
            ));
        }
        _ => {}
    }

    if let Some(conditions_bytes) = &claims.conditions {
        let nodes = match crate::domain::predicates::decode_conditions(conditions_bytes) {
            Ok(nodes) => nodes,
            Err(e) => return Err(TokenRejection::Malformed(e.to_string())),
        };
        if !crate::domain::predicates::evaluate_conditions(&nodes, subject) {
            return Err(TokenRejection::ConditionsNotSatisfied {
                token_id: claims.token_id.clone(),
            });
        }
    }
    Ok(())
}

/// How far one link of a chain lets its bearer go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits<'a> {
    /// The verb.
    pub capability: &'a CapabilityVerb,
    /// The scope.
    pub scope: &'a CapabilityScope,
    /// When it ends, in milliseconds since the Unix epoch.
    pub expires: u64,
    /// How many times more it may be passed on; absent is unbounded.
    pub delegations_remaining: Option<u64>,
}

impl<'a> From<&'a TokenClaims> for Limits<'a> {
    fn from(claims: &'a TokenClaims) -> Self {
        Limits {
            capability: &claims.capability,
            scope: &claims.scope,
            expires: claims.expires,
            delegations_remaining: claims.delegations_remaining,
        }
    }
}

/// In what a link goes further than the one it was passed on from, which no link may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Widening {
    /// The verb is another.
    Capability,
    /// The scope is not within the one above.
    Scope,
    /// It ends later.
    Expiry,
    /// It may be passed on as often, or without bound.
    Depth,
}

/// The first way in which `child` goes further than `parent`, which it was passed on from, or `None` when it only narrows it.
#[must_use]
pub fn widening(child: Limits<'_>, parent: Limits<'_>) -> Option<Widening> {
    if child.capability != parent.capability {
        return Some(Widening::Capability);
    }
    if !child.scope.is_within(parent.scope) {
        return Some(Widening::Scope);
    }
    if child.expires > parent.expires {
        return Some(Widening::Expiry);
    }
    let remaining = parent.delegations_remaining?;
    child
        .delegations_remaining
        .is_none_or(|value| value >= remaining)
        .then_some(Widening::Depth)
}

/// Verify a capability token, walking its whole delegation chain.
///
/// For every link from the presented token up to its root:
///
/// 1. the COSE_Sign1 signature verifies against the issuer-key embedded
///    in that link's own claims (self-certifying — no external key
///    lookup),
/// 2. `sha256(issuer-key.public-key)` equals the claimed issuer device-id,
/// 3. the link's own token-id is checked against the revocation view —
///    revoking one ancestor revokes everything delegated beneath it, so
///    the sweep covers every ancestor, not just the leaf; an entry counts
///    when its own issuer matches this link's issuer, OR when it carries a
///    verified delegated `manage:revoke` authorization
///    ([`revocation_entry_grants_revoke`], wire-mesh#84),
/// 4. the link's expiry, not-before, and valid-until windows hold at
///    `clock.now()`,
/// 5. against the link *below* it, per that link's own kind ([`LinkKind`]):
///    a parent link narrows (the parent's bearer is the child's issuer, the
///    verb is unchanged, the child's scope and expiry stay within the
///    parent's, and delegations-remaining consumes a hop), and an
///    authorised-by link upholds the mint's authorisation (the authoriser's
///    bearer is the child's issuer, its verb is manage:grant and matches its
///    grants-capability, the child's scope and expiry stay within the
///    authoriser's, delegations-remaining consumes a hop, and its
///    conditions hold against the child's claims) — narrowing only, never
///    widening, on either link.
pub async fn verify_capability_token(
    identity: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    token: &CoseSign1,
    // When given, the presented (leaf) token must bear this device -- the caller presenting a token to authorise itself, not someone else. Checked once the whole chain has verified, against the leaf claims only: in any valid chain the parent's bearer is already structurally enforced to equal the child's issuer, so consulting this during the recursive walk would wrongly fail every ancestor.
    expected_bearer: Option<DeviceId>,
) -> TokenVerdict {
    let mut current = token.clone();
    let mut child: Option<TokenClaims> = None;
    let mut child_link: Option<LinkKind> = None;
    let mut leaf: Option<TokenClaims> = None;
    let mut effective_expires = u64::MAX;
    let mut seen: Vec<Vec<u8>> = Vec::new();

    for _ in 0..MAX_CHAIN_DEPTH {
        let claims = match current.decode_claims() {
            Ok(claims) => claims,
            Err(e) => return TokenVerdict::Invalid(TokenRejection::Malformed(e.to_string())),
        };
        if seen.contains(&claims.token_id) {
            return TokenVerdict::Invalid(TokenRejection::ChainCycle);
        }
        seen.push(claims.token_id.clone());

        // Subject mode (wire-mesh#323): a token reached through an authorised-by link has
        // its conditions evaluated against the child it authorised, the minted token below
        // it; every other link (and the leaf itself) evaluates against its own claims,
        // where the subject systems are indeterminate and fail closed.
        let subject = match (&child, child_link) {
            (Some(child_claims), Some(LinkKind::Authorisation)) => {
                Some(crate::domain::predicates::GrantSubject {
                    capability: &child_claims.capability.0,
                    bearer: &child_claims.bearer,
                })
            }
            _ => None,
        };
        if let Err(rejection) = check_link(
            identity,
            clock,
            revocations,
            &current,
            &claims,
            subject.as_ref(),
        )
        .await
        {
            return TokenVerdict::Invalid(rejection);
        }

        // The link obligations, checked from the upper token's side of the relationship.
        if let Some(child_claims) = &child {
            match child_link {
                Some(LinkKind::Parent) => {
                    if child_claims.issuer != claims.bearer {
                        return TokenVerdict::Invalid(TokenRejection::NotNarrowed(
                            "the parent's bearer is not the child's issuer",
                        ));
                    }
                    let widened = widening(child_claims.into(), (&claims).into());
                    if let Some(widened) = widened {
                        return TokenVerdict::Invalid(TokenRejection::NotNarrowed(match widened {
                            Widening::Capability => {
                                "the delegated capability verb differs from the parent's"
                            }
                            Widening::Scope => {
                                "the delegated scope is not within the parent's subtree"
                            }
                            Widening::Expiry => "the delegated expiry is later than the parent's",
                            Widening::Depth => {
                                "the child's delegations-remaining is not strictly less"
                            }
                        }));
                    }
                }
                Some(LinkKind::Authorisation) => {
                    let invalid = |why: &'static str| {
                        TokenVerdict::Invalid(TokenRejection::AuthorisationInvalid(why))
                    };
                    if claims.bearer != child_claims.issuer {
                        return invalid("the authoriser's bearer is not the minted token's issuer");
                    }
                    if claims.capability.0 != MANAGE_GRANT_CAPABILITY {
                        return invalid("the authorising capability is not manage:grant");
                    }
                    if let Some(grants) = &claims.grants_capability {
                        if *grants != child_claims.capability {
                            return invalid(
                                "the minted verb differs from the authoriser's grants-capability",
                            );
                        }
                    }
                    if !child_claims.scope.is_within(&claims.scope) {
                        return invalid("the minted scope is not within the authoriser's");
                    }
                    if child_claims.expires > claims.expires {
                        return invalid("the minted expiry is later than the authoriser's");
                    }
                    if let Some(remaining) = claims.delegations_remaining {
                        if child_claims
                            .delegations_remaining
                            .is_none_or(|child_value| child_value >= remaining)
                        {
                            return invalid(
                                "the minted delegations-remaining is not strictly less",
                            );
                        }
                    }
                }
                None => {}
            }
        }

        effective_expires = effective_expires.min(claims.expires);
        if leaf.is_none() {
            leaf = Some(claims.clone());
        }

        match (claims.parent.clone(), claims.authorised_by.clone()) {
            (Some(parent), _) => {
                child_link = Some(LinkKind::Parent);
                child = Some(claims);
                match CoseSign1::decode_bytes(&parent) {
                    Ok(next) => current = next,
                    Err(e) => {
                        return TokenVerdict::Invalid(TokenRejection::Malformed(e.to_string()))
                    }
                }
            }
            (None, Some(authoriser)) => {
                child_link = Some(LinkKind::Authorisation);
                child = Some(claims);
                match CoseSign1::decode_bytes(&authoriser) {
                    Ok(next) => current = next,
                    Err(e) => {
                        return TokenVerdict::Invalid(TokenRejection::Malformed(e.to_string()))
                    }
                }
            }
            (None, None) => {
                let root_issuer = claims.issuer;
                let root_issuer_key = claims.issuer_key.clone();
                return match leaf {
                    Some(claims) => {
                        if let Some(expected) = expected_bearer {
                            if claims.bearer != expected {
                                return TokenVerdict::Invalid(TokenRejection::BearerMismatch);
                            }
                        }
                        TokenVerdict::Valid {
                            claims: Box::new(claims),
                            effective_expires,
                            root_issuer,
                            root_issuer_key,
                        }
                    }
                    None => {
                        TokenVerdict::Invalid(TokenRejection::Malformed("empty chain".to_owned()))
                    }
                };
            }
        }
    }
    TokenVerdict::Invalid(TokenRejection::ChainTooDeep)
}

/// Mint a capability token's claims for signing: assembles nothing but
/// the canonical Sig_structure over an existing `protected`/`payload`
/// pair, so a signer (the `Identity` port) and this verifier share the
/// exact same construction.
pub fn signing_message(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    sig_structure(protected, payload)
}

/// Convenience: does the verified verdict authorise `verb` over `scope`?
/// A scope is authorised when the verb matches and the requested scope
/// lies within the token's own (a token scoped to `/work` authorises
/// `/work/subdir`, not `/other`).
pub fn verdict_authorises(
    verdict: &TokenVerdict,
    verb: &str,
    scope: &crate::wire::tokens::CapabilityScope,
) -> bool {
    match verdict {
        TokenVerdict::Valid { claims, .. } => {
            claims.capability.0 == verb && scope.is_within(&claims.scope)
        }
        TokenVerdict::Invalid(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::node_identity::NodeIdentity;
    use crate::domain::revocation::RevocationView;
    use crate::domain::room_path::device_id_to_hex;
    use crate::wire::management::{RevocationClaims, RevocationEntry};
    use crate::wire::tokens::{CapabilityScope, CapabilityVerb};
    use crate::wire::value::CanonicalMap;

    const NOW: u64 = 1_000_000;

    struct FixedClock(u64);

    impl Clock for FixedClock {
        fn now_unix_ms(&self) -> u64 {
            self.0
        }
    }

    fn claims_for(issuer: &NodeIdentity, bearer: DeviceId) -> TokenClaims {
        TokenClaims {
            token_id: vec![0x01; 16],
            issuer: *issuer.device_id(),
            issuer_key: issuer.identity_key().clone(),
            bearer,
            capability: CapabilityVerb("pin:write".to_owned()),
            scope: CapabilityScope {
                kind: "folder".to_owned(),
                path: Some("/work".to_owned()),
            },
            expires: NOW + 60_000,
            not_before: None,
            valid_until: None,
            conditions: None,
            parent: None,
            delegations_remaining: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
            extra: CanonicalMap::new(),
        }
    }

    /// A root-level authorization token, held by `bearer`, for `capability` over `scope` -- used to build both a genuine `manage:revoke` delegation and the negative-case variants (wrong capability, non-narrowing scope) the authorization-branch tests below exercise.
    fn authorization_claims_for(
        issuer: &NodeIdentity,
        bearer: DeviceId,
        capability: &str,
        scope: CapabilityScope,
        expires: u64,
    ) -> TokenClaims {
        TokenClaims {
            token_id: vec![0x02; 16],
            issuer: *issuer.device_id(),
            issuer_key: issuer.identity_key().clone(),
            bearer,
            capability: CapabilityVerb(capability.to_owned()),
            scope,
            expires,
            not_before: None,
            valid_until: None,
            conditions: None,
            parent: None,
            delegations_remaining: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
            extra: CanonicalMap::new(),
        }
    }

    async fn mint(issuer: &NodeIdentity, claims: &TokenClaims) -> CoseSign1 {
        issuer
            .mint_cose_sign1(&claims.encode_to_vec())
            .await
            .expect("mint")
    }

    async fn mint_revocation(by: &NodeIdentity, token_id: Vec<u8>) -> RevocationEntry {
        mint_revocation_with_authorization(by, token_id, None).await
    }

    async fn mint_revocation_with_authorization(
        by: &NodeIdentity,
        token_id: Vec<u8>,
        authorization: Option<Vec<u8>>,
    ) -> RevocationEntry {
        let claims = RevocationClaims {
            token_id,
            issuer: *by.device_id(),
            issuer_key: by.identity_key().clone(),
            revoked_at: NOW,
            authorization,
        };
        RevocationEntry(
            by.mint_cose_sign1(&claims.encode_to_vec())
                .await
                .expect("mint revocation"),
        )
    }

    async fn verify(
        identity: &dyn Identity,
        revocations: &RevocationView,
        token: &CoseSign1,
    ) -> TokenVerdict {
        verify_capability_token(identity, &FixedClock(NOW), revocations, token, None).await
    }

    /// A two-link chain: `parent_identity` grants the whole `/work` scope
    /// to `delegate`, who re-grants only `/work/subdir` to a third bearer,
    /// with `mutate_child` applied before the child is signed (so a test
    /// can mint a widened or otherwise rule-breaking delegation).
    async fn mint_delegated(
        parent_identity: &NodeIdentity,
        mutate_child: impl FnOnce(&mut TokenClaims),
    ) -> (NodeIdentity, CoseSign1, TokenClaims) {
        let delegate = NodeIdentity::generate_ed25519();
        let mut parent_claims = claims_for(parent_identity, *delegate.device_id());
        parent_claims.token_id = vec![0x01; 16];
        let parent_token = mint(parent_identity, &parent_claims).await;

        let mut child_claims = claims_for(&delegate, DeviceId([0xDD; 32]));
        child_claims.token_id = vec![0x02; 16];
        child_claims.scope = CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("/work/subdir".to_owned()),
        };
        child_claims.expires = NOW + 30_000;
        child_claims.parent = Some(parent_token.encode_to_vec());
        mutate_child(&mut child_claims);
        let child_token = mint(&delegate, &child_claims).await;
        (delegate, child_token, child_claims)
    }

    #[tokio::test]
    async fn root_token_verifies_for_both_algorithms() {
        for issuer in [
            NodeIdentity::generate_ed25519(),
            NodeIdentity::generate_es256(),
        ] {
            let claims = claims_for(&issuer, DeviceId([0xAA; 32]));
            let token = mint(&issuer, &claims).await;
            let verdict = verify(&issuer, &RevocationView::new(), &token).await;
            match &verdict {
                TokenVerdict::Valid {
                    claims: verified,
                    effective_expires,
                    ..
                } => {
                    assert_eq!(verified.token_id, claims.token_id);
                    assert_eq!(*effective_expires, claims.expires);
                }
                other => panic!("expected Valid, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn tampered_payload_fails_the_signature() {
        let issuer = NodeIdentity::generate_ed25519();
        let signed = mint(&issuer, &claims_for(&issuer, DeviceId([0xAA; 32]))).await;
        // Keep the signature, swap the payload: what a tampering relay
        // would produce.
        let mut tampered = signed.clone();
        tampered.payload = Some(claims_for(&issuer, DeviceId([0xBB; 32])).encode_to_vec());
        let verdict = verify(&issuer, &RevocationView::new(), &tampered).await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::BadSignature)
        ));
    }

    #[tokio::test]
    async fn claims_issuer_must_be_hash_of_embedded_key() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut claims = claims_for(&issuer, DeviceId([0xAA; 32]));
        claims.issuer = DeviceId([0xCC; 32]);
        let token = mint(&issuer, &claims).await;
        let verdict = verify(&issuer, &RevocationView::new(), &token).await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::IssuerMismatch)
        ));
    }

    #[tokio::test]
    async fn expiry_and_not_before_windows() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut expired = claims_for(&issuer, DeviceId([0xAA; 32]));
        expired.expires = NOW;
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &expired).await,
        )
        .await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::Expired { .. })
        ));

        let mut future = claims_for(&issuer, DeviceId([0xAA; 32]));
        future.not_before = Some(NOW + 1);
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &future).await,
        )
        .await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::NotYetValid { .. })
        ));
    }

    #[tokio::test]
    async fn valid_until_window() {
        let issuer = NodeIdentity::generate_ed25519();

        // The token itself hasn't expired, but its content has -- rejected with a distinct reason from an ordinary expired token.
        let mut content_expired = claims_for(&issuer, DeviceId([0xAA; 32]));
        content_expired.valid_until = Some(NOW - 1);
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &content_expired).await,
        )
        .await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::ContentExpired { .. })
        ));

        // Still in the future: accepted.
        let mut still_valid = claims_for(&issuer, DeviceId([0xAA; 32]));
        still_valid.valid_until = Some(NOW + 1);
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &still_valid).await,
        )
        .await;
        assert!(verdict.is_valid());

        // Absent means unbounded -- claims_for's own default already omits it, and expiry_and_not_before_windows' own "accepts" path above already covers that a claim with no valid-until at all verifies; this asserts it explicitly against the same fixture used here.
        let unbounded = claims_for(&issuer, DeviceId([0xAA; 32]));
        assert_eq!(unbounded.valid_until, None);
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &unbounded).await,
        )
        .await;
        assert!(verdict.is_valid());
    }

    /// Encodes `[value1: bool, value2: bool]` as `{kind:"compare", op:"eq",
    /// left:{kind:"booleanLiteral", value: value1}, right:{kind:"booleanLiteral", value:
    /// value2}}` wrapped in a one-element conditions array -- the exact shape
    /// `delegateIsTrue` in `token-predicates.ts` builds, minus the `delegate` operand (a
    /// `delegate` with no registered system always resolves indeterminate on both languages,
    /// so it adds nothing to these particular assertions).
    /// Map keys are written in RFC 8949 4.2.1 core deterministic order (shortest encoded key
    /// first, then bytewise), which `CborValue::decode_strict` enforces on every map at every
    /// depth: for `{kind, op, left, right}` that is `op` (shortest), then `kind`/`left` (tied
    /// length, `kind` sorts first bytewise), then `right` (longest).
    fn boolean_eq_condition_bytes(value1: bool, value2: bool) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut e = minicbor::Encoder::new(&mut buf);
            e.array(1).unwrap();
            e.map(4).unwrap();
            e.str("op").unwrap().str("eq").unwrap();
            e.str("kind").unwrap().str("compare").unwrap();
            e.str("left").unwrap();
            e.map(2).unwrap();
            e.str("kind").unwrap().str("booleanLiteral").unwrap();
            e.str("value").unwrap().bool(value1).unwrap();
            e.str("right").unwrap();
            e.map(2).unwrap();
            e.str("kind").unwrap().str("booleanLiteral").unwrap();
            e.str("value").unwrap().bool(value2).unwrap();
        }
        buf
    }

    #[tokio::test]
    async fn empty_conditions_array_verifies_exactly_as_absent() {
        // `token-predicates.ts`'s own `evaluateConditions`: an empty list (or absent field) is
        // trivially satisfied, no extra restriction at all.
        let issuer = NodeIdentity::generate_ed25519();
        let mut with_empty_conditions = claims_for(&issuer, DeviceId([0xAA; 32]));
        with_empty_conditions.conditions = Some(vec![0x80]); // bstr content: an empty CBOR array
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &with_empty_conditions).await,
        )
        .await;
        assert!(verdict.is_valid());

        let without_conditions = claims_for(&issuer, DeviceId([0xAA; 32]));
        assert_eq!(without_conditions.conditions, None);
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &without_conditions).await,
        )
        .await;
        assert!(verdict.is_valid());
    }

    #[tokio::test]
    async fn conditions_that_hold_verify_successfully() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut claims = claims_for(&issuer, DeviceId([0xAA; 32]));
        claims.conditions = Some(boolean_eq_condition_bytes(true, true));
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &claims).await,
        )
        .await;
        assert!(verdict.is_valid());
    }

    /// The same condition as [`boolean_eq_condition_bytes`] with a key beyond its fields on every node: trilean's node schemas strip such a key, so the TypeScript verifier reads it as the node without it, and so must this one. Keys are in core deterministic order (shortest first, then bytewise).
    fn boolean_eq_condition_bytes_with_extra_keys(value1: bool, value2: bool) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut e = minicbor::Encoder::new(&mut buf);
            e.array(1).unwrap();
            e.map(5).unwrap();
            e.str("op").unwrap().str("eq").unwrap();
            e.str("kind").unwrap().str("compare").unwrap();
            e.str("left").unwrap();
            e.map(3).unwrap();
            e.str("kind").unwrap().str("booleanLiteral").unwrap();
            e.str("value").unwrap().bool(value1).unwrap();
            e.str("extension-hint").unwrap().u8(1).unwrap();
            e.str("right").unwrap();
            e.map(3).unwrap();
            e.str("kind").unwrap().str("booleanLiteral").unwrap();
            e.str("value").unwrap().bool(value2).unwrap();
            e.str("extension-hint").unwrap().u8(1).unwrap();
            e.str("extension-hint").unwrap().u8(1).unwrap();
        }
        buf
    }

    #[tokio::test]
    async fn a_node_with_a_key_beyond_its_fields_is_read_as_the_node_without_it() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut holds = claims_for(&issuer, DeviceId([0xAA; 32]));
        holds.conditions = Some(boolean_eq_condition_bytes_with_extra_keys(true, true));
        assert!(verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &holds).await
        )
        .await
        .is_valid());
        let mut fails = claims_for(&issuer, DeviceId([0xAA; 32]));
        fails.conditions = Some(boolean_eq_condition_bytes_with_extra_keys(true, false));
        assert!(matches!(
            verify(
                &issuer,
                &RevocationView::new(),
                &mint(&issuer, &fails).await
            )
            .await,
            TokenVerdict::Invalid(TokenRejection::ConditionsNotSatisfied { .. })
        ));
    }

    #[tokio::test]
    async fn a_condition_that_does_not_hold_is_refused() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut claims = claims_for(&issuer, DeviceId([0xAA; 32]));
        claims.conditions = Some(boolean_eq_condition_bytes(true, false));
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &claims).await,
        )
        .await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::ConditionsNotSatisfied { .. })
        ));
    }

    #[tokio::test]
    async fn an_unrecognised_predicate_kind_fails_closed_not_silently_ignored() {
        // A legal trilean PredicateNode kind (`and`, here) this verifier has no support for
        // must refuse the token, not evaluate as if the condition were absent -- the same
        // fail-closed treatment an unrecognised discriminator already gets elsewhere in this
        // spec, and the exact mistake `valid-until` itself once made while still falling into
        // `extra`, unenforced.
        let mut buf = Vec::new();
        {
            let mut e = minicbor::Encoder::new(&mut buf);
            e.array(1).unwrap();
            e.map(1).unwrap();
            e.str("kind").unwrap().str("and").unwrap();
        }
        let issuer = NodeIdentity::generate_ed25519();
        let mut claims = claims_for(&issuer, DeviceId([0xAA; 32]));
        claims.conditions = Some(buf);
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &claims).await,
        )
        .await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::ConditionsNotSatisfied { .. })
        ));
    }

    #[tokio::test]
    async fn a_delegate_condition_with_no_registered_system_fails_closed() {
        // Mirrors `token-predicates.ts`'s own current `extraHandlers: {}` default: no system is
        // registered on either language's side yet, so a `delegate` condition always resolves
        // indeterminate -- fail-closed, not treated as satisfied.
        let mut buf = Vec::new();
        {
            let mut e = minicbor::Encoder::new(&mut buf);
            e.array(1).unwrap();
            e.map(4).unwrap();
            e.str("op").unwrap().str("eq").unwrap();
            e.str("kind").unwrap().str("compare").unwrap();
            e.str("left").unwrap();
            e.map(3).unwrap();
            e.str("kind").unwrap().str("delegate").unwrap();
            e.str("system").unwrap().str("some-future-system").unwrap();
            e.str("payload").unwrap().null().unwrap();
            e.str("right").unwrap();
            e.map(2).unwrap();
            e.str("kind").unwrap().str("booleanLiteral").unwrap();
            e.str("value").unwrap().bool(true).unwrap();
        }
        let issuer = NodeIdentity::generate_ed25519();
        let mut claims = claims_for(&issuer, DeviceId([0xAA; 32]));
        claims.conditions = Some(buf);
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &claims).await,
        )
        .await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::ConditionsNotSatisfied { .. })
        ));
    }

    #[tokio::test]
    async fn malformed_conditions_bytes_are_rejected_as_malformed() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut claims = claims_for(&issuer, DeviceId([0xAA; 32]));
        claims.conditions = Some(vec![0xa1]); // a map head with no following key/value: not a conditions array at all
        let verdict = verify(
            &issuer,
            &RevocationView::new(),
            &mint(&issuer, &claims).await,
        )
        .await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn malformed_verb_or_scope_in_signed_claims_is_rejected_at_verification() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut view = RevocationView::new();
        let _ = &mut view;

        // Grammatically malformed verb: signed by a real issuer, so the
        // signature and self-certification checks pass — the grammar check
        // is what rejects it.
        let mut claims = claims_for(&issuer, DeviceId([0xBB; 32]));
        claims.capability = CapabilityVerb("NOT-A-VERB".to_owned());
        let token = mint(&issuer, &claims).await;
        assert!(matches!(
            verify(&issuer, &RevocationView::new(), &token).await,
            TokenVerdict::Invalid(TokenRejection::InvalidClaims(_))
        ));

        // Empty-kind scope: same story, different field.
        let mut claims = claims_for(&issuer, DeviceId([0xBB; 32]));
        claims.scope = CapabilityScope {
            kind: String::new(),
            path: None,
        };
        let token = mint(&issuer, &claims).await;
        assert!(matches!(
            verify(&issuer, &RevocationView::new(), &token).await,
            TokenVerdict::Invalid(TokenRejection::InvalidClaims(_))
        ));
    }

    #[tokio::test]
    async fn unsupported_algorithm_is_reported_distinctly() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut claims = claims_for(&issuer, DeviceId([0xAA; 32]));
        claims.issuer_key.alg = -47;
        let token = mint(&issuer, &claims).await;
        let verdict = verify(&issuer, &RevocationView::new(), &token).await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::UnsupportedAlgorithm(-47))
        ));
    }

    #[tokio::test]
    async fn root_token_reports_its_own_issuer_as_the_chain_root() {
        let issuer = NodeIdentity::generate_ed25519();
        let claims = claims_for(&issuer, DeviceId([0xAA; 32]));
        let token = mint(&issuer, &claims).await;
        let verdict = verify(&issuer, &RevocationView::new(), &token).await;
        match verdict {
            TokenVerdict::Valid {
                root_issuer,
                root_issuer_key,
                ..
            } => {
                assert_eq!(root_issuer, *issuer.device_id());
                assert_eq!(&root_issuer_key, issuer.identity_key());
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_delegated_token_reports_the_root_ancestors_issuer_not_its_own() {
        let root = NodeIdentity::generate_ed25519();
        let (_, child_token, _) = mint_delegated(&root, |_| {}).await;
        let verdict = verify(&root, &RevocationView::new(), &child_token).await;
        match verdict {
            TokenVerdict::Valid {
                root_issuer,
                root_issuer_key,
                ..
            } => {
                assert_eq!(root_issuer, *root.device_id());
                assert_eq!(&root_issuer_key, root.identity_key());
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_token_matching_the_expected_bearer_still_verifies() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let claims = claims_for(&issuer, bearer);
        let token = mint(&issuer, &claims).await;
        let verdict = verify_capability_token(
            &issuer,
            &FixedClock(NOW),
            &RevocationView::new(),
            &token,
            Some(bearer),
        )
        .await;
        assert!(matches!(verdict, TokenVerdict::Valid { .. }));
    }

    #[tokio::test]
    async fn a_token_presented_by_someone_other_than_its_own_bearer_is_rejected() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let claims = claims_for(&issuer, bearer);
        let token = mint(&issuer, &claims).await;
        let verdict = verify_capability_token(
            &issuer,
            &FixedClock(NOW),
            &RevocationView::new(),
            &token,
            Some(DeviceId([0xBB; 32])),
        )
        .await;
        assert!(matches!(
            verdict,
            TokenVerdict::Invalid(TokenRejection::BearerMismatch)
        ));
    }

    #[tokio::test]
    async fn delegation_narrowing_happy_path_clamps_effective_expiry() {
        let parent = NodeIdentity::generate_ed25519();
        let (_, child_token, child_claims) = mint_delegated(&parent, |_| {}).await;
        let verdict = verify(&parent, &RevocationView::new(), &child_token).await;
        match &verdict {
            TokenVerdict::Valid {
                claims,
                effective_expires,
                ..
            } => {
                assert_eq!(claims.token_id, child_claims.token_id);
                assert_eq!(
                    *effective_expires,
                    NOW + 30_000,
                    "effective expiry is the chain minimum"
                );
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_delegator_may_name_itself_as_the_bearer_of_its_own_delegation() {
        // Today's unconstrained behaviour: nothing stops a delegator minting
        // a child that names itself. Whether a grant-capability whose
        // conditions bind the grants it authorises should constrain this is
        // the open design in wire-mesh#323.
        let parent = NodeIdentity::generate_ed25519();
        let (_, self_delegated, claims) = mint_delegated(&parent, |child| {
            child.bearer = child.issuer;
        })
        .await;
        assert_eq!(claims.bearer, claims.issuer);
        assert!(matches!(
            verify(&parent, &RevocationView::new(), &self_delegated).await,
            TokenVerdict::Valid { .. }
        ));
    }

    #[tokio::test]
    async fn delegation_cannot_widen_scope() {
        let parent = NodeIdentity::generate_ed25519();
        let (_, token, _) = mint_delegated(&parent, |child| {
            child.scope = CapabilityScope {
                kind: "folder".to_owned(),
                path: Some("/other".to_owned()),
            };
        })
        .await;
        assert!(matches!(
            verify(&parent, &RevocationView::new(), &token).await,
            TokenVerdict::Invalid(TokenRejection::NotNarrowed(_))
        ));
    }

    #[tokio::test]
    async fn delegation_cannot_change_capability_verb() {
        let parent = NodeIdentity::generate_ed25519();
        let (_, token, _) = mint_delegated(&parent, |child| {
            child.capability = CapabilityVerb("pin:read".to_owned());
        })
        .await;
        assert!(matches!(
            verify(&parent, &RevocationView::new(), &token).await,
            TokenVerdict::Invalid(TokenRejection::NotNarrowed(_))
        ));
    }

    #[tokio::test]
    async fn delegation_cannot_outlive_its_parent() {
        let parent = NodeIdentity::generate_ed25519();
        let (_, token, _) = mint_delegated(&parent, |child| {
            child.expires = NOW + 90_000;
        })
        .await;
        assert!(matches!(
            verify(&parent, &RevocationView::new(), &token).await,
            TokenVerdict::Invalid(TokenRejection::NotNarrowed(_))
        ));
    }

    #[tokio::test]
    async fn parent_bearer_must_be_the_child_issuer() {
        // A token from an unrelated issuer nested as the child's parent:
        // its bearer is not the child's issuer, so the hop widened.
        let unrelated = NodeIdentity::generate_ed25519();
        let bystander_root = mint(&unrelated, &claims_for(&unrelated, DeviceId([0xEE; 32]))).await;

        let parent = NodeIdentity::generate_ed25519();
        let (_, token, _) = mint_delegated(&parent, |child| {
            child.parent = Some(bystander_root.encode_to_vec());
        })
        .await;
        assert!(matches!(
            verify(&parent, &RevocationView::new(), &token).await,
            TokenVerdict::Invalid(TokenRejection::NotNarrowed(_))
        ));
    }

    #[tokio::test]
    async fn delegation_cycle_is_detected() {
        let issuer = NodeIdentity::generate_ed25519();
        // A0: a root. B: delegates under A0. A1: same token-id as A0 but parented at B — presenting A1 revisits token-id 1 on the walk. Every link bears the issuer's own device-id so narrowing holds and the walk actually reaches the cycle.
        let a0 = claims_for(&issuer, *issuer.device_id());
        let a0_token = mint(&issuer, &a0).await;
        let mut b = a0.clone();
        b.token_id = vec![0x02; 16];
        b.parent = Some(a0_token.encode_to_vec());
        let b_token = mint(&issuer, &b).await;
        let mut a1 = a0.clone();
        a1.parent = Some(b_token.encode_to_vec());
        let a1_token = mint(&issuer, &a1).await;
        assert!(matches!(
            verify(&issuer, &RevocationView::new(), &a1_token).await,
            TokenVerdict::Invalid(TokenRejection::ChainCycle)
        ));
    }

    #[tokio::test]
    async fn chain_deeper_than_the_bound_is_rejected() {
        let issuer = NodeIdentity::generate_ed25519();
        let mut root = claims_for(&issuer, *issuer.device_id());
        root.token_id = vec![0xFF; 16];
        let mut current = mint(&issuer, &root).await;
        for depth in 0u64..(MAX_CHAIN_DEPTH as u64 + 2) {
            let mut claims = claims_for(&issuer, *issuer.device_id());
            claims.token_id = vec![depth as u8; 16];
            claims.expires = NOW + 60_000 - depth; // keep clamping monotone
            claims.parent = Some(current.encode_to_vec());
            current = mint(&issuer, &claims).await;
        }
        assert!(matches!(
            verify(&issuer, &RevocationView::new(), &current).await,
            TokenVerdict::Invalid(TokenRejection::ChainTooDeep)
        ));
    }

    #[tokio::test]
    async fn revoking_the_leaf_revokes_the_token() {
        let parent = NodeIdentity::generate_ed25519();
        let (delegate, token, claims) = mint_delegated(&parent, |_| {}).await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation(&delegate, claims.token_id.clone()).await,
            &delegate,
        )
        .await
        .expect("entry verifies");
        assert!(matches!(
            verify(&parent, &view, &token).await,
            TokenVerdict::Invalid(TokenRejection::Revoked { .. })
        ));
    }

    #[tokio::test]
    async fn revoking_the_ancestor_revokes_the_whole_chain() {
        // management.md's obligation: every ancestor's token-id is swept,
        // so revoking the root kills the delegated child even though the
        // child's own token-id was never revoked.
        let parent = NodeIdentity::generate_ed25519();
        let (_delegate, token, _) = mint_delegated(&parent, |_| {}).await;
        let mut view = RevocationView::new();
        view.verify_and_insert(&mint_revocation(&parent, vec![0x01; 16]).await, &parent)
            .await
            .expect("entry verifies");
        let verdict = verify(&parent, &view, &token).await;
        match verdict {
            TokenVerdict::Invalid(TokenRejection::Revoked { token_id }) => {
                assert_eq!(token_id, vec![0x01; 16], "the revoked ancestor is reported");
            }
            other => panic!("expected Revoked on the ancestor, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn only_the_tokens_own_issuer_may_revoke_it() {
        // A validly-signed revocation from an unrelated issuer is admitted
        // to the view (it is a well-formed entry) but never matches the
        // token's own (token-id, issuer) pair, so the token stays valid.
        let parent = NodeIdentity::generate_ed25519();
        let (_delegate, token, claims) = mint_delegated(&parent, |_| {}).await;
        let stranger = NodeIdentity::generate_ed25519();
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation(&stranger, claims.token_id.clone()).await,
            &stranger,
        )
        .await
        .expect("the entry itself is well-formed");
        assert!(verify(&parent, &view, &token).await.is_valid());
    }

    #[tokio::test]
    async fn revoke_authorization_held_outside_the_issuing_chain_revokes_the_token() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let security_team_member = NodeIdentity::generate_ed25519();
        let target_claims = claims_for(&issuer, bearer);
        let target = mint(&issuer, &target_claims).await;
        let authorization_claims = authorization_claims_for(
            &issuer,
            *security_team_member.device_id(),
            REVOKE_CAPABILITY,
            target_claims.scope.clone(),
            NOW + 60_000,
        );
        let authorization = mint(&issuer, &authorization_claims).await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation_with_authorization(
                &security_team_member,
                target_claims.token_id.clone(),
                Some(authorization.encode_to_vec()),
            )
            .await,
            &security_team_member,
        )
        .await
        .expect("entry verifies");
        assert!(matches!(
            verify(&issuer, &view, &target).await,
            TokenVerdict::Invalid(TokenRejection::Revoked { .. })
        ));
    }

    #[tokio::test]
    async fn revoke_authorization_scoped_broader_than_the_target_still_covers_it() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let security_team_member = NodeIdentity::generate_ed25519();
        let target_claims = claims_for(&issuer, bearer);
        let target = mint(&issuer, &target_claims).await;
        // Whole-kind root: no path at all, wider than the target's own /work.
        let authorization_claims = authorization_claims_for(
            &issuer,
            *security_team_member.device_id(),
            REVOKE_CAPABILITY,
            CapabilityScope {
                kind: "folder".to_owned(),
                path: None,
            },
            NOW + 60_000,
        );
        let authorization = mint(&issuer, &authorization_claims).await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation_with_authorization(
                &security_team_member,
                target_claims.token_id.clone(),
                Some(authorization.encode_to_vec()),
            )
            .await,
            &security_team_member,
        )
        .await
        .expect("entry verifies");
        assert!(matches!(
            verify(&issuer, &view, &target).await,
            TokenVerdict::Invalid(TokenRejection::Revoked { .. })
        ));
    }

    #[tokio::test]
    async fn authorization_with_the_wrong_capability_does_not_revoke() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let security_team_member = NodeIdentity::generate_ed25519();
        let target_claims = claims_for(&issuer, bearer);
        let target = mint(&issuer, &target_claims).await;
        let wrong_capability_authorization = mint(
            &issuer,
            &authorization_claims_for(
                &issuer,
                *security_team_member.device_id(),
                "exec:pty",
                target_claims.scope.clone(),
                NOW + 60_000,
            ),
        )
        .await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation_with_authorization(
                &security_team_member,
                target_claims.token_id.clone(),
                Some(wrong_capability_authorization.encode_to_vec()),
            )
            .await,
            &security_team_member,
        )
        .await
        .expect("entry verifies");
        assert!(verify(&issuer, &view, &target).await.is_valid());
    }

    #[tokio::test]
    async fn authorization_whose_scope_does_not_narrow_the_target_does_not_revoke() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let security_team_member = NodeIdentity::generate_ed25519();
        let target_claims = claims_for(&issuer, bearer);
        let target = mint(&issuer, &target_claims).await;
        let unrelated_scope_authorization = mint(
            &issuer,
            &authorization_claims_for(
                &issuer,
                *security_team_member.device_id(),
                REVOKE_CAPABILITY,
                CapabilityScope {
                    kind: "folder".to_owned(),
                    path: Some("/other".to_owned()),
                },
                NOW + 60_000,
            ),
        )
        .await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation_with_authorization(
                &security_team_member,
                target_claims.token_id.clone(),
                Some(unrelated_scope_authorization.encode_to_vec()),
            )
            .await,
            &security_team_member,
        )
        .await
        .expect("entry verifies");
        assert!(verify(&issuer, &view, &target).await.is_valid());
    }

    #[tokio::test]
    async fn authorization_held_by_someone_else_does_not_revoke() {
        // The authorization is genuinely valid, but held by security_team_member -- someone_else_entirely is submitting the revocation and citing it anyway.
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let security_team_member = NodeIdentity::generate_ed25519();
        let someone_else_entirely = NodeIdentity::generate_ed25519();
        let target_claims = claims_for(&issuer, bearer);
        let target = mint(&issuer, &target_claims).await;
        let authorization_held_by_someone_else = mint(
            &issuer,
            &authorization_claims_for(
                &issuer,
                *security_team_member.device_id(),
                REVOKE_CAPABILITY,
                target_claims.scope.clone(),
                NOW + 60_000,
            ),
        )
        .await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation_with_authorization(
                &someone_else_entirely,
                target_claims.token_id.clone(),
                Some(authorization_held_by_someone_else.encode_to_vec()),
            )
            .await,
            &someone_else_entirely,
        )
        .await
        .expect("entry verifies");
        assert!(verify(&issuer, &view, &target).await.is_valid());
    }

    #[tokio::test]
    async fn an_expired_authorization_does_not_revoke() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let security_team_member = NodeIdentity::generate_ed25519();
        let target_claims = claims_for(&issuer, bearer);
        let target = mint(&issuer, &target_claims).await;
        let expired_authorization = mint(
            &issuer,
            &authorization_claims_for(
                &issuer,
                *security_team_member.device_id(),
                REVOKE_CAPABILITY,
                target_claims.scope.clone(),
                NOW - 1,
            ),
        )
        .await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation_with_authorization(
                &security_team_member,
                target_claims.token_id.clone(),
                Some(expired_authorization.encode_to_vec()),
            )
            .await,
            &security_team_member,
        )
        .await
        .expect("entry verifies");
        assert!(verify(&issuer, &view, &target).await.is_valid());
    }

    #[tokio::test]
    async fn an_authorization_that_is_itself_revoked_does_not_revoke() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let security_team_member = NodeIdentity::generate_ed25519();
        let target_claims = claims_for(&issuer, bearer);
        let target = mint(&issuer, &target_claims).await;
        let authorization_claims = authorization_claims_for(
            &issuer,
            *security_team_member.device_id(),
            REVOKE_CAPABILITY,
            target_claims.scope.clone(),
            NOW + 60_000,
        );
        let authorization = mint(&issuer, &authorization_claims).await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation_with_authorization(
                &security_team_member,
                target_claims.token_id.clone(),
                Some(authorization.encode_to_vec()),
            )
            .await,
            &security_team_member,
        )
        .await
        .expect("entry verifies");
        // The authorization token's own token-id is separately revoked by its own issuer.
        view.verify_and_insert(
            &mint_revocation(&issuer, authorization_claims.token_id.clone()).await,
            &issuer,
        )
        .await
        .expect("entry verifies");
        assert!(verify(&issuer, &view, &target).await.is_valid());
    }

    #[tokio::test]
    async fn malformed_authorization_bytes_do_not_revoke() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let security_team_member = NodeIdentity::generate_ed25519();
        let target_claims = claims_for(&issuer, bearer);
        let target = mint(&issuer, &target_claims).await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation_with_authorization(
                &security_team_member,
                target_claims.token_id.clone(),
                Some(vec![0xff]),
            )
            .await,
            &security_team_member,
        )
        .await
        .expect("entry verifies");
        assert!(verify(&issuer, &view, &target).await.is_valid());
    }

    #[tokio::test]
    async fn the_direct_issuer_match_path_is_unaffected_by_an_unrelated_failing_authorization() {
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = DeviceId([0xAA; 32]);
        let security_team_member = NodeIdentity::generate_ed25519();
        let target_claims = claims_for(&issuer, bearer);
        let target = mint(&issuer, &target_claims).await;
        let wrong_capability_authorization = mint(
            &issuer,
            &authorization_claims_for(
                &issuer,
                *security_team_member.device_id(),
                "exec:pty",
                target_claims.scope.clone(),
                NOW + 60_000,
            ),
        )
        .await;
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation_with_authorization(
                &security_team_member,
                target_claims.token_id.clone(),
                Some(wrong_capability_authorization.encode_to_vec()),
            )
            .await,
            &security_team_member,
        )
        .await
        .expect("entry verifies");
        view.verify_and_insert(
            &mint_revocation(&issuer, target_claims.token_id.clone()).await,
            &issuer,
        )
        .await
        .expect("entry verifies");
        assert!(matches!(
            verify(&issuer, &view, &target).await,
            TokenVerdict::Invalid(TokenRejection::Revoked { .. })
        ));
    }

    #[tokio::test]
    async fn forged_revocation_is_rejected_at_admission() {
        // Claims naming the real issuer's key, but signed by an attacker.
        let parent = NodeIdentity::generate_ed25519();
        let attacker = NodeIdentity::generate_ed25519();
        let forged_claims = RevocationClaims {
            token_id: vec![0x01; 16],
            issuer: *parent.device_id(),
            issuer_key: parent.identity_key().clone(),
            revoked_at: NOW,
            authorization: None,
        };
        let entry = RevocationEntry(
            attacker
                .mint_cose_sign1(&forged_claims.encode_to_vec())
                .await
                .expect("mint"),
        );
        let mut view = RevocationView::new();
        let err = view.verify_and_insert(&entry, &parent).await.unwrap_err();
        assert!(matches!(
            err,
            crate::domain::revocation::RevocationError::BadSignature
        ));
        assert!(view.is_empty());
    }

    #[tokio::test]
    async fn verdict_authorises_scopes_within_the_grant() {
        let issuer = NodeIdentity::generate_ed25519();
        let claims = claims_for(&issuer, DeviceId([0xAA; 32]));
        let token = mint(&issuer, &claims).await;
        let verdict = verify(&issuer, &RevocationView::new(), &token).await;
        let inside = CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("/work/subdir".to_owned()),
        };
        let outside = CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("/other".to_owned()),
        };
        assert!(verdict_authorises(&verdict, "pin:write", &inside));
        assert!(!verdict_authorises(&verdict, "pin:write", &outside));
        assert!(!verdict_authorises(&verdict, "pin:read", &inside));
    }

    // wire-mesh#323: the authorised-by link. A grant-capability (manage:grant) held by a
    // deputy authorises the deputy to mint other capability tokens; the minted token cites
    // the authoriser, whose conditions are evaluated against the minted child's claims.

    const GRANT_TOKEN_ID: [u8; 16] = [0x51; 16];
    const MINTED_TOKEN_ID: [u8; 16] = [0x52; 16];

    /// The CBOR bytes of a no-self-grant bar: not(and(granted-capability-is verb,
    /// grantee-is bearer-hex)), the exact node shape the TS side's noSelfGrantBar builds.
    fn bar_conditions(verb: &str, bearer_hex: &str) -> Vec<u8> {
        fn delegate_compare(e: &mut minicbor::Encoder<&mut Vec<u8>>, system: &str, payload: &str) {
            e.map(3).unwrap();
            e.str("kind").unwrap().str("delegate").unwrap();
            e.str("system").unwrap().str(system).unwrap();
            e.str("payload").unwrap().str(payload).unwrap();
        }
        fn boolean_true(e: &mut minicbor::Encoder<&mut Vec<u8>>) {
            e.map(2).unwrap();
            e.str("kind").unwrap().str("booleanLiteral").unwrap();
            e.str("value").unwrap().bool(true).unwrap();
        }
        let mut buf = Vec::new();
        let mut e = minicbor::Encoder::new(&mut buf);
        e.array(1).unwrap();
        e.map(2).unwrap();
        e.str("kind").unwrap().str("not").unwrap();
        e.str("operand").unwrap();
        e.map(3).unwrap();
        e.str("kind").unwrap().str("and").unwrap();
        e.str("left").unwrap();
        e.map(4).unwrap();
        e.str("op").unwrap().str("eq").unwrap();
        e.str("kind").unwrap().str("compare").unwrap();
        e.str("left").unwrap();
        delegate_compare(&mut e, "granted-capability-is", verb);
        e.str("right").unwrap();
        boolean_true(&mut e);
        e.str("right").unwrap();
        e.map(4).unwrap();
        e.str("op").unwrap().str("eq").unwrap();
        e.str("kind").unwrap().str("compare").unwrap();
        e.str("left").unwrap();
        delegate_compare(&mut e, "grantee-is", bearer_hex);
        e.str("right").unwrap();
        boolean_true(&mut e);
        buf
    }

    /// A root manage:grant (signed by owner, naming exec:pty) plus an exec:pty token the
    /// deputy minted under it, with the mutations applied before each signature.
    async fn mint_under_grant(
        owner: &NodeIdentity,
        mutate_grant: impl FnOnce(&mut TokenClaims),
        mutate_child: impl FnOnce(&mut TokenClaims),
    ) -> (NodeIdentity, CoseSign1, CoseSign1) {
        let deputy = NodeIdentity::generate_ed25519();
        let mut grant_claims = claims_for(owner, *deputy.device_id());
        grant_claims.token_id = GRANT_TOKEN_ID.to_vec();
        grant_claims.capability = CapabilityVerb(MANAGE_GRANT_CAPABILITY.to_owned());
        grant_claims.grants_capability = Some(CapabilityVerb("exec:pty".to_owned()));
        mutate_grant(&mut grant_claims);
        let grant = mint(owner, &grant_claims).await;

        let mut child_claims = claims_for(&deputy, DeviceId([0xCC; 32]));
        child_claims.token_id = MINTED_TOKEN_ID.to_vec();
        child_claims.capability = CapabilityVerb("exec:pty".to_owned());
        child_claims.scope = CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("/work/subdir".to_owned()),
        };
        child_claims.expires = NOW + 30_000;
        child_claims.authorised_by = Some(grant.encode_to_vec());
        mutate_child(&mut child_claims);
        let child = mint(&deputy, &child_claims).await;
        (deputy, grant, child)
    }

    #[tokio::test]
    async fn a_token_minted_under_a_grant_capability_verifies_with_the_owners_root() {
        let owner = NodeIdentity::generate_ed25519();
        let (_, _, child) = mint_under_grant(&owner, |_| {}, |_| {}).await;
        match verify(&owner, &RevocationView::new(), &child).await {
            TokenVerdict::Valid { root_issuer, .. } => {
                assert_eq!(root_issuer, *owner.device_id());
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_minted_verb_the_authoriser_does_not_name_is_refused() {
        let owner = NodeIdentity::generate_ed25519();
        let (_, _, child) = mint_under_grant(
            &owner,
            |_| {},
            |child| {
                child.capability = CapabilityVerb("pin:write".to_owned());
            },
        )
        .await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &child).await,
            TokenVerdict::Invalid(TokenRejection::AuthorisationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn an_absent_grants_capability_means_any_verb_within_scope() {
        let owner = NodeIdentity::generate_ed25519();
        let (_, _, child) = mint_under_grant(
            &owner,
            |grant| {
                grant.grants_capability = None;
            },
            |child| {
                child.capability = CapabilityVerb("pin:write".to_owned());
            },
        )
        .await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &child).await,
            TokenVerdict::Valid { .. }
        ));
    }

    #[tokio::test]
    async fn a_mint_by_someone_other_than_the_authorisers_bearer_is_refused() {
        let owner = NodeIdentity::generate_ed25519();
        let (_, grant, _) = mint_under_grant(&owner, |_| {}, |_| {}).await;
        let impostor = NodeIdentity::generate_ed25519();
        let mut child_claims = claims_for(&impostor, DeviceId([0xCC; 32]));
        child_claims.token_id = MINTED_TOKEN_ID.to_vec();
        child_claims.capability = CapabilityVerb("exec:pty".to_owned());
        child_claims.scope = CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("/work/subdir".to_owned()),
        };
        child_claims.expires = NOW + 30_000;
        child_claims.authorised_by = Some(grant.encode_to_vec());
        let child = mint(&impostor, &child_claims).await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &child).await,
            TokenVerdict::Invalid(TokenRejection::AuthorisationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn a_mint_whose_scope_or_expiry_widens_the_authoriser_is_refused() {
        let owner = NodeIdentity::generate_ed25519();
        let (_, _, widened_scope) = mint_under_grant(
            &owner,
            |_| {},
            |child| {
                child.scope = CapabilityScope {
                    kind: "folder".to_owned(),
                    path: Some("/other".to_owned()),
                };
            },
        )
        .await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &widened_scope).await,
            TokenVerdict::Invalid(TokenRejection::AuthorisationInvalid(_))
        ));

        let (_, _, outlives) = mint_under_grant(
            &owner,
            |_| {},
            |child| {
                child.expires = NOW + 90_000;
            },
        )
        .await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &outlives).await,
            TokenVerdict::Invalid(TokenRejection::AuthorisationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn delegations_remaining_consumes_a_hop_across_either_link() {
        let owner = NodeIdentity::generate_ed25519();
        let (_, _, ok_child) = mint_under_grant(
            &owner,
            |grant| {
                grant.delegations_remaining = Some(1);
            },
            |child| {
                child.delegations_remaining = Some(0);
            },
        )
        .await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &ok_child).await,
            TokenVerdict::Valid { .. }
        ));

        let (_, _, absent_child) = mint_under_grant(
            &owner,
            |grant| {
                grant.delegations_remaining = Some(1);
            },
            |_| {},
        )
        .await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &absent_child).await,
            TokenVerdict::Invalid(TokenRejection::AuthorisationInvalid(_))
        ));

        // The parent-link rule, previously unenforced in this implementation: a bounded
        // parent must not be re-delegated into an unbounded child.
        let parent = NodeIdentity::generate_ed25519();
        let delegate = NodeIdentity::generate_ed25519();
        let mut parent_claims = claims_for(&parent, *delegate.device_id());
        parent_claims.delegations_remaining = Some(1);
        let parent_token = mint(&parent, &parent_claims).await;
        let mut child_claims = claims_for(&delegate, DeviceId([0xDD; 32]));
        // A distinct token-id from the parent's: the cycle guard keys on it.
        child_claims.token_id = vec![0x53; 16];
        child_claims.scope = CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("/work/subdir".to_owned()),
        };
        child_claims.expires = NOW + 30_000;
        child_claims.parent = Some(parent_token.encode_to_vec());
        let child = mint(&delegate, &child_claims).await;
        assert!(matches!(
            verify(&parent, &RevocationView::new(), &child).await,
            TokenVerdict::Invalid(TokenRejection::NotNarrowed(_))
        ));
    }

    #[tokio::test]
    async fn the_delegate_without_use_bar_binds_the_minted_childs_claims() {
        let owner = NodeIdentity::generate_ed25519();
        // The bar names the grant's own bearer (the deputy), computed from the grant claims
        // the mutation runs against.
        let (_, _, third_partys) = mint_under_grant(
            &owner,
            |grant| {
                grant.conditions =
                    Some(bar_conditions("exec:pty", &device_id_to_hex(&grant.bearer)));
            },
            |child| {
                child.bearer = DeviceId([0xEE; 32]);
            },
        )
        .await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &third_partys).await,
            TokenVerdict::Valid { .. }
        ));

        let (deputy, _, self_borne) = mint_under_grant(
            &owner,
            |grant| {
                grant.conditions =
                    Some(bar_conditions("exec:pty", &device_id_to_hex(&grant.bearer)));
            },
            |child| {
                child.bearer = deputy_bearer(child);
            },
        )
        .await;
        drop(deputy);
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &self_borne).await,
            TokenVerdict::Invalid(TokenRejection::ConditionsNotSatisfied { .. })
        ));
    }

    /// The deputy's own device-id for a self-borne child: reads it back out of the child's
    /// authoriser link, which names the grant whose bearer the bar pinned.
    fn deputy_bearer(child: &TokenClaims) -> DeviceId {
        let authoriser = child
            .authorised_by
            .as_ref()
            .expect("child cites an authoriser");
        let authoriser_claims = CoseSign1::decode_bytes(authoriser).expect("authoriser decodes");
        authoriser_claims
            .decode_claims()
            .expect("authoriser claims decode")
            .bearer
    }

    #[tokio::test]
    async fn both_links_at_once_and_a_manage_grant_with_a_parent_are_refused() {
        let owner = NodeIdentity::generate_ed25519();
        let (_, grant, _) = mint_under_grant(&owner, |_| {}, |_| {}).await;
        let deputy = NodeIdentity::generate_ed25519();
        let root = mint(&owner, &claims_for(&owner, *deputy.device_id())).await;
        let mut both = claims_for(&deputy, DeviceId([0xCC; 32]));
        both.token_id = MINTED_TOKEN_ID.to_vec();
        both.parent = Some(root.encode_to_vec());
        both.authorised_by = Some(grant.encode_to_vec());
        let both_token = mint(&deputy, &both).await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &both_token).await,
            TokenVerdict::Invalid(TokenRejection::Malformed(_))
        ));

        let mut grant_via_parent = claims_for(&deputy, DeviceId([0xCC; 32]));
        grant_via_parent.token_id = MINTED_TOKEN_ID.to_vec();
        grant_via_parent.capability = CapabilityVerb(MANAGE_GRANT_CAPABILITY.to_owned());
        grant_via_parent.parent = Some(root.encode_to_vec());
        let grant_via_parent_token = mint(&deputy, &grant_via_parent).await;
        assert!(matches!(
            verify(&owner, &RevocationView::new(), &grant_via_parent_token).await,
            TokenVerdict::Invalid(TokenRejection::AuthorisationInvalid(_))
        ));
    }

    #[tokio::test]
    async fn revoking_the_grant_capability_revokes_every_grant_minted_under_it() {
        let owner = NodeIdentity::generate_ed25519();
        let (_, grant, child) = mint_under_grant(&owner, |_| {}, |_| {}).await;
        drop(grant);
        let mut view = RevocationView::new();
        view.verify_and_insert(
            &mint_revocation(&owner, GRANT_TOKEN_ID.to_vec()).await,
            &owner,
        )
        .await
        .expect("entry verifies");
        assert!(matches!(
            verify(&owner, &view, &child).await,
            TokenVerdict::Invalid(TokenRejection::Revoked { .. })
        ));
    }

    #[tokio::test]
    async fn nested_grant_capabilities_walk_to_the_topmost_issuer() {
        let owner = NodeIdentity::generate_ed25519();
        let (deputy, _, _) = mint_under_grant(&owner, |_| {}, |_| {}).await;
        // g1 names manage:grant, so the deputy may mint a second grant-capability under it.
        let mut g1_claims = claims_for(&owner, *deputy.device_id());
        g1_claims.token_id = GRANT_TOKEN_ID.to_vec();
        g1_claims.capability = CapabilityVerb(MANAGE_GRANT_CAPABILITY.to_owned());
        g1_claims.grants_capability = Some(CapabilityVerb(MANAGE_GRANT_CAPABILITY.to_owned()));
        let g1_token = mint(&owner, &g1_claims).await;
        let third = NodeIdentity::generate_ed25519();
        let mut g2_claims = claims_for(&deputy, *third.device_id());
        g2_claims.token_id = MINTED_TOKEN_ID.to_vec();
        g2_claims.capability = CapabilityVerb(MANAGE_GRANT_CAPABILITY.to_owned());
        g2_claims.expires = NOW + 30_000;
        g2_claims.authorised_by = Some(g1_token.encode_to_vec());
        let g2 = mint(&deputy, &g2_claims).await;
        let mut leaf = claims_for(&third, DeviceId([0xBB; 32]));
        leaf.token_id = vec![0x53; 16];
        leaf.capability = CapabilityVerb("exec:pty".to_owned());
        leaf.expires = NOW + 20_000;
        leaf.authorised_by = Some(g2.encode_to_vec());
        let leaf_token = mint(&third, &leaf).await;
        match verify(&owner, &RevocationView::new(), &leaf_token).await {
            TokenVerdict::Valid { root_issuer, .. } => {
                assert_eq!(root_issuer, *owner.device_id());
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_manage_request_token_verifies_as_an_ordinary_capability_token() {
        // wire-mesh#324: a request-permission is just a capability token carrying the
        // manage:request verb and optionally naming the verb it may ask for; the generic
        // verifier treats it like any other, and the receiving-side gate (where it
        // exists) is the one that reads requests-capability.
        let issuer = NodeIdentity::generate_ed25519();
        let bearer = NodeIdentity::generate_ed25519();
        let mut claims = claims_for(&issuer, *bearer.device_id());
        claims.capability = CapabilityVerb("manage:request".to_owned());
        claims.requests_capability = Some(CapabilityVerb("room:member".to_owned()));
        claims.scope = CapabilityScope {
            kind: "room".to_owned(),
            path: None,
        };
        let token = mint(&issuer, &claims).await;
        match verify(&issuer, &RevocationView::new(), &token).await {
            TokenVerdict::Valid { claims, .. } => {
                assert_eq!(
                    claims.requests_capability.map(|v| v.0.clone()),
                    Some("room:member".to_owned())
                );
            }
            other => panic!("expected Valid, got {other:?}"),
        }
    }

    /// A revocation store that cannot answer for the token-ids it is told to fail on, and answers "nothing recorded" for the rest.
    struct FailingStore {
        fails_for: Vec<Vec<u8>>,
        entries: Vec<RevocationClaims>,
    }

    #[async_trait::async_trait]
    impl RevocationCheck for FailingStore {
        async fn entries_for(
            &self,
            token_id: &[u8],
        ) -> Result<Vec<RevocationClaims>, RevocationUnavailable> {
            if self.fails_for.iter().any(|id| id == token_id) {
                return Err(RevocationUnavailable {
                    reason: "the store is down".to_owned(),
                });
            }
            Ok(self
                .entries
                .iter()
                .filter(|entry| entry.token_id == token_id)
                .cloned()
                .collect())
        }
    }

    fn unavailable() -> TokenRejection {
        TokenRejection::RevocationUnavailable("the store is down".to_owned())
    }

    #[tokio::test]
    async fn a_store_that_cannot_answer_refuses_the_token_and_never_reads_as_not_revoked() {
        use crate::domain::mint::{mint_capability_token, MintCapabilityToken};
        let issuer = NodeIdentity::generate_ed25519();
        let clock = FixedClock(NOW);
        let token = mint_capability_token(MintCapabilityToken {
            identity: &issuer,
            clock: &clock,
            token_id: vec![7; 16],
            bearer: *issuer.device_id(),
            capability: CapabilityVerb("pin:write".to_owned()),
            scope: CapabilityScope {
                kind: "folder".to_owned(),
                path: Some("/work".to_owned()),
            },
            expires: NOW + 60_000,
            not_before: None,
            delegations_remaining: None,
            parent: None,
            conditions: None,
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
        })
        .await
        .expect("mint");
        let down = FailingStore {
            fails_for: vec![vec![7; 16]],
            entries: Vec::new(),
        };
        let up = FailingStore {
            fails_for: Vec::new(),
            entries: Vec::new(),
        };
        assert_eq!(
            verify_capability_token(&issuer, &clock, &down, &token, None).await,
            TokenVerdict::Invalid(unavailable())
        );
        assert!(matches!(
            verify_capability_token(&issuer, &clock, &up, &token, None).await,
            TokenVerdict::Valid { .. }
        ));
    }

    #[tokio::test]
    async fn the_sweep_of_a_revocation_entrys_own_authorisation_is_refused_when_that_store_cannot_answer(
    ) {
        use crate::domain::mint::{mint_capability_token, MintCapabilityToken};
        let issuer = NodeIdentity::generate_ed25519();
        let revoker = NodeIdentity::generate_ed25519();
        let clock = FixedClock(NOW);
        let scope = CapabilityScope {
            kind: "folder".to_owned(),
            path: Some("/work".to_owned()),
        };
        let mint = |token_id: u8, capability: &str, bearer: DeviceId| {
            let (identity, clock, scope) = (&issuer, &clock, scope.clone());
            let capability = CapabilityVerb(capability.to_owned());
            async move {
                mint_capability_token(MintCapabilityToken {
                    identity,
                    clock,
                    token_id: vec![token_id; 16],
                    bearer,
                    capability,
                    scope,
                    expires: NOW + 60_000,
                    not_before: None,
                    delegations_remaining: None,
                    parent: None,
                    conditions: None,
                    authorised_by: None,
                    grants_capability: None,
                    requests_capability: None,
                })
                .await
                .expect("mint")
            }
        };
        let target = mint(1, "pin:write", *issuer.device_id()).await;
        // The revoker holds a manage:revoke token from the issuer, and names it as the authorisation of its entry.
        let authorisation = mint(2, "manage:revoke", *revoker.device_id()).await;
        let entry = RevocationClaims {
            token_id: vec![1; 16],
            issuer: *revoker.device_id(),
            issuer_key: revoker.identity_key().clone(),
            revoked_at: NOW - 1,
            authorization: Some(authorisation.encode_to_vec()),
        };
        let answers = FailingStore {
            fails_for: Vec::new(),
            entries: vec![entry.clone()],
        };
        assert!(matches!(
            verify_capability_token(&issuer, &clock, &answers, &target, None).await,
            TokenVerdict::Invalid(TokenRejection::Revoked { .. })
        ));
        let down_for_the_authorisation = FailingStore {
            fails_for: vec![vec![2; 16]],
            entries: vec![entry],
        };
        assert_eq!(
            verify_capability_token(&issuer, &clock, &down_for_the_authorisation, &target, None)
                .await,
            TokenVerdict::Invalid(unavailable())
        );
    }
}
