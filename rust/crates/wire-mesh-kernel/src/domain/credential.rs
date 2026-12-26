//! What a device certificate and a peer grant have in common: each is a capability token one key signed for another, which nobody can pass on.

use crate::domain::{verify_capability_token, RevocationCheck, TokenRejection, TokenVerdict};
use crate::ports::{Clock, Identity};
use crate::wire::identity::DeviceId;
use crate::wire::tokens::{CoseSign1, TokenClaims};

/// Why a certificate or a grant does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialRefusal {
    /// The token does not verify: it is expired, revoked, badly signed or another key's.
    Token(TokenRejection),
    /// The token grants something else.
    WrongCapability,
    /// The token's scope is not one this credential has.
    WrongScope,
    /// The token was signed by another key than the one that had to sign it.
    WrongIssuer,
    /// The token was derived from another, which neither credential may be.
    Delegated,
}

impl CredentialRefusal {
    /// The `manage-error` code that names this refusal.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            CredentialRefusal::Token(rejection) => rejection.reason_code(),
            CredentialRefusal::WrongCapability => "wrong_capability",
            CredentialRefusal::WrongScope => "wrong_scope",
            CredentialRefusal::WrongIssuer => "wrong_issuer",
            CredentialRefusal::Delegated => "delegated",
        }
    }
}

impl std::fmt::Display for CredentialRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CredentialRefusal::Token(rejection) => write!(f, "{rejection}"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for CredentialRefusal {}

/// The claims of `token` once it verifies as `capability` over a `scope_kind` scope, signed for `bearer` by its issuer directly.
///
/// `identity` lends its signature check and nothing of its own.
///
/// # Errors
///
/// [`CredentialRefusal`], naming the first check that failed.
pub async fn verify_direct(
    identity: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    token: &CoseSign1,
    bearer: DeviceId,
    capability: &str,
    scope_kind: &str,
) -> Result<TokenClaims, CredentialRefusal> {
    let claims =
        match verify_capability_token(identity, clock, revocations, token, Some(bearer)).await {
            TokenVerdict::Valid { claims, .. } => *claims,
            TokenVerdict::Invalid(rejection) => return Err(CredentialRefusal::Token(rejection)),
        };
    if claims.capability.0 != capability {
        return Err(CredentialRefusal::WrongCapability);
    }
    if claims.scope.kind != scope_kind {
        return Err(CredentialRefusal::WrongScope);
    }
    if claims.parent.is_some() || claims.authorised_by.is_some() {
        return Err(CredentialRefusal::Delegated);
    }
    Ok(claims)
}
