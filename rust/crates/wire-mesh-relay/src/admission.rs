//! Who may use a relay: the tokens that say so, and the check a relay makes of one.

use rand::RngCore;
use wire_mesh_core::domain::mint::{mint_capability_token, MintCapabilityToken, MintError};
use wire_mesh_core::domain::{
    verify_capability_token, RevocationCheck, RevocationView, TokenRejection, TokenVerdict,
};
use wire_mesh_core::ports::{Clock, Identity};
use wire_mesh_wire::identity::DeviceId;
use wire_mesh_wire::management::{ManageCommand, ManageParams};
use wire_mesh_wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_wire::value::{CanonicalMap, CborValue};
use wire_mesh_wire::DecodeError;

/// The capability a grant and a ticket carry (`conformance/spec/registry/core-capabilities.md`).
pub const RELAY_USE_CAPABILITY: &str = "relay:use";

/// The command that presents one to a relay (`conformance/spec/transport.md`).
pub const RELAY_USE_VERB: &str = "relay.use";

const TOKEN_ID_BYTES: usize = 16;

/// The scope of a grant and of a ticket. It names no relay: the relay that issued the first token of the chain is the only one that accepts it.
pub(crate) fn relay_scope() -> CapabilityScope {
    CapabilityScope {
        kind: "node".to_owned(),
        path: None,
    }
}

pub(crate) fn relay_use_command() -> Result<ManageCommand, DecodeError> {
    let mut params = CanonicalMap::new();
    params.insert(
        "verb".to_owned(),
        CborValue::Text(RELAY_USE_VERB.to_owned()),
    )?;
    Ok(ManageCommand {
        verb: CapabilityVerb(RELAY_USE_CAPABILITY.to_owned()),
        params: ManageParams::Json(params),
    })
}

pub(crate) fn is_relay_use(command: &ManageCommand) -> bool {
    command.verb.0 == RELAY_USE_CAPABILITY && command.params.command_verb() == RELAY_USE_VERB
}

async fn mint(
    issuer: &dyn Identity,
    clock: &dyn Clock,
    bearer: DeviceId,
    expires: u64,
    delegations: u64,
    parent: Option<&CoseSign1>,
) -> Result<CoseSign1, MintError> {
    let mut token_id = vec![0; TOKEN_ID_BYTES];
    rand::thread_rng().fill_bytes(&mut token_id);
    mint_capability_token(MintCapabilityToken {
        identity: issuer,
        clock,
        token_id,
        bearer,
        capability: CapabilityVerb(RELAY_USE_CAPABILITY.to_owned()),
        scope: relay_scope(),
        expires,
        not_before: None,
        delegations_remaining: Some(delegations),
        parent,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
}

/// Mints a grant: lets `bearer` use the relay whose identity is `relay` until `expires` (milliseconds since the Unix epoch), and give tickets to other devices when `may_give_tickets`.
///
/// # Errors
///
/// [`MintError`], as when `expires` is not in the future.
pub async fn mint_relay_grant(
    relay: &dyn Identity,
    clock: &dyn Clock,
    bearer: DeviceId,
    expires: u64,
    may_give_tickets: bool,
) -> Result<CoseSign1, MintError> {
    mint(
        relay,
        clock,
        bearer,
        expires,
        u64::from(may_give_tickets),
        None,
    )
    .await
}

/// Mints a ticket: `holder`, to whom `grant` was given, lets `bearer` use the same relay until `expires` (milliseconds since the Unix epoch). A ticket cannot be passed on.
///
/// # Errors
///
/// [`MintError`], as when `expires` is not in the future or is after the grant's, `holder` is not the grant's bearer, or the grant permits no tickets.
pub async fn mint_relay_ticket(
    holder: &dyn Identity,
    clock: &dyn Clock,
    grant: &CoseSign1,
    bearer: DeviceId,
    expires: u64,
) -> Result<CoseSign1, MintError> {
    mint(holder, clock, bearer, expires, 0, Some(grant)).await
}

/// What a valid token admits its bearer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    /// The earliest expiry along the token's chain, in milliseconds since the Unix epoch.
    pub expires: u64,
}

/// Why a relay does not serve a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// The device asked for something else before presenting a token, or presented none.
    NoToken,
    /// The device presented nothing in the time it is given.
    TimedOut,
    /// The token does not verify for the device presenting it.
    Token(TokenRejection),
    /// The token grants something other than the use of a relay.
    WrongCapability,
    /// The token's scope does not cover the relay.
    WrongScope,
    /// The token's chain starts at another device than this relay, which is what a stranger's own signature gives.
    WrongRoot,
}

impl AdmissionRefusal {
    /// The `manage-error` code that names this refusal.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            AdmissionRefusal::NoToken => "token_required",
            AdmissionRefusal::TimedOut => "timeout",
            AdmissionRefusal::Token(rejection) => rejection.reason_code(),
            AdmissionRefusal::WrongCapability => "wrong_capability",
            AdmissionRefusal::WrongScope => "wrong_scope",
            AdmissionRefusal::WrongRoot => "wrong_root",
        }
    }
}

impl std::fmt::Display for AdmissionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for AdmissionRefusal {}

/// Whether `token` admits `bearer`, the device its connection authenticated, to the relay whose identity is `relay`.
///
/// # Errors
///
/// The first [`AdmissionRefusal`] that applies.
pub async fn verify_relay_admission(
    relay: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    token: &CoseSign1,
    bearer: DeviceId,
) -> Result<Admission, AdmissionRefusal> {
    let (claims, expires, root_issuer) =
        match verify_capability_token(relay, clock, revocations, token, Some(bearer)).await {
            TokenVerdict::Valid {
                claims,
                effective_expires,
                root_issuer,
                ..
            } => (claims, effective_expires, root_issuer),
            TokenVerdict::Invalid(rejection) => return Err(AdmissionRefusal::Token(rejection)),
        };
    if claims.capability.0 != RELAY_USE_CAPABILITY {
        return Err(AdmissionRefusal::WrongCapability);
    }
    if !relay_scope().is_within(&claims.scope) {
        return Err(AdmissionRefusal::WrongScope);
    }
    // Any device can sign a well-formed token for itself. What makes one count here is that its chain starts with this relay's own signature.
    if root_issuer != *relay.device_id() {
        return Err(AdmissionRefusal::WrongRoot);
    }
    Ok(Admission { expires })
}

/// The relay `token` is for, which is the device that issued the first token of its chain. `holder` is the device that would present it.
///
/// # Errors
///
/// [`AdmissionRefusal::Token`] when the token would not verify for `holder` anywhere. Revocations are not consulted, since only the relay knows of them.
pub async fn relay_of(
    holder: &dyn Identity,
    clock: &dyn Clock,
    token: &CoseSign1,
) -> Result<DeviceId, AdmissionRefusal> {
    match verify_capability_token(
        holder,
        clock,
        &RevocationView::new(),
        token,
        Some(*holder.device_id()),
    )
    .await
    {
        TokenVerdict::Valid { root_issuer, .. } => Ok(root_issuer),
        TokenVerdict::Invalid(rejection) => Err(AdmissionRefusal::Token(rejection)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_core::domain::bytes_from_hex;
    use wire_mesh_wire::{decode_frame, Frame};

    #[test]
    fn the_command_is_the_one_the_vector_holds() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../../conformance/frames.v1.json"))
                .expect("json");
        let wire = vectors["vectors"]
            .as_array()
            .expect("vectors")
            .iter()
            .find(|vector| vector["name"] == "manage_request_v1_relay_use")
            .and_then(|vector| vector["wire_hex"].as_str())
            .and_then(bytes_from_hex)
            .expect("the vector");
        let Frame::ManageRequest(request) = decode_frame(&wire).expect("frame") else {
            panic!("not a manage-request");
        };
        assert!(is_relay_use(&request.command));
        assert_eq!(request.command, relay_use_command().expect("command"));
        assert_eq!(request.scope, relay_scope());
    }
}
