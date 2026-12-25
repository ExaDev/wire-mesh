//! Who may use a relay: the tokens that say so, and the check a relay makes of one.

use rand::RngCore;
use wire_mesh_kernel::domain::cose::{sig_structure, sign_cose_sign1};
use wire_mesh_kernel::domain::mint::{mint_capability_token, MintCapabilityToken, MintError};
use wire_mesh_kernel::domain::tokens::MAX_CHAIN_DEPTH;
use wire_mesh_kernel::domain::{
    verify_capability_token, RevocationCheck, RevocationView, TokenRejection, TokenVerdict,
};
use wire_mesh_kernel::ports::{Clock, CoreError, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::{ManageCommand, ManageParams};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1, TokenClaims};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::DecodeError;

/// The capability a grant and a ticket carry (`conformance/spec/registry/core-capabilities.md`).
pub const RELAY_USE_CAPABILITY: &str = "relay:use";

/// The command that presents one to a relay (`conformance/spec/transport.md`).
pub const RELAY_USE_VERB: &str = "relay.use";

/// The command by which a relay tells a member that a token it signed was refused (`conformance/spec/transport.md`).
pub const RELAY_REFUSED_VERB: &str = "relay.refused";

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

/// A token a relay refused, as it tells a member who signed part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedToken {
    /// The device that presented the token.
    pub device: DeviceId,
    /// The code the relay refused it with.
    pub code: String,
}

/// The longest refusal code read from a relay. Every code this crate sends is far shorter.
const MAX_CODE_BYTES: usize = 64;

pub(crate) fn relay_refused_command(refused: &RefusedToken) -> Result<ManageCommand, DecodeError> {
    let mut params = CanonicalMap::new();
    for (key, value) in [
        ("verb", CborValue::Text(RELAY_REFUSED_VERB.to_owned())),
        ("device", CborValue::Bytes(refused.device.0.to_vec())),
        ("code", CborValue::Text(refused.code.clone())),
    ] {
        params.insert(key.to_owned(), value)?;
    }
    Ok(ManageCommand {
        verb: CapabilityVerb(RELAY_USE_CAPABILITY.to_owned()),
        params: ManageParams::Json(params),
    })
}

/// What a `relay.refused` command says, or `None` when `command` is not a well-formed one.
pub(crate) fn refused_token(command: &ManageCommand) -> Option<RefusedToken> {
    let ManageParams::Json(params) = &command.params else {
        return None;
    };
    if command.verb.0 != RELAY_USE_CAPABILITY || command.params.command_verb() != RELAY_REFUSED_VERB
    {
        return None;
    }
    let (Some(CborValue::Bytes(device)), Some(CborValue::Text(code))) = (
        params.get(&"device".to_owned()),
        params.get(&"code".to_owned()),
    ) else {
        return None;
    };
    if code.len() > MAX_CODE_BYTES {
        return None;
    }
    Some(RefusedToken {
        device: DeviceId(device.as_slice().try_into().ok()?),
        code: code.clone(),
    })
}

/// The devices other than `relay` that signed the links of `token`, whether or not the token is valid. Empty unless every link is signed by the bearer of the one above it and the first by `relay`, so a stranger cannot name a member as the signer of a token of its own making.
pub(crate) async fn signers(relay: &dyn Identity, token: &CoseSign1) -> Vec<DeviceId> {
    let mut found = Vec::new();
    let mut link = token.clone();
    let mut signer_below: Option<DeviceId> = None;
    for _ in 0..MAX_CHAIN_DEPTH {
        let (Ok(claims), Some(payload)) = (link.decode_claims(), &link.payload) else {
            return Vec::new();
        };
        let signed = relay
            .verify(
                &claims.issuer_key,
                &sig_structure(&link.protected, payload),
                &link.signature,
            )
            .await;
        if signed != Ok(true)
            || relay.derive_device_id(&claims.issuer_key.public_key) != claims.issuer
            || signer_below.is_some_and(|below| below != claims.bearer)
        {
            return Vec::new();
        }
        let Some(parent) = &claims.parent else {
            return if claims.issuer == *relay.device_id() {
                found
            } else {
                Vec::new()
            };
        };
        if !found.contains(&claims.issuer) {
            found.push(claims.issuer);
        }
        signer_below = Some(claims.issuer);
        match CoseSign1::decode_bytes(parent) {
            Ok(next) => link = next,
            Err(_) => return Vec::new(),
        }
    }
    Vec::new()
}

fn random_token_id() -> Vec<u8> {
    let mut token_id = vec![0; TOKEN_ID_BYTES];
    rand::thread_rng().fill_bytes(&mut token_id);
    token_id
}

async fn mint(
    issuer: &dyn Identity,
    clock: &dyn Clock,
    token_id: Vec<u8>,
    bearer: DeviceId,
    expires: u64,
    delegations: u64,
    parent: Option<&CoseSign1>,
) -> Result<CoseSign1, MintError> {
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

/// Mints a grant: lets `bearer` use the relay whose identity is `relay` until `expires` (milliseconds since the Unix epoch). `delegations` is how many tickets in a row may follow from it: 0 permits none, 1 a ticket its bearer keeps, and 2 one that can be handed on once more, as an invitation needs.
///
/// # Errors
///
/// [`MintError`], as when `expires` is not in the future.
pub async fn mint_relay_grant(
    relay: &dyn Identity,
    clock: &dyn Clock,
    bearer: DeviceId,
    expires: u64,
    delegations: u64,
) -> Result<CoseSign1, MintError> {
    mint(
        relay,
        clock,
        random_token_id(),
        bearer,
        expires,
        delegations,
        None,
    )
    .await
}

/// Mints a ticket: `holder`, to whom `grant` was given, lets `bearer` use the same relay until `expires` (milliseconds since the Unix epoch). `delegations` is how many further tickets may follow from this one, and must be less than the grant's.
///
/// # Errors
///
/// [`MintError`], as when `expires` is not in the future or is after the grant's, `holder` is not the grant's bearer, or the grant does not permit so many delegations.
pub async fn mint_relay_ticket(
    holder: &dyn Identity,
    clock: &dyn Clock,
    grant: &CoseSign1,
    bearer: DeviceId,
    expires: u64,
    delegations: u64,
) -> Result<CoseSign1, MintError> {
    let token_id = random_token_id();
    mint_relay_ticket_as(holder, clock, token_id, grant, bearer, expires, delegations).await
}

/// Mints a ticket as [`mint_relay_ticket`] does, with a token-id that `holder` chose. One revocation by `holder` ends every ticket it signed with that id, and whatever was handed on from them, at a relay that knows of it.
///
/// # Errors
///
/// Those of [`mint_relay_ticket`].
pub async fn mint_relay_ticket_as(
    holder: &dyn Identity,
    clock: &dyn Clock,
    token_id: Vec<u8>,
    grant: &CoseSign1,
    bearer: DeviceId,
    expires: u64,
    delegations: u64,
) -> Result<CoseSign1, MintError> {
    mint(
        holder,
        clock,
        token_id,
        bearer,
        expires,
        delegations,
        Some(grant),
    )
    .await
}

/// Hands `ticket`, of which `holder` is the bearer, on to `bearer`, for as long as the ticket itself lasts. The result cannot be handed on again.
///
/// Nothing is checked here, the ticket's expiry included: the relay decides, by its own clock, and tells the ticket's signers when it refuses.
///
/// # Errors
///
/// A [`CoreError`] when the ticket does not decode or signing fails.
pub async fn hand_on_relay_ticket(
    holder: &dyn Identity,
    ticket: &CoseSign1,
    bearer: DeviceId,
) -> Result<CoseSign1, CoreError> {
    let above = ticket
        .decode_claims()
        .map_err(|error| CoreError::Crypto(error.to_string()))?;
    let mut token_id = vec![0; TOKEN_ID_BYTES];
    rand::thread_rng().fill_bytes(&mut token_id);
    let claims = TokenClaims {
        token_id,
        issuer: *holder.device_id(),
        issuer_key: holder.identity_key().clone(),
        bearer,
        capability: above.capability,
        scope: above.scope,
        expires: above.expires,
        not_before: None,
        parent: Some(ticket.encode_to_vec()),
        authorised_by: None,
        delegations_remaining: Some(0),
        valid_until: None,
        conditions: None,
        grants_capability: None,
        requests_capability: None,
        extra: CanonicalMap::new(),
    };
    sign_cose_sign1(holder, &claims.encode_to_vec()).await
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
    use wire_mesh_kernel::domain::bytes_from_hex;
    use wire_mesh_kernel::wire::{decode_frame, Frame};

    fn vector(name: &str) -> wire_mesh_kernel::wire::management::ManageRequestFrame {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../../conformance/frames.v1.json"))
                .expect("json");
        let wire = vectors["vectors"]
            .as_array()
            .expect("vectors")
            .iter()
            .find(|vector| vector["name"] == name)
            .and_then(|vector| vector["wire_hex"].as_str())
            .and_then(bytes_from_hex)
            .expect("the vector");
        let Frame::ManageRequest(request) = decode_frame(&wire).expect("frame") else {
            panic!("not a manage-request");
        };
        *request
    }

    #[test]
    fn the_command_is_the_one_the_vector_holds() {
        let request = vector("manage_request_v1_relay_use");
        assert!(is_relay_use(&request.command));
        assert_eq!(request.command, relay_use_command().expect("command"));
        assert_eq!(request.scope, relay_scope());
    }

    #[test]
    fn the_notice_is_the_one_the_vector_holds() {
        let request = vector("manage_request_v1_relay_refused");
        let refused = refused_token(&request.command).expect("a notice");
        assert_eq!(refused.code, "expired");
        assert_eq!(
            request.command,
            relay_refused_command(&refused).expect("command")
        );
        assert!(!is_relay_use(&request.command));
        assert_eq!(request.scope, relay_scope());
    }
}
