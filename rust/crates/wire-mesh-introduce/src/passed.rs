//! The introduction itself, and what is passed on about a peer.

use wire_mesh_kernel::domain::mint::{mint_capability_token, MintCapabilityToken, MintError};
use wire_mesh_kernel::domain::{verify_capability_token, RevocationCheck, TokenVerdict};
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_kernel::wire::transport::PeerAdvert;
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::{decode_exact, to_vec};

/// The capability an introduction carries (`conformance/spec/registry/core-capabilities.md`).
pub const PEER_INTRODUCE_CAPABILITY: &str = "peer:introduce";

const SCOPE_KIND: &str = "peer";

/// The longest encoding of a [`Passed`] that is read: an advert of the longest a directory admits, and two tokens.
pub const MAX_PASSED_BYTES: usize = 32 * 1024;

/// The member whose key is `member` vouches for the member `introduced` until `expires` (milliseconds since the Unix epoch).
///
/// Revoking `token_id` withdraws it, so a renewal keeps the id and an introduction after a withdrawal takes a new one.
///
/// # Errors
///
/// [`MintError`], as when `expires` is not in the future.
pub async fn mint_introduction(
    member: &dyn Identity,
    clock: &dyn Clock,
    token_id: Vec<u8>,
    introduced: DeviceId,
    expires: u64,
) -> Result<CoseSign1, MintError> {
    mint_capability_token(MintCapabilityToken {
        identity: member,
        clock,
        token_id,
        bearer: introduced,
        capability: CapabilityVerb(PEER_INTRODUCE_CAPABILITY.to_owned()),
        scope: CapabilityScope {
            kind: SCOPE_KIND.to_owned(),
            path: None,
        },
        expires,
        not_before: None,
        delegations_remaining: Some(0),
        parent: None,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
}

/// What a valid introduction says.
pub(crate) struct Vouch {
    pub(crate) voucher: DeviceId,
    pub(crate) introduced: DeviceId,
    pub(crate) token_id: Vec<u8>,
    pub(crate) expires: u64,
}

/// The introduction `token` is, if it holds now.
pub(crate) async fn read_introduction(
    verifier: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    token: &CoseSign1,
) -> Option<Vouch> {
    let TokenVerdict::Valid { claims, .. } =
        verify_capability_token(verifier, clock, revocations, token, None).await
    else {
        return None;
    };
    let direct = claims.parent.is_none() && claims.authorised_by.is_none();
    (direct
        && claims.capability.0 == PEER_INTRODUCE_CAPABILITY
        && claims.scope.kind == SCOPE_KIND
        && claims.scope.path.is_none())
    .then_some(Vouch {
        voucher: claims.issuer,
        introduced: claims.bearer,
        token_id: claims.token_id,
        expires: claims.expires,
    })
}

/// What one host passes another about a peer: records the peer signed itself and, from a marked peer, the introduction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    /// The sender's introduction of the member. A group's member needs none.
    pub vouch: Option<CoseSign1>,
    /// The member's certificate for the advert's device.
    pub certificate: CoseSign1,
    /// The device's advert of itself.
    pub advert: PeerAdvert,
}

/// Why bytes are not a [`Passed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PassedError {
    /// They are longer than [`MAX_PASSED_BYTES`].
    TooLong,
    /// They are not one.
    Malformed(String),
}

impl std::fmt::Display for PassedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PassedError::TooLong => f.write_str("it is too long to be a passed peer"),
            PassedError::Malformed(why) => write!(f, "it is not a passed peer: {why}"),
        }
    }
}

impl std::error::Error for PassedError {}

fn malformed(why: impl std::fmt::Display) -> PassedError {
    PassedError::Malformed(why.to_string())
}

fn key(name: &str) -> CborValue {
    CborValue::Text(name.to_owned())
}

fn bytes(
    fields: &mut CanonicalMap<CborValue, CborValue>,
    name: &str,
) -> Result<Option<Vec<u8>>, PassedError> {
    match fields.remove(&key(name)) {
        None => Ok(None),
        Some(CborValue::Bytes(bytes)) => Ok(Some(bytes)),
        Some(_) => Err(malformed(format!("{name} is not a byte string"))),
    }
}

impl Passed {
    /// The `passed-peer` of `conformance/spec/introductions.md`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = CanonicalMap::new();
        let entries = [
            ("vouch", self.vouch.as_ref().map(CoseSign1::encode_to_vec)),
            ("certificate", Some(self.certificate.encode_to_vec())),
            ("advert", Some(to_vec(&self.advert))),
        ];
        for (name, value) in entries {
            if let Some(value) = value {
                fields
                    .insert(key(name), CborValue::Bytes(value))
                    .unwrap_or_else(|_| unreachable!("the keys are distinct constants"));
            }
        }
        to_vec(&CborValue::Map(fields))
    }

    /// Reads what [`Passed::encode`] writes. It says nothing about whether any of it holds.
    ///
    /// # Errors
    ///
    /// [`PassedError`].
    pub fn decode(encoded: &[u8]) -> Result<Self, PassedError> {
        if encoded.len() > MAX_PASSED_BYTES {
            return Err(PassedError::TooLong);
        }
        let CborValue::Map(mut fields) = decode_exact(encoded).map_err(malformed)? else {
            return Err(malformed("it is not a map"));
        };
        let token = |bytes: Vec<u8>| CoseSign1::decode_bytes(&bytes).map_err(malformed);
        let vouch = bytes(&mut fields, "vouch")?.map(token).transpose()?;
        let certificate = bytes(&mut fields, "certificate")?
            .ok_or_else(|| malformed("certificate is missing"))
            .and_then(token)?;
        let advert = bytes(&mut fields, "advert")?.ok_or_else(|| malformed("advert is missing"))?;
        let advert = decode_exact(&advert).map_err(malformed)?;
        if !fields.is_empty() {
            return Err(malformed("it has an unknown field"));
        }
        Ok(Passed {
            vouch,
            certificate,
            advert,
        })
    }
}
