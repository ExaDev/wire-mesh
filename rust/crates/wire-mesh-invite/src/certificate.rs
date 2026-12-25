//! Device certificates: a member's signed statement that a device is theirs.

use std::time::Duration;

use sha2::{Digest, Sha256};
use wire_mesh_kernel::domain::mint::{mint_capability_token, MintCapabilityToken, MintError};
use wire_mesh_kernel::domain::RevocationCheck;
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};

use crate::credential::{verify_direct, CredentialRefusal};

/// The capability a device certificate carries (`conformance/spec/registry/core-capabilities.md`).
pub const MEMBER_DEVICE_CAPABILITY: &str = "member:device";

const SCOPE_KIND: &str = "member";

/// How long a device certificate lasts unless its member chooses otherwise.
pub const DEFAULT_CERTIFICATE_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

const ID_DOMAIN: &[u8] = b"wire-mesh device certificate";

/// The length of the token-ids this crate derives.
pub(crate) const TOKEN_ID_BYTES: usize = 16;

/// The token-id of every certificate `member` gives `device`, whenever it is issued. One revocation of it therefore ends the certificate in use and each one that could follow.
#[must_use]
pub fn device_certificate_id(member: &DeviceId, device: &DeviceId) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(ID_DOMAIN);
    hash.update(member.0);
    hash.update(device.0);
    hash.finalize()[..TOKEN_ID_BYTES].to_vec()
}

/// Milliseconds since the Unix epoch, `lifetime` from now. A time too far to count is the last that can be.
pub(crate) fn after(clock: &dyn Clock, lifetime: Duration) -> u64 {
    let lifetime = u64::try_from(lifetime.as_millis()).unwrap_or(u64::MAX);
    clock.now_unix_ms().saturating_add(lifetime)
}

/// Certifies that `device` belongs to the member whose key is `member`, from now for `lifetime`. Renewing a certificate is issuing another.
///
/// # Errors
///
/// [`MintError`], as when `lifetime` is zero.
pub async fn issue_device_certificate(
    member: &dyn Identity,
    clock: &dyn Clock,
    device: DeviceId,
    lifetime: Duration,
) -> Result<CoseSign1, MintError> {
    mint_capability_token(MintCapabilityToken {
        identity: member,
        clock,
        token_id: device_certificate_id(member.device_id(), &device),
        bearer: device,
        capability: CapabilityVerb(MEMBER_DEVICE_CAPABILITY.to_owned()),
        scope: CapabilityScope {
            kind: SCOPE_KIND.to_owned(),
            path: None,
        },
        expires: after(clock, lifetime),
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

/// Whose device a valid certificate says its bearer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertifiedDevice {
    /// The member, named by the hash of their key as a device is.
    pub member: DeviceId,
    /// When the certificate ends, in milliseconds since the Unix epoch.
    pub expires: u64,
}

/// Checks that `certificate` is valid now for `device`, which the caller has authenticated. Whether its member is to be trusted is for the caller to say.
///
/// `identity` lends its signature check and nothing of its own.
///
/// # Errors
///
/// [`CredentialRefusal`], naming the first check that failed.
pub async fn verify_device_certificate(
    identity: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    certificate: &CoseSign1,
    device: DeviceId,
) -> Result<CertifiedDevice, CredentialRefusal> {
    let claims = verify_direct(
        identity,
        clock,
        revocations,
        certificate,
        device,
        MEMBER_DEVICE_CAPABILITY,
        SCOPE_KIND,
    )
    .await?;
    if claims.scope.path.is_some() {
        return Err(CredentialRefusal::WrongScope);
    }
    Ok(CertifiedDevice {
        member: claims.issuer,
        expires: claims.expires,
    })
}
