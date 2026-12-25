//! Forwards to TCP services, by token.

use std::sync::Arc;

use rand::RngCore;
use tokio::net::TcpStream;
use wire_mesh_kernel::domain::mint::{mint_capability_token, MintCapabilityToken, MintError};
use wire_mesh_kernel::domain::tokens::verdict_authorises;
use wire_mesh_kernel::domain::{
    verify_capability_token, RevocationCheck, TokenRejection, TokenVerdict,
};
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};

use crate::host::{ForwardRefusal, ForwardRequest, ForwardTarget, ServiceConnection};
use crate::request::FORWARD_CONNECT_CAPABILITY;
use crate::service::Service;

/// The length of a grant's token-id, in bytes.
const TOKEN_ID_LENGTH: usize = 16;

/// Lets `bearer` have the services `scope` covers on `owner`, the device that offers them, until `expires` (milliseconds since the Unix epoch). [`Service::scope`] covers one service. `delegations` is how many times in a row the grant may be handed on, each time for no more than it covers.
///
/// # Errors
///
/// [`MintError`], as when `expires` is not in the future.
pub async fn mint_forward_grant(
    owner: &dyn Identity,
    clock: &dyn Clock,
    bearer: DeviceId,
    scope: CapabilityScope,
    expires: u64,
    delegations: u64,
) -> Result<CoseSign1, MintError> {
    let mut token_id = vec![0; TOKEN_ID_LENGTH];
    rand::rngs::OsRng.fill_bytes(&mut token_id);
    mint_capability_token(MintCapabilityToken {
        identity: owner,
        clock,
        token_id,
        bearer,
        capability: CapabilityVerb(FORWARD_CONNECT_CAPABILITY.to_owned()),
        scope,
        expires,
        not_before: None,
        delegations_remaining: Some(delegations),
        parent: None,
        conditions: None,
        authorised_by: None,
        grants_capability: None,
        requests_capability: None,
    })
    .await
}

/// Why a token does not give a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantRefusal {
    /// The token does not verify, or was issued to another device.
    Token(TokenRejection),
    /// The token is for something else.
    NotCovered,
    /// The token's chain starts at another device than the owner of the service.
    WrongRoot,
}

impl std::fmt::Display for GrantRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GrantRefusal::Token(rejection) => write!(f, "{rejection}"),
            GrantRefusal::NotCovered => f.write_str("the token does not cover the service"),
            GrantRefusal::WrongRoot => f.write_str("the token was not issued by the owner"),
        }
    }
}

impl std::error::Error for GrantRefusal {}

/// Checks that `token` gives `caller` the service `scope` names on the device of `owner`.
///
/// # Errors
///
/// [`GrantRefusal`], naming the first check that failed.
pub async fn verify_forward_grant(
    owner: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    token: &CoseSign1,
    caller: DeviceId,
    scope: &CapabilityScope,
) -> Result<(), GrantRefusal> {
    let verdict = verify_capability_token(owner, clock, revocations, token, Some(caller)).await;
    let covered = verdict_authorises(&verdict, FORWARD_CONNECT_CAPABILITY, scope);
    match verdict {
        TokenVerdict::Invalid(rejection) => Err(GrantRefusal::Token(rejection)),
        TokenVerdict::Valid { .. } if !covered => Err(GrantRefusal::NotCovered),
        // Anyone can sign themselves a token that passes every other check.
        TokenVerdict::Valid { root_issuer, .. } if root_issuer != *owner.device_id() => {
            Err(GrantRefusal::WrongRoot)
        }
        TokenVerdict::Valid { .. } => Ok(()),
    }
}

/// Connects to the TCP service a caller's token covers. A grant with a host and no port covers every port of that host, and one with no path covers everything this machine can reach, so give each caller the narrowest that serves it.
pub struct GrantedTcp {
    /// This device, whose grants count.
    pub owner: Arc<dyn Identity>,
    /// The time grants are checked against.
    pub clock: Arc<dyn Clock>,
    /// The grants that no longer count.
    pub revocations: Arc<dyn RevocationCheck>,
}

#[async_trait::async_trait]
impl ForwardTarget for GrantedTcp {
    async fn open(
        &self,
        request: ForwardRequest,
    ) -> Result<Box<dyn ServiceConnection>, ForwardRefusal> {
        let scope = request
            .service
            .scope()
            .map_err(|_| ForwardRefusal::Malformed)?;
        let token = request.token.ok_or(ForwardRefusal::NotAuthorised)?;
        verify_forward_grant(
            &*self.owner,
            &*self.clock,
            &*self.revocations,
            &token,
            request.caller,
            &scope,
        )
        .await
        .map_err(|_| ForwardRefusal::NotAuthorised)?;
        let Service::Tcp { host, port } = &request.service else {
            return Err(ForwardRefusal::NotAuthorised);
        };
        let connection = TcpStream::connect((host.as_str(), *port))
            .await
            .map_err(|_| ForwardRefusal::Unreachable)?;
        // What is carried was already sent in the pieces its sender chose.
        connection
            .set_nodelay(true)
            .map_err(|_| ForwardRefusal::Unreachable)?;
        Ok(Box::new(connection))
    }
}
