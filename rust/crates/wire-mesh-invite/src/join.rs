//! The invitee's side: redeeming an invitation, and renewing what it gave.

use std::sync::Arc;
use std::time::Duration;

use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::domain::mint::MintError;
use wire_mesh_kernel::domain::{RevocationCheck, RevocationView};
use wire_mesh_kernel::ports::{Clock, CoreError, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::ManageOutcome;
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_relay::{dial, hand_on_relay_ticket, join_relay, JoinRelay};
use wire_mesh_tokio::domain::{HandlerRegistry, Session};

use crate::certificate::{issue_device_certificate, verify_device_certificate};
use crate::command::{scope, Ask, Credentials};
use crate::grant::verify_peer_grant;
use crate::invitation::{Invitation, Purpose, Route};

const DOMAIN: &str = "core/management";

/// How long an inviter has to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

/// The code a session gives when nothing answered in time, which no inviter sends.
const TIMEOUT_CODE: &str = "timeout";

/// Why an invitation, or a renewal, gave nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinError {
    /// The inviter refused, with the code of its answer.
    Refused(String),
    /// The inviter could not be reached: each route's address, and why it led nowhere.
    Unreachable(Vec<(String, String)>),
    /// The inviter's answer does not hold.
    BadAnswer(String),
    /// The invitation is for another member, and no member's key was given.
    NoMember,
    /// This device's certificate could not be signed.
    Certificate(MintError),
}

impl std::fmt::Display for JoinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            JoinError::Refused(code) => write!(f, "the inviter refused: {code}"),
            JoinError::Unreachable(routes) => {
                f.write_str("the inviter could not be reached")?;
                for (address, why) in routes {
                    write!(f, "; {address}: {why}")?;
                }
                Ok(())
            }
            JoinError::BadAnswer(why) => write!(f, "the inviter's answer does not hold: {why}"),
            JoinError::NoMember => {
                f.write_str("the invitation is for another member, which takes a member's key")
            }
            JoinError::Certificate(error) => write!(f, "no certificate for this device: {error}"),
        }
    }
}

impl std::error::Error for JoinError {}

/// What redeeming an invitation takes.
pub struct Join<'a> {
    /// The invitation.
    pub invitation: &'a Invitation,
    /// The key of the device joining.
    pub device: Arc<NodeIdentity>,
    /// The key of the member the device belongs to, which an invitation for one of the inviter's own devices does not need.
    pub member: Option<&'a dyn Identity>,
    /// The time what is issued and received is judged by.
    pub clock: &'a dyn Clock,
    /// How long the certificate this device shows the inviter lasts.
    pub certificate_lifetime: Duration,
}

/// What an invitation gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    /// What the inviter issued, checked.
    pub credentials: Credentials,
    /// The route that worked.
    pub route: Route,
}

/// How to send a request to an inviter: over a session with their device itself, or through a relay.
pub struct Via<'a> {
    /// The session.
    pub session: &'a Session,
    /// The inviter's device when the session is with a relay, else `None`.
    pub through_relay_to: Option<DeviceId>,
}

/// Whom an answer must come from and be for.
#[derive(Debug, Clone, Copy)]
struct Expected {
    inviter: DeviceId,
    inviter_device: DeviceId,
    device: DeviceId,
    /// The member the device belongs to: the inviter, for one of the inviter's own.
    member: DeviceId,
}

impl Expected {
    async fn check(
        &self,
        identity: &dyn Identity,
        clock: &dyn Clock,
        revocations: &dyn RevocationCheck,
        credentials: &Credentials,
    ) -> Result<(), String> {
        let certified = verify_device_certificate(
            identity,
            clock,
            revocations,
            &credentials.inviter_certificate,
            self.inviter_device,
        )
        .await
        .map_err(|error| format!("the inviter's certificate: {error}"))?;
        if certified.member != self.inviter {
            return Err("the inviter's certificate is another member's".to_owned());
        }
        if self.member == self.inviter {
            let certificate = credentials
                .certificate
                .as_ref()
                .ok_or("it has no certificate for this device")?;
            let own =
                verify_device_certificate(identity, clock, revocations, certificate, self.device)
                    .await
                    .map_err(|error| format!("this device's certificate: {error}"))?;
            if own.member != self.inviter {
                return Err("this device's certificate is another member's".to_owned());
            }
            return Ok(());
        }
        let grant = credentials.grant.as_ref().ok_or("it has no grant")?;
        verify_peer_grant(
            identity,
            clock,
            revocations,
            grant,
            self.inviter,
            self.member,
        )
        .await
        .map(|_| ())
        .map_err(|error| format!("the grant: {error}"))
    }
}

enum Asked {
    Given(Box<Credentials>),
    Refused(String),
    BadAnswer(String),
    NoAnswer(String),
}

async fn ask(via: &Via<'_>, ask: &Ask) -> Asked {
    let (command, scope, timeout) = (ask.to_command(), scope(), Some(ANSWER_TIMEOUT));
    let outcome = match via.through_relay_to {
        None => {
            via.session
                .send_manage_request(command, scope, None, timeout)
                .await
        }
        Some(device) => {
            via.session
                .send_manage_request_via(device, command, scope, None, timeout)
                .await
        }
    };
    match outcome {
        Err(error) => Asked::NoAnswer(error.to_string()),
        Ok(ManageOutcome::Error(error)) if error.code == TIMEOUT_CODE => {
            Asked::NoAnswer("no answer in time".to_owned())
        }
        Ok(ManageOutcome::Error(error)) => Asked::Refused(error.code),
        Ok(ManageOutcome::Ok(ok)) => match Credentials::from_ok(&ok) {
            Ok(credentials) => Asked::Given(Box::new(credentials)),
            Err(why) => Asked::BadAnswer(why),
        },
    }
}

/// Asks the inviter over the one route.
async fn ask_over(route: &Route, join: &Join<'_>, question: &Ask) -> Result<Asked, String> {
    let inviter = join.invitation.device;
    match route {
        Route::Direct { address } => {
            let connection = dial(&join.device, inviter, address)
                .await
                .map_err(|error| error.to_string())?;
            let (session, _events) = Session::accept(
                connection,
                [DOMAIN.to_owned()],
                HandlerRegistry::new().registered_only(),
            )
            .await
            .map_err(|error| error.to_string())?;
            let via = Via {
                session: &session,
                through_relay_to: None,
            };
            let asked = ask(&via, question).await;
            // The connection is finished with either way.
            let _ = session.close().await;
            Ok(asked)
        }
        Route::Relay {
            address,
            relay,
            ticket,
        } => {
            let ticket = async {
                let carrier = join.invitation.secret.ticket_key()?;
                hand_on_relay_ticket(&carrier, ticket, *join.device.device_id()).await
            }
            .await
            .map_err(|error: CoreError| error.to_string())?;
            let membership = join_relay(JoinRelay {
                address: address.clone(),
                relay: *relay,
                identity: Arc::clone(&join.device),
                token: Some(ticket),
                domains: vec![DOMAIN.to_owned()],
                registry: HandlerRegistry::new().registered_only(),
                on_token_refused: None,
                direct: None,
            })
            .await
            .map_err(|error| error.to_string())?;
            let via = Via {
                session: &membership.session,
                through_relay_to: Some(inviter),
            };
            let asked = ask(&via, question).await;
            // The connection is finished with either way.
            let _ = membership.session.close().await;
            Ok(asked)
        }
    }
}

/// Redeems an invitation, trying each of its routes in turn until the inviter answers.
///
/// The connection proves this device's key to the inviter and the inviter's to this device, and seals the secret from any relay between them. Asking again from the same device after an answer was lost gives the same again.
///
/// # Errors
///
/// [`JoinError`].
pub async fn join(join: Join<'_>) -> Result<Joined, JoinError> {
    let invitation = join.invitation;
    let device = *join.device.device_id();
    let (member, certificate) = match (&invitation.purpose, join.member) {
        (Purpose::OwnDevice, _) => (invitation.member, None),
        (Purpose::Peer { .. }, None) => return Err(JoinError::NoMember),
        (Purpose::Peer { .. }, Some(member)) => (
            *member.device_id(),
            Some(
                issue_device_certificate(member, join.clock, device, join.certificate_lifetime)
                    .await
                    .map_err(JoinError::Certificate)?,
            ),
        ),
    };
    let question = Ask::Redeem {
        secret: invitation.secret.clone(),
        certificate,
    };
    let expected = Expected {
        inviter: invitation.member,
        inviter_device: invitation.device,
        device,
        member,
    };
    let mut unreachable = Vec::new();
    for route in &invitation.routes {
        let why = match ask_over(route, &join, &question).await {
            Ok(Asked::Given(credentials)) => {
                expected
                    .check(
                        &*join.device,
                        join.clock,
                        &RevocationView::new(),
                        &credentials,
                    )
                    .await
                    .map_err(JoinError::BadAnswer)?;
                return Ok(Joined {
                    credentials: *credentials,
                    route: route.clone(),
                });
            }
            Ok(Asked::Refused(code)) => return Err(JoinError::Refused(code)),
            Ok(Asked::BadAnswer(why)) => return Err(JoinError::BadAnswer(why)),
            Ok(Asked::NoAnswer(why)) | Err(why) => why,
        };
        let (Route::Direct { address } | Route::Relay { address, .. }) = route;
        unreachable.push((address.clone(), why));
    }
    Err(JoinError::Unreachable(unreachable))
}

/// Asks the inviter to renew what an invitation gave `device`. `certificate` is the device's own from its member, or `None` when the inviter is the member.
///
/// # Errors
///
/// [`JoinError`].
pub async fn renew(
    via: Via<'_>,
    device: &dyn Identity,
    clock: &dyn Clock,
    revocations: &dyn RevocationCheck,
    inviter: DeviceId,
    inviter_device: DeviceId,
    certificate: Option<&CoseSign1>,
) -> Result<Credentials, JoinError> {
    let own = *device.device_id();
    let member = match certificate {
        None => inviter,
        Some(certificate) => {
            certificate
                .decode_claims()
                .map_err(|error| JoinError::BadAnswer(error.to_string()))?
                .issuer
        }
    };
    let question = Ask::Renew {
        certificate: certificate.cloned(),
    };
    match ask(&via, &question).await {
        Asked::Given(credentials) => {
            Expected {
                inviter,
                inviter_device,
                device: own,
                member,
            }
            .check(device, clock, revocations, &credentials)
            .await
            .map_err(JoinError::BadAnswer)?;
            Ok(*credentials)
        }
        Asked::Refused(code) => Err(JoinError::Refused(code)),
        Asked::BadAnswer(why) => Err(JoinError::BadAnswer(why)),
        Asked::NoAnswer(why) => Err(JoinError::Unreachable(vec![(String::new(), why)])),
    }
}
