//! The two commands a device sends an inviter, and the answer to both (`conformance/spec/invitations.md`).

use wire_mesh_kernel::wire::management::{ManageCommand, ManageOk, ManageParams};
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};

use crate::invitation::{read_routes, routes_value, Route, Secret};

/// The capability verb both commands are sent under. It names no authority: the secret, or having redeemed it, is what counts.
pub const INVITATION_VERB: &str = "peer:invitation";

const REDEEM: &str = "invitation.redeem";
const RENEW: &str = "invitation.renew";

pub(crate) fn scope() -> CapabilityScope {
    CapabilityScope {
        kind: "peer".to_owned(),
        path: None,
    }
}

type Params = CanonicalMap<String, CborValue>;

fn params<const N: usize>(entries: [(&str, Option<CborValue>); N]) -> Params {
    entries
        .into_iter()
        .filter_map(|(key, value)| Some((key.to_owned(), value?)))
        .collect()
}

fn token(token: &CoseSign1) -> CborValue {
    CborValue::Bytes(token.encode_to_vec())
}

fn read_token(params: &Params, key: &str) -> Result<Option<CoseSign1>, String> {
    match params.get(&key.to_owned()) {
        None => Ok(None),
        Some(CborValue::Bytes(bytes)) => CoseSign1::decode_bytes(bytes)
            .map(Some)
            .map_err(|error| format!("{key}: {error}")),
        Some(_) => Err(format!("{key} is not a byte string")),
    }
}

/// What a device asks of an inviter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ask {
    /// To redeem a secret. The certificate says whose device is asking, and is absent when the invitation is to give it one.
    Redeem {
        secret: Secret,
        certificate: Option<CoseSign1>,
    },
    /// For what it was given before, renewed.
    Renew { certificate: Option<CoseSign1> },
}

impl Ask {
    pub(crate) fn to_command(&self) -> ManageCommand {
        let (verb, secret, certificate) = match self {
            Ask::Redeem {
                secret,
                certificate,
            } => (REDEEM, Some(secret), certificate),
            Ask::Renew { certificate } => (RENEW, None, certificate),
        };
        ManageCommand {
            verb: CapabilityVerb(INVITATION_VERB.to_owned()),
            params: ManageParams::Json(params([
                ("verb", Some(CborValue::Text(verb.to_owned()))),
                (
                    "secret",
                    secret.map(|secret| CborValue::Bytes(secret.as_bytes().to_vec())),
                ),
                ("certificate", certificate.as_ref().map(token)),
            ])),
        }
    }

    pub(crate) fn from_command(command: &ManageCommand) -> Result<Self, String> {
        let ManageParams::Json(params) = &command.params else {
            return Err("it is another command".to_owned());
        };
        let certificate = read_token(params, "certificate")?;
        match command.params.command_verb() {
            REDEEM => {
                let secret = match params.get(&"secret".to_owned()) {
                    Some(CborValue::Bytes(bytes)) => Secret::from_slice(bytes),
                    _ => None,
                }
                .ok_or("it has no secret, or one of the wrong length")?;
                Ok(Ask::Redeem {
                    secret,
                    certificate,
                })
            }
            RENEW => Ok(Ask::Renew { certificate }),
            _ => Err("it is another command".to_owned()),
        }
    }
}

/// What an inviter gives a device that redeemed an invitation, and again whenever it renews.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The certificate of the inviter's device, which says which member it speaks for.
    pub inviter_certificate: CoseSign1,
    /// The inviter's grant to the device's member, when they are another member than the inviter.
    pub grant: Option<CoseSign1>,
    /// The device's own certificate, when it is the inviter's.
    pub certificate: Option<CoseSign1>,
    /// The ways to reach the inviter's device from now on, with tickets that name this device.
    pub routes: Vec<Route>,
}

impl Credentials {
    pub(crate) fn to_ok(&self) -> ManageOk {
        ManageOk {
            extra: params([
                (
                    "inviter-certificate",
                    Some(token(&self.inviter_certificate)),
                ),
                ("grant", self.grant.as_ref().map(token)),
                ("certificate", self.certificate.as_ref().map(token)),
                ("routes", Some(routes_value(&self.routes))),
            ]),
        }
    }

    pub(crate) fn from_ok(ok: &ManageOk) -> Result<Self, String> {
        Ok(Self {
            inviter_certificate: read_token(&ok.extra, "inviter-certificate")?
                .ok_or("it has no inviter-certificate")?,
            grant: read_token(&ok.extra, "grant")?,
            certificate: read_token(&ok.extra, "certificate")?,
            routes: read_routes(ok.extra.get(&"routes".to_owned()).cloned())?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire_mesh_kernel::domain::bytes_from_hex;
    use wire_mesh_kernel::wire::{decode_frame, Frame};

    #[test]
    fn the_commands_are_the_ones_the_vectors_hold() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../../conformance/frames.v1.json"))
                .expect("json");
        for name in [
            "manage_request_v1_invitation_redeem",
            "manage_request_v1_invitation_renew",
        ] {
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
            let ask = Ask::from_command(&request.command).expect(name);
            assert_eq!(matches!(ask, Ask::Redeem { .. }), name.ends_with("redeem"));
            assert_eq!(ask.to_command(), request.command);
            assert_eq!(request.scope, scope());
        }
    }
}
