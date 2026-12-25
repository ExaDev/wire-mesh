//! The invitation itself, and the text it is sent as.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand::RngCore;
use sha2::{Digest, Sha256};
use wire_mesh_kernel::adapters::NodeIdentity;
use wire_mesh_kernel::domain::bytes_to_hex;
use wire_mesh_kernel::ports::CoreError;
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::{decode_exact, to_vec};
use zeroize::Zeroizing;

use crate::certificate::TOKEN_ID_BYTES;

/// The version of the invitation this crate reads and writes.
const VERSION: u64 = 1;

const SECRET_BYTES: usize = 32;
const ID_DOMAIN: &[u8] = b"wire-mesh invitation id";
const TICKET_KEY_DOMAIN: &[u8] = b"wire-mesh invitation ticket key";

/// The longest text read as an invitation: room for [`MAX_ROUTES`] routes, each with a ticket of a few links.
const MAX_TEXT_BYTES: usize = 16 * 1024;
pub(crate) const MAX_ROUTES: usize = 8;
/// A DNS name of the longest length (RFC 1035, section 2.3.4), a colon and a port.
const MAX_ADDRESS_BYTES: usize = 255 + 6;
pub(crate) const MAX_GROUP_BYTES: usize = 128;

/// Names an invitation without giving its secret away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InvitationId(pub [u8; TOKEN_ID_BYTES]);

impl std::fmt::Display for InvitationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&bytes_to_hex(&self.0))
    }
}

/// What the holder of an invitation has and nobody else does.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<[u8; SECRET_BYTES]>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret(of {})", self.id())
    }
}

impl Secret {
    pub(crate) fn generate() -> Self {
        let mut bytes = Zeroizing::new([0; SECRET_BYTES]);
        rand::thread_rng().fill_bytes(bytes.as_mut_slice());
        Self(bytes)
    }

    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        Some(Self(Zeroizing::new(bytes.try_into().ok()?)))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &*self.0
    }

    fn derive(&self, domain: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(domain);
        hash.update(self.0.as_slice());
        Zeroizing::new(hash.finalize().into())
    }

    /// The id of the invitation this is the secret of. It is a hash, so it can be stored and shown.
    #[must_use]
    pub fn id(&self) -> InvitationId {
        let mut id = [0; TOKEN_ID_BYTES];
        id.copy_from_slice(&self.derive(ID_DOMAIN)[..TOKEN_ID_BYTES]);
        InvitationId(id)
    }

    /// The key that bears the invitation's relay tickets. The device that will use the ticket is not known when it is minted, so the ticket goes to this key and whoever holds the secret hands it on.
    pub(crate) fn ticket_key(&self) -> Result<NodeIdentity, CoreError> {
        NodeIdentity::from_ed25519_secret(&self.derive(TICKET_KEY_DOMAIN)[..])
    }
}

/// What redeeming an invitation makes of the device that does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// A device of another member, who may then connect.
    Peer {
        /// The group the invitation is for. Redeeming it is no membership of the group.
        group: Option<String>,
    },
    /// A device of the inviter's own, which is certified by the inviter's key.
    OwnDevice,
}

/// One way to reach a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// At an address of its own.
    Direct {
        /// Its `host:port`.
        address: String,
    },
    /// Through a relay.
    Relay {
        /// The relay's `host:port`.
        address: String,
        /// The relay's device, which it must prove to be.
        relay: DeviceId,
        /// What admits the holder to the relay.
        ticket: CoseSign1,
    },
}

/// An invitation, to be sent privately to one person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    /// The member inviting, named by the hash of their key.
    pub member: DeviceId,
    /// The device that redeems the secret.
    pub device: DeviceId,
    /// The secret.
    pub secret: Secret,
    /// When the secret stops working, in milliseconds since the Unix epoch, by the inviter's clock.
    pub expires: u64,
    /// What it is for.
    pub purpose: Purpose,
    /// The ways to reach the inviter's device, best first.
    pub routes: Vec<Route>,
}

/// Why a text is not an invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvitationError {
    /// It is longer than an invitation can be.
    TooLong,
    /// It is of a version this crate does not read.
    Version(u64),
    /// It is not an invitation.
    Malformed(String),
}

impl std::fmt::Display for InvitationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InvitationError::TooLong => f.write_str("it is too long to be an invitation"),
            InvitationError::Version(version) => {
                write!(
                    f,
                    "it is an invitation of version {version}, which is not known here"
                )
            }
            InvitationError::Malformed(why) => write!(f, "it is not an invitation: {why}"),
        }
    }
}

impl std::error::Error for InvitationError {}

pub(crate) type Fields = CanonicalMap<CborValue, CborValue>;

/// The map of `entries`, whose keys are distinct.
pub(crate) fn fields<const N: usize>(entries: [(&str, Option<CborValue>); N]) -> Fields {
    let mut map = Fields::new();
    for (key, value) in entries {
        if let Some(value) = value {
            map.insert(CborValue::Text(key.to_owned()), value)
                .unwrap_or_else(|_| unreachable!("the keys are distinct constants"));
        }
    }
    map
}

pub(crate) fn take(fields: &mut Fields, key: &str) -> Option<CborValue> {
    fields.remove(&CborValue::Text(key.to_owned()))
}

pub(crate) fn device_field(value: Option<CborValue>, key: &str) -> Result<DeviceId, String> {
    match value {
        Some(CborValue::Bytes(bytes)) => bytes.as_slice().try_into().map(DeviceId).ok(),
        _ => None,
    }
    .ok_or_else(|| format!("{key} is not a device-id"))
}

pub(crate) fn token_field(value: CborValue, key: &str) -> Result<CoseSign1, String> {
    let CborValue::Bytes(bytes) = value else {
        return Err(format!("{key} is not a byte string"));
    };
    CoseSign1::decode_bytes(&bytes).map_err(|error| format!("{key}: {error}"))
}

fn text_field(value: Option<CborValue>, key: &str, longest: usize) -> Result<String, String> {
    match value {
        Some(CborValue::Text(text)) if !text.is_empty() && text.len() <= longest => Ok(text),
        _ => Err(format!("{key} is not text of 1 to {longest} bytes")),
    }
}

/// Whether `group` can be the path of a grant's scope and stay within what an invitation holds.
pub(crate) fn is_group_name(group: &str) -> bool {
    !group.is_empty()
        && group.len() <= MAX_GROUP_BYTES
        && !group.split('/').any(|part| part == "." || part == "..")
}

pub(crate) fn routes_value(routes: &[Route]) -> CborValue {
    CborValue::Array(
        routes
            .iter()
            .map(|route| {
                CborValue::Map(match route {
                    Route::Direct { address } => {
                        fields([("address", Some(CborValue::Text(address.clone())))])
                    }
                    Route::Relay {
                        address,
                        relay,
                        ticket,
                    } => fields([
                        ("address", Some(CborValue::Text(address.clone()))),
                        ("relay", Some(CborValue::Bytes(relay.0.to_vec()))),
                        ("ticket", Some(CborValue::Bytes(ticket.encode_to_vec()))),
                    ]),
                })
            })
            .collect(),
    )
}

pub(crate) fn read_routes(value: Option<CborValue>) -> Result<Vec<Route>, String> {
    let Some(CborValue::Array(values)) = value else {
        return Err("routes is not a list".to_owned());
    };
    if values.len() > MAX_ROUTES {
        return Err(format!("it has more than {MAX_ROUTES} routes"));
    }
    values
        .into_iter()
        .map(|value| {
            let CborValue::Map(mut route) = value else {
                return Err("a route is not a map".to_owned());
            };
            let address = text_field(take(&mut route, "address"), "address", MAX_ADDRESS_BYTES)?;
            let read = match (take(&mut route, "relay"), take(&mut route, "ticket")) {
                (None, None) => Route::Direct { address },
                (relay, Some(ticket)) => Route::Relay {
                    address,
                    relay: device_field(relay, "relay")?,
                    ticket: token_field(ticket, "ticket")?,
                },
                (Some(_), None) => return Err("a route has a relay and no ticket".to_owned()),
            };
            if route.is_empty() {
                Ok(read)
            } else {
                Err("a route has an unknown field".to_owned())
            }
        })
        .collect()
}

impl Invitation {
    /// The invitation as one word of text, which holds its secret.
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        let (group, own_device) = match &self.purpose {
            Purpose::Peer { group } => (group.clone(), None),
            Purpose::OwnDevice => (None, Some(CborValue::Bool(true))),
        };
        let encoded = Zeroizing::new(to_vec(&CborValue::Map(fields([
            ("version", Some(CborValue::UInt(VERSION))),
            ("member", Some(CborValue::Bytes(self.member.0.to_vec()))),
            ("device", Some(CborValue::Bytes(self.device.0.to_vec()))),
            (
                "secret",
                Some(CborValue::Bytes(self.secret.as_bytes().to_vec())),
            ),
            ("expires", Some(CborValue::UInt(self.expires))),
            ("group", group.map(CborValue::Text)),
            ("own-device", own_device),
            ("routes", Some(routes_value(&self.routes))),
        ]))));
        Zeroizing::new(URL_SAFE_NO_PAD.encode(&*encoded))
    }

    /// Reads what [`Invitation::to_text`] wrote, white space around it aside. That it has expired is not checked, because the inviter's clock decides.
    ///
    /// # Errors
    ///
    /// [`InvitationError`].
    pub fn from_text(text: &str) -> Result<Self, InvitationError> {
        let text = text.trim();
        if text.len() > MAX_TEXT_BYTES {
            return Err(InvitationError::TooLong);
        }
        let encoded = URL_SAFE_NO_PAD
            .decode(text)
            .map(Zeroizing::new)
            .map_err(|error| InvitationError::Malformed(error.to_string()))?;
        let CborValue::Map(mut map) = decode_exact(&encoded)
            .map_err(|error| InvitationError::Malformed(error.to_string()))?
        else {
            return Err(InvitationError::Malformed("it is not a map".to_owned()));
        };
        match take(&mut map, "version") {
            Some(CborValue::UInt(VERSION)) => {}
            Some(CborValue::UInt(other)) => return Err(InvitationError::Version(other)),
            _ => return Err(InvitationError::Malformed("it has no version".to_owned())),
        }
        Self::from_fields(map).map_err(InvitationError::Malformed)
    }

    fn from_fields(mut map: Fields) -> Result<Self, String> {
        let member = device_field(take(&mut map, "member"), "member")?;
        let device = device_field(take(&mut map, "device"), "device")?;
        let secret = match take(&mut map, "secret") {
            Some(CborValue::Bytes(bytes)) => Secret::from_slice(&Zeroizing::new(bytes)),
            _ => None,
        }
        .ok_or("its secret is missing or of the wrong length")?;
        let Some(CborValue::UInt(expires)) = take(&mut map, "expires") else {
            return Err("expires is not a time".to_owned());
        };
        let purpose = match (take(&mut map, "group"), take(&mut map, "own-device")) {
            (None, None) => Purpose::Peer { group: None },
            (None, Some(CborValue::Bool(true))) => Purpose::OwnDevice,
            (Some(CborValue::Text(group)), None) if is_group_name(&group) => {
                Purpose::Peer { group: Some(group) }
            }
            _ => return Err("what it is for is not clear".to_owned()),
        };
        let routes = read_routes(take(&mut map, "routes"))?;
        if routes.is_empty() {
            return Err("it has no route".to_owned());
        }
        if !map.is_empty() {
            return Err("it has an unknown field".to_owned());
        }
        Ok(Self {
            member,
            device,
            secret,
            expires,
            purpose,
            routes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invitation(purpose: Purpose) -> Invitation {
        Invitation {
            member: DeviceId([1; 32]),
            device: DeviceId([2; 32]),
            secret: Secret::generate(),
            expires: 1_900_000_000_000,
            purpose,
            routes: vec![
                Route::Direct {
                    address: "192.0.2.1:7443".to_owned(),
                },
                Route::Direct {
                    address: "peer.example:7443".to_owned(),
                },
            ],
        }
    }

    fn text_of(map: Fields) -> String {
        URL_SAFE_NO_PAD.encode(to_vec(&CborValue::Map(map)))
    }

    fn fields_of(invitation: &Invitation) -> Fields {
        let bytes = URL_SAFE_NO_PAD
            .decode(invitation.to_text().as_bytes())
            .expect("base64");
        match decode_exact(&bytes).expect("cbor") {
            CborValue::Map(map) => map,
            other => panic!("not a map: {other:?}"),
        }
    }

    #[test]
    fn an_invitation_reads_back_as_it_was_written() {
        for purpose in [
            Purpose::Peer { group: None },
            Purpose::Peer {
                group: Some("lab".to_owned()),
            },
            Purpose::OwnDevice,
        ] {
            let invitation = invitation(purpose);
            let text = invitation.to_text();
            assert_eq!(
                Invitation::from_text(&format!("  {}\n", *text)),
                Ok(invitation)
            );
        }
    }

    #[test]
    fn a_text_that_is_not_exactly_an_invitation_is_refused() {
        let good = invitation(Purpose::Peer { group: None });
        let changed = |key: &str, value: Option<CborValue>| {
            let mut map = fields_of(&good);
            take(&mut map, key);
            if let Some(value) = value {
                map.insert(CborValue::Text(key.to_owned()), value)
                    .expect("removed above");
            }
            Invitation::from_text(&text_of(map))
        };
        assert_eq!(
            changed("version", Some(CborValue::UInt(1))),
            Ok(good.clone())
        );
        assert_eq!(
            changed("version", Some(CborValue::UInt(2))),
            Err(InvitationError::Version(2))
        );
        for (key, value) in [
            ("version", None),
            ("member", Some(CborValue::Bytes(vec![1; 31]))),
            ("device", None),
            ("secret", Some(CborValue::Bytes(vec![1; 16]))),
            ("expires", Some(CborValue::Text("soon".to_owned()))),
            ("group", Some(CborValue::Text(String::new()))),
            ("group", Some(CborValue::Text("a/../b".to_owned()))),
            (
                "group",
                Some(CborValue::Text("g".repeat(MAX_GROUP_BYTES + 1))),
            ),
            ("own-device", Some(CborValue::Bool(false))),
            ("routes", Some(CborValue::Array(Vec::new()))),
            (
                "routes",
                Some(routes_value(&vec![good.routes[0].clone(); MAX_ROUTES + 1])),
            ),
            ("note", Some(CborValue::Null)),
        ] {
            assert!(
                matches!(
                    changed(key, value.clone()),
                    Err(InvitationError::Malformed(_))
                ),
                "{key}: {value:?}"
            );
        }
        assert_eq!(
            Invitation::from_text(&"A".repeat(MAX_TEXT_BYTES + 1)),
            Err(InvitationError::TooLong)
        );
        assert!(Invitation::from_text("not an invitation!").is_err());
    }

    #[test]
    fn neither_debug_nor_the_id_shows_the_secret() {
        let invitation = invitation(Purpose::OwnDevice);
        let shown = format!("{invitation:?} {}", invitation.secret.id());
        assert!(!shown.contains(&bytes_to_hex(invitation.secret.as_bytes())));
        assert!(!shown.contains(&format!("{:?}", invitation.secret.as_bytes())));
        assert!(!bytes_to_hex(invitation.secret.as_bytes())
            .contains(&invitation.secret.id().to_string()));
    }
}
