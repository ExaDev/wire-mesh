//! What a group grants to another group or to a member of none, and how whoever bears it passes it on (`conformance/spec/grants.md`).

use sha2::{Digest, Sha256};
use wire_mesh_kernel::domain::cose::sign_cose_sign1;
use wire_mesh_kernel::domain::{widening, Limits, Widening};
use wire_mesh_kernel::ports::{Clock, CoreError, Identity};
use wire_mesh_kernel::wire::fields::{bytes, map, Fields};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::tokens::{CapabilityScope, CapabilityVerb, CoseSign1, TokenClaims};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::{decode_exact, to_vec};

use crate::record::{malformed, GrantHash, GroupId, RecordError};

/// The longest encoding of a [`Credential`] that is read, with everything it was passed on from. It leaves room beside it in a message that carries records.
pub const MAX_CREDENTIAL_BYTES: usize = 32 * 1024;

const GROUP_GRANT: &str = "group-grant";
const NONCE_BYTES: usize = 16;

/// What a group grants. It carries no signature: it counts while the group's admin chain names its [`GroupGrant::hash`], which takes the signatures of M admins, and a record of the chain that leaves the hash out withdraws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupGrant {
    /// The group that grants.
    pub group: GroupId,
    /// Random, so that what was withdrawn can be granted again without bringing back whatever was passed on from it.
    pub nonce: [u8; NONCE_BYTES],
    /// Who bears it: a member of any group or of none by the hash of their key, or a group by its id. Every member of that group may then use it.
    pub bearer: DeviceId,
    /// What the bearer may do.
    pub capability: CapabilityVerb,
    /// The ceiling: the widest scope in which the bearer, or anyone it is passed on to, may do it.
    pub scope: CapabilityScope,
    /// The depth: how many times it may be passed on. 0 keeps it with its bearer.
    pub delegations_remaining: u64,
    /// When it ends, in milliseconds since the Unix epoch.
    pub expires: u64,
    /// The encoded [`Credential`] borne by this group that this passes on, if it does not grant what is the group's own.
    pub parent: Option<Vec<u8>>,
}

impl GroupGrant {
    /// The grant as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let path = self.scope.path.clone().map(CborValue::Text);
        let scope = map([
            ("kind", Some(CborValue::Text(self.scope.kind.clone()))),
            ("path", path),
        ]);
        to_vec(&map([
            ("type", Some(CborValue::Text(GROUP_GRANT.to_owned()))),
            ("group", Some(bytes(&self.group.0))),
            ("nonce", Some(bytes(&self.nonce))),
            ("bearer", Some(bytes(&self.bearer.0))),
            (
                "capability",
                Some(CborValue::Text(self.capability.0.clone())),
            ),
            ("scope", Some(scope)),
            (
                "delegations-remaining",
                Some(CborValue::UInt(self.delegations_remaining)),
            ),
            ("expires", Some(CborValue::UInt(self.expires))),
            ("parent", self.parent.as_deref().map(bytes)),
        ]))
    }

    /// What the admin chain names it by, in [`Terms::grants`](crate::Terms::grants).
    #[must_use]
    pub fn hash(&self) -> GrantHash {
        GrantHash(Sha256::digest(self.encode()).into())
    }

    fn read(value: CborValue) -> Result<Self, RecordError> {
        let mut fields = Fields::of(value)?;
        if fields.text("type")? != GROUP_GRANT {
            return Err(malformed("it is no grant"));
        }
        let mut scope = fields.map("scope")?;
        let grant = GroupGrant {
            group: GroupId(fields.hash("group")?),
            nonce: fields
                .bytes("nonce")?
                .try_into()
                .map_err(|_| malformed(format!("nonce does not hold {NONCE_BYTES} bytes")))?,
            bearer: DeviceId(fields.hash("bearer")?),
            capability: CapabilityVerb(fields.text("capability")?),
            scope: CapabilityScope {
                kind: scope.text("kind")?,
                path: scope.has("path").then(|| scope.text("path")).transpose()?,
            },
            delegations_remaining: fields.uint("delegations-remaining")?,
            expires: fields.uint("expires")?,
            parent: fields
                .has("parent")
                .then(|| fields.bytes("parent"))
                .transpose()?,
        };
        scope.finish()?;
        fields.finish()?;
        CapabilityVerb::validate(&grant.capability.0)
            .map_err(|error| malformed(error.to_string()))?;
        grant
            .scope
            .validate()
            .map_err(|error| malformed(error.to_string()))?;
        Ok(grant)
    }

    pub(crate) fn limits(&self) -> Limits<'_> {
        Limits {
            capability: &self.capability,
            scope: &self.scope,
            expires: self.expires,
            delegations_remaining: Some(self.delegations_remaining),
        }
    }

    /// Checks what an admin who is asked to sign for it can see of it alone: that it can be read, and only narrows what it passes on, borne by this group.
    pub(crate) fn check(&self) -> Result<(), GrantError> {
        Credential::decode(&self.encode())?;
        let Some(parent) = &self.parent else {
            return Ok(());
        };
        let parent = Credential::decode(parent)?;
        may_pass_on(&parent, self.limits())?;
        if parent.bearer()? != DeviceId(self.group.0) {
            return Err(GrantError::NotTheBearer);
        }
        Ok(())
    }
}

/// Why nothing is granted or passed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantError {
    /// A credential cannot be read.
    Malformed(RecordError),
    /// It would go further than what it passes on.
    Widened(Widening),
    /// The grant is another group's to make.
    OtherGroup,
    /// What it would pass on is not borne by the group.
    NotTheBearer,
    /// It would have ended already.
    Expired,
    /// The key failed to sign.
    Key(CoreError),
}

impl std::fmt::Display for GrantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GrantError::Malformed(error) => write!(f, "{error}"),
            GrantError::Widened(widening) => write!(f, "{}", widened(*widening)),
            GrantError::OtherGroup => f.write_str("it is another group's to make"),
            GrantError::NotTheBearer => {
                f.write_str("the group does not bear what the grant would pass on")
            }
            GrantError::Expired => f.write_str("it would have ended already"),
            GrantError::Key(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for GrantError {}

impl From<RecordError> for GrantError {
    fn from(error: RecordError) -> Self {
        GrantError::Malformed(error)
    }
}

pub(crate) fn widened(widening: Widening) -> &'static str {
    match widening {
        Widening::Capability => "it passes on another capability than was granted",
        Widening::Scope => "it passes on a wider scope than was granted",
        Widening::Expiry => "it ends later than what it was passed on from",
        Widening::Depth => "it was passed on more often than was granted",
    }
}

fn may_pass_on(parent: &Credential, child: Limits<'_>) -> Result<(), GrantError> {
    let widened = match parent {
        Credential::Grant(grant) => widening(child, grant.limits()),
        Credential::Token(token) => widening(child, (&claims_of(token)?).into()),
    };
    widened.map_or(Ok(()), |widened| Err(GrantError::Widened(widened)))
}

pub(crate) fn claims_of(token: &CoseSign1) -> Result<TokenClaims, RecordError> {
    token
        .decode_claims()
        .map_err(|error| malformed(error.to_string()))
}

/// What somebody shows for what they may do: a group's grant, or a token by which a member granted it or passed it on. Each holds what it was passed on from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// Granted or passed on by a group.
    Grant(GroupGrant),
    /// Granted or passed on by one member.
    Token(CoseSign1),
}

impl From<GroupGrant> for Credential {
    fn from(grant: GroupGrant) -> Self {
        Credential::Grant(grant)
    }
}

impl From<CoseSign1> for Credential {
    fn from(token: CoseSign1) -> Self {
        Credential::Token(token)
    }
}

/// What a member passes on, as [`Credential::pass_on`] signs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassOn {
    /// Names the token in a revocation, by which its issuer takes it back. Unique for each.
    pub token_id: Vec<u8>,
    /// To whom: a member by the hash of their key, or a group by its id.
    pub bearer: DeviceId,
    /// Within the scope of what is passed on.
    pub scope: CapabilityScope,
    /// How many times more it may be passed on, which is fewer than before.
    pub delegations_remaining: u64,
    /// When it ends, in milliseconds since the Unix epoch, which is no later than before.
    pub expires: u64,
}

impl Credential {
    /// The credential as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Credential::Grant(grant) => grant.encode(),
            Credential::Token(token) => token.encode_to_vec(),
        }
    }

    /// Reads what [`Credential::encode`] wrote. This checks its form, and nothing of whether it holds or of what it was passed on from.
    ///
    /// # Errors
    ///
    /// [`RecordError`].
    pub fn decode(encoded: &[u8]) -> Result<Self, RecordError> {
        if encoded.len() > MAX_CREDENTIAL_BYTES {
            return Err(RecordError::TooLong);
        }
        // A grant is a map and a token is a list, so no bytes are both.
        match decode_exact(encoded).map_err(|error| malformed(error.to_string()))? {
            value @ CborValue::Map(_) => GroupGrant::read(value).map(Credential::Grant),
            _ => CoseSign1::decode_bytes(encoded)
                .map(Credential::Token)
                .map_err(|error| malformed(error.to_string())),
        }
    }

    pub(crate) fn bearer(&self) -> Result<DeviceId, RecordError> {
        Ok(match self {
            Credential::Grant(grant) => grant.bearer,
            Credential::Token(token) => claims_of(token)?.bearer,
        })
    }

    /// Passes this on, signed by the member whose key is `member`, who bears it or belongs to the group that does. Whether they do is for whoever is shown it to check.
    ///
    /// # Errors
    ///
    /// [`GrantError`], as when it would go further than this does.
    pub async fn pass_on(
        &self,
        member: &dyn Identity,
        clock: &dyn Clock,
        options: PassOn,
    ) -> Result<CoseSign1, GrantError> {
        let capability = match self {
            Credential::Grant(grant) => grant.capability.clone(),
            Credential::Token(token) => claims_of(token)?.capability,
        };
        let claims = TokenClaims {
            token_id: options.token_id,
            issuer: *member.device_id(),
            issuer_key: member.identity_key().clone(),
            bearer: options.bearer,
            capability,
            scope: options.scope,
            expires: options.expires,
            not_before: None,
            valid_until: None,
            conditions: None,
            parent: Some(self.encode()),
            delegations_remaining: Some(options.delegations_remaining),
            authorised_by: None,
            grants_capability: None,
            requests_capability: None,
            extra: CanonicalMap::new(),
        };
        may_pass_on(self, (&claims).into())?;
        if claims.expires <= clock.now_unix_ms() {
            return Err(GrantError::Expired);
        }
        let token = sign_cose_sign1(member, &claims.encode_to_vec())
            .await
            .map_err(GrantError::Key)?;
        // One too long to be read is refused here, where its issuer sees it.
        Credential::decode(&token.encode_to_vec())?;
        Ok(token)
    }
}
