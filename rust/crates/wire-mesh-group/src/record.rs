//! The two kinds of record, their encoding and their signatures.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use wire_mesh_kernel::domain::bytes_to_hex;
use wire_mesh_kernel::domain::identity_key::{ed25519_public_key, es256_public_key};
use wire_mesh_kernel::domain::mint::MAX_EXACT_INTEGER;
use wire_mesh_kernel::ports::{CoreError, Identity};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};
use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue};
use wire_mesh_kernel::wire::{decode_exact, to_vec};

/// The longest encoding of a record that is read.
pub const MAX_RECORD_BYTES: usize = 64 * 1024;

/// The most admins a group may have, which bounds the signatures a host checks for one record.
pub const MAX_ADMINS: usize = 64;

/// The most freshness signers a group may have, which bounds the signatures a host checks for one statement.
pub const MAX_SIGNERS: usize = 64;

/// What every signature on a record covers before the record's payload, so that it is never taken for a signature on anything else.
const SIGNING_DOMAIN: &[u8] = b"wire-mesh group record";

const ADMIN_RECORD: &str = "group-admin-record";
const MEMBER_ENTRY: &str = "group-member-entry";
const ADMIT: &str = "admit";
const REMOVE: &str = "remove";
const HASH_BYTES: usize = 32;
const NONCE_BYTES: usize = 16;

macro_rules! hash_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; HASH_BYTES]);

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&bytes_to_hex(&self.0))
            }
        }
    };
}

hash_type! {
    /// Names a record: the SHA-256 of its payload. Signatures are outside it, so a record signed by other admins as well is the same record.
    RecordHash
}
hash_type! {
    /// Names a group: the hash of its founding record. Its text form, in lowercase hexadecimal, is the group's name in an invitation.
    GroupId
}
hash_type! {
    /// Names a grant made in the group's name: the SHA-256 of the grant.
    GrantHash
}

/// Why bytes are not a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    /// They are longer than [`MAX_RECORD_BYTES`].
    TooLong,
    /// They are not a record.
    Malformed(String),
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::TooLong => f.write_str("it is too long to be a group record"),
            RecordError::Malformed(why) => write!(f, "it is not a group record: {why}"),
        }
    }
}

impl std::error::Error for RecordError {}

pub(crate) fn malformed(why: impl Into<String>) -> RecordError {
    RecordError::Malformed(why.into())
}

/// Where a record stands in the admin chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// It founds a group.
    Founding {
        /// Random, so that the same admins can found another group on the same terms.
        nonce: [u8; NONCE_BYTES],
    },
    /// It follows another record.
    Following {
        /// The group.
        group: GroupId,
        /// One more than the number of the record before it. The founding record is number 0.
        number: u64,
        /// The record before it.
        previous: RecordHash,
    },
}

/// What a group's admins have agreed, which each record of the admin chain states in full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terms {
    /// The admins, by the hash of the key each signs with.
    pub admins: BTreeMap<DeviceId, IdentityKey>,
    /// M: how many admins sign a record that follows this one.
    pub admin_threshold: usize,
    /// K: how many admins it takes to admit a member.
    pub member_threshold: usize,
    /// Who signs statements that the records a host holds are current: one, or 3f+1.
    pub freshness_signers: BTreeSet<DeviceId>,
    /// The grants in force in the group's name, each a [`GroupGrant`](crate::GroupGrant). A grant is withdrawn by a record that leaves it out.
    pub grants: BTreeSet<GrantHash>,
}

impl Terms {
    /// Terms under which `admins` admit members one at a time, with no grants.
    #[must_use]
    pub fn new(
        admins: impl IntoIterator<Item = IdentityKey>,
        admin_threshold: usize,
        freshness_signers: impl IntoIterator<Item = DeviceId>,
    ) -> Self {
        Terms {
            admins: admins.into_iter().map(|key| (key_id(&key), key)).collect(),
            admin_threshold,
            member_threshold: 1,
            freshness_signers: freshness_signers.into_iter().collect(),
            grants: BTreeSet::new(),
        }
    }

    /// Checks the rules that need no other record.
    fn check(&self) -> Result<(), String> {
        let admins = self.admins.len();
        if admins == 0 || admins > MAX_ADMINS {
            return Err(format!("a group has 1 to {MAX_ADMINS} admins"));
        }
        for key in self.admins.values() {
            match key.alg {
                IdentityKey::ALG_ED25519 => ed25519_public_key(&key.public_key).map(|_| ()),
                IdentityKey::ALG_ES256 => es256_public_key(&key.public_key).map(|_| ()),
                other => Err(CoreError::Crypto(format!("algorithm {other} is not known"))),
            }
            .map_err(|error| format!("an admin's key cannot be used: {error}"))?;
        }
        let threshold = self.admin_threshold;
        // Two sets of more than half always share an admin, and fewer than all leaves one that can be lost. Neither is possible with fewer than three.
        let enough = if admins < 3 {
            threshold == admins
        } else {
            threshold > admins / 2 && threshold < admins
        };
        if !enough {
            return Err(format!(
                "{threshold} of {admins} admins is not more than half and fewer than all of at least three, nor all of fewer"
            ));
        }
        if self.member_threshold == 0 || self.member_threshold > admins {
            return Err(format!(
                "{} of {admins} admins cannot admit a member",
                self.member_threshold
            ));
        }
        let signers = self.freshness_signers.len();
        if signers % 3 != 1 || signers > MAX_SIGNERS {
            return Err(format!(
                "a group has one freshness signer or 3f+1 of them, up to {MAX_SIGNERS}"
            ));
        }
        Ok(())
    }
}

/// What a record of the admin chain says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminClaims {
    /// Where it stands.
    pub place: Place,
    /// What holds from this record on.
    pub terms: Terms,
    /// The admins of the record before who are not admins any more, each with the last entry of their log that still counts, or `None` when no entry does.
    pub removed: BTreeMap<DeviceId, Option<RecordHash>>,
    /// Present when the record replaces the freshness signers without waiting for the old ones, who cannot be reached: the last entries of the admins' logs that the new ones start from. A host cut off from the record can then go by the old signers for longer than the freshness window.
    pub forced_start: Option<BTreeSet<RecordHash>>,
}

impl AdminClaims {
    /// The founding record of a new group on `terms`.
    #[must_use]
    pub fn founding(nonce: [u8; NONCE_BYTES], terms: Terms) -> Self {
        AdminClaims {
            place: Place::Founding { nonce },
            terms,
            removed: BTreeMap::new(),
            forced_start: None,
        }
    }

    /// The record's number, 0 for the founding one.
    #[must_use]
    pub fn number(&self) -> u64 {
        match self.place {
            Place::Founding { .. } => 0,
            Place::Following { number, .. } => number,
        }
    }
}

/// What an entry of an admin's log does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Admits the member.
    Admit {
        /// The removals of the member that the admin has seen. The admission counts only if every removal that counts is among them.
        removals: BTreeSet<RecordHash>,
    },
    /// Removes the member.
    Remove,
}

/// What an entry of an admin's log says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryClaims {
    /// The group.
    pub group: GroupId,
    /// The admin whose log it is in, who signs it.
    pub admin: DeviceId,
    /// One more than the number of the entry before it. The first is number 0.
    pub number: u64,
    /// The entry before it, which only the first lacks.
    pub previous: Option<RecordHash>,
    /// The member it is about.
    pub member: DeviceId,
    /// What it does.
    pub action: Action,
}

/// What a record says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claims {
    /// It is a record of the admin chain.
    Admin(AdminClaims),
    /// It is an entry of an admin's log.
    Entry(EntryClaims),
}

impl From<AdminClaims> for Claims {
    fn from(claims: AdminClaims) -> Self {
        Claims::Admin(claims)
    }
}

impl From<EntryClaims> for Claims {
    fn from(claims: EntryClaims) -> Self {
        Claims::Entry(claims)
    }
}

/// A record and who signed it. Reading one checks its form and nothing of its signatures, which [`Group::accept`](crate::Group::accept) does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    claims: Claims,
    payload: Vec<u8>,
    signatures: BTreeMap<DeviceId, Vec<u8>>,
}

/// The device-id of `key`.
pub(crate) fn key_id(key: &IdentityKey) -> DeviceId {
    DeviceId(Sha256::digest(&key.public_key).into())
}

/// The bytes a signature on a record with this payload covers.
pub(crate) fn signing_input(payload: &[u8]) -> Vec<u8> {
    [SIGNING_DOMAIN, payload].concat()
}

impl Record {
    fn unsigned(claims: Claims) -> Self {
        Record {
            payload: to_vec(&claims_value(&claims)),
            claims,
            signatures: BTreeMap::new(),
        }
    }

    /// Signs `claims`. This is the bare signature, and nothing here remembers it: use it to found a group. After that sign through an [`Admin`](crate::Admin), since an admin who signs two records with one number has broken the group.
    ///
    /// # Errors
    ///
    /// The error `identity.sign` returns.
    pub async fn sign(identity: &dyn Identity, claims: Claims) -> Result<Self, CoreError> {
        let mut record = Self::unsigned(claims);
        let signature = identity.sign(&signing_input(&record.payload)).await?;
        record.signatures.insert(*identity.device_id(), signature);
        Ok(record)
    }

    /// Adds the signatures `other` carries when it is the same record, which gathers what the admins signed one by one. Returns whether it is.
    ///
    /// Nothing is verified here, and the first signature under an admin's name stays. Take each from the admin who made it: a wrong one is passed over when the record is taken, so it only leaves the record one short.
    pub fn merge(&mut self, other: &Record) -> bool {
        if self.payload != other.payload {
            return false;
        }
        for (signer, signature) in &other.signatures {
            self.signatures
                .entry(*signer)
                .or_insert_with(|| signature.clone());
        }
        true
    }

    /// The record's hash.
    #[must_use]
    pub fn hash(&self) -> RecordHash {
        RecordHash(Sha256::digest(&self.payload).into())
    }

    /// The group it belongs to, which for a founding record is the one it founds.
    #[must_use]
    pub fn group(&self) -> GroupId {
        match &self.claims {
            Claims::Admin(AdminClaims {
                place: Place::Founding { .. },
                ..
            }) => GroupId(self.hash().0),
            Claims::Admin(AdminClaims {
                place: Place::Following { group, .. },
                ..
            })
            | Claims::Entry(EntryClaims { group, .. }) => *group,
        }
    }

    /// What it says.
    #[must_use]
    pub fn claims(&self) -> &Claims {
        &self.claims
    }

    /// Whose signatures it carries, whether or not they verify.
    pub fn signers(&self) -> impl Iterator<Item = &DeviceId> {
        self.signatures.keys()
    }

    /// The bytes its hash and its signatures cover.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub(crate) fn signatures(&self) -> &BTreeMap<DeviceId, Vec<u8>> {
        &self.signatures
    }

    pub(crate) fn set_signatures(&mut self, signatures: BTreeMap<DeviceId, Vec<u8>>) {
        self.signatures = signatures;
    }

    /// The record as bytes, to be kept or passed on.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let signatures = self
            .signatures
            .iter()
            .map(|(signer, signature)| {
                map([
                    ("signer", Some(bytes(&signer.0))),
                    ("signature", Some(bytes(signature))),
                ])
            })
            .collect();
        to_vec(&map([
            ("payload", Some(bytes(&self.payload))),
            ("signatures", Some(CborValue::Array(signatures))),
        ]))
    }

    /// Reads what [`Record::encode`] wrote.
    ///
    /// # Errors
    ///
    /// [`RecordError`], also for a record whose own terms no group may have.
    pub fn decode(encoded: &[u8]) -> Result<Self, RecordError> {
        if encoded.len() > MAX_RECORD_BYTES {
            return Err(RecordError::TooLong);
        }
        let mut fields = Fields::read(encoded)?;
        let payload = fields.bytes("payload")?;
        let mut signatures = Vec::new();
        for value in fields.array("signatures")? {
            let mut one = Fields::of(value)?;
            signatures.push((DeviceId(one.hash("signer")?), one.bytes("signature")?));
            one.finish()?;
        }
        fields.finish()?;
        if signatures.len() > MAX_ADMINS {
            return Err(malformed("it has more signatures than a group has admins"));
        }
        Ok(Record {
            claims: read_claims(Fields::read(&payload)?)?,
            payload,
            signatures: ascending(signatures, "signatures", |(signer, _)| *signer)?
                .into_iter()
                .collect(),
        })
    }
}

pub(crate) fn bytes(value: &[u8]) -> CborValue {
    CborValue::Bytes(value.to_vec())
}

fn count(value: usize) -> CborValue {
    CborValue::UInt(value as u64)
}

pub(crate) fn hashes<'a>(values: impl IntoIterator<Item = &'a [u8; HASH_BYTES]>) -> CborValue {
    CborValue::Array(values.into_iter().map(|hash| bytes(hash)).collect())
}

/// The map of `entries`, whose keys are distinct.
pub(crate) fn map<const N: usize>(entries: [(&str, Option<CborValue>); N]) -> CborValue {
    let mut map = CanonicalMap::new();
    for (key, value) in entries {
        if let Some(value) = value {
            map.insert(CborValue::Text(key.to_owned()), value)
                .unwrap_or_else(|_| unreachable!("the keys are distinct constants"));
        }
    }
    CborValue::Map(map)
}

/// A key as a record writes it.
pub(crate) fn key_value(key: &IdentityKey) -> CborValue {
    map([
        ("alg", Some(CborValue::Int(key.alg))),
        ("public-key", Some(bytes(&key.public_key))),
    ])
}

fn claims_value(claims: &Claims) -> CborValue {
    match claims {
        Claims::Admin(claims) => {
            let (nonce, group, previous) = match &claims.place {
                Place::Founding { nonce } => (Some(bytes(nonce)), None, None),
                Place::Following {
                    group, previous, ..
                } => (None, Some(bytes(&group.0)), Some(bytes(&previous.0))),
            };
            let terms = &claims.terms;
            let admins = terms.admins.values().map(key_value);
            let removed = claims.removed.iter().map(|(admin, last)| {
                map([
                    ("admin", Some(bytes(&admin.0))),
                    ("last-entry", last.as_ref().map(|hash| bytes(&hash.0))),
                ])
            });
            map([
                ("type", Some(CborValue::Text(ADMIN_RECORD.to_owned()))),
                ("nonce", nonce),
                ("group", group),
                ("number", Some(CborValue::UInt(claims.number()))),
                ("previous", previous),
                ("admins", Some(CborValue::Array(admins.collect()))),
                ("admin-threshold", Some(count(terms.admin_threshold))),
                ("member-threshold", Some(count(terms.member_threshold))),
                (
                    "freshness-signers",
                    Some(hashes(terms.freshness_signers.iter().map(|id| &id.0))),
                ),
                (
                    "grants",
                    Some(hashes(terms.grants.iter().map(|hash| &hash.0))),
                ),
                ("removed", Some(CborValue::Array(removed.collect()))),
                (
                    "forced-start",
                    claims
                        .forced_start
                        .as_ref()
                        .map(|start| hashes(start.iter().map(|hash| &hash.0))),
                ),
            ])
        }
        Claims::Entry(claims) => {
            let (action, removals) = match &claims.action {
                Action::Admit { removals } => {
                    (ADMIT, Some(hashes(removals.iter().map(|hash| &hash.0))))
                }
                Action::Remove => (REMOVE, None),
            };
            map([
                ("type", Some(CborValue::Text(MEMBER_ENTRY.to_owned()))),
                ("group", Some(bytes(&claims.group.0))),
                ("admin", Some(bytes(&claims.admin.0))),
                ("number", Some(CborValue::UInt(claims.number))),
                (
                    "previous",
                    claims.previous.as_ref().map(|hash| bytes(&hash.0)),
                ),
                ("member", Some(bytes(&claims.member.0))),
                ("action", Some(CborValue::Text(action.to_owned()))),
                ("removals", removals),
            ])
        }
    }
}

/// A map read field by field, so that one nothing reads is refused.
pub(crate) struct Fields(CanonicalMap<CborValue, CborValue>);

impl Fields {
    pub(crate) fn read(encoded: &[u8]) -> Result<Self, RecordError> {
        Self::of(decode_exact(encoded).map_err(|error| malformed(error.to_string()))?)
    }

    pub(crate) fn of(value: CborValue) -> Result<Self, RecordError> {
        match value {
            CborValue::Map(map) => Ok(Fields(map)),
            _ => Err(malformed("a part of it is not a map")),
        }
    }

    fn optional(&mut self, key: &str) -> Option<CborValue> {
        self.0.remove(&CborValue::Text(key.to_owned()))
    }

    fn take(&mut self, key: &str) -> Result<CborValue, RecordError> {
        self.optional(key)
            .ok_or_else(|| malformed(format!("it has no {key}")))
    }

    pub(crate) fn bytes(&mut self, key: &str) -> Result<Vec<u8>, RecordError> {
        match self.take(key)? {
            CborValue::Bytes(bytes) => Ok(bytes),
            _ => Err(malformed(format!("{key} is not a byte string"))),
        }
    }

    pub(crate) fn hash(&mut self, key: &str) -> Result<[u8; HASH_BYTES], RecordError> {
        let value = self.take(key)?;
        hash_of(value, key)
    }

    fn optional_hash(&mut self, key: &str) -> Result<Option<[u8; HASH_BYTES]>, RecordError> {
        self.optional(key)
            .map(|value| hash_of(value, key))
            .transpose()
    }

    pub(crate) fn text(&mut self, key: &str) -> Result<String, RecordError> {
        match self.take(key)? {
            CborValue::Text(text) => Ok(text),
            _ => Err(malformed(format!("{key} is not text"))),
        }
    }

    pub(crate) fn uint(&mut self, key: &str) -> Result<u64, RecordError> {
        match self.take(key)? {
            CborValue::UInt(value) if value <= MAX_EXACT_INTEGER => Ok(value),
            _ => Err(malformed(format!(
                "{key} is not a whole number up to 2^53 - 1"
            ))),
        }
    }

    fn count(&mut self, key: &str) -> Result<usize, RecordError> {
        usize::try_from(self.uint(key)?).map_err(|_| malformed(format!("{key} is too large")))
    }

    pub(crate) fn array(&mut self, key: &str) -> Result<Vec<CborValue>, RecordError> {
        match self.take(key)? {
            CborValue::Array(values) => Ok(values),
            _ => Err(malformed(format!("{key} is not a list"))),
        }
    }

    fn hashes(&mut self, key: &str) -> Result<Vec<[u8; HASH_BYTES]>, RecordError> {
        let values = self
            .array(key)?
            .into_iter()
            .map(|value| hash_of(value, key))
            .collect::<Result<_, _>>()?;
        ascending(values, key, |hash| *hash)
    }

    pub(crate) fn map(&mut self, key: &str) -> Result<Self, RecordError> {
        Self::of(self.take(key)?)
    }

    pub(crate) fn has(&self, key: &str) -> bool {
        self.0.get(&CborValue::Text(key.to_owned())).is_some()
    }

    pub(crate) fn record_hashes(&mut self, key: &str) -> Result<BTreeSet<RecordHash>, RecordError> {
        Ok(self.hashes(key)?.into_iter().map(RecordHash).collect())
    }

    /// A key as the map it is written as.
    pub(crate) fn identity_key(mut self) -> Result<IdentityKey, RecordError> {
        let CborValue::Int(alg) = self.take("alg")? else {
            return Err(malformed("a key has an unknown algorithm"));
        };
        let public_key = self.bytes("public-key")?;
        self.finish()?;
        Ok(IdentityKey { alg, public_key })
    }

    pub(crate) fn finish(self) -> Result<(), RecordError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed("it has an unknown field"))
        }
    }
}

fn hash_of(value: CborValue, key: &str) -> Result<[u8; HASH_BYTES], RecordError> {
    match value {
        CborValue::Bytes(bytes) => bytes.try_into().ok(),
        _ => None,
    }
    .ok_or_else(|| malformed(format!("{key} does not hold {HASH_BYTES} bytes")))
}

/// `values`, once each is above the one before it. A set has one encoding, so two admins who agree on it sign the same bytes.
pub(crate) fn ascending<T, K: Ord>(
    values: Vec<T>,
    key: &str,
    by: impl Fn(&T) -> K,
) -> Result<Vec<T>, RecordError> {
    if values.windows(2).all(|pair| by(&pair[0]) < by(&pair[1])) {
        Ok(values)
    } else {
        Err(malformed(format!(
            "{key} is out of order or repeats itself"
        )))
    }
}

fn read_claims(mut fields: Fields) -> Result<Claims, RecordError> {
    let claims = match fields.text("type")?.as_str() {
        ADMIN_RECORD => Claims::Admin(read_admin_claims(&mut fields)?),
        MEMBER_ENTRY => Claims::Entry(read_entry_claims(&mut fields)?),
        other => return Err(malformed(format!("{other:?} is no type of it"))),
    };
    fields.finish()?;
    Ok(claims)
}

fn read_admin_claims(fields: &mut Fields) -> Result<AdminClaims, RecordError> {
    let place = match fields.uint("number")? {
        0 => Place::Founding {
            nonce: fields
                .bytes("nonce")?
                .try_into()
                .map_err(|_| malformed(format!("nonce does not hold {NONCE_BYTES} bytes")))?,
        },
        number => Place::Following {
            group: GroupId(fields.hash("group")?),
            number,
            previous: RecordHash(fields.hash("previous")?),
        },
    };
    let mut admins = Vec::new();
    for value in fields.array("admins")? {
        let key = Fields::of(value)?.identity_key()?;
        admins.push((key_id(&key), key));
    }
    let mut removed = Vec::new();
    for value in fields.array("removed")? {
        let mut one = Fields::of(value)?;
        let last = one.optional_hash("last-entry")?.map(RecordHash);
        removed.push((DeviceId(one.hash("admin")?), last));
        one.finish()?;
    }
    let terms = Terms {
        admins: ascending(admins, "admins", |(id, _)| *id)?
            .into_iter()
            .collect(),
        admin_threshold: fields.count("admin-threshold")?,
        member_threshold: fields.count("member-threshold")?,
        freshness_signers: fields
            .hashes("freshness-signers")?
            .into_iter()
            .map(DeviceId)
            .collect(),
        grants: fields
            .hashes("grants")?
            .into_iter()
            .map(GrantHash)
            .collect(),
    };
    terms.check().map_err(malformed)?;
    let forced_start = fields
        .has("forced-start")
        .then(|| fields.record_hashes("forced-start"))
        .transpose()?;
    Ok(AdminClaims {
        place,
        terms,
        forced_start,
        removed: ascending(removed, "removed", |(admin, _)| *admin)?
            .into_iter()
            .collect(),
    })
}

fn read_entry_claims(fields: &mut Fields) -> Result<EntryClaims, RecordError> {
    let number = fields.uint("number")?;
    let previous = fields.optional_hash("previous")?.map(RecordHash);
    if previous.is_none() != (number == 0) {
        return Err(malformed("only the first entry of a log follows none"));
    }
    Ok(EntryClaims {
        group: GroupId(fields.hash("group")?),
        admin: DeviceId(fields.hash("admin")?),
        number,
        previous,
        member: DeviceId(fields.hash("member")?),
        action: match fields.text("action")?.as_str() {
            ADMIT => Action::Admit {
                removals: fields
                    .hashes("removals")?
                    .into_iter()
                    .map(RecordHash)
                    .collect(),
            },
            REMOVE => Action::Remove,
            other => return Err(malformed(format!("{other:?} is no action"))),
        },
    })
}
