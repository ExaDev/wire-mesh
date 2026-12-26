//! What a group's freshness signers sign (`conformance/spec/freshness.md`), its encoding and its signatures.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use wire_mesh_kernel::ports::{CoreError, Identity};
use wire_mesh_kernel::wire::fields::{ascending, bytes, key_value, map, Fields};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::value::CborValue;

use crate::group::Heads;
use crate::record::{
    hashes, key_id, malformed, record_hashes, GroupId, RecordError, RecordHash, MAX_RECORD_BYTES,
    MAX_SIGNERS,
};

/// What every signature covers before the payload, so that it is never taken for one on a group's records or on anything else.
const SIGNING_DOMAIN: &[u8] = b"wire-mesh group freshness";

const STATEMENT: &str = "group-freshness-statement";
const ACKNOWLEDGEMENT: &str = "group-acknowledgement";
const STOP: &str = "group-signer-stop";

/// That these records were the last ones when the statement was issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementClaims {
    /// The group.
    pub group: GroupId,
    /// The record of the admin chain that appointed the signers.
    pub term: RecordHash,
    /// The last records.
    pub heads: Heads,
    /// When it was issued, in milliseconds since the Unix epoch.
    pub issued: u64,
    /// When it ends, in milliseconds since the Unix epoch.
    pub expires: u64,
}

/// That a signer holds a record and will sign no statement that leaves it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcknowledgementClaims {
    /// The group.
    pub group: GroupId,
    /// The record of the admin chain that appointed the signer. The acknowledgement counts only among the signers of that record.
    pub term: RecordHash,
    /// The record acknowledged, which brings along those before it.
    pub record: RecordHash,
}

/// That a signer has stopped signing and acknowledging, because others replace the signers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopClaims {
    /// The group.
    pub group: GroupId,
    /// The record of the admin chain that appointed the signer who stops.
    pub term: RecordHash,
    /// The record that appoints the new ones.
    pub replacement: RecordHash,
    /// The last records the signer holds, from which the new ones start.
    pub heads: Heads,
}

/// What a signer signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerClaims {
    /// A freshness statement.
    Statement(StatementClaims),
    /// An acknowledgement.
    Acknowledgement(AcknowledgementClaims),
    /// A signer's last word.
    Stop(StopClaims),
}

impl From<StatementClaims> for SignerClaims {
    fn from(claims: StatementClaims) -> Self {
        SignerClaims::Statement(claims)
    }
}

impl From<AcknowledgementClaims> for SignerClaims {
    fn from(claims: AcknowledgementClaims) -> Self {
        SignerClaims::Acknowledgement(claims)
    }
}

impl From<StopClaims> for SignerClaims {
    fn from(claims: StopClaims) -> Self {
        SignerClaims::Stop(claims)
    }
}

impl SignerClaims {
    /// The group and the record that appointed the signers.
    /// The group it is about.
    #[must_use]
    pub fn group(&self) -> GroupId {
        self.office().0
    }

    pub(crate) fn office(&self) -> (GroupId, RecordHash) {
        match self {
            SignerClaims::Statement(StatementClaims { group, term, .. })
            | SignerClaims::Acknowledgement(AcknowledgementClaims { group, term, .. })
            | SignerClaims::Stop(StopClaims { group, term, .. }) => (*group, *term),
        }
    }
}

type Signatures = BTreeMap<DeviceId, (IdentityKey, Vec<u8>)>;

/// What signers said, with the signature of each. Reading one checks its form and that each key is the one its signer is named by, and no signature, which [`Freshness::accept`](crate::Freshness::accept) does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerRecord {
    claims: SignerClaims,
    payload: Vec<u8>,
    signatures: Signatures,
}

fn signing_input(payload: &[u8]) -> Vec<u8> {
    [SIGNING_DOMAIN, payload].concat()
}

impl SignerRecord {
    /// Signs `claims`. This is the bare signature, and nothing here remembers what was promised: a signer signs through a [`Signer`](crate::Signer).
    ///
    /// # Errors
    ///
    /// The error `identity.sign` returns.
    pub async fn sign(
        identity: &dyn Identity,
        claims: impl Into<SignerClaims> + Send,
    ) -> Result<Self, CoreError> {
        let claims = claims.into();
        let payload = to_vec(&claims_value(&claims));
        let signature = identity.sign(&signing_input(&payload)).await?;
        Ok(SignerRecord {
            claims,
            payload,
            signatures: BTreeMap::from([(
                *identity.device_id(),
                (identity.identity_key().clone(), signature),
            )]),
        })
    }

    /// Adds the signatures `other` carries when it says the same. Returns whether it does. Nothing is verified here, and the first signature under a signer's name stays.
    pub fn merge(&mut self, other: &SignerRecord) -> bool {
        if self.payload != other.payload {
            return false;
        }
        for (signer, signed) in &other.signatures {
            self.signatures
                .entry(*signer)
                .or_insert_with(|| signed.clone());
        }
        true
    }

    /// What it says.
    #[must_use]
    pub fn claims(&self) -> &SignerClaims {
        &self.claims
    }

    /// Whose signatures it carries, whether or not they verify.
    pub fn signers(&self) -> impl Iterator<Item = &DeviceId> {
        self.signatures.keys()
    }

    /// Names what it says, whoever signed it: the SHA-256 of the bytes the signatures cover after their domain.
    #[must_use]
    pub fn hash(&self) -> RecordHash {
        RecordHash(Sha256::digest(&self.payload).into())
    }

    /// The same with only the signatures that one of `signers` made and that verify.
    pub(crate) async fn verified(
        &self,
        verifier: &dyn Identity,
        signers: &BTreeSet<DeviceId>,
    ) -> SignerRecord {
        let input = signing_input(&self.payload);
        let mut signatures = BTreeMap::new();
        for (signer, (key, signature)) in &self.signatures {
            // A key that cannot be used proves nothing, as a signature that does not verify.
            if signers.contains(signer)
                && matches!(verifier.verify(key, &input, signature).await, Ok(true))
            {
                signatures.insert(*signer, (key.clone(), signature.clone()));
            }
        }
        SignerRecord {
            claims: self.claims.clone(),
            payload: self.payload.clone(),
            signatures,
        }
    }

    /// The bytes its hash covers, and its signatures after their domain.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub(crate) fn drop_signatures(&mut self, signers: &BTreeSet<DeviceId>) {
        self.signatures
            .retain(|signer, _| !signers.contains(signer));
    }

    pub(crate) fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// The record as bytes, to be kept or passed on.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let signatures = self
            .signatures
            .values()
            .map(|(key, signature)| {
                map([
                    ("key", Some(key_value(key))),
                    ("signature", Some(bytes(signature))),
                ])
            })
            .collect();
        to_vec(&map([
            ("payload", Some(bytes(&self.payload))),
            ("signatures", Some(CborValue::Array(signatures))),
        ]))
    }

    /// Reads what [`SignerRecord::encode`] wrote.
    ///
    /// # Errors
    ///
    /// [`RecordError`].
    pub fn decode(encoded: &[u8]) -> Result<Self, RecordError> {
        if encoded.len() > MAX_RECORD_BYTES {
            return Err(RecordError::TooLong);
        }
        let mut fields = Fields::read(encoded)?;
        let payload = fields.bytes("payload")?;
        let mut signatures = Vec::new();
        for value in fields.array("signatures")? {
            let mut one = Fields::of(value)?;
            let key = one.map("key")?.identity_key()?;
            signatures.push((key_id(&key), (key, one.bytes("signature")?)));
            one.finish()?;
        }
        fields.finish()?;
        if signatures.len() > MAX_SIGNERS {
            return Err(malformed("it has more signatures than a group has signers"));
        }
        Ok(SignerRecord {
            claims: read_claims(Fields::read(&payload)?)?,
            payload,
            signatures: ascending(signatures, "signatures", |(signer, _)| *signer)?
                .into_iter()
                .collect(),
        })
    }
}

fn hash_list<'a>(values: impl IntoIterator<Item = &'a RecordHash>) -> CborValue {
    hashes(values.into_iter().map(|hash| &hash.0))
}

fn claims_value(claims: &SignerClaims) -> CborValue {
    let (group, term) = claims.office();
    let (kind, heads, record, replacement, times) = match claims {
        SignerClaims::Statement(claims) => (
            STATEMENT,
            Some(&claims.heads),
            None,
            None,
            Some((claims.issued, claims.expires)),
        ),
        SignerClaims::Acknowledgement(claims) => {
            (ACKNOWLEDGEMENT, None, Some(claims.record), None, None)
        }
        SignerClaims::Stop(claims) => (
            STOP,
            Some(&claims.heads),
            None,
            Some(claims.replacement),
            None,
        ),
    };
    map([
        ("type", Some(CborValue::Text(kind.to_owned()))),
        ("group", Some(bytes(&group.0))),
        ("term", Some(bytes(&term.0))),
        ("chain", heads.map(|heads| hash_list(&heads.chain))),
        ("entries", heads.map(|heads| hash_list(&heads.entries))),
        ("record", record.map(|hash| bytes(&hash.0))),
        ("replacement", replacement.map(|hash| bytes(&hash.0))),
        ("issued", times.map(|(issued, _)| CborValue::UInt(issued))),
        (
            "expires",
            times.map(|(_, expires)| CborValue::UInt(expires)),
        ),
    ])
}

fn read_heads(fields: &mut Fields) -> Result<Heads, RecordError> {
    Ok(Heads {
        chain: record_hashes(fields, "chain")?,
        entries: record_hashes(fields, "entries")?,
    })
}

fn read_claims(mut fields: Fields) -> Result<SignerClaims, RecordError> {
    let kind = fields.text("type")?;
    let group = GroupId(fields.hash("group")?);
    let term = RecordHash(fields.hash("term")?);
    let claims = match kind.as_str() {
        STATEMENT => {
            let claims = StatementClaims {
                group,
                term,
                heads: read_heads(&mut fields)?,
                issued: fields.uint("issued")?,
                expires: fields.uint("expires")?,
            };
            if claims.expires <= claims.issued {
                return Err(malformed("it ends before it is issued"));
            }
            claims.into()
        }
        ACKNOWLEDGEMENT => AcknowledgementClaims {
            group,
            term,
            record: RecordHash(fields.hash("record")?),
        }
        .into(),
        STOP => StopClaims {
            group,
            term,
            replacement: RecordHash(fields.hash("replacement")?),
            heads: read_heads(&mut fields)?,
        }
        .into(),
        other => return Err(malformed(format!("{other:?} is no type of it"))),
    };
    fields.finish()?;
    Ok(claims)
}
