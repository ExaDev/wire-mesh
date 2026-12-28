//! What a host shows for its lease: the word of 2f+1 stewards.

use std::collections::{BTreeMap, BTreeSet};

use wire_mesh_kernel::ports::{CoreError, Identity};
use wire_mesh_kernel::wire::fields::{ascending, bytes, key_value, map, FieldError, Fields};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::value::CborValue;

use crate::message::{device_of, malformed, signing_input, MAX_WORD_BYTES};
use crate::steward::StewardError;
use crate::terms::{Terms, TermsHash};

const GRANT: &str = "steward-grant";

/// What a host asks each steward, for its lease to begin or go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// The lease that the stewards agreed the host has.
    pub number: u64,
    /// The host that asks, by the session it asks over.
    pub holder: DeviceId,
    /// Bytes nobody can guess, new for each time it asks. The host counts its lease from before it sent them, so that a signature somebody held back is worth nothing later.
    pub question: [u8; 32],
    /// Names what else the grant carries, such as the access to a checkpoint that the stewards give the host. All of them have to sign the same.
    pub carries: Option<[u8; 32]>,
}

/// What a steward signs for a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantClaims {
    /// The terms the lease is by.
    pub terms: TermsHash,
    /// The question it answers.
    pub ask: Ask,
}

impl GrantClaims {
    fn value(&self) -> CborValue {
        map([
            ("type", Some(CborValue::Text(GRANT.to_owned()))),
            ("terms", Some(bytes(&self.terms.0))),
            ("number", Some(CborValue::UInt(self.ask.number))),
            ("holder", Some(bytes(self.ask.holder.as_ref()))),
            ("question", Some(bytes(&self.ask.question))),
            ("carries", self.ask.carries.map(|hash| bytes(&hash))),
        ])
    }

    fn read(payload: &[u8]) -> Result<Self, FieldError> {
        let mut fields = Fields::read(payload)?;
        if fields.text("type")? != GRANT {
            return Err(malformed("it is no grant"));
        }
        let claims = GrantClaims {
            terms: TermsHash(fields.hash("terms")?),
            ask: Ask {
                number: fields.uint("number")?,
                holder: DeviceId(fields.hash("holder")?),
                question: fields.hash("question")?,
                carries: fields.optional_hash("carries")?,
            },
        };
        fields.finish()?;
        Ok(claims)
    }
}

/// Why a steward signs no grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantRefusal {
    /// The stewards have not agreed on that lease as far as this one knows. It may have to hear of it first.
    NotYet,
    /// Another host has the lease, or it is over: ended, replaced, with a result or handed over to others.
    Over,
    /// This steward has voted for what replaces the lease. It signs nothing more under it unless something else is agreed.
    Replaced,
    /// The host may not have the job, by whoever judges that for this steward.
    NotAllowed,
}

impl std::fmt::Display for GrantRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            GrantRefusal::NotYet => "the stewards have not agreed on that lease",
            GrantRefusal::Over => "that lease is over or another host's",
            GrantRefusal::Replaced => "this steward has voted for what replaces that lease",
            GrantRefusal::NotAllowed => "the host may not have the job",
        })
    }
}

impl std::error::Error for GrantRefusal {}

/// A grant with the signatures gathered so far. Each steward signs for itself, and the host puts them together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    claims: GrantClaims,
    payload: Vec<u8>,
    signatures: BTreeMap<DeviceId, (IdentityKey, Vec<u8>)>,
}

impl Grant {
    pub(crate) async fn sign(key: &dyn Identity, claims: GrantClaims) -> Result<Self, CoreError> {
        let payload = to_vec(&claims.value());
        let signature = key.sign(&signing_input(&payload)).await?;
        let signed = (key.identity_key().clone(), signature);
        Ok(Grant {
            claims,
            payload,
            signatures: BTreeMap::from([(*key.device_id(), signed)]),
        })
    }

    /// What it says.
    #[must_use]
    pub fn claims(&self) -> &GrantClaims {
        &self.claims
    }

    /// What is left of it when only the signature of `steward` counts, or `None` when it has none. A host does this with what each steward answers, before [`Grant::merge`]: a dishonest one could put worthless signatures under the names of others in its answer, which would keep theirs out.
    #[must_use]
    pub fn only_of(mut self, steward: &DeviceId) -> Option<Self> {
        self.signatures.retain(|signer, _| signer == steward);
        (!self.signatures.is_empty()).then_some(self)
    }

    /// Adds the signatures of `other` when it says the same. Returns whether it does. Nothing is verified here, and the first signature under a steward's name stays, so whoever gathers them takes each only from the steward it is of, by [`Grant::only_of`].
    pub fn merge(&mut self, other: Grant) -> bool {
        if self.payload != other.payload {
            return false;
        }
        for (steward, signed) in other.signatures {
            self.signatures.entry(steward).or_insert(signed);
        }
        true
    }

    /// Whether 2f+1 of the stewards of `terms`, none of them among `removed`, granted just what `ask` asks.
    pub async fn holds(
        &self,
        terms: &Terms,
        ask: &Ask,
        removed: &BTreeSet<DeviceId>,
        verifier: &dyn Identity,
    ) -> bool {
        if self.claims.terms != terms.hash() || self.claims.ask != *ask {
            return false;
        }
        let input = signing_input(&self.payload);
        let mut counted = 0;
        for (steward, (key, signature)) in &self.signatures {
            let counts = terms.stewards().contains(steward) && !removed.contains(steward);
            if counts && matches!(verifier.verify(key, &input, signature).await, Ok(true)) {
                counted += 1;
            }
        }
        counted >= terms.quorum()
    }

    /// It with signatures that do not verify, under the same names.
    #[cfg(test)]
    pub(crate) fn spoilt(&self) -> Self {
        let mut spoilt = self.clone();
        for (_, signature) in spoilt.signatures.values_mut() {
            signature[0] ^= 1;
        }
        spoilt
    }

    /// The grant as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let signatures = self.signatures.values().map(|(key, signature)| {
            map([
                ("key", Some(key_value(key))),
                ("signature", Some(bytes(signature))),
            ])
        });
        to_vec(&map([
            ("payload", Some(bytes(&self.payload))),
            ("signatures", Some(CborValue::Array(signatures.collect()))),
        ]))
    }

    /// The grant that `encoded` is.
    ///
    /// # Errors
    ///
    /// When it is none.
    pub fn decode(encoded: &[u8]) -> Result<Self, FieldError> {
        if encoded.len() > MAX_WORD_BYTES {
            return Err(malformed("it is too long"));
        }
        let mut fields = Fields::read(encoded)?;
        let payload = fields.bytes("payload")?;
        let signatures = fields.array("signatures")?.into_iter();
        let signatures = signatures
            .map(|signed| {
                let mut signed = Fields::of(signed)?;
                let key = signed.map("key")?.identity_key()?;
                let signature = signed.bytes("signature")?;
                signed.finish()?;
                Ok((device_of(&key), (key, signature)))
            })
            .collect::<Result<Vec<_>, FieldError>>()?;
        fields.finish()?;
        let signatures = ascending(signatures, "signatures", |(steward, _)| *steward)?;
        Ok(Grant {
            claims: GrantClaims::read(&payload)?,
            payload,
            signatures: signatures.into_iter().collect(),
        })
    }
}

impl From<GrantRefusal> for StewardError {
    fn from(refusal: GrantRefusal) -> Self {
        StewardError::Refused(refusal)
    }
}
