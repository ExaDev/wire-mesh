//! What stewards send each other, its encoding and its signatures.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use wire_mesh_kernel::ports::{CoreError, Identity};
use wire_mesh_kernel::wire::fields::{bytes, key_value, map, FieldError, Fields};
use wire_mesh_kernel::wire::identity::{DeviceId, IdentityKey};
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_kernel::wire::value::CborValue;

use crate::entry::Entry;
use crate::terms::{Terms, TermsHash};

/// The longest encoding of a [`Word`] that is read. It holds the vote of each of 64 stewards.
pub const MAX_WORD_BYTES: usize = 64 * 1024;

/// What every signature covers before the payload, so that it is never taken for one on anything else.
const SIGNING_DOMAIN: &[u8] = b"wire-mesh job stewards";

const PROPOSAL: &str = "steward-proposal";
const VOTE: &str = "steward-vote";
const DECIDED: &str = "steward-decided";
const ASK: &str = "steward-ask";
const SIGNED: &str = "steward-signed";

pub(crate) fn malformed(why: impl Into<String>) -> FieldError {
    FieldError(why.into())
}

/// The device that `key` is of.
pub(crate) fn device_of(key: &IdentityKey) -> DeviceId {
    DeviceId(Sha256::digest(&key.public_key).into())
}

/// What a vote is for. A vote in the last phase is about no round, and has 0 there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Phase {
    /// The first vote of a round.
    Prevote,
    /// The second, by 2f+1 of which an entry is agreed.
    Precommit,
    /// The word of a steward that it holds the entry as agreed. One of f+1 of them is honest, which is enough for another that missed the votes, and also when some of the votes were of a steward removed since.
    Agreed,
}

const PHASES: [(Phase, &str); 3] = [
    (Phase::Prevote, "prevote"),
    (Phase::Precommit, "precommit"),
    (Phase::Agreed, "agreed"),
];

/// What a steward says about one place in the order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Says {
    /// An entry, by the steward whose turn it is. `valid_round` is the round in which 2f+1 voted for it before.
    Proposal {
        entry: Entry,
        valid_round: Option<u64>,
    },
    /// A vote for an entry, or for none in this round. It has the whole entry, so nobody has to look for one that was proposed.
    Vote { phase: Phase, entry: Option<Entry> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Claims {
    pub(crate) terms: TermsHash,
    /// The place in the order, counted from 0.
    pub(crate) height: u64,
    pub(crate) round: u64,
    pub(crate) says: Says,
}

impl Claims {
    fn value(&self) -> CborValue {
        let text = |text: &str| Some(CborValue::Text(text.to_owned()));
        let terms = Some(bytes(&self.terms.0));
        let height = Some(CborValue::UInt(self.height));
        let round = Some(CborValue::UInt(self.round));
        match &self.says {
            Says::Proposal { entry, valid_round } => map([
                ("type", text(PROPOSAL)),
                ("terms", terms),
                ("height", height),
                ("round", round),
                ("entry", Some(entry.value())),
                ("valid-round", valid_round.map(CborValue::UInt)),
            ]),
            Says::Vote { phase, entry } => {
                let named = PHASES.iter().find(|(named, _)| named == phase);
                map([
                    ("type", text(VOTE)),
                    ("terms", terms),
                    ("height", height),
                    ("round", round),
                    ("phase", named.and_then(|(_, name)| text(name))),
                    ("entry", entry.as_ref().map(Entry::value)),
                ])
            }
        }
    }

    fn read(payload: &[u8]) -> Result<Self, FieldError> {
        let mut fields = Fields::read(payload)?;
        let kind = fields.text("type")?;
        let terms = TermsHash(fields.hash("terms")?);
        let height = fields.uint("height")?;
        let round = fields.uint("round")?;
        let says = match kind.as_str() {
            PROPOSAL => Says::Proposal {
                entry: Entry::read(fields.map("entry")?)?,
                valid_round: match fields.has("valid-round") {
                    true => Some(fields.uint("valid-round")?),
                    false => None,
                },
            },
            VOTE => {
                let named = fields.text("phase")?;
                let phase = PHASES.iter().find(|(_, name)| *name == named);
                Says::Vote {
                    phase: phase
                        .ok_or_else(|| malformed("it is a vote of no known phase"))?
                        .0,
                    entry: match fields.has("entry") {
                        true => Some(Entry::read(fields.map("entry")?)?),
                        false => None,
                    },
                }
            }
            _ => return Err(malformed("it is nothing a steward signs here")),
        };
        fields.finish()?;
        Ok(Claims {
            terms,
            height,
            round,
            says,
        })
    }
}

/// What the signature on `payload` covers.
pub(crate) fn signing_input(payload: &[u8]) -> Vec<u8> {
    [SIGNING_DOMAIN, payload].concat()
}

/// Something a steward signed. Reading one checks its form and no signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub(crate) claims: Claims,
    payload: Vec<u8>,
    key: IdentityKey,
    signature: Vec<u8>,
}

impl Signed {
    pub(crate) async fn sign(key: &dyn Identity, claims: Claims) -> Result<Self, CoreError> {
        let payload = to_vec(&claims.value());
        let signature = key.sign(&signing_input(&payload)).await?;
        Ok(Signed {
            claims,
            payload,
            key: key.identity_key().clone(),
            signature,
        })
    }

    /// Whose word it is, if the signature verifies.
    #[must_use]
    pub fn signer(&self) -> DeviceId {
        device_of(&self.key)
    }

    /// Whether it only says what is agreed.
    pub(crate) fn is_agreed(&self) -> bool {
        matches!(
            self.claims.says,
            Says::Vote {
                phase: Phase::Agreed,
                ..
            }
        )
    }

    pub(crate) async fn verifies(&self, verifier: &dyn Identity) -> bool {
        let input = signing_input(&self.payload);
        // A key that cannot be used proves nothing, as a signature that does not verify.
        matches!(
            verifier.verify(&self.key, &input, &self.signature).await,
            Ok(true)
        )
    }

    fn value(&self) -> CborValue {
        map([
            ("type", Some(CborValue::Text(SIGNED.to_owned()))),
            ("payload", Some(bytes(&self.payload))),
            ("key", Some(key_value(&self.key))),
            ("signature", Some(bytes(&self.signature))),
        ])
    }

    fn read(mut fields: Fields) -> Result<Self, FieldError> {
        if fields.text("type")? != SIGNED {
            return Err(malformed("it is nothing a steward signed"));
        }
        let payload = fields.bytes("payload")?;
        let signed = Signed {
            claims: Claims::read(&payload)?,
            payload,
            key: fields.map("key")?.identity_key()?,
            signature: fields.bytes("signature")?,
        };
        fields.finish()?;
        Ok(signed)
    }
}

/// One entry that was agreed, with the votes that show it to anyone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decided {
    pub(crate) height: u64,
    pub(crate) entry: Entry,
    pub(crate) votes: Vec<Signed>,
}

impl Decided {
    /// Its place in the order, counted from 0.
    #[must_use]
    pub fn height(&self) -> u64 {
        self.height
    }

    /// What was agreed.
    #[must_use]
    pub fn entry(&self) -> &Entry {
        &self.entry
    }

    /// Whether 2f+1 of the stewards of `terms`, none of them among `removed`, voted for it in one round, or f+1 of them say that they hold it as agreed. `verifier` lends its signature check and nothing of its own.
    ///
    /// It shows that this entry has this place, and not which others there are.
    pub async fn holds(
        &self,
        terms: &Terms,
        removed: &BTreeSet<DeviceId>,
        verifier: &dyn Identity,
    ) -> bool {
        let name = terms.hash();
        let Some(first) = self.votes.first().map(|vote| &vote.claims) else {
            return false;
        };
        let (phase, enough) = match &first.says {
            Says::Vote {
                phase: Phase::Precommit,
                ..
            } => (Phase::Precommit, terms.quorum()),
            Says::Vote {
                phase: Phase::Agreed,
                ..
            } => (Phase::Agreed, terms.tolerated() + 1),
            _ => return false,
        };
        let expected = Claims {
            terms: name,
            height: self.height,
            round: first.round,
            says: Says::Vote {
                phase,
                entry: Some(self.entry.clone()),
            },
        };
        let mut voters = BTreeSet::new();
        for vote in &self.votes {
            let voter = vote.signer();
            let counts = vote.claims == expected
                && terms.stewards().contains(&voter)
                && !removed.contains(&voter);
            if counts && !voters.contains(&voter) && vote.verifies(verifier).await {
                voters.insert(voter);
            }
        }
        voters.len() >= enough
    }

    fn value(&self) -> CborValue {
        map([
            ("type", Some(CborValue::Text(DECIDED.to_owned()))),
            ("height", Some(CborValue::UInt(self.height))),
            ("entry", Some(self.entry.value())),
            (
                "votes",
                Some(CborValue::Array(
                    self.votes.iter().map(Signed::value).collect(),
                )),
            ),
        ])
    }

    fn read(mut fields: Fields) -> Result<Self, FieldError> {
        let height = fields.uint("height")?;
        let entry = Entry::read(fields.map("entry")?)?;
        let votes = fields.array("votes")?.into_iter();
        let votes = votes
            .map(|vote| Signed::read(Fields::of(vote)?))
            .collect::<Result<_, _>>()?;
        fields.finish()?;
        Ok(Decided {
            height,
            entry,
            votes,
        })
    }
}

/// Anything one steward sends another. It proves itself, so any device may carry it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Word {
    /// A proposal or a vote.
    Signed(Signed),
    /// An entry that was agreed.
    Decided(Decided),
    /// A question for the entries that were agreed, from this place in the order on.
    Ask {
        /// The first place the asker has nothing for.
        from: u64,
    },
}

impl Word {
    /// The word as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        to_vec(&match self {
            Word::Signed(signed) => signed.value(),
            Word::Decided(decided) => decided.value(),
            Word::Ask { from } => map([
                ("type", Some(CborValue::Text(ASK.to_owned()))),
                ("from", Some(CborValue::UInt(*from))),
            ]),
        })
    }

    /// The word that `encoded` is.
    ///
    /// # Errors
    ///
    /// When it is none, or longer than [`MAX_WORD_BYTES`].
    pub fn decode(encoded: &[u8]) -> Result<Self, FieldError> {
        if encoded.len() > MAX_WORD_BYTES {
            return Err(malformed("it is too long"));
        }
        let mut fields = Fields::read(encoded)?;
        // Read twice, since a part that is signed names its type itself.
        match fields.text("type")?.as_str() {
            SIGNED => Signed::read(Fields::read(encoded)?).map(Word::Signed),
            DECIDED => Decided::read(fields).map(Word::Decided),
            ASK => {
                let from = fields.uint("from")?;
                fields.finish()?;
                Ok(Word::Ask { from })
            }
            _ => Err(malformed("it is nothing a steward sends")),
        }
    }
}
