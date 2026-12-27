//! The key of a job, in parts that the stewards hold.
//!
//! Whoever submits the job makes a secret number and seals the job's key with it. The number is split by the secret sharing that `wire-mesh-threshold` signs with (Shamir's, with Feldman's commitments), so that any 2f+1 parts give it back and fewer tell nothing about it, and a steward can check its own part when it gets it.

use std::collections::BTreeMap;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::Sha256;
use wire_mesh_kernel::wire::fields::{bytes, map, FieldError, Fields};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::to_vec;
use wire_mesh_threshold::frost::keys::{
    reconstruct, split, IdentifierList, KeyPackage, SecretShare, VerifiableSecretSharingCommitment,
};
use wire_mesh_threshold::frost::SigningKey;
use wire_mesh_threshold::identifiers::identifier_for_device;
use zeroize::Zeroizing;

use crate::message::malformed;
use crate::terms::{Terms, TermsHash};

/// The bytes of a job's key.
pub const JOB_KEY_BYTES: usize = 32;

const SEALING_DOMAIN: &[u8] = b"wire-mesh job stewards key";

/// One key seals one thing once, so its nonce can be any.
const NONCE: [u8; 12] = [0; 12];

/// Why a key could not be shared or opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareError {
    /// The part is not of this key, or not this steward's.
    NotOfThisKey(DeviceId),
    /// There are fewer parts than it takes.
    TooFew {
        /// How many there are.
        given: usize,
        /// How many it takes.
        needed: usize,
    },
    /// What the parts give does not open the key.
    Sealed,
    /// The key cannot be split.
    Failed(String),
}

impl std::fmt::Display for ShareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShareError::NotOfThisKey(_) => {
                f.write_str("the part of a steward is not one of this key")
            }
            ShareError::TooFew { given, needed } => {
                write!(f, "{given} parts are too few, it takes {needed}")
            }
            ShareError::Sealed => f.write_str("the parts do not open the key"),
            ShareError::Failed(why) => write!(f, "the key cannot be split: {why}"),
        }
    }
}

impl std::error::Error for ShareError {}

fn failed(error: impl std::fmt::Display) -> ShareError {
    ShareError::Failed(error.to_string())
}

/// A job's key, sealed. It is no secret: every steward and host has it whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedKey {
    terms: TermsHash,
    sealed: Vec<u8>,
    /// What each part is checked against.
    commitment: Vec<u8>,
}

/// One steward's part of what a [`SealedKey`] is sealed with. It is for the host with the lease, and for no other.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyShare(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for KeyShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyShare(..)")
    }
}

impl KeyShare {
    /// The part as bytes, which are as secret as it is.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        self.0.clone()
    }

    /// The part that `bytes` are. Whether it is one, [`SealedKey::check`] says.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        KeyShare(Zeroizing::new(bytes))
    }
}

fn cipher(secret: &SigningKey, terms: &TermsHash) -> Result<Aes256Gcm, ShareError> {
    let secret = Zeroizing::new(secret.serialize());
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(&terms.0), secret.as_slice())
        .expand(SEALING_DOMAIN, key.as_mut_slice())
        .map_err(failed)?;
    Aes256Gcm::new_from_slice(key.as_slice()).map_err(failed)
}

/// Seals `key` for the stewards of `terms`, and returns it with the part of each.
///
/// # Errors
///
/// [`ShareError::Failed`], which no terms that exist lead to.
pub fn share_key(
    terms: &Terms,
    key: &[u8; JOB_KEY_BYTES],
) -> Result<(SealedKey, BTreeMap<DeviceId, KeyShare>), ShareError> {
    let count = |number: usize| u16::try_from(number).map_err(failed);
    let identifiers = terms
        .stewards()
        .iter()
        .map(|steward| identifier_for_device(steward).map_err(failed))
        .collect::<Result<Vec<_>, _>>()?;
    let secret = SigningKey::new(&mut OsRng);
    let (shares, _) = split(
        &secret,
        count(identifiers.len())?,
        count(terms.quorum())?,
        IdentifierList::Custom(&identifiers),
        &mut OsRng,
    )
    .map_err(failed)?;
    let name = terms.hash();
    let payload = Payload {
        msg: key,
        aad: &name.0,
    };
    let sealed = cipher(&secret, &name)?
        .encrypt(&Nonce::from(NONCE), payload)
        .map_err(failed)?;
    let mut commitment = None;
    let mut parts = BTreeMap::new();
    for (steward, identifier) in terms.stewards().iter().zip(&identifiers) {
        let share = shares
            .get(identifier)
            .ok_or_else(|| failed("a steward has no part"))?;
        if commitment.is_none() {
            commitment = Some(share.commitment().serialize_whole().map_err(failed)?);
        }
        let part = share.signing_share().serialize();
        parts.insert(*steward, KeyShare(Zeroizing::new(part)));
    }
    let sealed = SealedKey {
        terms: name,
        sealed,
        commitment: commitment.ok_or_else(|| failed("there are no stewards"))?,
    };
    Ok((sealed, parts))
}

impl SealedKey {
    fn part(&self, steward: &DeviceId, share: &KeyShare) -> Result<KeyPackage, ShareError> {
        let not_ours = || ShareError::NotOfThisKey(*steward);
        let read = |share: &KeyShare| {
            let identifier = identifier_for_device(steward).ok()?;
            let commitment =
                VerifiableSecretSharingCommitment::deserialize_whole(&self.commitment).ok()?;
            let share =
                wire_mesh_threshold::frost::keys::SigningShare::deserialize(&share.0).ok()?;
            // This is what compares the part with the commitment.
            KeyPackage::try_from(SecretShare::new(identifier, share, commitment)).ok()
        };
        read(share).ok_or_else(not_ours)
    }

    /// Checks that `share` is the part of `steward` by `terms`, which a steward does before it says that it holds one.
    ///
    /// # Errors
    ///
    /// [`ShareError::NotOfThisKey`].
    pub fn check(
        &self,
        terms: &Terms,
        steward: &DeviceId,
        share: &KeyShare,
    ) -> Result<(), ShareError> {
        let part = self.part(steward, share)?;
        let ours = self.terms == terms.hash()
            && terms.stewards().contains(steward)
            && usize::from(*part.min_signers()) == terms.quorum();
        ours.then_some(()).ok_or(ShareError::NotOfThisKey(*steward))
    }

    /// The key as bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        to_vec(&map([
            ("terms", Some(bytes(&self.terms.0))),
            ("sealed", Some(bytes(&self.sealed))),
            ("commitment", Some(bytes(&self.commitment))),
        ]))
    }

    /// The key that `encoded` is.
    ///
    /// # Errors
    ///
    /// When it is none.
    pub fn decode(encoded: &[u8]) -> Result<Self, FieldError> {
        let mut fields = Fields::read(encoded)?;
        let key = SealedKey {
            terms: TermsHash(fields.hash("terms")?),
            sealed: fields.bytes("sealed")?,
            commitment: fields.bytes("commitment")?,
        };
        fields.finish()?;
        if key.sealed.len() > 2 * JOB_KEY_BYTES {
            return Err(malformed("it seals more than a key"));
        }
        Ok(key)
    }
}

/// Opens `key` with the parts of 2f+1 stewards of `terms`. A part that is not one of this key is passed over, so a dishonest steward cannot spoil it.
///
/// # Errors
///
/// [`ShareError`].
pub fn open_key(
    terms: &Terms,
    key: &SealedKey,
    shares: &BTreeMap<DeviceId, KeyShare>,
) -> Result<Zeroizing<[u8; JOB_KEY_BYTES]>, ShareError> {
    let parts: Vec<KeyPackage> = shares
        .iter()
        .filter(|(steward, share)| key.check(terms, steward, share).is_ok())
        .filter_map(|(steward, share)| key.part(steward, share).ok())
        .collect();
    if parts.len() < terms.quorum() {
        return Err(ShareError::TooFew {
            given: parts.len(),
            needed: terms.quorum(),
        });
    }
    unseal(key, &parts)
}

fn unseal(
    key: &SealedKey,
    parts: &[KeyPackage],
) -> Result<Zeroizing<[u8; JOB_KEY_BYTES]>, ShareError> {
    let secret = reconstruct(parts).map_err(failed)?;
    let payload = Payload {
        msg: &key.sealed,
        aad: &key.terms.0,
    };
    let opened = cipher(&secret, &key.terms)?
        .decrypt(&Nonce::from(NONCE), payload)
        .map_err(|_| ShareError::Sealed)?;
    let opened = Zeroizing::new(opened);
    let opened = opened
        .as_slice()
        .try_into()
        .map_err(|_| ShareError::Sealed)?;
    Ok(Zeroizing::new(opened))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const KEY: [u8; JOB_KEY_BYTES] = [7; JOB_KEY_BYTES];

    fn terms(job: u8, number: u8) -> Terms {
        let stewards = (1..=number).map(|byte| DeviceId([byte; 32]));
        Terms::new([job; 32], 1, stewards, Duration::from_secs(60)).expect("terms")
    }

    type Shares = BTreeMap<DeviceId, KeyShare>;

    /// Every choice of `number` of the shares.
    fn choices(shares: &Shares, number: usize) -> Vec<Shares> {
        let all: Vec<_> = shares.iter().collect();
        let chosen = (0..1_u32 << all.len()).filter(|set| set.count_ones() as usize == number);
        chosen
            .map(|set| {
                let of_set = all.iter().enumerate().filter(|(at, _)| set >> at & 1 == 1);
                of_set
                    .map(|(_, (steward, share))| (**steward, (*share).clone()))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn any_quorum_opens_the_key_and_no_fewer_can() {
        for number in [4, 7] {
            let terms = terms(0, number);
            let (sealed, shares) = share_key(&terms, &KEY).expect("shares");
            let sealed = SealedKey::decode(&sealed.encode()).expect("sealed");
            for chosen in choices(&shares, terms.quorum()) {
                assert_eq!(*open_key(&terms, &sealed, &chosen).expect("open"), KEY);
            }
            let fewer = 2 * terms.tolerated();
            for chosen in choices(&shares, fewer) {
                let refused = open_key(&terms, &sealed, &chosen);
                let too_few = ShareError::TooFew {
                    given: fewer,
                    needed: fewer + 1,
                };
                assert_eq!(refused.unwrap_err(), too_few);
                // That refusal is only this program's. Those who put their parts together all the same get another secret, which opens nothing.
                let parts: Vec<KeyPackage> = chosen
                    .iter()
                    .map(|(steward, share)| {
                        let part = sealed.part(steward, share).expect("a part");
                        KeyPackage::new(
                            *part.identifier(),
                            *part.signing_share(),
                            *part.verifying_share(),
                            *part.verifying_key(),
                            u16::try_from(fewer).expect("a few"),
                        )
                    })
                    .collect();
                assert_eq!(unseal(&sealed, &parts).unwrap_err(), ShareError::Sealed);
            }
        }
    }

    #[test]
    fn a_false_part_is_seen_and_spoils_nothing() {
        let terms = terms(0, 4);
        let (sealed, mut shares) = share_key(&terms, &KEY).expect("shares");
        let (_, others) = share_key(&terms, &KEY).expect("shares");
        let [first, second] = [1, 2].map(|byte| DeviceId([byte; 32]));
        assert_eq!(sealed.check(&terms, &first, &shares[&first]), Ok(()));
        let false_parts = [
            others[&first].clone(),
            shares[&second].clone(),
            KeyShare::from_bytes(vec![1; 3]),
        ];
        for part in false_parts {
            let refused = sealed.check(&terms, &first, &part);
            assert_eq!(refused, Err(ShareError::NotOfThisKey(first)));
            shares.insert(first, part);
            assert_eq!(*open_key(&terms, &sealed, &shares).expect("open"), KEY);
        }
    }

    #[test]
    fn a_key_sealed_for_one_job_opens_for_no_other() {
        let (sealed, shares) = share_key(&terms(0, 4), &KEY).expect("shares");
        let refused = open_key(&terms(1, 4), &sealed, &shares);
        assert!(matches!(refused, Err(ShareError::TooFew { given: 0, .. })));
    }
}
