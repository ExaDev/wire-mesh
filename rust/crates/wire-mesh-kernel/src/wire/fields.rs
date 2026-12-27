//! Records as maps of named fields: what builds a canonical one, and reads one so strictly that nothing in it goes unread.
//!
//! For signed records whose fields a program picks out by name. The frames of the protocol have types of their own.

use crate::domain::mint::MAX_EXACT_INTEGER;
use crate::wire::decode_exact;
use crate::wire::identity::IdentityKey;
use crate::wire::value::{CanonicalMap, CborValue};

/// Why a value is not the record it was read as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError(pub String);

impl std::fmt::Display for FieldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FieldError {}

fn malformed(why: impl Into<String>) -> FieldError {
    FieldError(why.into())
}

/// A byte string as a value.
#[must_use]
pub fn bytes(value: &[u8]) -> CborValue {
    CborValue::Bytes(value.to_vec())
}

/// The map of those `entries` that have a value. Their keys are distinct.
#[must_use]
pub fn map<const N: usize>(entries: [(&str, Option<CborValue>); N]) -> CborValue {
    let mut map = CanonicalMap::new();
    for (key, value) in entries {
        if let Some(value) = value {
            map.insert(CborValue::Text(key.to_owned()), value)
                .unwrap_or_else(|_| unreachable!("the keys are distinct constants"));
        }
    }
    CborValue::Map(map)
}

/// An `identity-key` as a value.
#[must_use]
pub fn key_value(key: &IdentityKey) -> CborValue {
    map([
        ("alg", Some(CborValue::Int(key.alg))),
        ("public-key", Some(bytes(&key.public_key))),
    ])
}

/// A map read field by field, so that one nothing reads is refused.
pub struct Fields(CanonicalMap<CborValue, CborValue>);

impl Fields {
    /// The map that `encoded` is, canonically and with nothing after it.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn read(encoded: &[u8]) -> Result<Self, FieldError> {
        Self::of(decode_exact(encoded).map_err(|error| malformed(error.to_string()))?)
    }

    /// The map that `value` is.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn of(value: CborValue) -> Result<Self, FieldError> {
        match value {
            CborValue::Map(map) => Ok(Fields(map)),
            _ => Err(malformed("a part of it is not a map")),
        }
    }

    fn optional(&mut self, key: &str) -> Option<CborValue> {
        self.0.remove(&CborValue::Text(key.to_owned()))
    }

    fn take(&mut self, key: &str) -> Result<CborValue, FieldError> {
        self.optional(key)
            .ok_or_else(|| malformed(format!("it has no {key}")))
    }

    /// Takes the byte string under `key`.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn bytes(&mut self, key: &str) -> Result<Vec<u8>, FieldError> {
        match self.take(key)? {
            CborValue::Bytes(bytes) => Ok(bytes),
            _ => Err(malformed(format!("{key} is not a byte string"))),
        }
    }

    /// Takes the 32 bytes under `key`.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn hash(&mut self, key: &str) -> Result<[u8; 32], FieldError> {
        let value = self.take(key)?;
        hash_of(value, key)
    }

    /// Takes the 32 bytes under `key`, if the map has it.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn optional_hash(&mut self, key: &str) -> Result<Option<[u8; 32]>, FieldError> {
        self.optional(key)
            .map(|value| hash_of(value, key))
            .transpose()
    }

    /// Takes the text under `key`.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn text(&mut self, key: &str) -> Result<String, FieldError> {
        match self.take(key)? {
            CborValue::Text(text) => Ok(text),
            _ => Err(malformed(format!("{key} is not text"))),
        }
    }

    /// Takes the whole number under `key`, of at most 2^53 - 1.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn uint(&mut self, key: &str) -> Result<u64, FieldError> {
        match self.take(key)? {
            CborValue::UInt(value) if value <= MAX_EXACT_INTEGER => Ok(value),
            _ => Err(malformed(format!(
                "{key} is not a whole number up to 2^53 - 1"
            ))),
        }
    }

    /// Takes the whole number under `key` as a count of things in memory.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn count(&mut self, key: &str) -> Result<usize, FieldError> {
        usize::try_from(self.uint(key)?).map_err(|_| malformed(format!("{key} is too large")))
    }

    /// Takes the `true` under `key`, if the map has it, and says whether it did. A map says that something is not so by leaving it out, which gives it one encoding.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn flag(&mut self, key: &str) -> Result<bool, FieldError> {
        match self.optional(key) {
            None => Ok(false),
            Some(CborValue::Bool(true)) => Ok(true),
            Some(_) => Err(malformed(format!("{key} is there and is not true"))),
        }
    }

    /// Takes the list under `key`.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn array(&mut self, key: &str) -> Result<Vec<CborValue>, FieldError> {
        match self.take(key)? {
            CborValue::Array(values) => Ok(values),
            _ => Err(malformed(format!("{key} is not a list"))),
        }
    }

    /// Takes the list of 32-byte hashes under `key`, which are in strictly ascending order.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn hashes(&mut self, key: &str) -> Result<Vec<[u8; 32]>, FieldError> {
        let values = self
            .array(key)?
            .into_iter()
            .map(|value| hash_of(value, key))
            .collect::<Result<_, _>>()?;
        ascending(values, key, |hash| *hash)
    }

    /// Takes the map under `key`.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn map(&mut self, key: &str) -> Result<Self, FieldError> {
        Self::of(self.take(key)?)
    }

    /// Whether the map still has `key`.
    #[must_use]
    pub fn has(&self, key: &str) -> bool {
        self.0.get(&CborValue::Text(key.to_owned())).is_some()
    }

    /// The key this map is, as [`key_value`] writes it.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn identity_key(mut self) -> Result<IdentityKey, FieldError> {
        let CborValue::Int(alg) = self.take("alg")? else {
            return Err(malformed("a key has an unknown algorithm"));
        };
        let public_key = self.bytes("public-key")?;
        self.finish()?;
        Ok(IdentityKey { alg, public_key })
    }

    /// Ends the reading: refused while a field is left that nothing took.
    ///
    /// # Errors
    ///
    /// [`FieldError`], when it is not that.
    pub fn finish(self) -> Result<(), FieldError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed("it has an unknown field"))
        }
    }
}

fn hash_of(value: CborValue, key: &str) -> Result<[u8; 32], FieldError> {
    match value {
        CborValue::Bytes(bytes) => bytes.try_into().ok(),
        _ => None,
    }
    .ok_or_else(|| malformed(format!("{key} does not hold 32 bytes")))
}

/// `values`, once each is above the one before it. A set has one encoding, so two devices that agree on it sign the same bytes.
///
/// # Errors
///
/// [`FieldError`], when one is not.
pub fn ascending<T, K: Ord>(
    values: Vec<T>,
    key: &str,
    by: impl Fn(&T) -> K,
) -> Result<Vec<T>, FieldError> {
    if values.windows(2).all(|pair| by(&pair[0]) < by(&pair[1])) {
        Ok(values)
    } else {
        Err(malformed(format!(
            "{key} is out of order or repeats itself"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::to_vec;

    fn sample() -> CborValue {
        map([
            ("name", Some(CborValue::Text("a".to_owned()))),
            ("absent", None),
            ("size", Some(CborValue::UInt(MAX_EXACT_INTEGER))),
        ])
    }

    #[test]
    fn a_map_is_read_as_it_was_built() {
        let mut fields = Fields::read(&to_vec(&sample())).expect("a map");
        assert!(!fields.has("absent"));
        assert_eq!(fields.text("name").expect("text"), "a");
        assert_eq!(fields.uint("size").expect("uint"), MAX_EXACT_INTEGER);
        fields.finish().expect("nothing is left");
    }

    #[test]
    fn what_nothing_reads_is_refused() {
        let mut fields = Fields::of(sample()).expect("a map");
        fields.text("name").expect("text");
        assert!(fields.finish().is_err());
    }

    #[test]
    fn a_number_past_the_exact_ones_is_refused() {
        let value = map([("size", Some(CborValue::UInt(MAX_EXACT_INTEGER + 1)))]);
        assert!(Fields::of(value).expect("a map").uint("size").is_err());
    }

    #[test]
    fn a_list_that_repeats_itself_or_descends_is_refused() {
        for values in [vec![1, 1], vec![2, 1]] {
            assert!(ascending(values, "list", |value| *value).is_err());
        }
        assert!(ascending(vec![1, 2], "list", |value| *value).is_ok());
    }
}
