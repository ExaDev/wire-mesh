//! What an advert takes in memory, which its encoded length does not say: an array of small integers takes one byte each on the wire and a whole [`CborValue`] each once decoded.

use std::mem::size_of;

use crate::wire::transport::PeerAdvert;
use crate::wire::value::CborValue;

/// What an allocator adds to a block at most, for its header and for rounding its length up.
const BLOCK_BYTES: usize = 32;

/// What a hub keeps to find a device besides its advert: its id in hexadecimal, twice, with the entries of the tables that hold them.
const INDEX_BYTES: usize = 512;

/// About how many bytes of memory `advert` takes where it is held as a clone, whose lists have no spare capacity, with what a hub keeps to find it.
#[must_use]
pub fn advert_memory(advert: &PeerAdvert) -> usize {
    let addresses = advert.addresses.iter().map(|address| block(address.len()));
    let extensions = advert
        .extra
        .iter()
        .map(|(key, value)| block(key.len()) + beyond_itself(value));
    INDEX_BYTES
        + size_of::<PeerAdvert>()
        + block(size_of::<String>() * advert.addresses.len())
        + addresses.sum::<usize>()
        + block(advert.identity_key.public_key.len())
        + block(advert.signature.len())
        + block(size_of::<(String, CborValue)>() * advert.extra.len())
        + extensions.sum::<usize>()
}

/// A block of `bytes`. An empty one is never allocated.
fn block(bytes: usize) -> usize {
    if bytes == 0 {
        0
    } else {
        bytes + BLOCK_BYTES
    }
}

/// What `value` takes besides the [`CborValue`] itself. Nesting is bounded where values are decoded.
fn beyond_itself(value: &CborValue) -> usize {
    match value {
        CborValue::Null | CborValue::Bool(_) | CborValue::Int(_) | CborValue::UInt(_) => 0,
        CborValue::Bytes(bytes) => block(bytes.len()),
        CborValue::Text(text) => block(text.len()),
        CborValue::Array(items) => {
            block(size_of::<CborValue>() * items.len())
                + items.iter().map(beyond_itself).sum::<usize>()
        }
        CborValue::Map(map) => {
            block(size_of::<(CborValue, CborValue)>() * map.len())
                + map
                    .iter()
                    .map(|(key, value)| beyond_itself(key) + beyond_itself(value))
                    .sum::<usize>()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::NodeIdentity;
    use crate::ports::Identity;
    use crate::wire::value::CanonicalMap;

    fn advert(extension: Option<CborValue>) -> PeerAdvert {
        let identity = NodeIdentity::generate_ed25519();
        PeerAdvert {
            device: *identity.device_id(),
            addresses: Vec::new(),
            snapshot_seconds: 1,
            identity_key: identity.identity_key().clone(),
            signature: vec![0; 64],
            extra: extension
                .into_iter()
                .map(|value| ("test/value".to_owned(), value))
                .collect(),
        }
    }

    #[test]
    fn small_values_count_for_what_they_take_once_decoded() {
        let items = 10_000;
        let numbers = advert(Some(CborValue::Array(vec![CborValue::UInt(0); items])));
        assert!(advert_memory(&numbers) >= items * size_of::<CborValue>());

        let mut map = CanonicalMap::new();
        for key in 0..1_000 {
            map.insert(CborValue::UInt(key), CborValue::Null)
                .expect("a new key");
        }
        let map = advert(Some(CborValue::Map(map)));
        assert!(advert_memory(&map) >= 1_000 * 2 * size_of::<CborValue>());
    }

    #[test]
    fn text_counts_for_its_length_at_every_depth() {
        let text = CborValue::Text("x".repeat(5_000));
        let nested = CborValue::Array(vec![CborValue::Array(vec![text])]);
        let plain = advert_memory(&advert(None));
        assert!(plain < 2_048, "an ordinary advert counts for little");
        assert!(advert_memory(&advert(Some(nested))) >= plain + 5_000);
    }
}
