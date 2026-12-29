//! Reads the structure of encoded CBOR without building any of its values: how many items a message holds, and whether bytes are one canonical item.

use core::cmp::Ordering;

use crate::wire::error::DecodeError;
use crate::wire::strict::{cde_order, minimal_uint_head_len};
use crate::wire::value::MAX_NESTING;

/// What one decoded item is counted as taking: a [`CborValue`](crate::wire::value::CborValue) where pointers are 64 bits wide. It is the same everywhere, so that every implementation gives one verdict on the same bytes.
const ITEM_BYTES: usize = 32;

/// What the items of any message may take once decoded, whatever its length, so that no small message is ever refused.
const ITEM_ALLOWANCE_BYTES: usize = 1024 * 1024;

/// What the items of a message may take once decoded for each byte of its length, beyond [`ITEM_ALLOWANCE_BYTES`].
const ITEM_BYTES_PER_MESSAGE_BYTE: usize = 4;

/// The longest message that is never refused for its items, since even one of nothing but one-byte items is within the allowance. Whoever joins what others sent into a message of their own keeps it to this length, or their peer may refuse the whole.
pub const ANY_ITEMS_MESSAGE_BYTES: usize = ITEM_ALLOWANCE_BYTES / ITEM_BYTES;

const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;

/// The additional information of a simple value whose number is in the next byte, and the least number written that way.
const SIMPLE_IN_NEXT_BYTE: u8 = 24;
const LEAST_SIMPLE_IN_NEXT_BYTE: u64 = 32;

/// The first bytes of one item.
struct Head {
    major: u8,
    info: u8,
    argument: u64,
    /// Where the item goes on after its head.
    end: usize,
}

impl Head {
    /// The head at `at`, or `None` where the bytes end within it or it is not one a definite-length item has.
    fn read(bytes: &[u8], at: usize) -> Option<Self> {
        let first = *bytes.get(at)?;
        let info = first & 0x1f;
        let width = match info {
            0..=23 => 0,
            24..=27 => 1 << (info - 24),
            _ => return None,
        };
        let end = at + 1 + width;
        let argument = if width == 0 {
            u64::from(info)
        } else {
            bytes
                .get(at + 1..end)?
                .iter()
                .fold(0, |argument, byte| argument << 8 | u64::from(*byte))
        };
        Some(Self {
            major: first >> 5,
            info,
            argument,
            end,
        })
    }

    /// Where the text or bytes this head announces end, when all of them are there.
    fn content_end(&self, bytes: &[u8]) -> Option<usize> {
        let end = self.end.checked_add(usize::try_from(self.argument).ok()?)?;
        (end <= bytes.len()).then_some(end)
    }
}

/// Refuses a message with more items than its length pays for, before any of them is decoded.
///
/// An item can be one byte long, and is a whole [`CborValue`](crate::wire::value::CborValue) or its equivalent once decoded, so without this a message decodes to many times its own size. The items are counted up to the first head no decoder here accepts, which is also as far as decoding gets.
///
/// # Errors
///
/// [`DecodeError::Constraint`] when there are too many.
pub fn check_item_count(bytes: &[u8]) -> Result<(), DecodeError> {
    let most = (ITEM_ALLOWANCE_BYTES
        .saturating_add(bytes.len().saturating_mul(ITEM_BYTES_PER_MESSAGE_BYTE)))
        / ITEM_BYTES;
    if has_more_items_than(bytes, most) {
        return Err(DecodeError::Constraint("too many items for its length"));
    }
    Ok(())
}

/// Whether `bytes` hold more than `most` items, counted up to the first head no decoder here accepts.
#[must_use]
pub fn has_more_items_than(bytes: &[u8], most: usize) -> bool {
    // No item is shorter than a byte.
    if bytes.len() <= most {
        return false;
    }
    let mut at = 0;
    let mut items = 0;
    while let Some(head) = Head::read(bytes, at) {
        items += 1;
        if items > most {
            return true;
        }
        at = match head.major {
            MAJOR_BYTES | MAJOR_TEXT => match head.content_end(bytes) {
                Some(end) => end,
                None => break,
            },
            _ => head.end,
        };
    }
    false
}

/// Whether `bytes` are exactly one canonical CBOR item, which may be of a kind no wire type uses: a tag, a float, `undefined` or another simple value. Whether a float could have been written shorter is not examined.
pub(crate) fn is_one_canonical_item(bytes: &[u8]) -> bool {
    canonical_item_end(bytes, 0, MAX_NESTING) == Some(bytes.len())
}

/// Where the canonical item at `at`, which may nest `levels` deep, ends.
fn canonical_item_end(bytes: &[u8], at: usize, levels: usize) -> Option<usize> {
    let head = Head::read(bytes, at)?;
    if head.major == MAJOR_SIMPLE {
        let whole = head.info != SIMPLE_IN_NEXT_BYTE || head.argument >= LEAST_SIMPLE_IN_NEXT_BYTE;
        return whole.then_some(head.end);
    }
    if head.end - at != minimal_uint_head_len(head.argument) {
        return None;
    }
    match head.major {
        MAJOR_BYTES => head.content_end(bytes),
        MAJOR_TEXT => {
            let end = head.content_end(bytes)?;
            core::str::from_utf8(&bytes[head.end..end]).ok()?;
            Some(end)
        }
        MAJOR_ARRAY => {
            let levels = levels.checked_sub(1)?;
            let mut end = head.end;
            for _ in 0..head.argument {
                end = canonical_item_end(bytes, end, levels)?;
            }
            Some(end)
        }
        MAJOR_MAP => {
            let levels = levels.checked_sub(1)?;
            let mut end = head.end;
            let mut previous: Option<&[u8]> = None;
            for _ in 0..head.argument {
                let key_end = canonical_item_end(bytes, end, levels)?;
                let key = &bytes[end..key_end];
                if previous.is_some_and(|previous| cde_order(previous, key) != Ordering::Less) {
                    return None;
                }
                previous = Some(key);
                end = canonical_item_end(bytes, key_end, levels)?;
            }
            Some(end)
        }
        MAJOR_TAG => canonical_item_end(bytes, head.end, levels.checked_sub(1)?),
        _ => Some(head.end),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_items_are_told_from_broken_bytes() {
        for canonical in [
            &[0xa0][..],
            &[0x82, 0x01, 0x61, 0x61],
            &[0xf9, 0x3c, 0x00],
            &[0xc0, 0x60],
            &[0xf7],
        ] {
            assert!(is_one_canonical_item(canonical), "{canonical:02x?}");
        }
        for broken in [
            &[][..],
            &[0xff],
            &[0x9f, 0xff],
            &[0x18, 0x01],
            &[0x82, 0x01],
            &[0x01, 0x01],
            &[0x61, 0xff],
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0xf8, 0x18],
            &[0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x01],
            &[0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x01],
        ] {
            assert!(!is_one_canonical_item(broken), "{broken:02x?}");
        }
    }

    #[test]
    fn nesting_is_bounded_as_it_is_for_values() {
        for opens in [0x81, 0xc1] {
            let nested = |levels: usize| {
                let mut bytes = vec![opens; levels];
                bytes.push(0xf6);
                is_one_canonical_item(&bytes)
            };
            assert!(nested(MAX_NESTING));
            assert!(!nested(MAX_NESTING + 1));
            assert!(!nested(1 << 20));
        }
    }

    /// An array of `count` copies of `item`.
    fn array_of(count: usize, item: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0x9a];
        bytes.extend_from_slice(&u32::try_from(count).expect("count").to_be_bytes());
        bytes.extend(item.repeat(count));
        bytes
    }

    #[test]
    fn the_items_of_a_message_are_bounded_by_its_length() {
        // As many of the smallest items as a short message can hold.
        let allowed = ANY_ITEMS_MESSAGE_BYTES;
        assert_eq!(check_item_count(&array_of(allowed, &[0xf6])), Ok(()));
        assert_eq!(size_of::<crate::wire::value::CborValue>(), ITEM_BYTES);
        // Any number of items of a usual size.
        let mut entry = vec![0x58, 0x40];
        entry.resize(66, 7);
        assert_eq!(check_item_count(&array_of(1 << 16, &entry)), Ok(()));
        for small in [&[0xf6][..], &[0x80], &[0x40], &[0x61, 0x61]] {
            assert!(
                check_item_count(&array_of(1 << 20, small)).is_err(),
                "{small:02x?}"
            );
        }
    }
}
