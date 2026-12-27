//! Where a connection comes from, as far as a limit shared by the connections of one place has to know.

use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use sha2::{Digest, Sha256};

/// How much of an IPv6 address names a place: the /48 a site is given (RFC 6177), all of which one party can use at no cost.
const IPV6_SITE_BYTES: usize = 6;

/// Stands for the network address a connection comes from: an IPv4 address, or the /48 of an IPv6 one.
///
/// It is 16 bits of a hash. So few cannot be traced back to an address, which a store may therefore keep them in place of, and there is a bounded number of them to keep. Addresses that share a tag share its limits, so a hub that anyone can reach makes them with a key of its own ([`SourceTag::keyed`]): nobody can then work out which address shares another's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceTag(u16);

impl SourceTag {
    /// The tag of `address`, the same everywhere.
    #[must_use]
    pub fn of(address: IpAddr) -> Self {
        Self::keyed(address, &[])
    }

    /// The tag of `address` for whoever holds `key`. Tags made with different keys say nothing of each other.
    #[must_use]
    pub fn keyed(address: IpAddr, key: &[u8]) -> Self {
        let hash = Sha256::new_with_prefix(key);
        let digest = match address.to_canonical() {
            IpAddr::V4(v4) => hash.chain_update(v4.octets()),
            IpAddr::V6(v6) => hash.chain_update(&v6.octets()[..IPV6_SITE_BYTES]),
        }
        .finalize();
        Self(u16::from_be_bytes([digest[0], digest[1]]))
    }
}

impl fmt::Display for SourceTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04x}", self.0)
    }
}

/// A text that is not a [`SourceTag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotASourceTag;

impl FromStr for SourceTag {
    type Err = NotASourceTag;

    /// Reads what [`Display`](fmt::Display) writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        u16::from_str_radix(text, 16)
            .map(Self)
            .ok()
            .filter(|tag| tag.to_string() == text)
            .ok_or(NotASourceTag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(address: &str) -> SourceTag {
        SourceTag::of(address.parse().expect("an address"))
    }

    #[test]
    fn one_place_has_one_tag() {
        assert_eq!(tag("192.0.2.1"), tag("::ffff:192.0.2.1"));
        assert_eq!(tag("2001:db8:1::1"), tag("2001:db8:1:ffff::2"));
        assert_ne!(tag("192.0.2.1"), tag("192.0.2.2"));
        assert_ne!(tag("2001:db8:1::1"), tag("2001:db8:2::1"));
    }

    #[test]
    fn addresses_that_share_a_tag_need_not_under_a_key() {
        let (one, other) = ("192.0.2.1", "10.3.114.98");
        assert_eq!(tag(one), tag(other));
        let keyed =
            |address: &str| SourceTag::keyed(address.parse().expect("an address"), b"a key");
        assert_eq!(keyed(one), keyed("::ffff:192.0.2.1"));
        assert_ne!(keyed(one), keyed(other));
    }

    #[test]
    fn a_tag_is_read_back_from_its_text() {
        for tag in [SourceTag(0), SourceTag(0xab), tag("192.0.2.1")] {
            assert_eq!(tag.to_string().parse(), Ok(tag));
        }
        for text in ["", "1", "+001", "00AB", "00001", "192.0.2.1"] {
            assert_eq!(text.parse::<SourceTag>(), Err(NotASourceTag), "{text}");
        }
    }
}
