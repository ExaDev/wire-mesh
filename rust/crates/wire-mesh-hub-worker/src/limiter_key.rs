//! What the Worker counts connections under.

use std::net::IpAddr;

/// How much of an IPv6 address is counted together: the /48 a site is given (RFC 6177), all of which one party can use at no cost.
const IPV6_SITE_SEGMENTS: usize = 3;

/// The place `address` is counted under. It is the place itself and not its [`SourceTag`](wire_mesh_kernel::ports::SourceTag), since so short a hash would let one place be made to share another's count.
#[must_use]
pub fn limiter_key(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6.segments()[..IPV6_SITE_SEGMENTS]
            .iter()
            .map(|segment| format!("{segment:x}"))
            .collect::<Vec<_>>()
            .join(":"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_an_ipv4_address_or_the_site_of_an_ipv6_one() {
        for (address, key) in [
            ("192.0.2.1", "192.0.2.1"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("2001:db8:1::1", "2001:db8:1"),
            ("2001:db8:1:ffff::2", "2001:db8:1"),
            ("2001:db8:2::1", "2001:db8:2"),
        ] {
            assert_eq!(limiter_key(address.parse().expect("an address")), key);
        }
    }
}
