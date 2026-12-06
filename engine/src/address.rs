//! Address policy for live fetches (RFC-0002 step 3).
//!
//! Before every live attempt the kernel resolves the hop's host, refuses the hop if any
//! resolved address is forbidden, and pins one permitted address for the adapter to
//! connect to. Forbidden by default: every special-purpose block in the IANA IPv4 and IPv6
//! Special-Purpose Address Registries (RFC 6890 and its updates) that is not globally
//! reachable, plus multicast, broadcast and the reserved 240.0.0.0/4. That covers private,
//! shared (CGNAT), loopback, link-local (and so the 169.254.169.254 metadata address),
//! documentation, benchmarking, unique-local and site-local space. IPv4-mapped, NAT64 and
//! 6to4 IPv6 addresses are judged by the IPv4 address they embed.
//!
//! An operator may exempt explicit CIDR blocks (`network.allow_addresses`); the exemption
//! is part of the policy digest. Refusing on *any* forbidden record, rather than picking a
//! permitted one, closes the mixed-record trick.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{Result, fail};

/// Most exempted blocks a policy may list.
pub const MAX_EXEMPTIONS: usize = 16;

/// An exempted CIDR block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    base: IpAddr,
    prefix: u8,
}

impl Block {
    /// Parse `ADDR/PREFIX`. The base must have no bits set below the prefix.
    pub fn parse(text: &str) -> Result<Self> {
        let (addr, prefix) = text
            .split_once('/')
            .ok_or_else(|| crate::error::Error::new("policy_invalid", text.to_owned()))?;
        let base: IpAddr = addr.parse().or_else(|_| fail("policy_invalid", text))?;
        let prefix: u8 = prefix.parse().or_else(|_| fail("policy_invalid", text))?;
        let width = if base.is_ipv4() { 32 } else { 128 };
        let block = Self { base, prefix };
        if prefix > width || !block.contains(base) || masked(base, prefix) != bits(base) {
            return fail("policy_invalid", text);
        }
        Ok(block)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.base.is_ipv4() == ip.is_ipv4() && masked(ip, self.prefix) == bits(self.base)
    }
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// The address with every bit below `prefix` cleared.
fn masked(ip: IpAddr, prefix: u8) -> u128 {
    let width: u32 = if ip.is_ipv4() { 32 } else { 128 };
    let keep = u32::from(prefix).min(width);
    let drop = width.saturating_sub(keep);
    let value = bits(ip);
    value
        .checked_shr(drop)
        .and_then(|v| v.checked_shl(drop))
        .unwrap_or(0)
}

fn in_v4(ip: Ipv4Addr, base: [u8; 4], prefix: u8) -> bool {
    masked(IpAddr::V4(ip), prefix) == u128::from(u32::from(Ipv4Addr::from(base)))
}

/// IANA IPv4 special-purpose blocks that are not globally reachable, multicast and
/// reserved space, with the category each is refused as.
const V4_FORBIDDEN: [([u8; 4], u8, &str); 16] = [
    ([0, 0, 0, 0], 8, "this_network"),
    ([10, 0, 0, 0], 8, "private"),
    ([100, 64, 0, 0], 10, "shared"),
    ([127, 0, 0, 0], 8, "loopback"),
    ([169, 254, 0, 0], 16, "link_local"),
    ([172, 16, 0, 0], 12, "private"),
    ([192, 0, 0, 0], 24, "protocol_assignments"),
    ([192, 0, 2, 0], 24, "documentation"),
    ([192, 88, 99, 0], 24, "deprecated_relay"),
    ([192, 168, 0, 0], 16, "private"),
    ([198, 18, 0, 0], 15, "benchmarking"),
    ([198, 51, 100, 0], 24, "documentation"),
    ([203, 0, 113, 0], 24, "documentation"),
    ([224, 0, 0, 0], 4, "multicast"),
    // Broadcast lies inside 240.0.0.0/4: listed first so it is named precisely.
    ([255, 255, 255, 255], 32, "broadcast"),
    ([240, 0, 0, 0], 4, "reserved"),
];

fn v4_category(ip: Ipv4Addr) -> Option<&'static str> {
    V4_FORBIDDEN
        .iter()
        .find(|(base, prefix, _)| in_v4(ip, *base, *prefix))
        .map(|(_, _, category)| *category)
}

/// IANA IPv6 special-purpose blocks that are not globally reachable, and multicast.
const V6_FORBIDDEN: [(u128, u8, &str); 9] = [
    (0, 128, "unspecified"),
    (1, 128, "loopback"),
    (0x0100_0000_0000_0000_0000_0000_0000_0000, 64, "discard"),
    (
        0x2001_0000_0000_0000_0000_0000_0000_0000,
        23,
        "protocol_assignments",
    ),
    (
        0x2001_0db8_0000_0000_0000_0000_0000_0000,
        32,
        "documentation",
    ),
    (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7, "unique_local"),
    (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10, "link_local"),
    (0xfec0_0000_0000_0000_0000_0000_0000_0000, 10, "site_local"),
    (0xff00_0000_0000_0000_0000_0000_0000_0000, 8, "multicast"),
];

/// The IPv4 address an IPv6 address carries: IPv4-mapped, NAT64 well-known prefix, 6to4.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let value = u128::from(ip);
    let low = Ipv4Addr::from(u32::try_from(value & 0xffff_ffff).ok()?);
    let mapped = value >> 32 == 0xffff;
    let nat64 = value >> 32 == 0x0064_ff9b_0000_0000_0000_0000;
    if mapped || nat64 {
        return Some(low);
    }
    if value >> 112 == 0x2002 {
        let six_to_four = u32::try_from((value >> 80) & 0xffff_ffff).ok()?;
        return Some(Ipv4Addr::from(six_to_four));
    }
    None
}

/// Why an address is refused by default, or `None` when it is globally reachable.
pub fn category(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => v4_category(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_v4(v6) {
                return v4_category(v4);
            }
            V6_FORBIDDEN
                .iter()
                .find(|(base, prefix, _)| masked(ip, *prefix) == *base)
                .map(|(_, _, category)| *category)
        }
    }
}

/// The kernel's verdict on one resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Every address is permitted; connect only to this one.
    Pinned(IpAddr),
    /// The name resolved to nothing.
    Unresolved,
    /// At least one address is forbidden and not exempted: (address, category).
    Blocked(Vec<(IpAddr, &'static str)>),
}

/// Judge every resolved address. The first address is pinned only if none is refused.
pub fn judge(addresses: &[IpAddr], exempt: &[Block]) -> Verdict {
    let refused: Vec<(IpAddr, &'static str)> = addresses
        .iter()
        .filter_map(|ip| category(*ip).map(|c| (*ip, c)))
        .filter(|(ip, _)| !exempt.iter().any(|b| b.contains(*ip)))
        .collect();
    match (addresses.first(), refused.is_empty()) {
        (None, _) => Verdict::Unresolved,
        (Some(first), true) => Verdict::Pinned(*first),
        (Some(_), false) => Verdict::Blocked(refused),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap_or(IpAddr::V4(Ipv4Addr::BROADCAST))
    }

    #[test]
    fn special_purpose_space_is_refused() {
        let table = [
            ("169.254.169.254", Some("link_local")),
            ("10.1.2.3", Some("private")),
            ("172.31.255.255", Some("private")),
            ("172.32.0.1", None),
            ("192.168.0.1", Some("private")),
            ("100.64.0.1", Some("shared")),
            ("127.0.0.3", Some("loopback")),
            ("0.0.0.0", Some("this_network")),
            ("192.0.2.7", Some("documentation")),
            ("198.18.0.1", Some("benchmarking")),
            ("224.0.0.1", Some("multicast")),
            ("255.255.255.255", Some("broadcast")),
            ("93.184.216.34", None),
            ("8.8.8.8", None),
            ("::1", Some("loopback")),
            ("::", Some("unspecified")),
            ("fe80::1", Some("link_local")),
            ("fd00:ec2::254", Some("unique_local")),
            ("2001:db8::1", Some("documentation")),
            ("ff02::1", Some("multicast")),
            ("::ffff:10.0.0.1", Some("private")),
            ("::ffff:8.8.8.8", None),
            ("64:ff9b::a9fe:a9fe", Some("link_local")),
            ("2002:7f00:1::", Some("loopback")),
            ("2606:4700::1111", None),
        ];
        for (text, want) in table {
            assert_eq!(category(ip(text)), want, "{text}");
        }
    }

    #[test]
    fn any_forbidden_record_blocks_and_exemptions_are_exact() {
        let exempt = [Block::parse("127.0.0.1/32").unwrap_or(Block {
            base: ip("0.0.0.0"),
            prefix: 32,
        })];
        assert_eq!(
            judge(&[ip("127.0.0.1")], &exempt),
            Verdict::Pinned(ip("127.0.0.1"))
        );
        assert_eq!(
            judge(&[ip("127.0.0.3")], &exempt),
            Verdict::Blocked(vec![(ip("127.0.0.3"), "loopback")])
        );
        assert_eq!(
            judge(&[ip("8.8.8.8"), ip("10.0.0.1")], &[]),
            Verdict::Blocked(vec![(ip("10.0.0.1"), "private")])
        );
        assert_eq!(judge(&[], &[]), Verdict::Unresolved);
        assert!(
            Block::parse("127.0.0.1/24").is_err(),
            "host bits below the prefix"
        );
        assert!(Block::parse("10.0.0.0/33").is_err());
    }
}
